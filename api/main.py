from dataclasses import asdict
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException

from api.ratelimit import rate_limited_tenant
from core.detection.detector import Detector
from core.detection.login_rules import score_login
from core.features.nslkdd import validate_features
from core.features.windows import LoginWindow, hash_username
from api.safety_routes import router as safety_router
from core.response.engine import engine
from core.response.policy import decide, decide_network
from core.schema.events import AnalyzeRequest, LoginRequest, UnifiedEvent

app = FastAPI(title="CyberShield", version="0.2.0")
detector = Detector()
login_window = LoginWindow()
app.include_router(safety_router)


@app.get("/health")
def health():
    return {"status": "ok", "model_version": detector.version}


@app.post("/analyze")
def analyze(req: AnalyzeRequest, tenant_id: str = Depends(rate_limited_tenant)):
    problems = validate_features(req.features)
    if problems:
        raise HTTPException(status_code=422, detail={"feature_problems": problems})

    event = UnifiedEvent(
        tenant_id=tenant_id,
        system_id=req.system_id,
        source="api",
        timestamp=req.timestamp or datetime.now(timezone.utc),
        source_ip=req.source_ip,
        event_type=req.event_type,
        details=req.features,
    )

    probability = detector.attack_probability(event.details)
    decision = decide_network(probability)
    decision, enforcement = engine.apply(tenant_id, req.system_id, req.source_ip, decision)

    return {
        "event_id": event.event_id,
        "tenant_id": event.tenant_id,
        "system_id": event.system_id,
        "source_ip": event.source_ip,
        "model_version": detector.version,
        "attack_probability": round(probability, 4),
        **asdict(decision),
        "enforcement": enforcement,
    }


@app.post("/analyze/login")
def analyze_login(req: LoginRequest, tenant_id: str = Depends(rate_limited_tenant)):
    # The window key includes the tenant, so customers never share counters.
    key = (tenant_id, req.system_id, req.source_ip)
    features = login_window.record(key, req.username, req.success)
    probability, reasons = score_login(features)
    decision = decide(probability)
    decision, enforcement = engine.apply(
        tenant_id, req.system_id, req.source_ip, decision, reasons)

    event = UnifiedEvent(
        tenant_id=tenant_id,
        system_id=req.system_id,
        source="api",
        source_ip=req.source_ip,
        event_type="auth_event",
        details={"username_hash": hash_username(req.username),
                 "success": req.success, **features},
    )

    return {
        "event_id": event.event_id,
        "tenant_id": event.tenant_id,
        "system_id": event.system_id,
        "source_ip": event.source_ip,
        "detector": "login_rules_v1",
        "window": features,
        "reasons": reasons,
        "attack_probability": round(probability, 4),
        **asdict(decision),
        "enforcement": enforcement,
    }


from pydantic import BaseModel, Field  # noqa: E402


class BatchRequest(BaseModel):
    events: list[AnalyzeRequest] = Field(min_length=1, max_length=100)


@app.post("/analyze/batch")
def analyze_batch(batch: BatchRequest, tenant_id: str = Depends(rate_limited_tenant)):
    results = []
    for index, req in enumerate(batch.events):
        problems = validate_features(req.features)
        if problems:
            results.append({"index": index, "status": "error", "problems": problems})
            continue
        probability = detector.attack_probability(req.features)
        decision = decide_network(probability)
        decision, enforcement = engine.apply(
            tenant_id, req.system_id, req.source_ip, decision)
        results.append({
            "index": index,
            "status": "ok",
            "system_id": req.system_id,
            "source_ip": req.source_ip,
            "attack_probability": round(probability, 4),
            **asdict(decision),
            "enforcement": enforcement,
        })
    return {
        "tenant_id": tenant_id,
        "model_version": detector.version,
        "count": len(results),
        "results": results,
    }
