from dataclasses import asdict
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException

from api.auth import get_tenant
from core.detection.detector import Detector
from core.features.nslkdd import validate_features
from core.response.policy import decide
from core.schema.events import AnalyzeRequest, UnifiedEvent

app = FastAPI(title="CyberShield", version="0.1.0")
detector = Detector()


@app.get("/health")
def health():
    return {"status": "ok", "model_version": detector.version}


@app.post("/analyze")
def analyze(req: AnalyzeRequest, tenant_id: str = Depends(get_tenant)):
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
    decision = decide(probability)

    return {
        "event_id": event.event_id,
        "tenant_id": event.tenant_id,
        "system_id": event.system_id,
        "source_ip": event.source_ip,
        "model_version": detector.version,
        "attack_probability": round(probability, 4),
        **asdict(decision),
    }
