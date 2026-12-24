import asyncio
import logging
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from api.ratelimit import limiter, rate_limited_tenant
from api.auth_routes import router as auth_router
from api.orgs_routes import router as orgs_router
from api.members_routes import router as members_router
from api.project_routes import router as project_router
from api.session_routes import router as session_router
from api.analysis_routes import router as analysis_router
from api.email_routes import router as email_router
from api.protection_routes import router as protection_router
from api.dashboard_routes import global_router as global_alerts_router
from api.dashboard_routes import router as dashboard_router
from api.safety_routes import router as safety_router
from core.detection.detector import Detector
from core.detection.login_rules import score_login
from core.features.nslkdd import validate_features
from core.features.redis_window import RedisLoginWindow
from core.features.windows import LoginWindow, hash_username
from core.redis_client import RedisHandle
from core.response.engine import adapter_from_env, engine
from core.response.policy import decide, decide_network
from core.schema.events import AnalyzeRequest, LoginRequest, UnifiedEvent
from db.base import SessionLocal
from db.notifier import notifier
from db.recorder import recorder
from db.retention import purge
from db.store import SqlStore

log = logging.getLogger("uvicorn.error")
RETENTION_INTERVAL_SECONDS = 24 * 3600


async def retention_loop():
    """Delete expired events and alerts at startup and then once a day."""
    while True:
        try:
            result = await asyncio.to_thread(purge, SessionLocal)
            log.info("Retention job finished: %s", result)
        except Exception:
            log.exception("Retention job failed")
        await asyncio.sleep(RETENTION_INTERVAL_SECONDS)


@asynccontextmanager
async def lifespan(_app):
    """At startup, attach the database, restore state and start the retention job."""
    engine.store = SqlStore(SessionLocal)
    engine.adapter = adapter_from_env()
    log.info("Enforcement adapter: %s", "simulated" if engine.adapter.simulated
             else getattr(engine.adapter, "channel", "real"))
    notifier.configure(SessionLocal)
    recorder.configure(SessionLocal, on_alert=notifier.alert_created)
    redis_handle = RedisHandle.from_env()
    login_window.attach(redis_handle)
    limiter.attach(redis_handle)
    app.state.redis = redis_handle
    log.info("Redis: %s", "up" if redis_handle.check()
             else "unavailable, using in-memory fallback")
    try:
        log.info("CyberShield state restored: %s", engine.load())
    except Exception:
        engine.persist_errors += 1
        log.exception("Could not restore state from the database; starting empty")
    task = asyncio.create_task(retention_loop())
    yield
    task.cancel()


app = FastAPI(title="CyberShield", version="0.4.0", lifespan=lifespan)
app.include_router(safety_router)
app.include_router(dashboard_router)
app.include_router(global_alerts_router)
app.include_router(auth_router)
app.include_router(orgs_router)
app.include_router(members_router)
app.include_router(project_router)
app.include_router(session_router)
app.include_router(analysis_router)
app.include_router(email_router)
app.include_router(protection_router)
detector = Detector()
login_window = RedisLoginWindow(LoginWindow())


@app.get("/health")
def health():
    errors = engine.persist_errors + recorder.errors + notifier.errors
    redis = getattr(app.state, "redis", None)
    redis_state = "not_configured" if redis is None else ("up" if redis.check() else "down")
    degraded = errors > 0 or redis_state == "down"
    return {"status": "degraded" if degraded else "ok",
            "model_version": detector.version,
            "persistence_errors": engine.persist_errors,
            "recording_errors": recorder.errors,
            "notification_errors": notifier.errors,
            "redis": redis_state,
            "redis_errors": 0 if redis is None else redis.errors}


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
    recorder.record(event, decision, enforcement, detector.version)

    return {
        "event_id": event.event_id,
        "tenant_id": event.tenant_id,
        "project_id": event.tenant_id,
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
    recorder.record(event, decision, enforcement, "login_rules_v1", reasons)

    return {
        "event_id": event.event_id,
        "tenant_id": event.tenant_id,
        "project_id": event.tenant_id,
        "system_id": event.system_id,
        "source_ip": event.source_ip,
        "detector": "login_rules_v1",
        "window": features,
        "reasons": reasons,
        "attack_probability": round(probability, 4),
        **asdict(decision),
        "enforcement": enforcement,
    }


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
        event = UnifiedEvent(
            tenant_id=tenant_id,
            system_id=req.system_id,
            source="api",
            timestamp=req.timestamp or datetime.now(timezone.utc),
            source_ip=req.source_ip,
            event_type=req.event_type,
            details=req.features,
        )
        probability = detector.attack_probability(req.features)
        decision = decide_network(probability)
        decision, enforcement = engine.apply(
            tenant_id, req.system_id, req.source_ip, decision)
        recorder.record(event, decision, enforcement, detector.version)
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
        "project_id": tenant_id,
        "model_version": detector.version,
        "count": len(results),
        "results": results,
    }
