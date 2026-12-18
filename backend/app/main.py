from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel
from sqlalchemy.orm import Session
from pathlib import Path
from alembic import command
from alembic.config import Config
import requests
from .scanners.zap import ZAP_URL, ZAP_API_KEY
from .db import utc_now, engine, get_db, SessionLocal
from . import models
from .services.orchestrator import run_scan, SCANNERS
from .services.scoring import summarise
from fastapi.responses import Response
from .services.report import build_report
from contextlib import asynccontextmanager
from pydantic import Field
from .services import scheduler as sched
from fastapi.middleware.cors import CORSMiddleware
from .services.report import latest_scans
from .policy import DENIED_HOST, host_allowed


@asynccontextmanager
async def lifespan(app: FastAPI):
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    # Scans that were running when the server stopped can never finish
    db = SessionLocal()
    try:
        db.query(models.Scan).filter(
            models.Scan.status.in_(["pending", "running"])
        ).update({"status": "failed", "finished_at": utc_now(), "error": "API restarted before completion"},
                 synchronize_session=False)
        db.commit()
    finally:
        db.close()
    sched.scheduler.start()
    sched.load_all()
    yield
    sched.scheduler.shutdown(wait=False)


app = FastAPI(title="Shield VulnScan", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class TargetIn(BaseModel):
    name: str
    address: str
    authorised: bool = False


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/tools")
def tool_status():
    try:
        response = requests.get(f"{ZAP_URL}/JSON/core/view/version/",
                                headers={"X-ZAP-API-Key": ZAP_API_KEY}, timeout=1)
        available = response.ok and bool(response.json().get("version"))
    except (requests.RequestException, ValueError, AttributeError):
        available = False
    return {"zap_available": available}


@app.post("/targets")
def add_target(data: TargetIn, db: Session = Depends(get_db)):
    if not host_allowed(data.address):
        raise HTTPException(400, DENIED_HOST)
    if not data.authorised:
        raise HTTPException(400, "Target must be marked as authorised")
    t = models.Target(**data.model_dump())
    db.add(t)
    db.commit()
    db.refresh(t)
    return {"id": t.id, "name": t.name, "address": t.address}


@app.get("/targets")
def list_targets(db: Session = Depends(get_db)):
    return db.query(models.Target).filter_by(removed_at=None).order_by(models.Target.id).all()


@app.delete("/targets/{target_id}")
def remove_target(target_id: int, db: Session = Depends(get_db)):
    target = db.get(models.Target, target_id, with_for_update=True)
    if not target:
        raise HTTPException(404, "Target not found")
    if target.removed_at is None:
        active = db.query(models.Scan.id).filter(
            models.Scan.target_id == target_id,
            models.Scan.status.in_(["pending", "running"]),
        ).first()
        if active:
            raise HTTPException(409, "Wait for the current scan to finish before removing this target")
        target.removed_at = utc_now()
        target.authorised = False
        schedules = db.query(models.Schedule).filter_by(target_id=target_id).all()
        ids = [schedule.id for schedule in schedules]
        for schedule in schedules:
            db.delete(schedule)
        db.commit()
        for schedule_id in ids:
            sched.remove_job(schedule_id)
    return {"removed": target_id}


class ScanIn(BaseModel):
    target_id: int
    tool: str = "nmap"


@app.post("/scans")
def start_scan(data: ScanIn, background_tasks: BackgroundTasks,
               db: Session = Depends(get_db)):
    target = db.get(models.Target, data.target_id, with_for_update=True)
    if not target:
        raise HTTPException(404, "Target not found")
    if not target.authorised:
        raise HTTPException(400, "Target is not authorised")
    if not host_allowed(target.address):
        raise HTTPException(400, DENIED_HOST)
    if data.tool not in SCANNERS:
        raise HTTPException(400, f"Unknown tool. Available: {list(SCANNERS)}")
    scan = models.Scan(target_id=target.id, tool=data.tool)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(run_scan, scan.id)
    return {"id": scan.id, "status": scan.status}


@app.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return {"id": scan.id, "tool": scan.tool, "status": scan.status,
            "queued_at": scan.queued_at, "error": scan.error, "started_at": scan.started_at, "finished_at": scan.finished_at,
            "findings": len(scan.findings)}


@app.get("/findings")
def list_findings(scan_id: int | None = None, db: Session = Depends(get_db)):
    q = db.query(models.Finding)
    if scan_id:
        q = q.filter(models.Finding.scan_id == scan_id)
    return q.order_by(models.Finding.score.desc()).all()

@app.get("/scans/{scan_id}/summary")
def scan_summary(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return {"scan_id": scan.id, "tool": scan.tool, "status": scan.status,
            "target": scan.target.name, **summarise(scan.findings)}


@app.get("/targets/{target_id}/report.pdf")
def target_report(target_id: int, db: Session = Depends(get_db)):
    target = db.get(models.Target, target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    pdf = build_report(target)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="vulnscan-report-{target_id}.pdf"',
        "Cache-Control": "no-store"})


class ScheduleIn(BaseModel):
    target_id: int
    tool: str = "nmap"
    interval_minutes: int = Field(ge=1, le=10080)


@app.post("/schedules")
def create_schedule(data: ScheduleIn, db: Session = Depends(get_db)):
    target = db.get(models.Target, data.target_id, with_for_update=True)
    if not target:
        raise HTTPException(404, "Target not found")
    if not target.authorised:
        raise HTTPException(400, "Target is not authorised")
    if not host_allowed(target.address):
        raise HTTPException(400, DENIED_HOST)
    if data.tool not in SCANNERS:
        raise HTTPException(400, f"Unknown tool. Available: {list(SCANNERS)}")
    sch = models.Schedule(**data.model_dump())
    db.add(sch)
    db.commit()
    db.refresh(sch)
    sched.add_job(sch)
    return {"id": sch.id, "tool": sch.tool, "interval_minutes": sch.interval_minutes}


@app.get("/schedules")
def list_schedules(db: Session = Depends(get_db)):
    return [{"id": s.id, "target": s.target.name, "target_id": s.target_id, "tool": s.tool,
             "interval_minutes": s.interval_minutes, "enabled": s.enabled}
            for s in db.query(models.Schedule).all()]


@app.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: int, db: Session = Depends(get_db)):
    sch = db.get(models.Schedule, schedule_id)
    if not sch:
        raise HTTPException(404, "Schedule not found")
    sched.remove_job(sch.id)
    db.delete(sch)
    db.commit()
    return {"deleted": schedule_id}


@app.get("/scans")
def list_scans(target_id: int | None = None, db: Session = Depends(get_db)):
    q = db.query(models.Scan)
    if target_id:
        q = q.filter(models.Scan.target_id == target_id)
    return [{"id": s.id, "target_id": s.target_id, "tool": s.tool, "status": s.status,
             "queued_at": s.queued_at, "error": s.error, "started_at": s.started_at, "finished_at": s.finished_at,
             "findings": len(s.findings)}
            for s in q.order_by(models.Scan.id.desc()).limit(50)]


@app.get("/targets/{target_id}/summary")
def target_summary(target_id: int, db: Session = Depends(get_db)):
    target = db.get(models.Target, target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    scans = latest_scans(target)
    findings = [f for s in scans for f in s.findings]
    return {"target": target.name, "scans_included": [s.id for s in scans],
            "coverage": [{"id": s.id, "tool": s.tool, "finished_at": s.finished_at,
                          "findings": len(s.findings)} for s in scans],
            **summarise(findings)}


@app.get("/scans/{scan_id}/changes")
def scan_changes(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status != "completed":
        raise HTTPException(409, "Only completed scans can be compared")
    previous = db.query(models.Scan).filter(
        models.Scan.target_id == scan.target_id, models.Scan.tool == scan.tool,
        models.Scan.id < scan.id, models.Scan.status == "completed"
    ).order_by(models.Scan.id.desc()).first()
    if not previous:
        return {"previous_id": None}
    def observations(run):
        return {(f.title, f.location) for f in run.findings}
    before, after = observations(previous), observations(scan)
    return {"previous_id": previous.id, "new": len(after - before),
            "seen_again": len(after & before), "no_longer_observed": len(before - after)}
