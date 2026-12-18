import logging
from threading import BoundedSemaphore
from subprocess import TimeoutExpired
from app.services.owasp import owasp_for
from ..db import SessionLocal, utc_now
from ..policy import host_allowed
from .. import models
from ..scanners.nmap import run_nmap
from ..scanners.nuclei import run_nuclei
from ..scanners.zap import run_zap
from .scoring import score_finding

log = logging.getLogger("vulnscan")

SCANNERS = {"nmap": run_nmap, "nuclei": run_nuclei, "zap": run_zap}


scan_slot = BoundedSemaphore(1)


def run_scan(scan_id: int):
    db = SessionLocal()
    acquired = False
    try:
        scan = db.get(models.Scan, scan_id)
        error = None
        try:
            acquired = scan_slot.acquire(blocking=False)
            if not acquired:
                raise RuntimeError("Another scan is running. Try again when it finishes.")
            scan.status = "running"
            scan.started_at = utc_now()
            db.commit()
            if not scan.target.authorised or not host_allowed(scan.target.address):
                raise RuntimeError("Target is no longer approved for scanning")
            results = SCANNERS[scan.tool](scan.target.address)
            for r in results:
                r["score"] = score_finding(r)
                tags = r.pop("tags", None)
                r["owasp_category"] = (
                    "Network exposure (not in Top 10)"
                    if r.get("source") == "nmap"
                    else owasp_for(r.get("cwe"), tags)
                )
                db.add(models.Finding(scan_id=scan.id, **r))
            db.flush()
        except TimeoutExpired as exc:
            error = f"{scan.tool} timed out after {exc.timeout} seconds"
        except RuntimeError as exc:
            error = str(exc)[:500]
        except Exception:
            log.exception("Scan %s failed", scan_id)
            error = "Scanner failed. See API logs for details."
        if error:
            log.warning("Scan %s failed: %s", scan_id, error)
            db.rollback()
        scan = db.get(models.Scan, scan_id)
        scan.status = "failed" if error else "completed"
        scan.error = error
        scan.finished_at = utc_now()
        db.commit()
    finally:
        if acquired:
            scan_slot.release()
        db.close()
