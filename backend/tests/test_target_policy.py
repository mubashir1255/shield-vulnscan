import os
import unittest
from unittest.mock import Mock, patch

from fastapi import BackgroundTasks, HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import main, models
from app.db import Base
from app.services import orchestrator, scheduler


class TargetPolicyTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine)
        self.addCleanup(engine.dispose)
        self.sessions = sessionmaker(bind=engine)
        self.db = self.sessions()
        self.addCleanup(self.db.close)
        self.target = main.TargetIn(name="Demo", address="juice-shop:3000", authorised=True)

    def test_empty_configuration(self):
        with patch.dict(os.environ):
            for value in (None, "", " , "):
                with self.subTest(value=value):
                    if value is None:
                        os.environ.pop("ALLOWED_TARGET_HOSTS", None)
                    else:
                        os.environ["ALLOWED_TARGET_HOSTS"] = value
                    with self.assertRaises(HTTPException) as denied:
                        main.add_target(self.target, self.db)
                    self.assertEqual(denied.exception.status_code, 400)
        self.assertEqual(self.db.query(models.Target).count(), 0)

    @patch.dict(os.environ, ALLOWED_TARGET_HOSTS=" other, JUICE-SHOP ")
    def test_revoked_target(self):
        target_id = main.add_target(self.target, self.db)["id"]
        request = main.ScanIn(target_id=target_id)
        queued = main.start_scan(request, BackgroundTasks(), self.db)["id"]
        schedule = models.Schedule(target_id=target_id, tool="nmap", interval_minutes=10)
        self.db.add(schedule)
        self.db.commit()
        os.environ["ALLOWED_TARGET_HOSTS"] = "other"
        with self.assertRaises(HTTPException):
            main.start_scan(request, BackgroundTasks(), self.db)
        with self.assertRaises(HTTPException):
            main.create_schedule(main.ScheduleIn(target_id=target_id, interval_minutes=10), self.db)
        with patch.object(scheduler, "SessionLocal", self.sessions):
            scheduler._job(schedule.id)
        self.assertEqual(self.db.query(models.Scan).count(), 1)
        scanner = Mock()
        with patch.object(orchestrator, "SessionLocal", self.sessions), patch.dict(
            orchestrator.SCANNERS, nmap=scanner
        ):
            orchestrator.run_scan(queued)
        scanner.assert_not_called()
        self.db.expire_all()
        self.assertEqual(self.db.get(models.Scan, queued).status, "failed")
