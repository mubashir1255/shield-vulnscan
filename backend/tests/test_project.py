import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app import main
from app.db import get_db
from app.scanners import nmap, nuclei, zap
from app.services import orchestrator, scheduler
from app.services.owasp import owasp_for
from app.services.scoring import score_finding


class ServiceTests(unittest.TestCase):
    def test_score_and_category(self):
        self.assertEqual(score_finding({"severity": "high", "source": "nmap", "evidence": "sample"}), 8.8)
        self.assertEqual(owasp_for("CWE-79", ["misconfig"]), "A03 Injection")
        self.assertEqual(owasp_for("", ["misconfig"]), "A05 Security Misconfiguration")
        self.assertEqual(owasp_for("", []), "Uncategorised")

    @patch.object(nmap.subprocess, "run")
    def test_nmap_parser(self, run):
        run.return_value = Mock(returncode=0, stdout="""<nmaprun><host><ports>
          <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
          <port protocol="tcp" portid="81"><state state="closed"/></port>
          </ports></host></nmaprun>""")
        rows = nmap.run_nmap("example.test")
        self.assertEqual([r["location"] for r in rows], ["example.test:80"])

    @patch.object(nuclei, "check_reachable")
    @patch.object(nuclei.subprocess, "run")
    def test_nuclei_parser(self, run, reachable):
        run.return_value = Mock(returncode=0, stdout="{}", stderr="")
        with self.assertNoLogs("vulnscan", "WARNING"):
            rows = nuclei.run_nuclei("example.test")
        self.assertEqual(rows[0]["severity"], "info")
        run.return_value.stdout = "no json here"
        with self.assertLogs("vulnscan", "WARNING"):
            self.assertEqual(nuclei.run_nuclei("example.test"), [])

    @patch.object(zap, "check_reachable")
    @patch.object(zap, "_wait")
    @patch.object(zap, "zap_api")
    def test_zap_parser(self, mock_api, wait, reachable):
        mock_api.side_effect = [{"scan": "1"}, {"scan": "2"},
                                {"alerts": [{"alert": "Fixture", "risk": "Low", "cweid": "16"}]},
                                {"alerts": []}]
        row, = zap.run_zap("example.test")
        self.assertEqual((row["title"], row["severity"], row["cwe"]), ("Fixture", "low", "16"))


class ApiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.engine = create_engine(f"sqlite:///{tmp.name}/db")
        self.addCleanup(self.engine.dispose)
        sessions = sessionmaker(self.engine)
        for module in (main, orchestrator, scheduler):
            self.enterContext(patch.object(module, "SessionLocal", sessions))
        self.enterContext(patch.object(main, "engine", self.engine))
        self.enterContext(patch.dict("os.environ", ALLOWED_TARGET_HOSTS="example.test"))

        def database():
            with sessions() as db:
                yield db
        self.enterContext(patch.dict(main.app.dependency_overrides, {get_db: database}))
        self.client = self.enterContext(TestClient(main.app))
        self.target = {"name": "Fixture", "address": "example.test", "authorised": True}

    def test_policy_at_http_boundary(self):
        for change in ({"authorised": False}, {"address": "other.test"}):
            self.assertEqual(self.client.post("/targets", json=self.target | change).status_code, 400)

    def test_remove_target(self):
        target = self.client.post("/targets", json=self.target).json()["id"]
        schedule = {"target_id": target, "interval_minutes": 1440}
        self.assertEqual(self.client.post("/schedules", json=schedule).status_code, 200)
        url = f"/targets/{target}"
        with self.engine.begin() as conn:
            conn.execute(text("INSERT INTO scans (target_id, tool, status) VALUES (:id, 'nmap', 'running')"), {"id": target})
        self.assertEqual(self.client.delete(url).status_code, 409)
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE scans SET status='completed'"))
        self.assertEqual(self.client.delete(url).status_code, 200)
        self.assertEqual(self.client.delete(url).status_code, 200)
        self.assertEqual(self.client.get("/targets").json(), [])
        self.assertEqual(self.client.get("/schedules").json(), [])
        self.assertEqual(self.client.post("/scans", json={"target_id": target}).status_code, 400)
        self.assertTrue(self.client.get(url + "/report.pdf").content.startswith(b"%PDF-"))
        fresh = self.client.post("/targets", json=self.target).json()["id"]
        self.assertNotEqual(fresh, target)
        self.assertEqual(self.client.get(f"/scans?target_id={fresh}").json(), [])

    def test_scan_lifecycle(self):
        target = self.client.post("/targets", json=self.target).json()["id"]
        finding = {"source": "nmap", "severity": "info", "title": "Inventory", "location": "example.test"}
        scanner = Mock(side_effect=[[finding], [], subprocess.TimeoutExpired("fixture", 10)])
        def scan():
            response = self.client.post("/scans", json={"target_id": target, "tool": "nmap"})
            return self.client.get("/scans/" + str(response.json()["id"])).json()

        with patch.dict(orchestrator.SCANNERS, nmap=scanner):
            first = scan()
            self.assertEqual((first["status"], first["findings"]), ("completed", 1))
            second = scan()
            changes = self.client.get(f"/scans/{second['id']}/changes").json()
            self.assertEqual(changes["no_longer_observed"], 1)
            failed = scan()
            self.assertIn("timed out", failed["error"])
            self.assertEqual(failed["status"], "failed")
            with orchestrator.scan_slot:
                self.assertIn("Another scan", scan()["error"])
            self.assertEqual(scanner.call_count, 3)
        summary = self.client.get(f"/targets/{target}/summary").json()
        self.assertEqual(summary["scans_included"], [second["id"]])
        self.assertEqual(summary["total"], 0)
        self.assertTrue(self.client.get(f"/targets/{target}/report.pdf").content.startswith(b"%PDF-"))


class MigrationTests(unittest.TestCase):
    def test_upgrade_unversioned_database_twice(self):
        config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
        engine = create_engine("sqlite://")
        self.addCleanup(engine.dispose)
        with engine.begin() as conn:
            config.attributes["connection"] = conn
            command.upgrade(config, "0001")
            conn.execute(text("DROP TABLE alembic_version"))
            conn.execute(text("INSERT INTO targets VALUES (3, 'saved', 'example.test', true, CURRENT_TIMESTAMP)"))
            conn.execute(text("INSERT INTO scans VALUES (4, 3, 'nmap', 'completed', NULL, NULL)"))
            command.upgrade(config, "head")
            command.upgrade(config, "head")
            self.assertEqual(conn.execute(text("SELECT target_id, error FROM scans WHERE id=4")).one(), (3, None))
