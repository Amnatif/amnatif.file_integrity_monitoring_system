import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "web_dashboard"

import sys

sys.path.insert(0, str(WEB_DIR))
import app


class DashboardUnitTests(unittest.TestCase):
    def test_calculate_statistics_handles_file_created(self):
        events = [
            {"severity": "Information", "event_type": "FILE_CREATED"},
            {"severity": "Critical", "event_type": "FILE_DELETED"},
            {"severity": "Warning", "event_type": "HASH_CHANGED"},
        ]
        stats = app.calculate_statistics(events)
        self.assertEqual(stats["new_files"], 1)
        self.assertEqual(stats["deleted_files"], 1)
        self.assertEqual(stats["modified_files"], 1)

    def test_load_events_normalizes_and_skips_invalid_lines(self):
        content = "\n".join([
            '{"timestamp":"2026-01-01T00:00:00Z","event_type":"NEW_FILE","file_path":"x","severity":"information","message":"ok"}',
            "not-json",
            '["not","an","object"]',
        ])

        with tempfile.TemporaryDirectory() as directory:
            log_file = Path(directory) / "events.jsonl"
            log_file.write_text(content, encoding="utf-8")

            with patch.object(app, "LOG_FILE", log_file):
                events = app.load_events()

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["severity"], "Information")

class DashboardIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.client = app.app.test_client()

    def test_health_endpoint(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "online")

    def test_dashboard_endpoint(self):
        response = self.client.get("/api/dashboard")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("statistics", data)
        self.assertIn("events", data)
        self.assertIn("last_updated", data)

    def test_csv_endpoint_and_formula_protection(self):
        event = {
            "timestamp": "2026-01-01T00:00:00Z",
            "event_type": "=CMD",
            "file_path": "C:\\test.txt",
            "severity": "Warning",
            "message": "+SUM",
        }

        with patch.object(app, "load_events", return_value=[event]):
            response = self.client.get("/api/export/csv")

        self.assertEqual(response.status_code, 200)
        text = response.get_data(as_text=True)
        self.assertIn("'=CMD", text)
        self.assertIn("'+SUM", text)
if __name__ == "__main__":
    unittest.main(verbosity=2)
