import unittest
from copy import deepcopy
import tempfile
from pathlib import Path

from sentinel_siem_lab.detector import (
    encoded_powershell,
    failed_then_success,
    load_security_events,
    load_signins,
    privileged_geo_anomaly,
    run_all,
    write_incident_report,
)


class SentinelDetectionTests(unittest.TestCase):
    def test_failed_then_success_detection(self):
        findings = failed_then_success(load_signins())

        self.assertEqual(findings[0]["user"], "admin@contoso.example")
        self.assertIn("T1110", findings[0]["mitre"])

    def test_privileged_geo_anomaly_detection(self):
        findings = privileged_geo_anomaly(load_signins())

        self.assertEqual(findings[0]["user"], "sec.admin@contoso.example")
        self.assertEqual(findings[0]["location"], "CN")

    def test_encoded_powershell_detection(self):
        findings = encoded_powershell(load_security_events())

        self.assertEqual(findings[0]["computer"], "win-07")
        self.assertIn("T1059.001", findings[0]["mitre"])

    def test_all_detection_types_are_present(self):
        types = {finding["type"] for finding in run_all()}

        self.assertEqual(types, {"FAILED_THEN_SUCCESS", "PRIVILEGED_GEO_ANOMALY", "ENCODED_POWERSHELL"})

    def test_success_before_failures_does_not_match(self):
        rows = deepcopy(load_signins()[:4])
        rows[-1]["TimeGenerated"] = "2026-07-07T07:59:00"
        self.assertEqual(failed_then_success(rows), [])

    def test_failures_outside_correlation_window_do_not_match(self):
        rows = deepcopy(load_signins()[:4])
        rows[-1]["TimeGenerated"] = "2026-07-07T10:00:00"
        self.assertEqual(failed_then_success(rows, window_minutes=30), [])

    def test_non_privileged_foreign_signin_is_not_flagged(self):
        row = deepcopy(load_signins()[-1])
        row["Location"] = "US"
        self.assertEqual(privileged_geo_anomaly([row]), [])

    def test_report_records_entities_and_mitre_context(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "incidents.md"
            write_incident_report(run_all(), path)
            report = path.read_text(encoding="utf-8")
        self.assertIn("admin@contoso.example", report)
        self.assertIn("T1059.001", report)


if __name__ == "__main__":
    unittest.main()
