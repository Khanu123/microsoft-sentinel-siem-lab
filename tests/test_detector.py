import unittest

from sentinel_siem_lab.detector import (
    encoded_powershell,
    failed_then_success,
    load_security_events,
    load_signins,
    privileged_geo_anomaly,
    run_all,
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


if __name__ == "__main__":
    unittest.main()
