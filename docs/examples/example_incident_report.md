# Microsoft Sentinel Detection Validation

Generated from the repository's synthetic `SigninLogs` and `SecurityEvent` samples.

| Severity | Detection | Primary entity | MITRE | Evidence |
| --- | --- | --- | --- | --- |
| HIGH | FAILED_THEN_SUCCESS | admin@contoso.example | T1110, T1078 | 3 failures followed by a success from 198.51.100.44 |
| HIGH | PRIVILEGED_GEO_ANOMALY | sec.admin@contoso.example | T1078 | Successful privileged sign-in from CN (203.0.113.90) |
| HIGH | ENCODED_POWERSHELL | win-07 | T1059.001 | Encoded PowerShell on win-07 |
