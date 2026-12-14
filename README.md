# Microsoft Sentinel SIEM Lab

[![CI](https://github.com/Khanu123/microsoft-sentinel-siem-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Khanu123/microsoft-sentinel-siem-lab/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT-green)

KQL analytics rules for Microsoft Sentinel covering common SOC scenarios, each validated against sample logs and paired with incident triage notes.

## ATT&CK coverage

| Detection | File | Technique |
|---|---|---|
| Encoded PowerShell | [`kql/encoded_powershell.kql`](kql/encoded_powershell.kql) | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) |
| Failed logins followed by a success | [`kql/failed_then_success.kql`](kql/failed_then_success.kql) | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) |
| Privileged sign-in from an unusual location | [`kql/privileged_geo_anomaly.kql`](kql/privileged_geo_anomaly.kql) | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |

## Screenshot

![Microsoft Sentinel SIEM Lab incident preview](docs/screenshots/report-preview.png)

## What This Project Shows

- KQL queries for suspicious sign-ins, impossible travel, and endpoint execution.
- Synthetic `SigninLogs` and `SecurityEvent` data for safe testing.
- Python validation logic that mirrors the detection intent.
- Tests proving the sample detections work.
- Incident response notes for evidence collection and false-positive handling.
- Example analytic rule metadata that maps detections to MITRE ATT&CK.

## Detection Scenarios

| Scenario | KQL | MITRE Context |
| --- | --- | --- |
| Repeated failed Azure AD sign-ins followed by success | [failed_then_success.kql](kql/failed_then_success.kql) | T1110, T1078 |
| Sign-in from suspicious country for privileged user | [privileged_geo_anomaly.kql](kql/privileged_geo_anomaly.kql) | T1078 |
| Encoded PowerShell command execution | [encoded_powershell.kql](kql/encoded_powershell.kql) | T1059.001 |

## Quick Start

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -e .
python -m sentinel_siem_lab.detector
python -m unittest discover -s tests -v
```

## Example Output

```text
FAILED_THEN_SUCCESS: admin@contoso.example from 198.51.100.44
PRIVILEGED_GEO_ANOMALY: sec.admin@contoso.example from CN
ENCODED_POWERSHELL: win-07 powershell.exe -enc ...
```

## How This Helps a SOC Analyst

The project shows how raw Sentinel logs become actionable incidents: detection logic, severity, entities, MITRE context, evidence to collect, and false-positive checks.

## Responsible Use

This project uses synthetic data and defensive detection logic only. It does not connect to live Azure tenants or perform intrusive activity.

