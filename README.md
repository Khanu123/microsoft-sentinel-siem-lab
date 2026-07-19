# Microsoft Sentinel SIEM Lab

![Focus](https://img.shields.io/badge/Focus-Microsoft%20Sentinel-blue)
![Role](https://img.shields.io/badge/Role-SOC%20Analyst-green)
![Status](https://img.shields.io/badge/Status-Portfolio%20Project-brightgreen)

Microsoft Sentinel SIEM Lab is a defensive project showing how I would design beginner-friendly Sentinel detections, incident triage notes, and KQL analytics for common SOC scenarios.

## Screenshot

![Microsoft Sentinel SIEM Lab incident preview](docs/screenshots/report-preview.png)

## Employer Review

| Area | Evidence |
| --- | --- |
| Target role | SOC Analyst / Microsoft Sentinel Junior Analyst |
| Strongest proof | KQL detections, Sentinel-style sample logs, analytic rule metadata, triage playbook |
| Start here | [docs/incident-triage-playbook.md](docs/incident-triage-playbook.md) |
| Deeper review | [docs/employer-review.md](docs/employer-review.md) |
| Roadmap | [docs/roadmap.md](docs/roadmap.md) |

## What This Project Shows

- KQL queries for suspicious sign-ins, impossible travel, and endpoint execution.
- Synthetic `SigninLogs` and `SecurityEvent` data for safe testing.
- Python validation logic that mirrors the detection intent.
- Tests proving positive detections, event ordering, correlation windows, and benign exclusions.
- Incident response notes for evidence collection and false-positive handling.
- Deployable analytic-rule metadata for all three detections, including frequency, period, entities, and MITRE ATT&CK mappings.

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

## Evidence Scope

The lab contains **three KQL analytic detections**, matching metadata for all three rules, six synthetic `SigninLogs` records, and three synthetic `SecurityEvent` records. The generated example report uses only these included records.

## Responsible Use

This project uses synthetic data and defensive detection logic only. It does not connect to live Azure tenants or perform intrusive activity.

