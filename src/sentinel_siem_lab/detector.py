from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def load_json(path: str | Path) -> list[dict[str, object]]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_signins() -> list[dict[str, object]]:
    return load_json(ROOT / "sample_data" / "signin_logs.json")


def load_security_events() -> list[dict[str, object]]:
    return load_json(ROOT / "sample_data" / "security_events.json")


def failed_then_success(signins: list[dict[str, object]], failure_threshold: int = 3) -> list[dict[str, object]]:
    grouped: dict[tuple[str, str], list[dict[str, object]]] = defaultdict(list)
    for row in signins:
        grouped[(str(row["UserPrincipalName"]), str(row["IPAddress"]))].append(row)

    findings = []
    for (user, ip), rows in grouped.items():
        failures = [row for row in rows if str(row["ResultType"]) != "0"]
        successes = [row for row in rows if str(row["ResultType"]) == "0"]
        if len(failures) >= failure_threshold and successes:
            findings.append(
                {
                    "type": "FAILED_THEN_SUCCESS",
                    "user": user,
                    "ip": ip,
                    "failures": len(failures),
                    "successes": len(successes),
                    "severity": "high",
                    "mitre": ["T1110", "T1078"],
                }
            )
    return findings


def privileged_geo_anomaly(signins: list[dict[str, object]], expected_locations: set[str] | None = None) -> list[dict[str, object]]:
    expected_locations = expected_locations or {"GB", "United Kingdom"}
    findings = []
    for row in signins:
        if row.get("ResultType") == "0" and row.get("IsPrivileged") and row.get("Location") not in expected_locations:
            findings.append(
                {
                    "type": "PRIVILEGED_GEO_ANOMALY",
                    "user": row["UserPrincipalName"],
                    "ip": row["IPAddress"],
                    "location": row["Location"],
                    "severity": "high",
                    "mitre": ["T1078"],
                }
            )
    return findings


def encoded_powershell(events: list[dict[str, object]]) -> list[dict[str, object]]:
    markers = ("-enc", "-encodedcommand", "frombase64string")
    findings = []
    for row in events:
        command = str(row.get("CommandLine", "")).lower()
        process = str(row.get("NewProcessName", "")).lower()
        if row.get("EventID") == 4688 and "powershell" in process and any(marker in command for marker in markers):
            findings.append(
                {
                    "type": "ENCODED_POWERSHELL",
                    "computer": row["Computer"],
                    "account": row["Account"],
                    "command": row["CommandLine"],
                    "severity": "high",
                    "mitre": ["T1059.001"],
                }
            )
    return findings


def run_all() -> list[dict[str, object]]:
    signins = load_signins()
    events = load_security_events()
    findings = []
    findings.extend(failed_then_success(signins))
    findings.extend(privileged_geo_anomaly(signins))
    findings.extend(encoded_powershell(events))
    return findings


def main() -> int:
    for finding in run_all():
        if finding["type"] == "FAILED_THEN_SUCCESS":
            print(f"FAILED_THEN_SUCCESS: {finding['user']} from {finding['ip']}")
        elif finding["type"] == "PRIVILEGED_GEO_ANOMALY":
            print(f"PRIVILEGED_GEO_ANOMALY: {finding['user']} from {finding['location']}")
        elif finding["type"] == "ENCODED_POWERSHELL":
            print(f"ENCODED_POWERSHELL: {finding['computer']} {finding['command']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
