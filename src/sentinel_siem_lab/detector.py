from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def load_json(path: str | Path) -> list[dict[str, object]]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_signins() -> list[dict[str, object]]:
    return load_json(ROOT / "sample_data" / "signin_logs.json")


def load_security_events() -> list[dict[str, object]]:
    return load_json(ROOT / "sample_data" / "security_events.json")


def failed_then_success(
    signins: list[dict[str, object]], failure_threshold: int = 3, window_minutes: int = 30
) -> list[dict[str, object]]:
    grouped: dict[tuple[str, str], list[dict[str, object]]] = defaultdict(list)
    for row in signins:
        grouped[(str(row["UserPrincipalName"]), str(row["IPAddress"]))].append(row)

    findings = []
    for (user, ip), rows in grouped.items():
        ordered = sorted(rows, key=_time)
        match: tuple[list[dict[str, object]], dict[str, object]] | None = None
        for success in (row for row in ordered if str(row["ResultType"]) == "0"):
            success_time = _time(success)
            failures = [
                row for row in ordered
                if str(row["ResultType"]) != "0"
                and success_time - timedelta(minutes=window_minutes) <= _time(row) < success_time
            ]
            if len(failures) >= failure_threshold:
                match = (failures, success)
                break
        if match:
            failures, success = match
            findings.append(
                {
                    "type": "FAILED_THEN_SUCCESS",
                    "user": user,
                    "ip": ip,
                    "failures": len(failures),
                    "successes": 1,
                    "first_failure": _time(failures[0]).isoformat(),
                    "success_time": _time(success).isoformat(),
                    "severity": "high",
                    "mitre": ["T1110", "T1078"],
                }
            )
    return findings


def privileged_geo_anomaly(signins: list[dict[str, object]], expected_locations: set[str] | None = None) -> list[dict[str, object]]:
    expected_locations = expected_locations or {"GB", "United Kingdom"}
    findings = []
    for row in signins:
        if str(row.get("ResultType")) == "0" and row.get("IsPrivileged") and row.get("Location") not in expected_locations:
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


def write_incident_report(findings: list[dict[str, object]], path: str | Path) -> None:
    rows = "\n".join(
        f"| {item['severity'].upper()} | {item['type']} | {_entity(item)} | {', '.join(item['mitre'])} | {_evidence(item)} |"
        for item in findings
    )
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(
        "# Microsoft Sentinel Detection Validation\n\n"
        "Generated from the repository's synthetic `SigninLogs` and `SecurityEvent` samples.\n\n"
        "| Severity | Detection | Primary entity | MITRE | Evidence |\n"
        "| --- | --- | --- | --- | --- |\n"
        f"{rows or '| - | No detections | - | - | - |'}\n",
        encoding="utf-8",
    )


def _time(row: dict[str, object]) -> datetime:
    return datetime.fromisoformat(str(row["TimeGenerated"]).replace("Z", "+00:00"))


def _entity(item: dict[str, object]) -> str:
    return str(item.get("user") or item.get("computer") or "unknown")


def _evidence(item: dict[str, object]) -> str:
    if item["type"] == "FAILED_THEN_SUCCESS":
        return f"{item['failures']} failures followed by a success from {item['ip']}"
    if item["type"] == "PRIVILEGED_GEO_ANOMALY":
        return f"Successful privileged sign-in from {item['location']} ({item['ip']})"
    return f"Encoded PowerShell on {item['computer']}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Microsoft Sentinel detections against synthetic logs.")
    parser.add_argument("--report", default="docs/examples/example_incident_report.md")
    args = parser.parse_args()
    findings = run_all()
    write_incident_report(findings, args.report)
    for finding in findings:
        if finding["type"] == "FAILED_THEN_SUCCESS":
            print(f"FAILED_THEN_SUCCESS: {finding['user']} from {finding['ip']}")
        elif finding["type"] == "PRIVILEGED_GEO_ANOMALY":
            print(f"PRIVILEGED_GEO_ANOMALY: {finding['user']} from {finding['location']}")
        elif finding["type"] == "ENCODED_POWERSHELL":
            print(f"ENCODED_POWERSHELL: {finding['computer']} {finding['command']}")
    print(f"Report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
