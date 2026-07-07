# Sentinel Incident Triage Playbook

## Repeated Failed Sign-ins Followed by Success

Evidence:

- User principal name.
- Source IP and location.
- Failure count and success timestamp.
- MFA result and conditional access result.
- Recent password reset or helpdesk ticket.

False-positive checks:

- User mistyped password several times.
- VPN or SSO migration.
- Approved penetration test or identity test.

Action:

- Escalate if the account is privileged or MFA was not satisfied.
- Review mailbox, endpoint, and recent cloud activity.

## Privileged Geo Anomaly

Evidence:

- Privileged account name.
- Source country, IP, ASN, and device details.
- Expected admin location or jump host range.
- Conditional access and MFA result.

False-positive checks:

- Travel, VPN egress, or approved third-party access.
- Known security testing.

Action:

- Treat as high severity until validated.
- Rotate credentials if the sign-in cannot be explained.

## Encoded PowerShell

Evidence:

- Host, user, parent process, command line, and file path.
- Network connections after execution.
- Recent downloads or email attachment activity.

False-positive checks:

- Endpoint management scripts.
- Software deployment tools.
- Internal automation using encoded commands.

Action:

- Decode the command in a safe lab if needed.
- Review EDR telemetry and isolate the host if malicious behavior is confirmed.
