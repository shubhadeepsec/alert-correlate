# Alert Correlation Report

**Generated:** 2026-12-10T20:25:50Z
**Raw alerts:** 16
**Correlated incidents:** 4
**Unmatched:** 2
**Reduction:** 16 → 4 incidents (12.5%)

## Incident #1: R002 - priv_escalation_chain [NEVER SUPPRESS]

| Field | Value |
|---|---|
| Severity | CRITICAL |
| ATT&CK | T1548 - Abuse Elevation Control Mechanism, T1068 - Exploitation for Privilege Escalation |
| Alerts | 2 |
| Duration | 25s |
| Entities | dst_ip=10.0.0.10, hostname=web-01, src_ip=203.0.113.50, user=admin |
| First seen | 2026-12-10T08:02:55+00:00 |
| Last seen | 2026-12-10T08:03:20+00:00 |

### Alerts

| Time | Rule | Level | Agent | Description |
|---|---|---|---|---|
| 2026-12-10T08:02:55+00:00 | 5710 | 10 | web-01 | sshd: Accepted password for admin from 203.0.113.50 |
| 2026-12-10T08:03:20+00:00 | 60122 | 12 | web-01 | sudo: admin : TTY=pts/0 ; COMMAND=/bin/bash |

## Incident #2: R001 - brute_force_success

| Field | Value |
|---|---|
| Severity | HIGH |
| ATT&CK | T1110 - Brute Force, T1078 - Valid Accounts |
| Alerts | 5 |
| Duration | 2m 55s |
| Entities | dst_ip=10.0.0.10, src_ip=203.0.113.50, user=admin |
| First seen | 2026-12-10T08:00:00+00:00 |
| Last seen | 2026-12-10T08:02:55+00:00 |

### Alerts

| Time | Rule | Level | Agent | Description |
|---|---|---|---|---|
| 2026-12-10T08:00:00+00:00 | 5710 | 5 | web-01 | sshd: Failed password for admin from 203.0.113.50 |
| 2026-12-10T08:00:45+00:00 | 5710 | 5 | web-01 | sshd: Failed password for admin from 203.0.113.50 |
| 2026-12-10T08:01:30+00:00 | 5710 | 5 | web-01 | sshd: Failed password for admin from 203.0.113.50 |
| 2026-12-10T08:02:10+00:00 | 5710 | 5 | web-01 | sshd: Failed password for admin from 203.0.113.50 |
| 2026-12-10T08:02:55+00:00 | 5710 | 10 | web-01 | sshd: Accepted password for admin from 203.0.113.50 |

## Incident #3: R005 - c2_beacon

| Field | Value |
|---|---|
| Severity | HIGH |
| ATT&CK | T1071 - Application Layer Protocol, T1571 - Non-Standard Port |
| Alerts | 5 |
| Duration | 4m |
| Entities | dst_ip=198.51.100.66, dst_port=443, hostname=web-01, src_ip=10.0.0.10 |
| First seen | 2026-12-10T08:10:00+00:00 |
| Last seen | 2026-12-10T08:14:00+00:00 |

### Alerts

| Time | Rule | Level | Agent | Description |
|---|---|---|---|---|
| 2026-12-10T08:10:00+00:00 | 86501 | 4 | web-01 | Outbound connection to 198.51.100.66:443 |
| 2026-12-10T08:11:00+00:00 | 86501 | 4 | web-01 | Outbound connection to 198.51.100.66:443 |
| 2026-12-10T08:12:00+00:00 | 86501 | 4 | web-01 | Outbound connection to 198.51.100.66:443 |
| 2026-12-10T08:13:00+00:00 | 86501 | 4 | web-01 | Outbound connection to 198.51.100.66:443 |
| 2026-12-10T08:14:00+00:00 | 86501 | 4 | web-01 | Outbound connection to 198.51.100.66:443 |

## Incident #4: R003 - lateral_movement

| Field | Value |
|---|---|
| Severity | HIGH |
| ATT&CK | T1021 - Remote Services, T1570 - Lateral Tool Transfer |
| Alerts | 3 |
| Duration | 2m |
| Entities | hostname=app-02, hostname=db-01, hostname=files-01, src_ip=10.0.0.5, user=svc-deploy |
| First seen | 2026-12-10T08:04:00+00:00 |
| Last seen | 2026-12-10T08:06:00+00:00 |

### Alerts

| Time | Rule | Level | Agent | Description |
|---|---|---|---|---|
| 2026-12-10T08:04:00+00:00 | 92001 | 3 | db-01 | Successful logon: svc-deploy from 10.0.0.5 to host db-01 |
| 2026-12-10T08:05:00+00:00 | 92001 | 3 | app-02 | Successful logon: svc-deploy from 10.0.0.5 to host app-02 |
| 2026-12-10T08:06:00+00:00 | 92001 | 3 | files-01 | Successful logon: svc-deploy from 10.0.0.5 to host files-01 |
