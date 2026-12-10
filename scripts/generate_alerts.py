#!/usr/bin/env python3
"""Generate synthetic alert data for testing alert-correlate.

Produces ~10,000 realistic noise alerts with 5 embedded attack patterns:
  1. brute_force_success   (R001) - 200.10.10.10 -> web-01
  2. lateral_movement      (R003) - svc-migrate across 4 hosts
  3. c2_beacon             (R005) - db-02 -> 203.0.113.66 every 60s
  4. dns_tunneling         (R007) - app-03 long-label queries
  5. cloud_metadata_abuse  (R010) - files-01 hits 169.254.169.254 then uses token

Usage: python scripts/generate_alerts.py [--count 10000] [--out test_data/alerts_10k.json]
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone

BASE = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)
USERS = ["jsmith", "mwilson", "agarcia", "bchen", "kpatel", "svc-backup", "admin"]
HOSTS = ["web-01", "web-02", "app-01", "app-02", "db-01", "db-02", "files-01", "bastion-01"]
NOISE_IPS = [f"10.0.{random.randint(0,50)}.{random.randint(1,254)}" for _ in range(60)]
EXT_IPS = [f"198.51.100.{i}" for i in range(1, 40)] + [f"203.0.113.{i}" for i in range(1, 40)]

PROCS = ["sshd", "cron", "nginx", "systemd", "apache2", "postgres", "python3", "curl"]
DNS_NAMES = ["www.google.com", "api.github.com", "cdn.example.com", "mail.corp.local",
             "updates.vendor.io", "status.example.org", "fonts.gstatic.com"]


ts_counter = 0


def noise_alert(rng: random.Random) -> dict:
    """One realistic noise alert."""
    global ts_counter
    ts_counter += rng.randint(1, 20)  # seconds
    kind = rng.choices(
        ["auth_fail", "auth_ok", "process", "net", "dns", "file"],
        weights=[15, 25, 20, 20, 12, 8],
    )[0]
    host = rng.choice(HOSTS)
    ts = (BASE + timedelta(seconds=ts_counter)).isoformat().replace("+00:00", "Z")

    if kind == "auth_fail":
        return {"timestamp": ts, "rule_id": "5710", "level": 5, "agent_name": host,
                "category": "auth", "description": f"sshd: Failed password for {rng.choice(USERS)}",
                "src_ip": rng.choice(NOISE_IPS), "user": rng.choice(USERS),
                "auth_result": "failure"}
    if kind == "auth_ok":
        return {"timestamp": ts, "rule_id": "92001", "level": 3, "agent_name": host,
                "category": "auth", "description": "Successful logon",
                "user": rng.choice(USERS), "src_ip": rng.choice(NOISE_IPS),
                "auth_result": "success"}
    if kind == "process":
        return {"timestamp": ts, "rule_id": "1002", "level": 1, "agent_name": host,
                "category": "process", "description": f"New process: /usr/bin/{rng.choice(PROCS)}",
                "hostname": host, "process_name": rng.choice(PROCS)}
    if kind == "net":
        return {"timestamp": ts, "rule_id": "86501", "level": 4, "agent_name": host,
                "category": "network", "description": "Outbound connection",
                "hostname": host, "src_ip": f"10.0.1.{rng.randint(1,50)}",
                "dst_ip": rng.choice(EXT_IPS + NOISE_IPS), "dst_port": rng.choice([22, 80, 443, 3306, 8080]),
                "direction": "outbound"}
    if kind == "dns":
        return {"timestamp": ts, "rule_id": "530", "level": 2, "agent_name": host,
                "category": "dns", "description": "DNS query",
                "hostname": host, "dns_query": rng.choice(DNS_NAMES)}
    return {"timestamp": ts, "rule_id": "550", "level": 3, "agent_name": host,
            "category": "file", "description": "File modified",
            "hostname": host, "file_path": f"/var/log/{rng.choice(PROCS)}.log",
            "action": "modified", "file_size": rng.randint(100, 50000)}


def attack_brute_force(rng: random.Random) -> list[dict]:
    alerts = []
    src = "200.10.10.10"
    for i in range(12):
        ts = BASE + timedelta(minutes=30, seconds=i * 20)
        alerts.append({"timestamp": ts.isoformat().replace("+00:00", "Z"),
                       "rule_id": "5710", "level": 5, "agent_name": "web-01",
                       "category": "auth", "description": "sshd: Failed password for admin",
                       "src_ip": src, "dst_ip": "10.0.0.10", "user": "admin",
                       "auth_result": "failure"})
    ts = BASE + timedelta(minutes=34)
    alerts.append({"timestamp": ts.isoformat().replace("+00:00", "Z"),
                   "rule_id": "5710", "level": 10, "agent_name": "web-01",
                   "category": "auth", "description": "sshd: Accepted password for admin",
                   "src_ip": src, "dst_ip": "10.0.0.10", "user": "admin",
                   "auth_result": "success"})
    # privilege escalation right after
    ts = BASE + timedelta(minutes=35)
    alerts.append({"timestamp": ts.isoformat().replace("+00:00", "Z"),
                   "rule_id": "60122", "level": 12, "agent_name": "web-01",
                   "category": "process", "description": "sudo: admin : COMMAND=/bin/bash",
                   "user": "admin", "hostname": "web-01", "priv_esc": True})
    return alerts


def attack_lateral(rng: random.Random) -> list[dict]:
    hosts = ["db-01", "app-01", "files-01", "bastion-01"]
    alerts = []
    for i, h in enumerate(hosts):
        ts = BASE + timedelta(hours=1, minutes=i * 4)
        alerts.append({"timestamp": ts.isoformat().replace("+00:00", "Z"),
                       "rule_id": "92001", "level": 4, "agent_name": h,
                       "category": "auth", "description": f"Successful logon: svc-migrate on {h}",
                       "user": "svc-migrate", "hostname": h, "src_ip": "10.0.9.66"})
    return alerts


def attack_c2(rng: random.Random) -> list[dict]:
    alerts = []
    dst = "203.0.113.66"
    for i in range(30):
        ts = BASE + timedelta(hours=2, seconds=i * 60)  # exact 60s beacon
        alerts.append({"timestamp": ts.isoformat().replace("+00:00", "Z"),
                       "rule_id": "86501", "level": 4, "agent_name": "db-02",
                       "category": "network", "description": f"Outbound connection to {dst}:443",
                       "hostname": "db-02", "src_ip": "10.0.2.20", "dst_ip": dst,
                       "dst_port": 443, "direction": "outbound"})
    return alerts


def attack_dns_tunnel(rng: random.Random) -> list[dict]:
    alerts = []
    rng_local = random.Random(1337)
    for i in range(40):
        label = "".join(rng_local.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(45))
        label2 = "".join(rng_local.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(45))
        label3 = "".join(rng_local.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(45))
        ts = BASE + timedelta(hours=3, seconds=i * 8)
        alerts.append({"timestamp": ts.isoformat().replace("+00:00", "Z"),
                       "rule_id": "530", "level": 6, "agent_name": "app-03",
                       "category": "dns", "description": "DNS query (long label)",
                       "hostname": "app-03", "dns_query": f"{label}.{label2}.{label3}.com"})
    return alerts


def attack_metadata(rng: random.Random) -> list[dict]:
    alerts = []
    ts = BASE + timedelta(hours=4)
    alerts.append({"timestamp": ts.isoformat().replace("+00:00", "Z"),
                   "rule_id": "31108", "level": 10, "agent_name": "files-01",
                   "category": "web", "description": "Request to cloud metadata endpoint",
                   "hostname": "files-01", "dst_ip": "169.254.169.254",
                   "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"})
    ts = BASE + timedelta(hours=4, minutes=2)
    alerts.append({"timestamp": ts.isoformat().replace("+00:00", "Z"),
                   "rule_id": "92060", "level": 8, "agent_name": "files-01",
                   "category": "web", "description": "API call with new IAM token",
                   "hostname": "files-01", "url": "https://sts.amazonaws.com/?Action=GetSessionToken",
                   "token_type": "iam", "new_token": True})
    return alerts


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=10000)
    ap.add_argument("--out", default="test_data/alerts_10k.json")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    alerts: list[dict] = []
    # Interleave attacks through the timeline so windows don't overlap weirdly.
    attacks = [attack_brute_force, attack_lateral, attack_c2,
               attack_dns_tunnel, attack_metadata]
    attack_alerts: list[dict] = []
    for atk in attacks:
        attack_alerts.extend(atk(rng))

    # Spread attack alerts at fixed offsets inside the noise stream.
    positions = [int(args.count * f) for f in (0.1, 0.3, 0.5, 0.7, 0.9)]
    ai = 0
    per_attack = len(attack_alerts) // len(attacks)
    for i in range(args.count):
        if i in positions and ai < len(attacks):
            alerts.extend(attack_alerts[ai * per_attack:(ai + 1) * per_attack])
            ai += 1
        alerts.append(noise_alert(rng))

    alerts.sort(key=lambda a: a["timestamp"])
    import os
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(alerts, f)
    print(f"Wrote {len(alerts)} alerts ({len(attack_alerts)} attack) to {args.out}")


if __name__ == "__main__":
    main()
