"""Synthetic log generator for demos/tests: normal traffic + injected attack scenarios.

Attacker IPs use RFC 5737 documentation ranges (never real hosts).
"""
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

BRUTE_IP = "203.0.113.45"        # SSH brute force -> successful login -> sudo -> new user
SPRAY_IP = "198.51.100.23"       # password spraying
SCAN_IP = "192.0.2.77"           # Nikto-style web scanner
SQLI_IP = "192.0.2.150"          # sqlmap / XSS / traversal / command injection
BLOCKLISTED_IP = "203.0.113.99"  # present in data/threat_intel/blocklist.txt

USERS = ["alice", "bob", "carol", "dave", "erin"]
PAGES = ["/", "/index.html", "/login", "/products", "/products?id=%d", "/api/v1/items", "/about",
         "/static/app.js", "/static/style.css", "/contact"]
BROWSERS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0", "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) Safari/605.1.15"]


def _syslog(ts, host, proc, pid, msg):
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} {proc}[{pid}]: {msg}"


def _web(ts, ip, path, status, size, ua, method="GET"):
    return (f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{method} {quote(path, safe="/?=&")} HTTP/1.1" '
            f'{status} {size} "-" "{ua}"')


def generate(out_dir: Path | str, start: datetime | None = None, seed: int = 7) -> dict[str, Path]:
    rng = random.Random(seed)
    if start is None:
        start = datetime.now(timezone.utc).replace(tzinfo=None, hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
    at = lambda h, m=0, s=0: start + timedelta(hours=h, minutes=m, seconds=s)  # noqa: E731
    auth, web, wazuh = [], [], []

    # ---- normal SSH
    for _ in range(120):
        ts = start + timedelta(seconds=rng.randint(0, 86399))
        u, ip = rng.choice(USERS), f"10.0.1.{rng.randint(10, 60)}"
        auth.append((ts, _syslog(ts, "bastion-01", "sshd", rng.randint(1000, 9999),
                                 f"Accepted publickey for {u} from {ip} port {rng.randint(40000, 60000)} ssh2")))
    for _ in range(10):  # typos
        ts = start + timedelta(seconds=rng.randint(0, 86399))
        u, ip = rng.choice(USERS), f"10.0.1.{rng.randint(10, 60)}"
        auth.append((ts, _syslog(ts, "bastion-01", "sshd", rng.randint(1000, 9999),
                                 f"Failed password for {u} from {ip} port {rng.randint(40000, 60000)} ssh2")))

    # ---- normal web
    pool = [f"198.18.0.{i}" for i in range(1, 31)]
    for _ in range(500):
        ts = start + timedelta(seconds=rng.randint(0, 86399))
        page = rng.choice(PAGES)
        page = page % rng.randint(1, 99) if "%d" in page else page
        status = rng.choices([200, 304, 404, 500], weights=[85, 9, 5, 1])[0]
        web.append((ts, _web(ts, rng.choice(pool), page, status, rng.randint(300, 40000), rng.choice(BROWSERS))))

    # ---- 1. brute force -> compromise -> privilege escalation -> persistence
    for i in range(40):
        ts = at(2, 14) + timedelta(seconds=i * 8 + rng.randint(0, 3))
        u = rng.choice(["root", "admin", "ubuntu", "oracle", "test"])
        inv = "invalid user " if u in ("oracle", "test") else ""
        auth.append((ts, _syslog(ts, "bastion-01", "sshd", 5100 + i,
                                 f"Failed password for {inv}{u} from {BRUTE_IP} port {rng.randint(40000, 60000)} ssh2")))
    ts = at(2, 20, 5)
    auth.append((ts, _syslog(ts, "bastion-01", "sshd", 5200, f"Accepted password for admin from {BRUTE_IP} port 51022 ssh2")))
    ts = at(2, 22)
    auth.append((ts, _syslog(ts, "bastion-01", "sudo", 5210, "admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash")))
    ts = at(2, 24)
    auth.append((ts, _syslog(ts, "bastion-01", "useradd", 5220,
                             "new user: name=svc_backup, UID=1005, GID=1005, home=/home/svc_backup, shell=/bin/bash")))

    # ---- 2. password spraying
    spray_users = USERS + ["root", "admin", "test", "guest", "oracle", "postgres", "jenkins"]
    for i, u in enumerate(spray_users):
        ts = at(13, 0) + timedelta(seconds=i * 30)
        inv = "" if u in USERS else "invalid user "
        auth.append((ts, _syslog(ts, "bastion-01", "sshd", 6100 + i, f"Failed password for {inv}{u} from {SPRAY_IP} port 40111 ssh2")))

    # ---- 3. web scanner
    paths = ["/admin", "/wp-login.php", "/phpmyadmin", "/.env", "/.git/config", "/backup.zip",
             "/server-status", "/config.php", "/login.php", "/administrator"]
    for i in range(60):
        ts = at(9, 30) + timedelta(seconds=i * 3)
        p = paths[i % len(paths)]
        web.append((ts, _web(ts, SCAN_IP, p, 403 if p == "/.env" else 404, 196, "Mozilla/5.00 (Nikto/2.1.6)")))

    # ---- 4. injection attacks
    payloads = (["/products?id=1' UNION SELECT username,password FROM users--"] * 4
                + ["/products?id=1' OR 1=1--", "/products?id=1 AND sleep(5)", "/products?id=1 UNION ALL SELECT table_name FROM information_schema.tables"]
                + ["/search?q=<script>alert(1)</script>"] * 2
                + ["/download?file=../../../../etc/passwd"] * 3
                + ["/ping?host=8.8.8.8;cat /etc/passwd"])
    for i, p in enumerate(payloads):
        ts = at(15, 10) + timedelta(seconds=i * 4)
        web.append((ts, _web(ts, SQLI_IP, p, rng.choice([200, 403, 500]), rng.randint(200, 5000), "sqlmap/1.7.2#stable (https://sqlmap.org)")))

    # ---- 5. blocklisted IP
    for i in range(2):
        ts = at(18, i)
        web.append((ts, _web(ts, BLOCKLISTED_IP, "/", 200, 1024, rng.choice(BROWSERS))))

    # ---- Wazuh alerts
    def wz(ts, rid, lvl, desc, mitre=None, srcip=None, user=None, agent="bastion-01"):
        rule = {"id": rid, "level": lvl, "description": desc}
        if mitre:
            rule["mitre"] = {"id": [mitre]}
        data = {k: v for k, v in (("srcip", srcip), ("dstuser", user)) if v}
        wazuh.append((ts, json.dumps({"timestamp": f"{ts:%Y-%m-%dT%H:%M:%S}.000+0000", "rule": rule,
                                      "agent": {"name": agent}, "data": data})))
    wz(at(1, 5), "5710", 5, "sshd: Attempt to login using a non-existent user", "T1110", "10.0.1.33", "bob")
    wz(at(2, 16), "5763", 10, "sshd: brute force trying to get access to the system.", "T1110", BRUTE_IP, "root")
    wz(at(2, 25), "550", 7, "Integrity checksum changed: /etc/passwd", "T1098")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths_out = {}
    for name, lines in (("auth.log", auth), ("access.log", web), ("wazuh_alerts.json", wazuh)):
        (out / name).write_text("\n".join(line for _, line in sorted(lines, key=lambda x: x[0])) + "\n")
        paths_out[name] = out / name
    return paths_out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Generate synthetic SOC logs")
    ap.add_argument("--out", default="data/sample")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    for name, p in generate(args.out, seed=args.seed).items():
        print(f"wrote {p}")
