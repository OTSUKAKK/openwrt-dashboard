#!/usr/bin/env python3
"""Read-only Flint 2 monitor. No firewall or Fail2ban mutations."""
import argparse
import base64
import collections
import datetime
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AUTH = ROOT / "auth.json"
SECURITY_LOG = Path("/etc/docker/compose/nginx_data/logs/security.log")
JAILS = ("nginx-filebrowser", "nginx-vaultwarden", "nginx-guacamole")
RULES = {("/api/login", "403"): JAILS[0],
         ("/identity/connect/token", "400"): JAILS[1],
         ("/guacamole/api/tokens", "403"): JAILS[2]}
LIMIT = 1024 * 1024
CACHE_SECONDS = 10
cache = None
cached_at = 0
previous_cpu = None

def command(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL,
                                   timeout=5, text=True, errors="replace")

def valid_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None

def fields(line):
    return dict(re.findall(r"(?<!\S)([A-Za-z_]+)=([^\s]+)", line))

def tail_text(path):
    with path.open("rb") as f:
        size = f.seek(0, 2)
        f.seek(max(0, size - LIMIT))
        if size > LIMIT:
            f.readline()
        return f.read(LIMIT).decode("utf-8", "replace")

def parse_wan(text):
    rows = []
    for line in text.splitlines():
        if "WAN-NEW: " not in line:
            continue
        before, after = line.split("WAN-NEW: ", 1)
        f = fields(after)
        ip = valid_ip(f.get("SRC", ""))
        if not ip:
            continue
        rows.append(dict(time=before.split(" kern.")[0].strip(), ip=ip,
                         dst=valid_ip(f.get("DST", "")) or "",
                         interface=f.get("IN", ""), proto=f.get("PROTO", ""),
                         port=f.get("DPT", "")))
    return rows

def parse_login(text):
    rows = []
    for line in text.splitlines():
        f = fields(line)
        ip = valid_ip(f.get("ip", ""))
        jail = RULES.get((f.get("uri"), f.get("status")))
        if not ip or not jail or f.get("method") != "POST" or f.get("status") != f.get("upstream"):
            continue
        rows.append(dict(time=line.split()[0], ip=ip, jail=jail,
                         host=f.get("host", ""), status=f["status"]))
    return rows

def ranked(values):
    return [{"value": k, "count": v} for k, v in collections.Counter(values).most_common(10)]

def summarize(rows, port=False):
    result = dict(total=len(rows), unique=len({r["ip"] for r in rows}),
                  top=ranked(r["ip"] for r in rows), recent=rows[-100:][::-1])
    if port:
        result["ports"] = ranked(r["proto"] + "/" + r["port"] for r in rows if r["port"])
    return result

def bans():
    result = {}
    for jail in JAILS:
        try:
            out = command("/usr/bin/fail2ban-client", "get", jail, "banip")
            ips = sorted({ip for token in out.split() if (ip := valid_ip(token))})
            actions = command("/usr/bin/fail2ban-client", "get", jail, "actions").splitlines()
            result[jail] = dict(ips=ips, actions=[s.strip() for s in actions[1:] if s.strip()])
        except (OSError, subprocess.SubprocessError):
            result[jail] = dict(error="Fail2ban unavailable")
    return result

def system():
    global previous_cpu
    with open("/proc/stat") as f:
        cpu = list(map(int, f.readline().split()[1:9]))
    total, idle = sum(cpu), cpu[3] + cpu[4]
    cpu_pct = None
    if previous_cpu and total > previous_cpu[0]:
        cpu_pct = round(100 * (1 - (idle - previous_cpu[1]) / (total - previous_cpu[0])), 1)
    previous_cpu = total, idle
    mem = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            mem[k] = int(v.split()[0])
    t = []
    for zone in Path("/sys/class/thermal").glob("thermal_zone*"):
        try:
            temp = int((zone / "temp").read_text().strip())
            t.append(dict(type=(zone / "type").read_text().strip(), c=temp / 1000 if abs(temp) > 1000 else temp))
        except (OSError, ValueError):
            pass
    wan = {}
    try:
        info = json.loads(command("ubus", "call", "network.interface.wan", "status"))
        dev = info.get("l3_device", "")
        if re.fullmatch(r"[A-Za-z0-9_.:-]+", dev):
            p = Path("/sys/class/net") / dev / "statistics"
            wan = dict(device=dev, up=bool(info.get("up")), rx=int((p/"rx_bytes").read_text()),
                       tx=int((p/"tx_bytes").read_text()))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return dict(cpu=cpu_pct, mem_total=mem["MemTotal"], mem_available=mem.get("MemAvailable", mem["MemFree"]),
                temperatures=t, wan=wan)

def snapshot():
    global cache, cached_at
    if cache is not None and time.monotonic() - cached_at < CACHE_SECONDS:
        return cache
    errors = {}
    try:
        wan = summarize(parse_wan(command("logread")), port=True)
    except (OSError, subprocess.SubprocessError):
        wan = summarize([], port=True)
        errors["wan"] = "logread failed"
    try:
        login = summarize(parse_login(tail_text(SECURITY_LOG)))
    except OSError:
        login = summarize([])
        errors["login"] = "Security log unavailable"
    try:
        sysdata = system()
    except (OSError, ValueError, KeyError):
        sysdata = {}
        errors["system"] = "System metrics unavailable"
    cache = dict(time=datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                 wan=wan, login=login, bans=bans(), system=sysdata, errors=errors)
    cached_at = time.monotonic()
    return cache

def setup_password():
    password = getpass.getpass("New dashboard password (min 12 characters): ")
    if len(password) < 12 or password != getpass.getpass("Repeat password: "):
        raise SystemExit("Password too short or mismatch")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120000)
    tmp = ROOT / "auth.json.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(dict(salt=salt.hex(), digest=digest.hex()), f)
    os.replace(tmp, AUTH)

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def reply(self, status, body, mime="text/plain; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Flint2 Monitor"')
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        try:
            raw = self.headers.get("Authorization", "")
            if not raw.startswith("Basic ") or len(raw) > 2048:
                return False
            user, pw = base64.b64decode(raw[6:], validate=True).decode().split(":", 1)
            if user != "admin":
                return False
            digest = hashlib.pbkdf2_hmac("sha256", pw.encode(), self.server.salt, 120000)
            return hmac.compare_digest(digest, self.server.digest)
        except (ValueError, UnicodeError):
            return False

    def do_GET(self):
        if not self.authorized():
            self.reply(401, b"Authentication required")
            return
        if self.path == "/":
            self.reply(200, (ROOT / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif self.path == "/api/status":
            self.reply(200, json.dumps(snapshot(), ensure_ascii=False).encode(), "application/json; charset=utf-8")
        else:
            self.reply(404, b"Not found")

    def log_message(self, *args):
        pass

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--set-password", action="store_true")
    parser.add_argument("--port", type=int, default=3081)
    args = parser.parse_args()
    if args.set_password:
        setup_password()
        return
    if AUTH.stat().st_mode & 0o077:
        raise SystemExit("auth.json must be private (chmod 600)")
    auth = json.loads(AUTH.read_text())
    server = HTTPServer(("127.0.0.1", args.port), Handler)
    server.salt = bytes.fromhex(auth["salt"])
    server.digest = bytes.fromhex(auth["digest"])
    server.serve_forever()

if __name__ == "__main__":
    main()
