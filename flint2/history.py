"""Persistent WAN event collection and bounded history queries (Python 3.9)."""
import datetime as dt
import ipaddress
import os
import re
import selectors
import sqlite3
import subprocess
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB = ROOT / "wan-history.sqlite3"
RETENTION = 30 * 86400
CAP = 180 * 1024 * 1024
ROW_LIMIT = 400000
PREFIX = re.compile(r"(?:^|\s)kern\.\w+\s+kernel:\s*(?:\[[^\]]+\]\s*)?(WAN-NEW:|WAN-INVALID:|WAN-ALLOW:|WAN-DENY:|REJECT\(src wan\)|DROP\(src wan\))\s+")
FIELDS = re.compile(r"(?<!\S)([A-Z_]+)=([^\s]+)")
SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT NOT NULL, dst TEXT NOT NULL,
 iface TEXT NOT NULL, proto TEXT NOT NULL, sport INTEGER, port INTEGER,
 result TEXT NOT NULL, evidence TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_port_ts ON events(port,ts);
CREATE INDEX IF NOT EXISTS events_ip_ts ON events(ip,ts);
"""

def ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""

def port(value):
    try:
        n = int(value)
        return n if 0 <= n <= 65535 else None
    except (ValueError, TypeError):
        return None

def parse(line, now=None):
    """Accept kernel log messages only, never arbitrary application messages."""
    match = PREFIX.search(line)
    if not match:
        return None
    f = dict(FIELDS.findall(line[match.end():]))
    src, dst = ip(f.get("SRC", "")), ip(f.get("DST", ""))
    iface = f.get("IN", "")
    if not src or not dst or not iface:
        return None
    tag = match.group(1)
    result = ("denied" if tag in ("WAN-DENY:", "REJECT(src wan)", "DROP(src wan)")
              else "allowed" if tag == "WAN-ALLOW:" else "unknown")
    proto = f.get("PROTO", "UNKNOWN").upper()
    # logread normally supplies local wall clock. Use receipt time if not parseable.
    try:
        ts = int(time.mktime(time.strptime(line[:24], "%a %b %d %H:%M:%S %Y")))
    except (ValueError, OverflowError):
        ts = int(time.time() if now is None else now)
    return (ts, src, dst, iface[:64], proto[:16], port(f.get("SPT")),
            port(f.get("DPT")), result, tag.rstrip(":"))

def connect(path=DB, writer=False):
    c = sqlite3.connect(str(path), timeout=3)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=3000")
    if writer:
        # SQLite reuses deleted pages. New databases use incremental vacuum.
        c.execute("PRAGMA auto_vacuum=INCREMENTAL")
        c.executescript(SCHEMA)
        size = c.execute("PRAGMA page_size").fetchone()[0]
        c.execute("PRAGMA max_page_count=%d" % (CAP // size))
        c.execute("PRAGMA cache_size=-2048")
        c.commit()
        os.chmod(path, 0o600)
    else:
        c.execute("PRAGMA query_only=ON")
    return c

def prune(c, now=None):
    now = int(time.time() if now is None else now)
    c.execute("DELETE FROM events WHERE ts < ?", (now - RETENTION,))
    threshold = c.execute("SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?", (ROW_LIMIT-1,)).fetchone()
    if threshold:
        c.execute("DELETE FROM events WHERE id < ?", (threshold[0],))
    # Keep headroom for the next batch. File may retain reusable pages.
    size = c.execute("PRAGMA page_size").fetchone()[0]
    pages = c.execute("PRAGMA page_count").fetchone()[0]
    free = c.execute("PRAGMA freelist_count").fetchone()[0]
    if (pages-free)*size > CAP*0.80:
        c.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id LIMIT 20000)")
    c.commit()

class Collector:
    def __init__(self, path=DB):
        self.path = path
        self.stop_event = threading.Event()
        self.thread = None
        self.status = {"running": False, "error": "", "saved": 0, "lost": 0,
                       "reconnects": 0, "last_commit": None}
        c = connect(path, writer=True)
        c.close()

    def start(self):
        self.thread = threading.Thread(target=self.run, daemon=True, name="wan-collector")
        self.thread.start()

    def close(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(8)

    def run(self):
        c = connect(self.path, writer=True)
        pending = []
        last = time.monotonic()
        maintenance = 0

        def flush():
            nonlocal last, maintenance
            try:
                if time.monotonic()-maintenance > 60:
                    prune(c)
                    maintenance = time.monotonic()
                if pending:
                    c.executemany("INSERT INTO events(ts,ip,dst,iface,proto,sport,port,result,evidence) VALUES(?,?,?,?,?,?,?,?,?)", pending)
                    c.commit()
                    self.status["saved"] += len(pending)
                    pending.clear()
                    self.status["last_commit"] = int(time.time())
                self.status["error"] = ""
            except sqlite3.Error as e:
                c.rollback()
                # Keep queue bounded. Report dropped rows rather than pretend completeness.
                self.status["lost"] += len(pending)
                pending.clear()
                self.status["error"] = str(e)
            last = time.monotonic()

        try:
            while not self.stop_event.is_set():
                p = None
                sel = selectors.DefaultSelector()
                try:
                    # On OpenWrt logread -f starts with new messages (no backfill).
                    p = subprocess.Popen(["logread", "-f", "-e",
                        "WAN-NEW:|WAN-INVALID:|WAN-ALLOW:|WAN-DENY:|REJECT\\(src wan\\)|DROP\\(src wan\\)"],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    sel.register(p.stdout, selectors.EVENT_READ)
                    self.status["running"] = True
                    buf = b""
                    while not self.stop_event.is_set():
                        if sel.select(timeout=1):
                            chunk = os.read(p.stdout.fileno(), 65536)
                            if not chunk:
                                raise OSError("logread stream closed")
                            buf += chunk
                            lines = buf.split(b"\n")
                            buf = lines.pop()
                            if len(buf) > 65536:
                                buf = b""
                                self.status["lost"] += 1
                            for line in lines:
                                row = parse(line.decode("utf-8", "replace"))
                                if row:
                                    pending.append(row)
                                if len(pending) >= 1000:
                                    flush()
                        if time.monotonic()-last >= 30:
                            flush()
                except (OSError, subprocess.SubprocessError) as e:
                    self.status["error"] = str(e)
                    self.status["reconnects"] += 1
                finally:
                    self.status["running"] = False
                    sel.close()
                    if p:
                        if p.poll() is None:
                            p.terminate()
                        try:
                            p.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            p.kill()
                            p.wait()
                        p.stdout.close()
                if pending:
                    flush()
                self.stop_event.wait(3)
        finally:
            flush()
            c.close()

def query(params, path=DB, now=None):
    now = int(time.time() if now is None else now)
    def one(key, default=""):
        values = params.get(key, [default])
        if len(values) != 1:
            raise ValueError("Duplicate parameter")
        return values[0]
    period = one("period", "24h")
    if period == "today":
        start = int(dt.datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
    else:
        seconds = {"24h":86400, "7d":7*86400, "30d":RETENTION}.get(period)
        if not seconds:
            raise ValueError("Invalid time range")
        start = now-seconds
    conditions, values = ["ts>=?", "ts<=?"], [start, now]
    for key, col in (("ip","ip"), ("port","port"), ("proto","proto"), ("result","result")):
        val = one(key)
        if not val:
            continue
        if key == "ip":
            val = ip(val)
            if not val:
                raise ValueError("Invalid IP")
        elif key == "port":
            val = port(val)
            if val is None:
                raise ValueError("Invalid port")
        elif key == "proto" and val not in ("TCP","UDP","ICMP","ICMPv6","ICMPV6","ESP","OTHER"):
            raise ValueError("Invalid protocol")
        elif key == "result" and val not in ("unknown","allowed","denied"):
            raise ValueError("Invalid result")
        if key == "proto" and val == "OTHER":
            conditions.append("proto NOT IN ('TCP','UDP','ICMP','ICMPV6')")
            continue
        conditions.append(col+"=?")
        values.append(val.upper() if key=="proto" else val)
    where = " WHERE "+" AND ".join(conditions)
    before = one("before")
    if before and (not before.isdigit() or int(before)>9223372036854775807):
        raise ValueError("Invalid cursor")
    c = connect(path)
    try:
        totals = dict(c.execute("SELECT count(*) AS total,count(DISTINCT ip) AS unique_ips, min(ts) AS first,max(ts) AS last FROM events"+where,values).fetchone())
        def grouped(col, extra=""):
            sql = ("SELECT "+col+",count(*) AS count,count(DISTINCT ip) AS ips,"
                   "min(ts) AS first,max(ts) AS last FROM events"+where+extra+
                   " GROUP BY "+col+" ORDER BY count DESC LIMIT 100")
            return [dict(r) for r in c.execute(sql,values)]
        ports = grouped("proto,port", " AND port IS NOT NULL")
        ips = grouped("ip")
        outcomes = grouped("result")
        sql = "SELECT * FROM events"+where
        args = list(values)
        if before:
            sql += " AND id<?"
            args.append(int(before))
        rows = [dict(r) for r in c.execute(sql+" ORDER BY id DESC LIMIT 101", args)]
        return dict(**totals, ports=ports, ips=ips, outcomes=outcomes, rows=rows[:100],
                    next_before=rows[99]["id"] if len(rows)>100 else None,
                    period=period, capacity_bytes=path.stat().st_size)
    finally:
        c.close()
