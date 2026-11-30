"""Offline smoke tests: python3 -B test_history.py."""
import tempfile
import time
import unittest
from pathlib import Path
import history

class HistoryTests(unittest.TestCase):
    def test_parser(self):
        v4 = "Mon Nov 30 12:00:00 2026 kern.warning kernel: [1.000] WAN-NEW: IN=eth1 OUT= SRC=192.0.2.1 DST=198.51.100.1 PROTO=TCP SPT=50000 DPT=65535"
        row = history.parse(v4)
        self.assertEqual(row[1:], ("192.0.2.1","198.51.100.1","eth1","TCP",50000,65535,"unknown","WAN-NEW"))
        v6 = "Mon Nov 30 12:00:00 2026 kern.warn kernel: [1.000] WAN-INVALID: IN=eth1 OUT= SRC=2001:db8::1 DST=2001:db8::2 PROTO=ICMPv6 TYPE=128"
        self.assertEqual(history.parse(v6)[1:], ("2001:db8::1","2001:db8::2","eth1","ICMPV6",None,None,"unknown","WAN-INVALID"))
        self.assertEqual(history.parse(v4.replace("WAN-NEW:", "REJECT(src wan)"))[7], "denied")
        self.assertEqual(history.parse(v4.replace("WAN-NEW:", "WAN-ALLOW:"))[7], "allowed")
        self.assertIsNone(history.parse(v4.replace("kern.warning kernel:", "user.info logger:")))
    def test_db(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"test.sqlite3"
            c = history.connect(path, writer=True)
            rows = [(now,"192.0.2.1","198.51.100.1","eth1","UDP",40000,53,"unknown","WAN-NEW"),
                    (now,"192.0.2.2","198.51.100.1","eth1","TCP",40001,65535,"denied","REJECT(src wan)"),
                    (now,"2001:db8::1","2001:db8::2","eth1","ICMPV6",None,None,"unknown","WAN-INVALID"),
                    (now-31*86400,"192.0.2.3","198.51.100.1","eth1","TCP",40001,22,"unknown","WAN-NEW")]
            insert = "INSERT INTO events(ts,ip,dst,iface,proto,sport,port,result,evidence) VALUES(?,?,?,?,?,?,?,?,?)"
            c.executemany(insert,rows)
            c.commit()
            self.assertEqual(history.query({},path,now)["total"],3)
            q = history.query({"port":["53"]},path,now)
            self.assertEqual(q["ips"][0]["ip"],"192.0.2.1")
            self.assertEqual(history.query({"ip":["2001:0db8::1"]},path,now)["total"],1)
            self.assertEqual(history.query({"result":["denied"]},path,now)["total"],1)
            self.assertEqual(history.query({"proto":["ICMPV6"]},path,now)["total"],1)
            with self.assertRaises(ValueError):
                history.query({"port":["65536"]},path,now)
            c.executemany(insert,[rows[0]]*105)
            c.commit()
            first=history.query({"port":["53"]},path,now)
            second=history.query({"port":["53"],"before":[str(first["next_before"])]},path,now)
            self.assertEqual(len(first["rows"]),100)
            self.assertEqual(len(second["rows"]),6)
            self.assertFalse({x["id"] for x in first["rows"]}&{x["id"] for x in second["rows"]})
            history.prune(c,now)
            self.assertEqual(c.execute("SELECT count(*) FROM events WHERE ts<?",(now-30*86400,)).fetchone()[0],0)
            c.close()

if __name__ == "__main__":
    unittest.main()
