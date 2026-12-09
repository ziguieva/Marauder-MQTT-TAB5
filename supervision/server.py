"""Collecteur HTTP du laboratoire MQTT Red/Blue (bibliothèque standard Python)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from datetime import datetime
from zoneinfo import ZoneInfo
import json
import sqlite3

DB = Path(__file__).with_name("events.db")
HOST, PORT = "0.0.0.0", 8000
FIELDS = ("device", "mode", "scenario", "event", "verdict")


def init_db():
    with sqlite3.connect(DB) as con:
        con.execute("""CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          received_at TEXT NOT NULL,
          device TEXT NOT NULL,
          mode INTEGER,
          scenario TEXT,
          event TEXT NOT NULL,
          verdict TEXT
        )""")


class Handler(BaseHTTPRequestHandler):
    def respond(self, code, payload):
        blob = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(blob)))
        self.end_headers()
        self.wfile.write(blob)

    def do_POST(self):
        if self.path != "/events":
            return self.respond(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not (0 < length <= 16384):
                return self.respond(413, {"error": "invalid payload size"})
            doc = json.loads(self.rfile.read(length))
            if not isinstance(doc, dict):
                return self.respond(400, {"error": "JSON object required"})
            if not isinstance(doc.get("device"), str) or not isinstance(doc.get("event"), str):
                return self.respond(400, {"error": "device and event required"})
            vals = [doc.get(k) for k in FIELDS]
            vals[1] = int(vals[1]) if vals[1] not in (None, "") else None
            vals[2:] = [str(x)[:500] if x is not None else None for x in vals[2:]]
            vals[0] = vals[0][:80]
            received = datetime.now(ZoneInfo("Europe/Paris")).strftime("%Y-%m-%d %H:%M:%S")
            with sqlite3.connect(DB) as con:
                cur = con.execute("""INSERT INTO events
                  (received_at,device,mode,scenario,event,verdict)
                  VALUES (?,?,?,?,?,?)""", [received, *vals])
            return self.respond(201, {"stored": True, "id": cur.lastrowid})
        except (ValueError, TypeError, json.JSONDecodeError):
            return self.respond(400, {"error": "invalid event"})
        except sqlite3.Error:
            return self.respond(500, {"error": "database error"})

    def do_GET(self):
        if self.path != "/events":
            return self.respond(404, {"error": "not found"})
        with sqlite3.connect(DB) as con:
            con.row_factory = sqlite3.Row
            rows = [dict(r) for r in con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 5000")]
        return self.respond(200, {"events": rows})


if __name__ == "__main__":
    init_db()
    print(f"Collecteur: http://{HOST}:{PORT}/events", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
