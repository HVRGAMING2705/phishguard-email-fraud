"""PhishGuard backend — Python standard library only, zero dependencies.

Run:  python3 server.py            (http://127.0.0.1:8000)
Env:  PORT (default 8000)
      GMAIL_CLIENT_ID / GMAIL_CLIENT_SECRET / GMAIL_REFRESH_TOKEN
        (optional; enables GET /api/gmail/scan, read-only)

API:
  POST /api/scan/email   {subject, sender, body}
  POST /api/scan/url     {url}
  POST /api/scan/sender  {sender}
  GET  /api/history
  POST /api/report       {title, details, contact}
  GET  /api/gmail/scan   (needs the Gmail env vars above)
Static frontend is served from public/. Scan history + reports persist
in SQLite (phishguard.db, git-ignored).
"""
import json
import os
import sqlite3
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import detector
import gmail_client

ROOT = Path(__file__).parent
DB = ROOT / "phishguard.db"


def db():
    conn = sqlite3.connect(DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY, kind TEXT, input TEXT, score INTEGER,
        verdict TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS reports(
        id INTEGER PRIMARY KEY, title TEXT, details TEXT, contact TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    return conn


def record(kind, label, result):
    with db() as conn:
        conn.execute("INSERT INTO scans(kind,input,score,verdict) VALUES(?,?,?,?)",
                     (kind, label[:300], result["score"], result["verdict"]))


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(ROOT / "public"), **kw)

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _payload(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return {}

    def do_POST(self):
        data = self._payload()
        if self.path == "/api/scan/email":
            result = detector.analyse_email(data.get("subject", ""),
                                            data.get("sender", ""),
                                            data.get("body", ""))
            record("email", data.get("subject") or data.get("sender", ""), result)
            return self._json(result)
        if self.path == "/api/scan/url":
            result = detector.analyse_url(data.get("url", ""))
            record("url", data.get("url", ""), result)
            return self._json(result)
        if self.path == "/api/scan/sender":
            result = detector.analyse_sender(data.get("sender", ""))
            record("sender", data.get("sender", ""), result)
            return self._json(result)
        if self.path == "/api/report":
            with db() as conn:
                conn.execute("INSERT INTO reports(title,details,contact) VALUES(?,?,?)",
                             (data.get("title", ""), data.get("details", ""),
                              data.get("contact", "")))
            return self._json({"ok": True,
                               "note": "Saved locally. Also report at cybercrime.gov.in / 1930 if money was lost."})
        return self._json({"error": "not found"}, 404)

    def do_GET(self):
        if self.path == "/api/history":
            with db() as conn:
                rows = conn.execute(
                    "SELECT kind,input,score,verdict,created_at FROM scans "
                    "ORDER BY id DESC LIMIT 100").fetchall()
            return self._json([{"kind": r[0], "input": r[1], "score": r[2],
                                "verdict": r[3], "created_at": r[4]} for r in rows])
        if self.path == "/api/gmail/scan":
            if not gmail_client.configured():
                return self._json({"error": "Gmail not configured. Set GMAIL_CLIENT_ID, "
                                            "GMAIL_CLIENT_SECRET and GMAIL_REFRESH_TOKEN "
                                            "(read-only scope) and restart the server."}, 501)
            try:
                messages = gmail_client.fetch_recent(20)
            except Exception as exc:  # surface, never swallow
                return self._json({"error": f"Gmail fetch failed: {exc}"}, 502)
            results = []
            for msg in messages:
                result = detector.analyse_email(msg["subject"], msg["sender"], msg["body"])
                record("gmail", msg["subject"], result)
                results.append({"subject": msg["subject"], "sender": msg["sender"], **result})
            return self._json(results)
        return super().do_GET()

    def log_message(self, fmt, *args):
        print(fmt % args)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"PhishGuard running at http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
