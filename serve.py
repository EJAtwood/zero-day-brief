#!/usr/bin/env python3
"""
Zero Day & Supply Chain Brief - local live server.

Serves dashboard.html on http://127.0.0.1:8787 and gives its Refresh button
a real on-demand feed pull. Standard library only (Python 3.8+).

  python serve.py                 # serve, collect on start, then every 60 min
  python serve.py --port 9000 --every 30 --bind 0.0.0.0   # wall display on the LAN

Endpoints
  GET  /                 dashboard.html
  GET  /api/status       {"ok": true, "generated_at": ..., "running": bool}
  GET  /api/brief        latest brief.json (+ analysis.json merged if present)
  POST /api/refresh      run the collector now (waits for it, about 20-40 s)
"""
import argparse
import http.server
import json
import os
import socketserver
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import collect  # noqa: E402

BRIEF = os.path.join(HERE, "brief.json")
ANALYSIS = os.path.join(HERE, "analysis.json")
LOCK = threading.Lock()
STATE = {"running": False, "last_error": None}


def run_collect():
    with LOCK:
        STATE["running"] = True
        try:
            collect.NOW = collect.dt.datetime.now(collect.dt.timezone.utc)
            brief = collect.build(ANALYSIS)
            tmp = BRIEF + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(brief, f, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, BRIEF)
            STATE["last_error"] = None
        except Exception as e:  # noqa: BLE001
            STATE["last_error"] = str(e)
            collect.log(f"collect failed: {e}")
        finally:
            STATE["running"] = False


def read_brief():
    with open(BRIEF, encoding="utf-8") as f:
        b = json.load(f)
    if os.path.exists(ANALYSIS):  # pick up analysis edits without a re-collect
        try:
            with open(ANALYSIS, encoding="utf-8") as f:
                b["analysis"] = json.load(f)
        except Exception:  # noqa: BLE001
            pass
    return b


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=HERE, **kw)

    def log_message(self, fmt, *args):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/", "/index.html"):
            self.path = "/dashboard.html"
            return super().do_GET()
        if p == "/api/status":
            gen = None
            if os.path.exists(BRIEF):
                try:
                    gen = read_brief().get("generated_at")
                except Exception:  # noqa: BLE001
                    pass
            return self._json({"ok": True, "generated_at": gen, **STATE})
        if p == "/api/brief":
            if not os.path.exists(BRIEF):
                return self._json({"error": "no brief yet"}, 503)
            return self._json(read_brief())
        if p in ("/dashboard.html", "/brief.json", "/config.js"):
            return super().do_GET()
        self.send_error(404)

    def do_POST(self):
        if self.path.split("?")[0] == "/api/refresh":
            if not STATE["running"]:
                run_collect()
            else:
                while STATE["running"]:
                    time.sleep(0.5)
            return self._json({"ok": STATE["last_error"] is None, "error": STATE["last_error"]})
        self.send_error(404)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def scheduler(every_min):
    while True:
        time.sleep(every_min * 60)
        if not STATE["running"]:
            run_collect()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--bind", default="127.0.0.1", help="use 0.0.0.0 to show it on another screen on your network")
    ap.add_argument("--every", type=int, default=60, help="minutes between automatic pulls (0 = off)")
    ap.add_argument("--no-initial", action="store_true", help="skip the pull at startup")
    a = ap.parse_args()
    if not a.no_initial:
        threading.Thread(target=run_collect, daemon=True).start()
    if a.every > 0:
        threading.Thread(target=scheduler, args=(a.every,), daemon=True).start()
    srv = Server((a.bind, a.port), H)
    print(f"Zero Day Brief on http://{'localhost' if a.bind == '127.0.0.1' else a.bind}:{a.port}  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
