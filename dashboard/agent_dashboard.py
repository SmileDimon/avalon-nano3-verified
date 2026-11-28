#!/usr/bin/env python3
"""Tiny JSONP/side-car server for the Avalon dashboard.

The stock dashboard (get_home.cgi) does NOT expose "Best Share" or raw MHS 5s,
so this agent reads the miner API (TCP 4028) and serves the extra numbers as a
JSONP script that overview.html can load with a plain <script src=...> tag.

    python3 agent_dashboard.py --port 8088 --miner 192.168.1.100:4028

Then in /mnt/heater/www/html/overview.html (via SSH) add the snippet from
dashboard_patch.html and restart nothing — the page reloads it every 15 s.

Endpoints:
    /dashboard.js   JSONP: dashboardExtra({...})
    /dashboard.json plain JSON (for curl/tests)
"""
import argparse
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------- miner access
class Miner:
    def __init__(self, host, port, timeout=5):
        self.addr = (host, port)
        self.timeout = timeout

    def call(self, command, parameter=None):
        import socket
        req = {"command": command}
        if parameter is not None:
            req["parameter"] = parameter
        with socket.create_connection(self.addr, timeout=self.timeout) as s:
            s.sendall((json.dumps(req) + "\n").encode())
            buf = b""
            while True:
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                if buf.rstrip(b"\x00 \r\n").endswith(b"}"):
                    break
        return json.loads(buf.decode("utf-8", "replace").strip("\x00 \r\n"))

    @staticmethod
    def _mm_field(mm, name):
        m = re.search(name + r"\[([^\]]*)\]", mm or "")
        return m.group(1) if m else None

    def snapshot(self):
        summary = self.call("summary")["SUMMARY"][0]
        devs = self.call("devs")["DEVS"][0]
        stats = self.call("stats")["STATS"][0]
        mm = stats.get("MM ID0", "")
        best = int(summary.get("Best Share", 0) or 0)
        mhs5 = float(devs.get("MHS 5s", 0) or 0)          # MH/s
        eq_hashes = best * (2 ** 32)                       # expected work, diff1 units
        return {
            "best_share": best,
            "best_share_fmt": f"{best:,}".replace(",", " "),
            "eq_hashes": eq_hashes,
            "eq_fmt": fmt_hashes(eq_hashes),
            "mhs5": mhs5,
            "mhs5_ths": mhs5 / 1e6,
            "mhs5_fmt": f"{mhs5 / 1e6:.2f} TH/s",
            "accepted": devs.get("Accepted"),
            "rejected": devs.get("Rejected"),
            "hw_errors": devs.get("Hardware Errors"),
            "worklevel": self._mm_field(mm, "WORKLEVEL"),
            "sf0": self._mm_field(mm, "SF0"),
            "tmax": self._mm_field(mm, "TMax"),
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        }


def fmt_hashes(h):
    units = [(1e18, "EH"), (1e15, "PH"), (1e12, "TH"), (1e9, "GH"), (1e6, "MH"), (1e3, "kH")]
    for scale, name in units:
        if h >= scale:
            return f"~{h / scale:.2f} {name}"
    return f"~{h:.0f} H"


# ---------------------------------------------------------------- JSONP server
MINER = None
CACHE = {"ts": 0.0, "data": None, "err": None}


def current_data():
    now = time.time()
    if now - CACHE["ts"] < 3 and (CACHE["data"] or CACHE["err"]):
        return CACHE["data"], CACHE["err"]
    try:
        CACHE["data"], CACHE["err"] = MINER.snapshot(), None
    except Exception as exc:                      # keep serving last good data
        CACHE["err"] = f"{type(exc).__name__}: {exc}"
    CACHE["ts"] = now
    return CACHE["data"], CACHE["err"]


class Handler(BaseHTTPRequestHandler):
    server_version = "avalon-dashboard-sidecar/1.0"

    def _send(self, body: bytes, ctype: str):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0].rstrip("/")
        data, err = current_data()
        if path == "/dashboard.json":
            self._send(json.dumps({"ok": err is None, "data": data, "error": err},
                                  ensure_ascii=False).encode(), "application/json; charset=utf-8")
            return
        if path in ("/dashboard.js", "/", "/dashboard.js/"):
            payload = {"ok": err is None, "error": err, **(data or {})}
            body = "dashboardExtra(" + json.dumps(payload, ensure_ascii=False) + ");"
            self._send(body.encode(), "application/javascript; charset=utf-8")
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)


def main():
    global MINER
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--miner", default="127.0.0.1:4028")
    args = ap.parse_args()
    host, _, port = args.miner.partition(":")
    MINER = Miner(host, int(port or 4028))
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"dashboard sidecar on http://{args.host}:{args.port}/dashboard.js -> {args.miner}",
          flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
