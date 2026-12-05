"""REST API + web dashboard, using only the Python standard library.

    qdsguard serve --port 8790        ->  http://127.0.0.1:8790

Endpoints (JSON):
  GET  /api/status                         session state, thresholds, events
  POST /api/reset       {L, n_slots, recipients, fidelity, coalition_size, symmetrize, seed}
  POST /api/distribute  {attack?: intercept|classical|dishonest, target?, strength?}
  POST /api/sign        {message}
  POST /api/verify      {sig_id, verifier, forwarded?}
  POST /api/attack      {kind, target?, size?, message?}
  GET  /api/ledger                         hash-chained audit log + integrity
  POST /api/ledger/tamper {index}          demo: modify a past block
  GET  /api/ledger/export                  download full ledger JSON
  GET  /api/analysis?e=0.02&k=1&L=512      security analysis
  GET  /api/circuit?basis=X&bit=0          teleportation circuit, OpenQASM, check
"""
from __future__ import annotations

import json
import mimetypes
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .service import QDSService, analysis, circuit_info

WEB = Path(__file__).parent / "web"


def make_handler(svc: QDSService):
    class Handler(BaseHTTPRequestHandler):
        server_version = "QDSGuard/1.0"

        def log_message(self, fmt, *args):       # quieter console
            if args and isinstance(args[0], str) and "/api/" in args[0]:
                return
            super().log_message(fmt, *args)

        def _send(self, code, body, ctype="application/json", extra=None):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if not n:
                return {}
            return json.loads(self.rfile.read(n) or b"{}")

        def _guard(self, fn):
            try:
                self._send(200, fn())
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e).strip("'")})
            except Exception as e:  # noqa: BLE001
                traceback.print_exc()
                self._send(500, {"error": f"{type(e).__name__}: {e}"})

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            p = u.path
            if p == "/api/status":
                return self._guard(svc.status)
            if p == "/api/ledger":
                return self._guard(svc.ledger)
            if p == "/api/ledger/export":
                return self._send(200, svc.ledger(limit=10**9), extra={
                    "Content-Disposition": 'attachment; filename="qdsguard-ledger.json"'})
            if p == "/api/analysis":
                return self._guard(lambda: analysis(float(q.get("e", 0.02)),
                                                    int(q.get("k", 1)), int(q.get("L", 512))))
            if p == "/api/circuit":
                return self._guard(lambda: circuit_info(q.get("basis", "X").upper(),
                                                        int(q.get("bit", 0))))
            # static files
            rel = "index.html" if p in ("/", "") else p.lstrip("/")
            f = (WEB / rel).resolve()
            if WEB.resolve() not in f.parents or not f.is_file():
                return self._send(404, {"error": "not found"})
            ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype.endswith("javascript"):
                ctype += "; charset=utf-8"
            return self._send(200, f.read_bytes(), ctype)

        def do_POST(self):
            p = urlparse(self.path).path
            try:
                b = self._body()
            except json.JSONDecodeError:
                return self._send(400, {"error": "invalid JSON"})
            routes = {
                "/api/reset": lambda: svc.reset(**b),
                "/api/distribute": lambda: svc.distribute(b.get("attack"), b.get("target"),
                                                          b.get("strength")),
                "/api/sign": lambda: svc.sign(str(b.get("message", ""))),
                "/api/verify": lambda: svc.verify(b["sig_id"], b["verifier"],
                                                  bool(b.get("forwarded"))),
                "/api/attack": lambda: svc.attack(b["kind"], b.get("target"), b.get("size"),
                                                  b.get("message") or "1011"),
                "/api/ledger/tamper": lambda: svc.tamper_ledger(int(b["index"])),
            }
            if p not in routes:
                return self._send(404, {"error": "not found"})
            return self._guard(routes[p])

    return Handler


def serve(host: str = "127.0.0.1", port: int = 8790, open_browser: bool = False, **cfg):
    svc = QDSService(**cfg)
    import threading
    threading.Thread(target=analysis, daemon=True).start()   # warm the analysis cache
    httpd = ThreadingHTTPServer((host, port), make_handler(svc))
    url = f"http://{host}:{port}"
    print(f"QDS-Guard dashboard running at {url}  (Ctrl+C to stop)", flush=True)
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()

