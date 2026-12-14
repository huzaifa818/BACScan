"""Local lab server: deliberately vulnerable + fixed endpoints for safe testing."""
from __future__ import annotations
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "1": {"id": 1, "name": "Alice", "email": "alice@example.test", "role": "user", "balance": 1200},
    "2": {"id": 2, "name": "Bob", "email": "bob@example.test", "role": "user", "balance": 340},
}
TOKENS = {"alice-token": "1", "bob-token": "2", "admin-token": "admin"}

def make_handler():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # keep lab quiet, never log auth headers
            pass
        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
        def _who(self):
            auth = self.headers.get("Authorization", "")
            return TOKENS.get(auth.replace("Bearer ", "").strip())
        def do_GET(self):
            who = self._who()
            parts = [p for p in self.path.split("/") if p]
            # Vulnerable BOLA: any logged-in user reads any user
            if len(parts) == 3 and parts[:2] == ["api", "users"]:
                if not who: return self._send(401, {"error": "unauthorized"})
                u = USERS.get(parts[2])
                return self._send(200, u) if u else self._send(404, {"error": "not found"})
            # Fixed BOLA: ownership enforced
            if len(parts) == 4 and parts[:3] == ["api", "fixed", "users"]:
                if not who: return self._send(401, {"error": "unauthorized"})
                if who != parts[3] and who != "admin":
                    return self._send(403, {"error": "forbidden"})
                u = USERS.get(parts[3])
                return self._send(200, u) if u else self._send(404, {"error": "not found"})
            # Vulnerable BFLA: any logged-in user reaches admin list
            if parts == ["api", "admin", "users"]:
                if not who: return self._send(401, {"error": "unauthorized"})
                return self._send(200, {"users": list(USERS.values()), "role": "admin"})
            # Fixed BFLA
            if parts == ["api", "fixed", "admin", "users"]:
                if who != "admin": return self._send(403, {"error": "forbidden"})
                return self._send(200, {"users": list(USERS.values()), "role": "admin"})
            return self._send(404, {"error": "not found"})
    return H

def serve(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler())
