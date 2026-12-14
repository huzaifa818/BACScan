from __future__ import annotations
import json, time, urllib.request, urllib.error
from .models import Response

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
DESTRUCTIVE = {"DELETE", "PUT", "PATCH", "POST"}

class HttpClient:
    def __init__(self, base_url: str, timeout: float = 10.0, delay: float = 0.2,
                 max_requests: int = 500, user_agent: str = "BACScan/1.0 (authorized testing)"):
        self.base = base_url.rstrip("/")
        self.timeout, self.delay, self.max_requests = timeout, delay, max_requests
        self.count = 0
        self.user_agent = user_agent

    def request(self, method: str, path: str, headers: dict | None = None,
                body=None) -> Response:
        if self.count >= self.max_requests:
            return Response(0, "", error=f"max_requests ({self.max_requests}) reached")
        if self.count and self.delay:
            time.sleep(self.delay)
        self.count += 1
        url = path if path.startswith("http") else self.base + "/" + path.lstrip("/")
        data = None
        hdrs = {"User-Agent": self.user_agent, "Accept": "application/json, text/plain, */*"}
        hdrs.update(headers or {})
        if body is not None:
            data = json.dumps(body).encode() if not isinstance(body, (str, bytes)) else (
                body.encode() if isinstance(body, str) else body)
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method.upper())
        start = time.time()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read(512_000)
                return Response(r.status, raw.decode("utf-8", "replace"),
                                dict(r.headers), (time.time() - start) * 1000)
        except urllib.error.HTTPError as e:
            raw = e.read(512_000) if hasattr(e, "read") else b""
            return Response(e.code, raw.decode("utf-8", "replace"),
                            dict(e.headers or {}), (time.time() - start) * 1000)
        except Exception as e:  # network errors are evidence, not crashes
            return Response(0, "", {}, (time.time() - start) * 1000, error=str(e)[:200])
