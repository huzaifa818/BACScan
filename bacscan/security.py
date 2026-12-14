from __future__ import annotations
import ipaddress, os, re
from urllib.parse import urlparse

SECRET_PATTERNS = [
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+"),
    re.compile(r"(?i)(authorization|cookie|x-api-key|api[_-]?key|token|password|secret)\s*[:=]\s*(?:bearer\s+)?[^\s,;\"']+"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]

def redact(text: str, limit: int = 400) -> str:
    out = text or ""
    for p in SECRET_PATTERNS:
        out = p.sub("[REDACTED]", out)
    return out[:limit]

def resolve_env(value: str) -> str:
    """Config values may be env:VAR_NAME so secrets never live in files."""
    if isinstance(value, str) and value.startswith("env:"):
        name = value[4:].strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ValueError(f"Invalid env var name: {name}")
        v = os.environ.get(name)
        if v is None:
            raise ValueError(f"Environment variable {name} is not set")
        return v
    return value

def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()

def is_private_host(host: str) -> bool:
    if host in ("localhost",) or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False

class ScopeError(Exception):
    pass

def enforce_scope(base_url: str, allowed_hosts: list[str], allow_private: bool = False) -> None:
    host = host_of(base_url)
    if not host:
        raise ScopeError(f"Invalid base URL: {base_url}")
    allowed = [h.lower().strip() for h in allowed_hosts if h.strip()]
    if allowed and host not in allowed:
        raise ScopeError(f"Host {host} is not in scope allowlist {allowed}")
    if is_private_host(host) and not allow_private:
        raise ScopeError(
            f"Host {host} is private/local. Re-run with --allow-private only for your own lab.")
