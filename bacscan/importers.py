from __future__ import annotations
import base64, json, re
from pathlib import Path
from urllib.parse import urlparse
import xml.etree.ElementTree as ET
from .models import Endpoint

ID_SEG = re.compile(r"/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})(?=/|$)")

def _kind_for(path: str) -> str:
    return "bfla" if "/admin" in path.lower() else "bola"

def _template(path: str) -> tuple[str, str | None]:
    m = ID_SEG.search(path)
    if not m:
        return path, None
    return path[:m.start()] + "/{id}" + path[m.end():], m.group(1)

def from_openapi(path: str | Path) -> list[Endpoint]:
    text = Path(path).read_text(encoding="utf-8")
    if str(path).endswith((".yaml", ".yml")):
        import yaml  # type: ignore
        spec = yaml.safe_load(text)
    else:
        spec = json.loads(text)
    out = []
    for p, ops in (spec.get("paths") or {}).items():
        for method in (ops or {}):
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            templated = re.sub(r"\{[^}]+\}", "{id}", p)
            out.append(Endpoint(method=method.upper(), path=templated, kind=_kind_for(p),
                                note="from OpenAPI"))
    return out

def from_har(path: str | Path) -> list[Endpoint]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    seen, out = set(), []
    for entry in data.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        method = str(req.get("method", "GET")).upper()
        url = urlparse(req.get("url", ""))
        templated, found_id = _template(url.path)
        key = (method, templated)
        if key in seen:
            continue
        seen.add(key)
        out.append(Endpoint(method=method, path=templated, kind=_kind_for(url.path),
                            owner_id=found_id, note="from HAR (headers/cookies not imported)"))
    return out

def from_burp_xml(path: str | Path) -> list[Endpoint]:
    root = ET.parse(path).getroot()
    seen, out = set(), []
    for item in root.iter("item"):
        url_text = (item.findtext("url") or "").strip()
        method = (item.findtext("method") or "GET").strip().upper()
        # request element may be base64; we never import its headers/cookies
        url = urlparse(url_text)
        if not url.path:
            continue
        templated, found_id = _template(url.path)
        key = (method, templated)
        if key in seen:
            continue
        seen.add(key)
        out.append(Endpoint(method=method, path=templated, kind=_kind_for(url.path),
                            owner_id=found_id, note="from Burp XML (headers/cookies not imported)"))
    return out

def import_endpoints(path: str | Path) -> list[Endpoint]:
    p = str(path).lower()
    if p.endswith(".har"):
        return from_har(path)
    if p.endswith(".xml"):
        return from_burp_xml(path)
    return from_openapi(path)
