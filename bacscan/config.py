from __future__ import annotations
import json
from pathlib import Path
from typing import Any
from .models import Endpoint, Identity
from .security import resolve_env

def load_config(path: str | Path) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    if str(path).endswith(".json"):
        return json.loads(text)
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise ValueError("Config must be a mapping")
        return data
    except ModuleNotFoundError:
        raise RuntimeError("PyYAML is required for YAML config: pip install pyyaml (or use JSON config)")

def identities_from(cfg: dict) -> dict[str, Identity]:
    out: dict[str, Identity] = {}
    for name, spec in (cfg.get("identities") or {}).items():
        spec = spec or {}
        headers = {k: resolve_env(str(v)) for k, v in (spec.get("headers") or {}).items()}
        out[name] = Identity(name=name, headers=headers,
                             role=str(spec.get("role", "user")),
                             user_id=str(spec["user_id"]) if spec.get("user_id") is not None else None)
    out.setdefault("anon", Identity(name="anon", role="anon"))
    return out

def endpoints_from(cfg: dict) -> list[Endpoint]:
    out = []
    for e in cfg.get("endpoints") or []:
        out.append(Endpoint(
            method=str(e.get("method", "GET")).upper(),
            path=str(e["path"]),
            kind=str(e.get("kind", "bola")).lower(),
            owner_id=str(e["owner_id"]) if e.get("owner_id") is not None else None,
            other_id=str(e["other_id"]) if e.get("other_id") is not None else None,
            body=e.get("body"),
            headers={k: resolve_env(str(v)) for k, v in (e.get("headers") or {}).items()},
            note=str(e.get("note", "")),
        ))
    return out
