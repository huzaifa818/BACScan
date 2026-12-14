from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any

@dataclass
class Identity:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    role: str = "user"  # admin | user | anon
    user_id: str | None = None

@dataclass
class Endpoint:
    method: str
    path: str
    kind: str = "bola"  # bola | bfla | generic
    owner_id: str | None = None
    other_id: str | None = None
    body: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    note: str = ""

@dataclass
class Response:
    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    error: str | None = None
    @property
    def length(self) -> int:
        return len(self.body.encode("utf-8", "ignore"))

@dataclass
class Finding:
    title: str
    severity: str
    confidence: int
    endpoint: str
    method: str
    identity: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
