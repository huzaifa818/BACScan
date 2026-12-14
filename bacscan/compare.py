from __future__ import annotations
import difflib, hashlib, json, re
from .models import Response

VOLATILE = re.compile(r"(?i)(csrf|nonce|timestamp|request[_-]?id|trace[_-]?id|\"date\")\s*[:=]\s*\"?[A-Za-z0-9._\-]+\"?")

def normalize(body: str) -> str:
    b = VOLATILE.sub("", body or "")
    try:
        obj = json.loads(b)
        return json.dumps(obj, sort_keys=True)
    except Exception:
        return re.sub(r"\s+", " ", b).strip()

def similarity(a: Response, b: Response) -> float:
    na, nb = normalize(a.body), normalize(b.body)
    if not na and not nb:
        return 1.0
    if not na or not nb:
        return 0.0
    return difflib.SequenceMatcher(None, na, nb).ratio()

def body_hash(body: str) -> str:
    return hashlib.sha256(normalize(body).encode()).hexdigest()[:16]

SENSITIVE_KEYS = ("email", "password", "token", "secret", "ssn", "phone", "address",
                  "balance", "role", "is_admin", "api_key", "private")

def sensitive_markers(body: str) -> list[str]:
    low = (body or "").lower()
    return [k for k in SENSITIVE_KEYS if k in low]

def evidence_score(baseline: Response, attack: Response) -> tuple[int, list[str]]:
    """Evidence-based confidence 0-100, never a bare guess."""
    reasons: list[str] = []
    if attack.error:
        return 0, ["request error"]
    if attack.status in (401, 403, 404):
        return 0, [f"blocked with {attack.status}"]
    score = 0
    if 200 <= attack.status < 300:
        score += 35; reasons.append(f"attacker got {attack.status}")
    sim = similarity(baseline, attack)
    if sim >= 0.9:
        score += 35; reasons.append(f"body {sim:.0%} similar to owner response")
    elif sim >= 0.6:
        score += 20; reasons.append(f"body {sim:.0%} similar to owner response")
    elif sim >= 0.3:
        score += 8; reasons.append(f"body {sim:.0%} similar")
    markers = sensitive_markers(attack.body)
    if markers:
        score += min(20, 5 * len(markers)); reasons.append(f"sensitive fields: {', '.join(markers[:4])}")
    if attack.length > 20:
        score += 10; reasons.append(f"non-trivial body ({attack.length} bytes)")
    return min(100, score), reasons

def severity_for(score: int, kind: str) -> str:
    if score >= 80:
        return "critical" if kind == "bfla" else "high"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"
