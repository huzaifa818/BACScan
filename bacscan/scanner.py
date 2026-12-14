from __future__ import annotations
import re
from .client import HttpClient, SAFE_METHODS
from .compare import evidence_score, severity_for, similarity, body_hash
from .models import Endpoint, Finding, Identity, Response
from .security import redact

REMEDIATION = {
    "bola": "Check object ownership on every request server-side; use unguessable IDs only as defence in depth.",
    "bfla": "Enforce role checks server-side on every admin/function endpoint; deny by default.",
    "generic": "Enforce authentication and authorization server-side on every endpoint.",
}

class Scanner:
    def __init__(self, client: HttpClient, identities: dict[str, Identity],
                 safe_mode: bool = True, min_confidence: int = 40):
        self.client, self.ids = client, identities
        self.safe_mode, self.min_confidence = safe_mode, min_confidence
        self.checked = 0
        self.skipped: list[str] = []

    def _fill(self, ep: Endpoint, obj_id: str | None) -> str:
        path = ep.path
        if "{id}" in path:
            if obj_id is None:
                raise ValueError(f"{ep.path} needs an id (owner_id/other_id or identity user_id)")
            path = path.replace("{id}", str(obj_id))
        return path

    def _call(self, ep: Endpoint, identity: Identity, obj_id: str | None) -> Response:
        headers = dict(ep.headers); headers.update(identity.headers)
        return self.client.request(ep.method, self._fill(ep, obj_id), headers, ep.body)

    def _finding(self, ep, identity, baseline, attack, kind, label) -> Finding | None:
        score, reasons = evidence_score(baseline, attack)
        if score < self.min_confidence:
            return None
        return Finding(
            title=f"{label}: {identity.name} accessed {ep.method} {ep.path}",
            severity=severity_for(score, kind), confidence=score,
            endpoint=ep.path, method=ep.method, identity=identity.name,
            evidence={
                "baseline_status": baseline.status, "attack_status": attack.status,
                "similarity": round(similarity(baseline, attack), 3),
                "attack_length": attack.length, "body_hash": body_hash(attack.body),
                "reasons": reasons, "snippet_redacted": redact(attack.body, 300),
            },
            remediation=REMEDIATION.get(kind, REMEDIATION["generic"]))

    def scan_endpoint(self, ep: Endpoint) -> list[Finding]:
        if self.safe_mode and ep.method not in SAFE_METHODS:
            self.skipped.append(f"{ep.method} {ep.path} (safe mode: non-read method skipped)")
            return []
        self.checked += 1
        findings: list[Finding] = []
        users = [i for i in self.ids.values() if i.role == "user"]
        admins = [i for i in self.ids.values() if i.role == "admin"]
        anon = self.ids.get("anon", Identity("anon", role="anon"))

        if ep.kind == "bfla":
            baseline_id = admins[0] if admins else (users[0] if users else anon)
            baseline = self._call(ep, baseline_id, ep.owner_id or baseline_id.user_id)
            for attacker in users + [anon]:
                if attacker.name == baseline_id.name:
                    continue
                attack = self._call(ep, attacker, ep.owner_id or attacker.user_id)
                f = self._finding(ep, attacker, baseline, attack, "bfla",
                                  "Broken Function Level Authorization")
                if f: findings.append(f)
            return findings

        # BOLA / IDOR: owner baseline, then other user + anon replay owner object
        owner = None
        for u in users:
            if ep.owner_id is None or str(u.user_id) == str(ep.owner_id):
                owner = u; break
        if owner is None and users:
            owner = users[0]
        owner_obj = ep.owner_id or (owner.user_id if owner else None)
        if owner is None:
            self.skipped.append(f"{ep.method} {ep.path} (no user identity configured)")
            return []
        baseline = self._call(ep, owner, owner_obj)
        if baseline.status >= 400:
            self.skipped.append(
                f"{ep.method} {ep.path} (owner baseline {baseline.status}; fix config/ids first)")
            return []
        attackers = [u for u in users if u.name != owner.name] + [anon]
        for attacker in attackers:
            attack = self._call(ep, attacker, owner_obj)  # replay owner's object id
            f = self._finding(ep, attacker, baseline, attack, "bola",
                              "Broken Object Level Authorization (IDOR/BOLA)")
            if f: findings.append(f)
        return findings

    def scan(self, endpoints: list[Endpoint]) -> list[Finding]:
        out: list[Finding] = []
        for ep in endpoints:
            out.extend(self.scan_endpoint(ep))
        return sorted(out, key=lambda f: -f.confidence)
