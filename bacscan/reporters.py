from __future__ import annotations
import html, json
from pathlib import Path
from .models import Finding
from ._version import __version__

def write_json(findings: list[Finding], meta: dict, path: str) -> None:
    Path(path).write_text(json.dumps(
        {"tool": "BACScan", "version": __version__, "meta": meta,
         "findings": [f.to_dict() for f in findings]}, indent=2), encoding="utf-8")

def write_sarif(findings: list[Finding], path: str) -> None:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    results = [{
        "ruleId": "bacscan/broken-access-control", "level": level.get(f.severity, "warning"),
        "message": {"text": f"{f.title} (confidence {f.confidence}%). {f.remediation}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.endpoint}}}],
        "properties": {"severity": f.severity, "confidence": f.confidence,
                       "identity": f.identity, "method": f.method},
    } for f in findings]
    sarif = {"version": "2.1.0",
             "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "BACScan", "version": __version__,
                        "informationUri": "https://github.com/huzaifa818/BACScan",
                        "rules": [{"id": "bacscan/broken-access-control",
                                   "name": "BrokenAccessControl",
                                   "shortDescription": {"text": "Broken access control (BOLA/BFLA)"}}]}},
                       "results": results}]}
    Path(path).write_text(json.dumps(sarif, indent=2), encoding="utf-8")

def write_html(findings: list[Finding], meta: dict, path: str) -> None:
    rows = "".join(
        f"<tr><td>{html.escape(f.severity.upper())}</td><td>{f.confidence}%</td>"
        f"<td>{html.escape(f.method)} {html.escape(f.endpoint)}</td>"
        f"<td>{html.escape(f.identity)}</td><td>{html.escape(f.title)}<br>"
        f"<small>{html.escape('; '.join(f.evidence.get('reasons', [])))}</small><br>"
        f"<small>{html.escape(f.remediation)}</small></td></tr>" for f in findings)
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>BACScan Report</title><style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#0f1115;color:#e8e8e8}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #333;padding:.5rem;text-align:left}}
h1{{color:#ff4d4d}}small{{color:#aaa}}</style></head><body>
<h1>BACScan Report</h1><p>Target: {html.escape(str(meta.get('target','')))} |
Findings: {len(findings)} | BACScan {__version__}</p>
<table><tr><th>Severity</th><th>Confidence</th><th>Endpoint</th><th>Identity</th><th>Evidence</th></tr>
{rows or '<tr><td colspan="5">No findings above threshold.</td></tr>'}</table>
<p><small>Authorized testing only. Confidence is an evidence heuristic, not a probability.
Secrets are redacted from evidence snippets.</small></p></body></html>"""
    Path(path).write_text(doc, encoding="utf-8")

def write_report(findings, meta, path: str) -> None:
    p = path.lower()
    if p.endswith(".sarif"):
        write_sarif(findings, path)
    elif p.endswith((".html", ".htm")):
        write_html(findings, meta, path)
    else:
        write_json(findings, meta, path)
