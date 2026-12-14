# BACScan

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25196066.svg)](https://doi.org/10.5281/zenodo.25196066)

**Broken Access Control scanner for authorized penetration testing and bug bounty.**
Detects BOLA/IDOR and BFLA by dual-identity replay: it records what the owner/admin
sees, replays the same request as another user and as anonymous, and scores the
evidence instead of guessing.

> Use only on systems you own or have written authorization to test.
> `--confirm-scope` is required for every scan.

## Features

- **BOLA / IDOR** — other-user and anonymous replay of owner object IDs
- **BFLA** — low-privilege and anonymous access to admin/function endpoints
- **Evidence scoring** — status, body similarity, sensitive fields, size; reasons included.
  Confidence is a heuristic, not a probability.
- **Safe by default** — read-only methods only; POST/PUT/PATCH/DELETE need `--unsafe`
- **Scope enforcement** — host allowlist, private/local targets blocked without `--allow-private`
- **Imports** — OpenAPI (JSON/YAML), HAR, Burp Suite XML (headers/cookies are never imported)
- **Reports** — JSON, HTML, SARIF (GitHub code scanning ready), secrets redacted
- **Built-in lab** — vulnerable + fixed endpoints to learn and verify safely
- Rate limiting, request cap, rich terminal output, `--update`

## Install

```bash
git clone https://github.com/huzaifa818/BACScan.git
cd BACScan
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/Kali/Termux: source .venv/bin/activate
pip install -r requirements.txt
```

## Quick start (local lab, safe)

```bash
python -m bacscan lab                 # terminal 1
python -m bacscan scan -c examples/lab.yaml --confirm-scope --allow-private -o report.html
```

The lab has vulnerable `/api/users/{id}` and `/api/admin/users`, plus fixed
`/api/fixed/...` versions. BACScan finds the vulnerable ones and stays quiet on the fixed ones.

## Real target (authorized only)

Secrets go in environment variables, never in config files:

```bash
export ALICE_TOKEN="Bearer <alice token>"
export BOB_TOKEN="Bearer <bob token>"
export ADMIN_TOKEN="Bearer <admin token>"
python -m bacscan init-config         # writes bacscan.example.yaml
python -m bacscan scan -c bacscan.example.yaml --confirm-scope -o report.sarif
```

Import endpoints instead of typing them:

```bash
python -m bacscan scan -c config.yaml --confirm-scope --openapi openapi.json
python -m bacscan scan -c config.yaml --confirm-scope --har traffic.har
python -m bacscan scan -c config.yaml --confirm-scope --burp burp-export.xml
```

## Update

```bash
python -m bacscan --update
```

## Exit codes

`0` no critical/high findings · `1` critical/high findings or update issue · `2` usage/scope error

## Honest limitations

- Findings need manual verification; similar-looking error pages can still fool similarity.
- It tests the endpoints/identities you configure; it does not crawl or brute-force IDs.
- CSRF-protected cookie flows need fresh tokens in headers; automatic login is not included.

## Citation

If you use BACScan, please cite it:

Khan, Muhammad Huzaifa (2026). *BACScan: Broken Access Control Scanner for
Authorized Security Testing*. Zenodo. https://doi.org/10.5281/zenodo.25196066

## License

MIT. Author: Muhammad Huzaifa Khan.
