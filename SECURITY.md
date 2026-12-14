# Security Policy

BACScan is for authorized testing only. Every scan requires `--confirm-scope`,
a host allowlist is enforced when configured, private targets need `--allow-private`,
and safe mode skips non-read methods by default.

Secrets must be supplied via environment variables (`env:NAME` in config).
Reports redact tokens, cookies, passwords and emails from evidence snippets.
HAR/Burp imports never import headers or cookies.

Report vulnerabilities in BACScan itself via GitHub issues on the repository.
Do not include real tokens or target data in reports.
