# Secure Code Review: Flask web app (Python)
Target: `vulnerable_app.py`. Method: manual review and Bandit (`bandit vulnerable_app.py secure_app.py`, output in `bandit_report.txt`).

| # | Finding | Severity | Found by | Remediation (in `secure_app.py`) |
|---|---|---|---|---|
|1|SQL injection in /login: `' OR 1=1 --` bypasses authentication|Critical|Both|Parameterised query|
|2|OS command injection in /ping: `127.0.0.1; id`|Critical|Both|IP validation, argument list, no shell|
|3|Server-side template injection in /hello: `{{7*7}}`|Critical|Manual|No user input in templates; escape output|
|4|Debug mode on all interfaces exposes the debugger|High|Both|Debug off, bind 127.0.0.1|
|5|Unsalted MD5 password hashes|High|Both|Salted slow hash (Werkzeug)|
|6|Hard-coded weak secret key|High|Both|Environment variable or random|
|7|/ping requires no authentication|Medium|Manual|Session check|
|8|Database connections never closed|Low|Manual|Context manager|

## Remaining work and notes
- Bandit still reports two Low notices in `secure_app.py` (B404, B603) for using subprocess. Input is a validated IP and no shell is used, so these are accepted.
- Add login rate limiting, CSRF tokens, security headers, HTTPS and a production WSGI server before real use.
- Set `SECRET_KEY` in production so sessions survive restarts.
- The demo has no registration; add users with `generate_password_hash`.

## Best practices
Validate input, parameterise queries, encode output, keep secrets out of code, use least privilege, and run static analysis in CI.
