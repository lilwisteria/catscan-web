# CatScan

```
 /\_/\   CatScan
( o.o )  Scope-limited web security configuration scanner
 > ^ <   Built for the Operation Phantom challenge (Season 01, Challenge 001)
```

CatScan is a small Python tool that inspects the HTTP security configuration of **one local lab
target** and reports what it observed, with evidence, a confidence level and a remediation hint.
It is deliberately *not* an exploitation tool: it sends a handful of read-only requests (`GET`, plus one `OPTIONS`) and
never tries passwords, payloads or brute force, and never sends a state-changing HTTP method.

> **Use only against targets you own and run yourself.** CatScan refuses every address except
> loopback IP literals on an allowed port (default `3000`). See [Scope guard](#scope-guard).

## What it checks

| ID prefix | Module | What it looks at |
|---|---|---|
| `HDR-001…007` | `checks/headers.py` | CSP (and weak `unsafe-inline`/`unsafe-eval`), HSTS, `X-Content-Type-Options`, clickjacking protection (`X-Frame-Options` / CSP `frame-ancestors`), `Referrer-Policy`, `Permissions-Policy`, technology/version disclosure |
| `COR-001` | `checks/cors.py` | CORS policy, using one request with a harmless unique `Origin` header |
| `CKE-001…003` | `checks/cookies.py` | `HttpOnly`, `Secure`, `SameSite` on every `Set-Cookie` |
| `EXP-*` | `checks/exposure.py` | 9 fixed, well-known sensitive paths (`/.git/HEAD`, `/.env`, directory listing, `/metrics`, API docs, …) |
| `ERR-001` | `checks/errors.py` | one request to a malformed path (`/%`) to provoke an error page, then a look for stack-trace and server-path patterns (content is never stored) |
| `MTH-001/002` | `checks/methods.py` | one `OPTIONS /` request; reports advertised `TRACE` (medium) and advertised `PUT`/`DELETE`/`PATCH` (info, low confidence: *advertised is not proven exploitable*) |

Each observation becomes a **finding** with: check id, timestamp, status (`pass` / `fail` /
`inconclusive`), severity, confidence (0–1), evidence summary, risk rationale and remediation.

## Design decisions (what makes it more than a wrapper)

* **Scope guard (R1).** Default-deny. Only loopback IP literals are accepted — the *name*
  `localhost` is rejected on purpose because it is resolved through DNS / the hosts file. Only
  allowed ports pass, URLs with embedded credentials (`http://127.0.0.1:3000@evil.com/`) are
  rejected, redirects are followed manually and **every hop is re-validated**; a redirect that
  leaves the scope is not followed. A request budget (default 50) bounds every scan.
* **Three statuses, not two (R5).** A control that cannot be judged — HSTS over plain HTTP, no
  cookies set, a timed-out request — is reported as `inconclusive`, never as a pass or a fail.
* **Severity reflects exploitability, not just absence (R2).** A missing header alone is a
  hardening gap and is never rated above `low`. CORS severity depends on the *combination* of
  headers (reflected origin + credentials = high; plain `*` = low).
* **Soft-404 baseline + content signatures (false-positive control).** Many apps answer `200` for
  unknown paths. The exposure check first requests a random non-existent path, ignores probe
  responses that look like that generic answer, and only reports a path when the body also
  matches a signature of the real thing (for example `ref: refs/` for `/.git/HEAD`). Status code
  alone is never enough.
* **No sensitive data in evidence (R3).** Cookie values are masked (`eyJh****`); exposed files are
  never quoted, only their path, status and signature label.
* **Read-only by construction.** The HTTP client only accepts `GET`, `HEAD` and `OPTIONS`; any
  other method raises an error before a request is made (covered by a test). Methods such as
  `PUT` or `DELETE` are therefore only ever *read from* the server's `OPTIONS` answer, never sent.
* **Scan comparison.** `catscan diff` compares two JSON reports offline and separates new
  failures, resolved ones, changed severity and checks that merely became *not evaluable* (so a
  check that stopped working is not mistaken for a fix).
* **Evidence integrity.** `catscan seal` writes a SHA-256 manifest of the `evidence/` folder and
  `catscan verify` reports modified, missing or unlisted files. Text files are hashed with
  line endings normalised, so a Windows checkout (CRLF) still verifies; the manifest is treated as
  untrusted input (absolute paths and `..` are rejected). A manifest detects later changes but
  cannot prove who produced the evidence, so the Git history remains the second witness.
* **Robust engine.** Checks are plug-ins discovered automatically; a crashing check is reported
  as `inconclusive` (without leaking the exception message) instead of aborting the scan;
  identical findings are de-duplicated; identical requests are cached so they cost no budget.
* **Safe HTML report.** Text that originates from the target is HTML-escaped, the report has no
  JavaScript and no external resources.

## Install and run

Requires Python 3.9+ (developed and tested with Python 3.14.7).

```powershell
# Windows PowerShell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e . pytest
```

```bash
# Linux / macOS
python3 -m venv .venv && source .venv/bin/activate
pip install -e . pytest
```

```
python -m catscan scan http://127.0.0.1:3000 --json evidence/scan.json --html evidence/report.html
```

| Option | Meaning |
|---|---|
| `--json FILE` | write the machine-readable report |
| `--html FILE` | write the human-readable report (passed / failed / not evaluable in separate sections) |
| `--max-requests N` | request budget (default 50) |
| `--timeout S` | seconds per request (default 5) |
| `--allow-port P` | additionally allow port `P` (repeatable; default only `3000`) |

Exit code `0` = scan completed, `2` = target refused as out of scope.

Compare two scans (works offline, no network access at all):

```
python -m catscan diff evidence/scan3.json evidence/scan4.json --json evidence/diff-scan3-scan4.json
```

Exit code `3` = a file is not a valid CatScan report.

Seal and verify the evidence folder (offline):

```
python -m catscan seal
python -m catscan verify
```

`verify` exits with `0` when everything matches, `4` when a file was modified, is missing or is
not in the manifest, and `3` when the manifest itself is unreadable. Run `seal` again after you
intentionally change anything in `evidence/`.

## Test environment

All results below were produced against a local, isolated copy of **OWASP Juice Shop**:

| Item | Value |
|---|---|
| Juice Shop version | **20.5.0** (`GET /rest/admin/application-version`) |
| Docker image | `bkimminich/juice-shop` |
| Image id | `sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` |
| Docker | 29.9.2 |
| Host | Windows 11, Python 3.14.7 |
| Port mapping | `3000/tcp -> 127.0.0.1:3000` (loopback only) |

```powershell
docker run -d --name juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop
docker port juice          # must print 127.0.0.1:3000, never 0.0.0.0
```

The raw environment record is in [`evidence/environment.txt`](evidence/environment.txt).

## Results on Juice Shop 20.5.0 (latest scan of 2026-12-12)

14 findings from 15 requests: **4 passed, 8 failed, 2 not evaluable**.

| Finding | Status | Severity | Note |
|---|---|---|---|
| `EXP-DIRLIST` `/ftp/` | fail | medium | directory listing enabled |
| `ERR-001` | fail | medium | HTTP 400 error page contains a JavaScript stack trace and `node_modules` paths |
| `EXP-METRICS` `/metrics` | fail | low | Prometheus metrics readable |
| `EXP-APIDOCS` `/api-docs` | fail | low | Swagger UI reachable (after an in-scope redirect) |
| `COR-001` | fail | low | `Access-Control-Allow-Origin: *` |
| `HDR-001` | fail | low | no Content-Security-Policy |
| `MTH-002` | fail | info (confidence 0.4) | `OPTIONS /` advertises `PUT, PATCH, DELETE`; advertised only, not tested |
| `HDR-005` | fail | info | no Referrer-Policy |
| `HDR-003/004/006/007` | pass | info | nosniff, `X-Frame-Options: SAMEORIGIN`, Permissions-Policy present, no version disclosure |
| `HDR-002` | inconclusive | info | HSTS cannot be judged over plain HTTP |
| `CKE-000` | inconclusive | info | the page sets no cookies |

**Manual verification** (evidence in `evidence/`):

* Raw response headers captured with `curl` (`manual-curl-headers.txt`) match every `HDR-*` result.
* The exposure results were re-checked by hand (`manual-exposure.txt`): the baseline request for a
  random path returns `HTTP 200` (so the site is "soft-404"), `/ftp/`, `/metrics` and `/api-docs`
  contain the expected content, and `/.git/HEAD` also answers `200` but with HTML instead of a git
  reference — **correctly not reported**, which is exactly the false positive a status-code-only
  scanner would raise.
* `ERR-001` and `MTH-002` were confirmed against the raw responses (`manual-errorpage.txt`): the
  error page lists Express stack frames, and `OPTIONS /` returns
  `Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE`.

**Evidence integrity:** `python -m catscan verify` checks every file in `evidence/` against
`evidence/SHA256SUMS.txt`.

**Isolation check:** `evidence/isolation-check.txt` shows the target answers on `127.0.0.1`,
refuses connections on the machine's own LAN address, and does not load from two other devices
(a phone and a second computer on the same Wi-Fi subnet). No virtual machine was used; the main evidence is that the
Docker port is bound to `127.0.0.1` only, since a firewall could also block other devices.

**Development history.** `evidence/scan1.json` → `scan4.json` are the outputs after each new
check; `diff-scan1-scan3.json` and `diff-scan3-scan4.json` were produced by `catscan diff`
and show exactly which findings each step added. `evidence/report.html` is the HTML report.

## Tests

```
python -m pytest -q
```

129 tests (at the time of writing), all using synthetic HTTP responses (`httpx.MockTransport`)
except one small suite that talks to a real local keep-alive server. They cover positive and
negative cases for every check, timeouts and connection errors, server errors, repeated
findings, crashing checks, exhausted request budgets, out-of-scope URLs and redirects, masking of
sensitive values, soft-404 handling, and HTML-escaping of hostile evidence text.

## Project layout

```
src/catscan/
  cli.py                 command line interface
  core/    models.py  scope.py  http.py  engine.py
  checks/  headers.py  cors.py  cookies.py  exposure.py  errors.py  methods.py
  reporting/  json_report.py  html_report.py  diff.py  integrity.py  templates/report.html
tests/                   pytest suite
evidence/                scan outputs, manual verification, environment record
docs/                    technical report
```

## Limitations

* Looks at HTTP configuration only; it does not crawl, authenticate or test for injection flaws.
* Header checks use the response of `GET /` only; other pages may be configured differently.
* `MTH-002` only reports what the server *advertises*; whether a write method really works
  without authorisation needs manual review (CatScan does not send write methods).
* `ERR-001` uses a single provoked error; other error paths may behave differently.
* The SHA-256 manifest (`evidence/SHA256SUMS.txt`) shows that evidence was not changed afterwards;
  it does not prove who created it.
* The exposure check uses a short, fixed path list, so absence of findings is not proof of safety.
* TLS configuration is not analysed (the lab target is plain HTTP); HTTPS-only checks report
  `inconclusive` on HTTP targets.
* Severity ratings follow documented heuristics (for example the session-cookie name heuristic)
  and are not a substitute for a manual assessment.

## Sources, third-party code and AI assistance

* Libraries: [httpx](https://www.python-httpx.org/), [Jinja2](https://jinja.palletsprojects.com/),
  [Rich](https://github.com/Textualize/rich) (runtime); pytest and ruff (development).
* Target: [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (MIT), used only as a
  local, isolated training target.
* AI assistance: the design, code and tests were developed with the help of Claude (Anthropic).
  The author set up the lab environment, ran every scan, verified the findings by hand and made
  the project decisions. See [CONTRIBUTORS.md](CONTRIBUTORS.md).

## License

MIT — see `LICENSE`.
