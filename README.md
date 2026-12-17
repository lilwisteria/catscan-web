# CatScan

<p align="center"><img src="docs/banner.jpg" alt="CatScan: scope-limited web security configuration scanner" width="900"></p>


![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Tests](https://img.shields.io/badge/tests-274%20passing-brightgreen) ![Scope](https://img.shields.io/badge/scope-loopback%20only-orange) ![Requests](https://img.shields.io/badge/methods-GET%20%7C%20HEAD%20%7C%20OPTIONS-lightgrey)

[What it checks](#-what-it-checks) · [Design](#-design-decisions-what-makes-it-more-than-a-wrapper) · [Install](#-install-and-run) · [Results](#-results-on-juice-shop-2050-scan6-of-2026-12-15-catscan-020) · [Tests](#-tests)

CatScan is a small Python tool that inspects the HTTP security configuration of **one local lab
target** and reports what it observed, with evidence, a confidence level and a remediation hint.
It is deliberately *not* an exploitation tool: it sends a small number of read-only requests (`GET`, `HEAD`,
`OPTIONS`) and never tries passwords, payloads or brute force, and never sends a state-changing HTTP method.

> **Use only against targets you own and run yourself, or a host you have explicit permission to test.**
> CatScan refuses every address except loopback IP literals on an allowed port (default `3000`) and
> the single exact hostname you authorise with `--allow-host`. See [Design decisions](#-design-decisions-what-makes-it-more-than-a-wrapper).

## 🔍 What it checks

| ID prefix | Module | What it looks at |
|---|---|---|
| `HDR-001…007` | `checks/headers.py` | CSP (and weak `unsafe-inline`/`unsafe-eval`), HSTS, `X-Content-Type-Options`, clickjacking protection (`X-Frame-Options` / CSP `frame-ancestors`), `Referrer-Policy`, `Permissions-Policy`, technology/version disclosure |
| `COR-001` | `checks/cors.py` | CORS policy, using one request with a harmless unique `Origin` header |
| `CKE-001…003` | `checks/cookies.py` | `HttpOnly`, `Secure`, `SameSite` on every `Set-Cookie` |
| `EXP-*` | `checks/exposure.py` | 9 fixed, well-known sensitive paths (`/.git/HEAD`, `/.env`, directory listing, `/metrics`, API docs, …) |
| `ERR-001` | `checks/errors.py` | one request to a malformed path (`/%`) to provoke an error page, then a look for stack-trace and server-path patterns (content is never stored) |
| `MTH-001/002` | `checks/methods.py` | one `OPTIONS /` request; reports advertised `TRACE` (medium) and advertised `PUT`/`DELETE`/`PATCH` (info, low confidence: *advertised is not proven exploitable*) |
| `TLS-*` | `checks/tls.py` | for `https://` targets: certificate (expired, self-signed, untrusted, wrong name, expiring soon), negotiated protocol version, TLS 1.3 support, whether TLS 1.0/1.1 are still accepted, weak cipher suites. A plain-HTTP target is reported as *not applicable*, never as passed |
| `API-*` | `checks/api.py` | API surface discovery, anonymous access to a fixed list of sensitive-looking routes (`GET` only; a 200 JSON answer counts only if a catch-all baseline rules out false positives), sensitive-looking **field names** in anonymous JSON (names only, never values), JSON served with a non-JSON content type, stack traces on unknown API routes, CORS on an API route, rate-limit signals (absence is *not evaluable*, never a fail), and authentication coverage of an exposed OpenAPI file |

Each observation becomes a **finding** with: check id, timestamp, status (`pass` / `fail` /
`inconclusive` / `not_applicable`), severity, confidence (0–1), evidence summary, risk rationale and remediation.

## 🧠 Design decisions (what makes it more than a wrapper)

* **Scope guard (R1).** Default-deny. Only loopback IP literals are accepted — the *name*
  `localhost` is rejected on purpose because it is resolved through DNS / the hosts file. Only
  allowed ports pass, URLs with embedded credentials (`http://127.0.0.1:3000@evil.com/`) are
  rejected, redirects are followed manually and **every hop is re-validated**; a redirect that
  leaves the scope is not followed. System proxy settings (`HTTP_PROXY`, the Windows proxy) are
  ignored, because a proxy would carry the request to another host. A request budget (default 50)
  bounds every scan.
* **Four statuses, not two (R5).** `not_applicable` means the control does not exist for this
  target (TLS and HSTS on a plain-HTTP lab, cookie flags when no cookie is set, an API check when no
  API surface answers): the tool returns only an information line and the control is never counted as
  a pass or a fail. `inconclusive` means the control *does* apply but could not be judged (timeout,
  failed request, rate limiting that cannot be proven without flooding). The two are kept apart on
  purpose: a DNS or connection failure is never hidden as "not applicable".
* **Severity reflects exploitability, not just absence (R2).** A missing header alone is a
  hardening gap and is never rated above `low`. CORS severity depends on the *combination* of
  headers (reflected origin + credentials = high; plain `*` = low).
* **Soft-404 baseline + content signatures (false-positive control).** Many apps answer `200` for
  unknown paths. The exposure check first requests a random non-existent path, ignores probe
  responses that look like that generic answer, and only reports a path when the body also
  matches a signature of the real thing (for example `ref: refs/` for `/.git/HEAD`). Status code
  alone is never enough.
* **No sensitive data in evidence (R3).** Cookie values are masked completely (`****`); exposed files are
  never quoted, only their path, status and signature label.
* **Read-only by construction.** The HTTP client only accepts `GET`, `HEAD` and `OPTIONS`; any
  other method raises an error before a request is made (covered by a test). Methods such as
  `PUT` or `DELETE` are therefore only ever *read from* the server's `OPTIONS` answer, never sent.
* **Scan comparison.** `catscan diff` compares two JSON reports offline and separates new
  failures, resolved ones, changed severity and checks that merely became *not evaluable or not applicable*. Only
  `fail` → explicit `pass` on the same target counts as resolved; a check that is missing from the new
  report, or a report for another target, is listed as *not comparable*, never as a fix.
* **Evidence integrity.** `catscan seal` writes a SHA-256 manifest of the `evidence/` folder and
  `catscan verify` reports modified, missing or unlisted files. Text files are hashed with
  line endings normalised (CRLF → LF), so a Windows checkout still verifies; for such a file the value differs from a
  raw `sha256sum`, all other files are hashed byte for byte. The manifest is treated as untrusted input:
  absolute paths, `..`, duplicate entries and links that lead out of the folder are rejected. A manifest detects later changes but
  cannot prove who produced the evidence, so the Git history remains the second witness.
* **Explicit remote allow-list and a passive profile.** `--allow-host HOST` authorises exactly one
  hostname: no wildcards, no IP addresses, `https` and port 443 only, every redirect hop
  re-validated. For such a host CatScan switches to a *passive profile*: a smaller request budget
  (default 40, at most 60), at least 0.5 s between requests, and the API checks that would request
  data routes (users, admin configuration) are **skipped** and reported as `inconclusive`. The
  default behaviour (loopback only) is unchanged without the flag, and tests assert that no
  request leaves for a host that was not authorised.
* **Checks that cannot prove something say so.** `API-RATE` cannot prove a missing rate limit
  without flooding the target, which CatScan never does, so absence is `inconclusive`. `TLS-LEGACY`
  is `inconclusive` when *this computer's* OpenSSL cannot even attempt TLS 1.0/1.1, because that
  says nothing about the server.
* **Optional AI-assisted explanation, never part of the verdict.** `catscan analyze` turns a JSON
  report into a plain-language summary and fix order. By default it only writes a prompt file and
  sends nothing. With `--send` and an `ANTHROPIC_API_KEY` it asks the AI service, sharing only
  id, title, status, severity, confidence, evidence and remediation (scrubbed of e-mail
  addresses and long tokens). The result is labelled AI-generated and advisory; statuses and
  severities are never changed by it.
* **Local web interface.** `catscan ui` serves a small page on `127.0.0.1` that runs the same scan
  through the same scope policy. It needs a per-run token, checks the `Host` and `Origin` headers
  (DNS rebinding / CSRF), caps request sizes and escapes everything it prints.
* **Robust engine.** Checks are plug-ins discovered automatically; a crashing check is reported
  as `inconclusive` (without leaking the exception message) instead of aborting the scan;
  identical findings are de-duplicated; identical requests are cached so they cost no budget.
* **Safe HTML report.** Text that originates from the target is HTML-escaped, the report has no
  JavaScript and no external resources.

## 🚀 Install and run

Requires Python 3.10+ (developed with Python 3.14.7; the test suite also passes on 3.10 to 3.13).

```powershell
# Windows PowerShell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e . pytest cryptography
```

```bash
# Linux / macOS
python3 -m venv .venv && source .venv/bin/activate
pip install -e . pytest cryptography
```

(`cryptography` is only used by the tests that start a throw-away TLS server; without it those
five tests are skipped and everything else still runs.)

```
python -m catscan scan http://127.0.0.1:3000 --json evidence/scan.json --html evidence/report.html
```

| Option | Meaning |
|---|---|
| `--json FILE` | write the machine-readable report |
| `--html FILE` | write the human-readable report (passed / failed / not evaluable / not applicable in separate sections) |
| `--max-requests N` | request budget (default 50; 40 for an allowed remote host) |
| `--timeout S` | seconds per request (default 5) |
| `--delay S` | seconds between requests (an allowed remote host always gets at least 0.5) |
| `--allow-port P` | additionally allow port `P` (repeatable; default only `3000`) |
| `--allow-host HOST` | authorise **one** exact remote hostname (https, port 443, passive profile) |

Exit code `0` = scan completed, `2` = target refused as out of scope (or invalid `--allow-host`).

**Remote hosts.** The only target of this project is a local, isolated Juice Shop. CatScan refuses
every remote name unless `--allow-host` names it explicitly, and then uses the passive profile only.
Use that option only for a host you have explicit permission to test. `evidence/remote-scan.json`
is kept for transparency: on 2026-12-15 the host name printed in the challenge guide
(`challenge.phantom-lab.org`) was tried once, did not resolve (`NXDOMAIN`), and no request reached a
server. That host is not an authorised target of the challenge, so do not scan it.

**Web interface** (loopback only; prints a URL with a one-time token):

```
python -m catscan ui
```

**AI-assisted explanation** (optional):

```
python -m catscan analyze evidence/scan6.json --lang tr          # writes a prompt file, sends nothing
$env:ANTHROPIC_API_KEY = "<your key>"                            # PowerShell; never write the key into a file
python -m catscan analyze evidence/scan6.json --lang tr --send   # sends the scrubbed findings, writes a .md
```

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

## 🧪 Test environment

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

## 📊 Results on Juice Shop 20.5.0 (scan6 of 2026-12-15, CatScan 0.2.0)

22 findings from 34 requests: **6 passed, 12 failed, 1 not evaluable, 3 not applicable**. The
twelve failures are identical to scan5 (`catscan diff` reports 0 new, 0 resolved, 0 changed); scan6
only separates controls that do not apply to a plain-HTTP, cookie-less lab from controls that could
not be judged. Compared with scan4, scan5 had added four failures, all from the new API checks
(`evidence/diff-scan4-scan5.json`). Juice Shop is deliberately vulnerable, so many of these are
known properties of the training image, not mistakes of the tool.

| Finding | Status | Severity | Note |
|---|---|---|---|
| `EXP-DIRLIST` `/ftp/` | ❌ fail | medium | directory listing enabled |
| `ERR-001` | ❌ fail | medium | HTTP 400 error page contains a JavaScript stack trace and `node_modules` paths |
| `API-ERROR` | ❌ fail | medium | an unknown `/rest/...` route returns HTTP 500 with a stack trace |
| `API-AUTH-CONFIG` | ❌ fail | medium | `/rest/admin/application-configuration` answers HTTP 200 JSON without credentials (body not stored) |
| `API-AUTH-VERSION` | ❌ fail | low | `/rest/admin/application-version` answers HTTP 200 JSON without credentials |
| `EXP-METRICS` `/metrics` | ❌ fail | low | Prometheus metrics readable |
| `EXP-APIDOCS` `/api-docs` | ❌ fail | low | Swagger UI reachable (after an in-scope redirect) |
| `COR-001`, `API-CORS-001` | ❌ fail | low | `Access-Control-Allow-Origin: *` on `/` and on an API route |
| `HDR-001` | ❌ fail | low | no Content-Security-Policy |
| `MTH-002` | ❌ fail | info (confidence 0.4) | `OPTIONS /` advertises `PUT, PATCH, DELETE`; advertised only, not tested |
| `HDR-005` | ❌ fail | info | no Referrer-Policy |
| `HDR-003/004/006/007`, `API-CTYPE`, `API-FIELDS` | ✅ pass | info | nosniff, `X-Frame-Options: SAMEORIGIN`, Permissions-Policy present, no version disclosure; JSON served as JSON; no sensitive-looking field names in the inspected anonymous responses (confidence 0.5) |
| `HDR-002`, `CKE-000`, `TLS-000` | ➖ not applicable | info | HSTS and TLS do not exist on a plain-HTTP target; no cookies are set, so there are no flags to judge |
| `API-RATE` | ❔ inconclusive | info | rate limiting cannot be proven without flooding the target, which CatScan never does |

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
* The API findings were confirmed with `curl` (`manual-api.txt`, status codes and content types only,
  no bodies): the two `/rest/admin/...` routes answer `200 application/json` without credentials,
  `/api/Users` answers `401` (protected, so correctly *not* reported), and an unknown
  `/rest/...` route answers `500` with a stack-trace list.

**Evidence integrity:** `python -m catscan verify` checks every file in `evidence/` against
`evidence/SHA256SUMS.txt`.

**Isolation check:** `evidence/isolation-check.txt` shows the target answers on `127.0.0.1`,
refuses connections on the machine's own LAN address, and does not load from two other devices
(a phone and a second computer on the same Wi-Fi subnet). No virtual machine was used; the main evidence is that the
Docker port is bound to `127.0.0.1` only, since a firewall could also block other devices.

**Offline run:** `evidence/offline-check.txt` and `evidence/scan-offline.json` record a scan made with
the computer's network connection switched off (`Test-Connection 8.8.8.8` failed): same 22 findings,
no difference to scan5. The tool needs no outside network to work against the local target.

**Development history.** `evidence/scan1.json` → `scan6.json` are the outputs after each new
check, and `scan7.json` is the 0.2.1 run, identical to scan6 (`diff-scan6-scan7.json`); `diff-scan1-scan3.json`, `diff-scan3-scan4.json` and `diff-scan4-scan5.json` were produced by
`catscan diff` and show exactly which findings each step added. `evidence/report.html` and
`evidence/report-scan6.html` are HTML reports.

## ✅ Tests

```
python -m pytest -q
```

274 tests, almost all using synthetic HTTP responses (`httpx.MockTransport`). Two small suites use
real local sockets: a keep-alive HTTP server and a throw-away TLS server with a one-off test
certificate generated at run time (no key material is stored in the repository). They cover
positive and negative cases for every check, timeouts and connection errors, server errors, repeated
findings, crashing checks, exhausted request budgets, out-of-scope URLs and redirects, masking of
sensitive values, soft-404 handling, and HTML-escaping of hostile evidence text. The new
modules add tests for: refused look-alike and userinfo hosts, the passive profile never requesting
data routes, request pacing, the web interface's token / Host / Origin checks, and the AI module
sending nothing without `--send` and never putting the key into a request body or an error message.
On Windows, four symbolic-link tests are skipped unless the account may create symbolic links.

## 🗂️ Project layout

```
src/catscan/
  cli.py                 command line interface
  webui.py               local web interface (catscan ui)
  core/    models.py  scope.py  http.py  engine.py  session.py
  checks/  headers.py  cors.py  cookies.py  exposure.py  errors.py  methods.py  tls.py  api.py
  analysis/  ai_assist.py     optional AI-assisted explanation (off by default)
  reporting/  json_report.py  html_report.py  diff.py  integrity.py  templates/report.html
tests/                   pytest suite
evidence/                scan outputs, manual verification, isolation and offline records
docs/                    technical report
CHANGELOG.md             what changed in each version
```

## 📝 Changes in 0.2.1

The results above and the technical report (PDF, which still says 261 tests) were produced with
0.2.0. Version 0.2.1 fixes points raised in a code review by the Operation Phantom mentor. No check was
changed, and a new scan (`evidence/scan7.json`) gives the same 22 results. Full list: [CHANGELOG.md](CHANGELOG.md).

* scans ignore system proxy settings, so an in-scope request cannot leave through a proxy;
* `diff` counts only `fail` → `pass` on the same target as resolved, and a repeated check id is judged
  by its worst finding;
* `seal` / `verify` reject links and duplicate manifest entries;
* cookie values are masked completely (the first four characters used to stay visible);
* the minimum Python version is 3.10 (`seal` never worked on 3.9).

## ⚠️ Limitations

* The exposure and API checks report one common `pass`, not one per path. When a single path is
  fixed, `diff` therefore lists it as *not comparable* and it has to be confirmed by hand.
* Looks at HTTP configuration only; it does not crawl, authenticate or test for injection flaws.
* Header checks use the response of `GET /` only; other pages may be configured differently.
* `MTH-002` only reports what the server *advertises*; whether a write method really works
  without authorisation needs manual review (CatScan does not send write methods).
* `ERR-001` uses a single provoked error; other error paths may behave differently.
* The SHA-256 manifest (`evidence/SHA256SUMS.txt`) shows that evidence was not changed afterwards;
  it does not prove who created it.
* The exposure check uses a short, fixed path list, so absence of findings is not proof of safety.
* The lab target (Juice Shop in Docker) is plain HTTP, so the TLS check reports `not_applicable`
  there; it was exercised against a local TLS server with self-signed, expired and TLS-1.2-only
  settings. It does not inspect key size or signature algorithm (standard library only).
* The API checks use a short fixed route list and never log in, so they cannot judge
  authorisation *between* users (for example access to another user's object). `API-RATE` can only
  look for rate-limit headers.
* For an allowed remote host the data-route checks are skipped on purpose, so the result is
  intentionally thinner than a local-lab scan.
* The AI explanation can be wrong or incomplete; it is advisory and labelled as such, and the tool
  never lets it change a result.
* Severity ratings follow documented heuristics (for example the session-cookie name heuristic)
  and are not a substitute for a manual assessment.

## 📚 Sources, third-party code and AI assistance

* Libraries: [httpx](https://www.python-httpx.org/), [Jinja2](https://jinja.palletsprojects.com/),
  [Rich](https://github.com/Textualize/rich) (runtime); pytest, ruff and
  [cryptography](https://cryptography.io/) (development and tests only).
* Target: [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (MIT), used only as a
  local, isolated training target.
* AI assistance: the design, code and tests were developed with the help of Claude (Anthropic).
  The author set up the lab environment, ran every scan, verified the findings by hand and made
  the project decisions. See [CONTRIBUTORS.md](CONTRIBUTORS.md). The optional `analyze --send`
  feature calls the Anthropic API only when the user passes `--send` and provides their own key.

## 📄 License

MIT — see `LICENSE`.
