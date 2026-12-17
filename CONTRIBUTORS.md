# Contributors

Operation Phantom, Season 01 — Challenge 001. Every module below is part of one individual
submission. Contributions by other people are listed explicitly; nothing is credited twice.

## Author

**lilwisteria** (GitHub) — owner of the project.

| Module / file | Contribution |
|---|---|
| `src/catscan/core/` | scope guard, request budget, scoped HTTP client, finding model, scan engine |
| `src/catscan/checks/headers.py` | security header analysis |
| `src/catscan/checks/cors.py` | CORS policy analysis |
| `src/catscan/checks/cookies.py` | cookie attribute analysis |
| `src/catscan/checks/exposure.py` | exposed-path check with soft-404 baseline |
| `src/catscan/checks/errors.py` | error-page information leak check (stack traces, server paths) |
| `src/catscan/checks/methods.py` | HTTP method exposure check (read-only `OPTIONS`) |
| `src/catscan/checks/tls.py` | TLS configuration check (certificate, protocol versions, cipher) |
| `src/catscan/checks/api.py` | API security checks (anonymous access, field names, error leaks, CORS, OpenAPI coverage) |
| `src/catscan/core/session.py`, `core/scope.py` | explicit remote allow-list (`--allow-host`), passive profile, request pacing |
| `src/catscan/analysis/ai_assist.py` | optional AI-assisted explanation of a report (off by default) |
| `src/catscan/webui.py` | local web interface (`catscan ui`) |
| `src/catscan/reporting/` | JSON and HTML report generators, `diff` comparison of two scans |
| `src/catscan/cli.py` | command line interface |
| `tests/` | pytest suite with synthetic HTTP responses and local test servers (274 tests) |
| `evidence/` | scan outputs, manual verification with `curl`, isolation and offline records |
| `docs/` | technical report (PDF) |
| Lab setup | isolated OWASP Juice Shop 20.5.0 bound to `127.0.0.1:3000` |

Each contribution is traceable in the Git history, for example:

```
git log --follow -- src/catscan/checks/exposure.py
```

## Other contributors

No code by other people so far. When someone helps, add a row with name or GitHub user, module/file, what they did
and a link to the commit or pull request, and add the same details in a comment at the top of
the file:

```
# Module: <module name>
# Author: <author>
# Contributor: <name or GitHub user>
# Contribution: <short description>
```

| Contributor | Module / file | Contribution | Commit / PR |
|---|---|---|---|
| Operation Phantom mentor | — (no code) | written code review of 0.2.0 that led to the 0.2.1 fixes | `3c1d0e7` |

## AI assistance

Claude (Anthropic) was used as an assistant for:

* discussing the challenge requirements and the architecture,
* drafting the Python modules and the pytest suite (including the TLS, API, web interface and AI-analysis modules),
* explaining errors and proposing fixes during development,
* drafting the technical report and the demo notes.

The author ran the tests and the scans in the local lab, compared the tool's output with manual
`curl` checks, committed the work and decided which suggestions to keep. One bug found along the
way (request headers being overwritten by response headers after a redirect) was reproduced,
fixed and covered by regression tests. For 0.2.1 Claude reproduced the points of the mentor's
review, and drafted the fixes, the new tests and the documentation; the author ran the tests and the
comparison scan (`evidence/scan7.json`) and published the release.

## Third-party code

No third-party source code is copied into this repository. Libraries (httpx, Jinja2, Rich,
pytest, ruff) are used as dependencies under their own licenses; OWASP Juice Shop (MIT) is used
as the target application only.
