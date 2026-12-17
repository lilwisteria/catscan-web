# Changelog

Dates are the dates of the commits. Every entry can be traced in the Git history.

## 0.2.1 - 2026-12-17

Follows a written code review by the Operation Phantom mentor. No check was changed: `evidence/scan7.json`
(0.2.1) and `evidence/scan6.json` (0.2.0) contain the same 22 results (`evidence/diff-scan6-scan7.json`).

### Fixed

* **Scope:** scans ignore system proxy settings (`HTTP_PROXY`, `ALL_PROXY`, the Windows proxy). Before, an
  in-scope request could be carried to another host by a proxy.
* **`diff`:** only `fail` → explicit `pass` on the same target counts as resolved. Before, a check that was
  missing from the new report was also called resolved. Such checks are now listed as *not comparable*.
* **`diff`:** when a check id is repeated (for example one finding per cookie), the worst finding is
  compared. Before, a good cookie could hide a bad one.
* **`seal` / `verify`:** links that lead out of the evidence folder, all symbolic links and duplicate
  manifest entries are rejected.
* **Privacy:** cookie values are masked completely. Before, the first four characters stayed visible.
* **README:** removed a link to a file that does not exist (`evidence/environment.txt`) and the example
  command for `challenge.phantom-lab.org`, which is not an authorised target.

### Changed

* Minimum Python version is 3.10 (was 3.9, where `seal` did not work).
* Test suite: 274 tests (was 261). `evidence/pytest-output.txt` still shows the 0.2.0 run.
* Technical report (PDF) rewritten for 0.2.1: three pages, larger text, module details moved to the README.

### Planned for 0.3

* A challenge mode that switches off remote hosts and the external AI call completely.
* One explicit `pass` per probed path, so `diff` can recognise a single fixed path.

## 0.2.0 - 2026-12-15

* Added TLS and API checks, the explicit remote allow-list with a passive profile, the local web interface
  and the optional AI-assisted explanation.
* Added the `not_applicable` status, separate from `inconclusive`.

## 0.1.0 - 2026-12-11 to 2026-12-14

* Scope guard, request budget, scan engine, JSON and HTML reports.
* Checks for headers, CORS, cookies, exposed paths, error pages and HTTP methods.
* `diff`, `seal` and `verify` commands.
