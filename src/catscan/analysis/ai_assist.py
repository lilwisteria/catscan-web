"""AI-assisted analysis of a finished scan (optional, off by default).

What it does: turns the findings of a JSON report into a plain-language summary and a
prioritised fix plan. What it never does:

* **It never changes a result.** Statuses, severities and confidences come from the checks;
  the AI text is added *beside* them and is labelled as AI-generated and advisory.
* **It never runs by itself.** ``catscan analyze`` only writes a prompt file (no network). A
  call to an AI service happens only with ``--send`` and an API key in ``ANTHROPIC_API_KEY``.
* **It never sends more than the findings.** Only check id, title, status, severity,
  confidence, evidence and remediation are included; evidence is already free of response
  bodies and cookie values (R3), and ``scrub()`` removes anything that still looks like an
  e-mail address or a long token as a second line of defence.
* **It is not part of scanning.** Requests to scan targets go through ``ScopedClient`` only; this
  module talks to one fixed API host, and never to a scan target.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

import httpx

from catscan import __version__

API_URL = "https://api.anthropic.com/v1/messages"
API_HOST = "api.anthropic.com"
DEFAULT_MODEL = "claude-sonnet-5-5"
ANTHROPIC_VERSION = "2023-06-01"
MAX_TOKENS = 1800
KEPT_FIELDS = ("check_id", "title", "status", "severity", "confidence", "evidence", "remediation")

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_LONG_TOKEN = re.compile(r"\b[A-Za-z0-9_\-+/=]{32,}\b")

BANNER = (
    "> **AI-generated commentary - advisory only.** CatScan's own results (status, severity, "
    "confidence) are unchanged and remain authoritative. Check every statement against the evidence."
)


class AnalysisError(Exception):
    """Raised for problems the user can act on (bad report, missing key, API error)."""


def scrub(text: str) -> str:
    """Second line of defence: hide e-mail addresses and long token-like strings."""
    return _LONG_TOKEN.sub("[redacted]", _EMAIL.sub("[redacted]", text))


@dataclass(frozen=True)
class Prepared:
    findings: list[dict]
    target: str
    report_sha256: str


def prepare(report: dict, raw: bytes | None = None) -> Prepared:
    """Reduce a loaded JSON report to the fields that may be shared."""
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise AnalysisError("not a CatScan JSON report (no 'findings' list)")
    kept = []
    for f in report["findings"]:
        if not isinstance(f, dict):
            continue
        kept.append({k: scrub(str(f[k])) if isinstance(f.get(k), str) else f.get(k) for k in KEPT_FIELDS if k in f})
    digest = hashlib.sha256(raw if raw is not None else json.dumps(report, sort_keys=True).encode()).hexdigest()
    return Prepared(kept, str(report.get("target", "")), digest)


def build_prompt(prepared: Prepared, lang: str = "en") -> str:
    language = {"en": "English", "tr": "Turkish"}.get(lang, "English")
    return (
        "You are helping a student review the output of CatScan, a read-only web security configuration "
        "scanner that was run against a lab target. Below are the findings as JSON.\n\n"
        "Rules:\n"
        "- Use only the findings given. Do not invent findings, versions, paths or exploit steps.\n"
        "- Do not change any status, severity or confidence. 'not_applicable' means the control does not exist for this target; 'inconclusive' means the control could "
        "not be evaluated; never describe it as passed or failed.\n"
        "- A missing header or a low-confidence finding is a hardening gap, not proof of an exploitable "
        "vulnerability; say so.\n"
        "- Do not give instructions for attacking any system.\n\n"
        f"Write in {language}, in this structure:\n"
        "1. Summary (3-4 sentences, plain language).\n"
        "2. Priorities: the failed findings in the order you would fix them, each with one sentence of why.\n"
        "3. Needs a human: the inconclusive findings and what would be needed to evaluate them.\n"
        "4. Limits: what this scan could not show.\n\n"
        f"Target: {prepared.target}\n"
        f"Findings:\n{json.dumps(prepared.findings, indent=2, ensure_ascii=False)}\n"
    )


def request_analysis(
    prompt: str,
    api_key: str,
    model: str = DEFAULT_MODEL,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 60.0,
) -> str:
    """Send ``prompt`` to the AI API and return the text. The key is never included in errors."""
    if not api_key:
        raise AnalysisError("no API key: set the ANTHROPIC_API_KEY environment variable")
    body = {"model": model, "max_tokens": MAX_TOKENS, "messages": [{"role": "user", "content": prompt}]}
    headers = {"x-api-key": api_key, "anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"}
    try:
        with httpx.Client(timeout=timeout, transport=transport) as client:
            resp = client.post(API_URL, headers=headers, json=body)
    except httpx.HTTPError as exc:
        raise AnalysisError(f"could not reach the AI service ({type(exc).__name__})") from None
    if resp.status_code != 200:
        raise AnalysisError(f"AI service answered HTTP {resp.status_code}")
    try:
        parts = resp.json()["content"]
        text = "".join(p.get("text", "") for p in parts if p.get("type") == "text").strip()
    except (ValueError, KeyError, TypeError, AttributeError):
        raise AnalysisError("unexpected answer from the AI service") from None
    if not text:
        raise AnalysisError("the AI service returned no text")
    return text


def render_markdown(text: str, prepared: Prepared, model: str) -> str:
    return (
        f"# AI-assisted analysis\n\n{BANNER}\n\n"
        f"- Source report SHA-256: `{prepared.report_sha256}`\n"
        f"- Model: `{model}`\n- Tool: CatScan {__version__}\n\n---\n\n{text}\n"
    )


def render_prompt_file(prompt: str, prepared: Prepared) -> str:
    return (
        "<!-- CatScan prompt: paste everything below into an AI assistant of your choice. -->\n"
        f"<!-- Source report SHA-256: {prepared.report_sha256} -->\n\n{prompt}"
    )


def write(path: str | Path, content: str) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    return out
