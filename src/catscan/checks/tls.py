"""TLS configuration (requirement R2).

Applies only to ``https://`` targets. A plain-HTTP target (the local Juice Shop) is reported
as NOT_APPLICABLE (plain HTTP target) or INCONCLUSIVE ("not evaluable"), never as passed.

Method: a handful of TLS handshakes to the target's host and port, nothing is sent after
the handshake. Every handshake is counted in the request budget and the host is validated by
the same scope policy as HTTP requests.

* ``TLS-CERT``    certificate verified against the system trust store: expired / self-signed /
                  untrusted issuer / name mismatch -> FAIL; expires within 30 days -> FAIL LOW
* ``TLS-VERSION`` negotiated protocol version (below TLS 1.2 -> FAIL HIGH)
* ``TLS-13``      TLS 1.3 supported (not supported -> FAIL INFO: modernisation hint only)
* ``TLS-LEGACY``  does the server still accept TLS 1.0/1.1? yes -> FAIL HIGH; refused -> PASS.
                  If *this* machine cannot even attempt the legacy handshake the result is
                  INCONCLUSIVE, because a client-side limit says nothing about the server.
* ``TLS-CIPHER``  negotiated cipher suite (RC4, 3DES, NULL, EXPORT, anonymous -> FAIL HIGH)

The handshake function is injectable, so the decision logic is tested with synthetic
handshakes and the real socket path with a throw-away local TLS server.
"""

from __future__ import annotations

import socket
import ssl
import time
import warnings
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from catscan.core.engine import BaseCheck, ScanContext
from catscan.core.models import Finding, Severity, Status, make_finding

# OpenSSL reasons that mean *this client* cannot do the requested handshake (says nothing
# about the server).
CLIENT_SIDE_REASONS = {"NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE", "UNSUPPORTED_PROTOCOL"}
# Reasons that mean the *server* actively said no (alert / refusal). Anything else is "unknown"
# and is never turned into a PASS.
SERVER_REFUSAL_REASONS = {
    "TLSV1_ALERT_PROTOCOL_VERSION",
    "TLSV1_ALERT_INSUFFICIENT_SECURITY",
    "SSLV3_ALERT_HANDSHAKE_FAILURE",
    "TLSV1_ALERT_INTERNAL_ERROR",
    "HANDSHAKE_FAILURE_ON_CLIENT_HELLO",
}
# Reasons that mean the server is not speaking TLS on that port.
NOT_TLS_REASONS = {"WRONG_VERSION_NUMBER", "HTTP_REQUEST", "RECORD_LENGTH_MISMATCH"}

WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "ANON", "MD5")
EXPIRY_WARNING_DAYS = 30


@dataclass(frozen=True)
class Handshake:
    ok: bool
    version: str | None = None  # e.g. "TLSv1.3"
    cipher: str | None = None
    not_after: str | None = None  # certificate notAfter, only when the chain verified
    error: str | None = None  # certificate | client_unsupported | not_tls | refused | connection
    detail: str | None = None  # OpenSSL verify message / reason (never certificate contents)


HandshakeFn = Callable[..., Handshake]


def do_handshake(
    host: str,
    port: int,
    *,
    verify: bool,
    min_version: ssl.TLSVersion | None = None,
    max_version: ssl.TLSVersion | None = None,
    legacy_ciphers: bool = False,
    timeout: float = 5.0,
    cafile: str | None = None,
) -> Handshake:
    """One TLS handshake; never raises."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if verify:
            if cafile:
                context.load_verify_locations(cafile)
            else:
                context.load_default_certs()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
        else:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # TLS 1.0/1.1 constants are deprecated on purpose
            if min_version is not None:
                context.minimum_version = min_version
            if max_version is not None:
                context.maximum_version = max_version
        if legacy_ciphers:
            context.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError, OSError):
        return Handshake(False, error="client_unsupported", detail="client cannot build this context")

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() if verify else None
            cipher = tls.cipher()
            return Handshake(
                True,
                version=tls.version(),
                cipher=cipher[0] if cipher else None,
                not_after=(cert or {}).get("notAfter"),
            )
    except ssl.SSLCertVerificationError as exc:
        return Handshake(False, error="certificate", detail=exc.verify_message)
    except ssl.SSLError as exc:
        reason = (getattr(exc, "reason", None) or "").upper()
        if reason in CLIENT_SIDE_REASONS:
            return Handshake(False, error="client_unsupported", detail=reason)
        if reason in NOT_TLS_REASONS:
            return Handshake(False, error="not_tls", detail=reason)
        if reason in SERVER_REFUSAL_REASONS:
            return Handshake(False, error="refused", detail=reason)
        return Handshake(False, error="tls_error", detail=reason or "tls_error")
    except (ConnectionResetError, EOFError, BrokenPipeError):
        return Handshake(False, error="refused", detail="connection closed during handshake")
    except (socket.timeout, TimeoutError):
        return Handshake(False, error="connection", detail="timeout")
    except OSError as exc:
        return Handshake(False, error="connection", detail=type(exc).__name__)


def classify_certificate_problem(message: str) -> tuple[str, Severity]:
    m = (message or "").lower()
    if "expired" in m:
        return "certificate expired", Severity.HIGH
    if "self-signed" in m or "self signed" in m:
        return "self-signed certificate", Severity.MEDIUM
    if "mismatch" in m:
        return "certificate does not match the host name", Severity.MEDIUM
    if "local issuer" in m or "verify the first" in m:
        return "certificate chain not trusted", Severity.MEDIUM
    return "certificate could not be verified", Severity.MEDIUM


def days_until(not_after: str, now: float | None = None) -> int:
    expires = ssl.cert_time_to_seconds(not_after)
    return int((expires - (now if now is not None else time.time())) // 86400)


class TlsCheck(BaseCheck):
    id = "TLS"
    title = "TLS configuration"

    def __init__(self, handshake: HandshakeFn = do_handshake, cafile: str | None = None) -> None:
        self._handshake = handshake
        self._cafile = cafile

    # -- helpers -------------------------------------------------------------------------
    def _shake(self, ctx: ScanContext, host: str, port: int, **kwargs) -> Handshake:
        ctx.client.budget.consume()
        return self._handshake(host, port, cafile=self._cafile, **kwargs)

    def _inconclusive(self, cid: str, evidence: str, conf: float = 0.8) -> Finding:
        return make_finding(
            cid, self.title, Status.INCONCLUSIVE, Severity.INFO, conf, evidence,
            "The TLS setup could not be assessed from this result, so nothing is concluded.",
            "Re-run against an https:// target that is reachable from this machine.")

    # -- main ----------------------------------------------------------------------------
    def run(self, ctx: ScanContext) -> list[Finding]:
        parts = urlsplit(ctx.target)
        if parts.scheme != "https":
            return [make_finding(
                "TLS-000", self.title, Status.NOT_APPLICABLE, Severity.INFO, 1.0,
                "target uses plain HTTP, so there is no TLS configuration to evaluate",
                "TLS applies only to https:// targets. On a loopback-only lab this is expected; "
                "a deployment reachable over a network would need HTTPS.",
                "No action for a local lab. For any real deployment serve the site over HTTPS.")]
        ctx.client.policy.validate(ctx.target)
        host, port = parts.hostname or "", parts.port or 443

        main = self._shake(ctx, host, port, verify=True)
        info = main
        cert_problem: Handshake | None = None
        if not main.ok and main.error == "certificate":
            cert_problem = main
            info = self._shake(ctx, host, port, verify=False)
        if not info.ok:
            reasons = {
                "not_tls": "the port does not speak TLS",
                "connection": f"connection failed ({info.detail})",
                "client_unsupported": "this machine cannot perform the handshake",
            }
            return [self._inconclusive("TLS-000", reasons.get(info.error or "", f"handshake failed ({info.detail})"))]

        out: list[Finding] = [self._certificate_finding(main, cert_problem)]
        out.append(self._version_finding(info))
        out.append(self._cipher_finding(info))
        out.append(self._tls13_finding(ctx, host, port, info))
        out.append(self._legacy_finding(ctx, host, port))
        return out

    # -- findings --------------------------------------------------------------------------
    def _certificate_finding(self, main: Handshake, problem: Handshake | None) -> Finding:
        title = f"{self.title}: certificate"
        if problem is not None:
            label, severity = classify_certificate_problem(problem.detail or "")
            return make_finding(
                "TLS-CERT", f"{title}: {label}", Status.FAIL, severity, 0.9,
                f"verification against the system trust store failed: {problem.detail}",
                "Clients cannot trust this server's identity. In a lab a self-signed certificate "
                "is common and expected; on a production site it trains users to click through warnings.",
                "Use a certificate issued by a trusted CA, with the correct host name, and renew it in time.")
        if main.not_after:
            days = days_until(main.not_after)
            if days < EXPIRY_WARNING_DAYS:
                return make_finding(
                    "TLS-CERT", f"{title}: expires soon", Status.FAIL, Severity.LOW, 0.9,
                    f"certificate is valid but expires in {max(days, 0)} days",
                    "An expired certificate takes the site offline for browsers; this is an operations risk.",
                    "Automate renewal and alert well before expiry.")
            return make_finding(
                "TLS-CERT", title, Status.PASS, Severity.INFO, 0.9,
                f"certificate verified, expires in {days} days",
                "The chain is trusted, matches the host name and is not close to expiry.",
                "Keep renewal automated.")
        return self._inconclusive("TLS-CERT", "certificate verified but its expiry date was not readable")

    def _version_finding(self, info: Handshake) -> Finding:
        title = f"{self.title}: protocol version"
        version = info.version or "unknown"
        if version in ("TLSv1.3", "TLSv1.2"):
            return make_finding(
                "TLS-VERSION", title, Status.PASS, Severity.INFO, 0.9,
                f"negotiated {version}", "Current protocol versions are in use.",
                "Keep TLS 1.2 as the minimum.")
        return make_finding(
            "TLS-VERSION", f"{title}: outdated ({version})", Status.FAIL, Severity.HIGH, 0.9,
            f"negotiated {version}",
            "TLS 1.1 and older have known weaknesses and are deprecated (RFC 8996).",
            "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.")

    def _cipher_finding(self, info: Handshake) -> Finding:
        title = f"{self.title}: cipher suite"
        cipher = info.cipher or "unknown"
        weak = [m for m in WEAK_CIPHER_MARKERS if m in cipher.upper()]
        if weak:
            return make_finding(
                "TLS-CIPHER", f"{title}: weak cipher", Status.FAIL, Severity.HIGH, 0.9,
                f"negotiated {cipher}", "This suite family is considered broken or too weak.",
                "Remove RC4, 3DES, NULL, EXPORT and anonymous suites from the server configuration.")
        return make_finding(
            "TLS-CIPHER", title, Status.PASS, Severity.INFO, 0.85,
            f"negotiated {cipher}", "The negotiated suite is not in a known-weak family.",
            "Prefer AEAD suites (GCM / ChaCha20-Poly1305).")

    def _tls13_finding(self, ctx: ScanContext, host: str, port: int, info: Handshake) -> Finding:
        title = f"{self.title}: TLS 1.3"
        if info.version == "TLSv1.3":
            return make_finding("TLS-13", title, Status.PASS, Severity.INFO, 0.95,
                                "TLS 1.3 was negotiated", "The newest protocol version is supported.",
                                "Keep TLS 1.3 enabled.")
        res = self._shake(ctx, host, port, verify=False,
                          min_version=ssl.TLSVersion.TLSv1_3, max_version=ssl.TLSVersion.TLSv1_3)
        if res.ok:
            return make_finding("TLS-13", title, Status.PASS, Severity.INFO, 0.9,
                                "server also accepts TLS 1.3", "The newest protocol version is supported.",
                                "Keep TLS 1.3 enabled.")
        if res.error == "refused":
            return make_finding(
                "TLS-13", f"{title}: not supported", Status.FAIL, Severity.INFO, 0.7,
                "server refused a TLS 1.3-only handshake",
                "TLS 1.3 is faster and removes legacy options; its absence is a modernisation hint, "
                "not a vulnerability.", "Enable TLS 1.3 when the server software supports it.")
        return self._inconclusive("TLS-13", f"TLS 1.3 test not conclusive ({res.error})", 0.5)

    def _legacy_finding(self, ctx: ScanContext, host: str, port: int) -> Finding:
        title = f"{self.title}: legacy protocols"
        lowest = getattr(ssl.TLSVersion, "TLSv1", None)
        highest = getattr(ssl.TLSVersion, "TLSv1_1", None)
        if lowest is None or highest is None:  # constants removed from a future Python
            return self._inconclusive("TLS-LEGACY", "this Python no longer offers TLS 1.0/1.1 constants", 0.5)
        res = self._shake(ctx, host, port, verify=False, min_version=lowest,
                          max_version=highest, legacy_ciphers=True)
        if res.ok:
            return make_finding(
                "TLS-LEGACY", f"{title}: TLS 1.0/1.1 accepted", Status.FAIL, Severity.HIGH, 0.95,
                f"server completed a handshake using {res.version}",
                "TLS 1.0 and 1.1 are deprecated and vulnerable to downgrade and protocol attacks.",
                "Disable TLS 1.0 and 1.1 on the server.")
        if res.error == "refused":
            return make_finding(
                "TLS-LEGACY", title, Status.PASS, Severity.INFO, 0.8,
                "server refused a TLS 1.0/1.1-only handshake", "Deprecated protocol versions are not accepted.",
                "Keep TLS 1.2 as the minimum.")
        return self._inconclusive(
            "TLS-LEGACY",
            "this machine could not attempt a TLS 1.0/1.1 handshake (modern OpenSSL), so the "
            "server's behaviour is unknown", 0.6)
