"""TLS check over real sockets: a throw-away TLS server on 127.0.0.1 (needs ``cryptography`` to
create a one-off test certificate; the whole file is skipped if it is not installed)."""

from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import threading

import pytest

pytest.importorskip("cryptography", reason="needed to generate a throw-away test certificate")

from catscan.checks.tls import TlsCheck, do_handshake
from catscan.core.engine import run_scan
from catscan.core.http import ScopedClient
from catscan.core.models import Severity, Status
from catscan.core.scope import RequestBudget, ScopePolicy
from tests.helpers import by_id


def _make_cert(tmp_path, days_valid=365, not_before_days=-1):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=not_before_days))
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()))
    return str(cert_path), str(key_path)


@pytest.fixture()
def tls_server(tmp_path):
    started = []

    def start(cert, key, max_version=None, min_version=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        if min_version is not None:
            context.minimum_version = min_version
        if max_version is not None:
            context.maximum_version = max_version
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        started.append(sock)

        def loop():
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                try:
                    with context.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(1)
                except (ssl.SSLError, OSError):
                    pass

        threading.Thread(target=loop, daemon=True).start()
        return sock.getsockname()[1]

    yield start
    for s in started:
        s.close()


def real_scan(port, cafile=None):
    policy = ScopePolicy(allowed_ports=frozenset({port}))
    with ScopedClient(policy, RequestBudget(20)) as client:
        return run_scan(f"https://127.0.0.1:{port}", client, checks=[TlsCheck(cafile=cafile)])


def test_real_server_self_signed_is_reported_and_trusting_the_cert_passes(tmp_path, tls_server):
    cert, key = _make_cert(tmp_path)
    port = tls_server(cert, key)
    untrusted = by_id(real_scan(port).findings)
    assert untrusted["TLS-CERT"].status is Status.FAIL and "self-signed" in untrusted["TLS-CERT"].title
    assert untrusted["TLS-VERSION"].status is Status.PASS and untrusted["TLS-13"].status is Status.PASS
    trusted = by_id(real_scan(port, cafile=cert).findings)
    assert trusted["TLS-CERT"].status is Status.PASS


def test_real_server_tls12_only_lacks_tls13_and_refuses_legacy(tmp_path, tls_server):
    cert, key = _make_cert(tmp_path)
    port = tls_server(cert, key, min_version=ssl.TLSVersion.TLSv1_2, max_version=ssl.TLSVersion.TLSv1_2)
    f = by_id(real_scan(port, cafile=cert).findings)
    assert f["TLS-VERSION"].evidence == "negotiated TLSv1.2"
    assert f["TLS-13"].status is Status.FAIL and f["TLS-13"].severity is Severity.INFO
    assert f["TLS-LEGACY"].status in (Status.PASS, Status.INCONCLUSIVE)  # INCONCLUSIVE if the local OpenSSL cannot try


def test_real_server_expired_certificate_is_high(tmp_path, tls_server):
    cert, key = _make_cert(tmp_path, days_valid=-1, not_before_days=-30)
    port = tls_server(cert, key)
    f = by_id(real_scan(port, cafile=cert).findings)["TLS-CERT"]
    assert f.status is Status.FAIL and f.severity is Severity.HIGH and "expired" in f.title


def test_real_plain_http_port_is_not_tls():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Quiet(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        res = do_handshake("127.0.0.1", server.server_address[1], verify=False)
        assert not res.ok and res.error == "not_tls"
    finally:
        server.shutdown()
        server.server_close()


def test_real_closed_port_is_a_connection_error():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    assert do_handshake("127.0.0.1", port, verify=False, timeout=1.0).error == "connection"
