"""probes のテスト(ループバックで実通信する。外部ネットワークには出ない)."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import dns.message
import dns.rcode
import dns.rrset
import pytest

from policy_check.probe import probes
from policy_check.probe.probes import Status

LO = "127.0.0.1"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind((LO, 0))
        return s.getsockname()[1]


@pytest.fixture
def tcp_server() -> Iterator[int]:
    srv = socket.socket()
    srv.bind((LO, 0))
    srv.listen()
    port = srv.getsockname()[1]
    stop = threading.Event()

    def loop() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                c.close()
            except OSError:
                continue

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    yield port
    stop.set()
    srv.close()


def test_tcp_ok(tcp_server: int) -> None:
    o = probes.tcp(LO, tcp_server, src=LO, timeout=2)
    assert o.status is Status.OK


def test_tcp_refused() -> None:
    o = probes.tcp(LO, _free_port(), src=LO, timeout=5)
    assert o.status is Status.NG
    assert "RST" in o.detail


def test_tcp_bad_source() -> None:
    o = probes.tcp(LO, 80, src="192.0.2.123", timeout=2)
    assert o.status is Status.NG


# ----------------------------------------------------------------------
@pytest.fixture
def tls_server(tmp_path: Path) -> Iterator[int]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Inspection CA"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "booyaa-test")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    certf, keyf = tmp_path / "c.pem", tmp_path / "k.pem"
    certf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certf, keyf)

    srv = socket.socket()
    srv.bind((LO, 0))
    srv.listen()
    port = srv.getsockname()[1]
    stop = threading.Event()

    def loop() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(c, server_side=True) as t:
                    t.recv(4096)
                    t.sendall(b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    yield port
    stop.set()
    srv.close()


def test_https_ok_records_issuer(tls_server: int) -> None:
    o = probes.https(LO, tls_server, src=LO, timeout=3)
    assert o.status is Status.OK, o.detail
    assert "HTTP 302" in o.detail and "Test Inspection CA" in o.detail and "TLS" in o.detail


def test_https_tls_failure_on_plain_tcp(tcp_server: int) -> None:
    o = probes.https(LO, tcp_server, src=LO, timeout=2)
    assert o.status is Status.NG


def test_https_refused() -> None:
    o = probes.https(LO, _free_port(), src=LO, timeout=5)
    assert o.status is Status.NG and "RST" in o.detail


# ----------------------------------------------------------------------
@pytest.fixture
def dns_server() -> Iterator[str]:
    """kb.example.test -> 203.0.113.10, nx.example.test -> NXDOMAIN, slow.example.test -> 無応答."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LO, 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def loop() -> None:
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                continue
            q = dns.message.from_wire(data)
            name = q.question[0].name.to_text()
            if name.startswith("slow."):
                continue
            r = dns.message.make_response(q)
            if name.startswith("nx."):
                r.set_rcode(dns.rcode.NXDOMAIN)
            else:
                r.answer.append(dns.rrset.from_text(name, 60, "IN", "A", "203.0.113.10"))
            sock.sendto(r.to_wire(), addr)

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    yield f"{port}"
    stop.set()
    sock.close()


def _patch_port(monkeypatch: pytest.MonkeyPatch, port: str) -> None:
    orig = probes.dns.query.udp

    def udp(q, where, timeout=None, port_=None, source=None, **kw):  # noqa: ANN001
        return orig(q, where, timeout=timeout, port=int(port), source=source)

    monkeypatch.setattr(probes.dns.query, "udp", udp)


def test_dns_ok_nx_timeout(dns_server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_port(monkeypatch, dns_server)
    o, addrs = probes.dns_query("kb.example.test", LO, src=LO, timeout=2)
    assert o.status is Status.OK and addrs == ["203.0.113.10"]
    o, addrs = probes.dns_query("nx.example.test", LO, src=LO, timeout=2)
    assert o.status is Status.NG and "NXDOMAIN" in o.detail and not addrs
    o, _ = probes.dns_query("slow.example.test", LO, src=LO, timeout=0.5)
    assert o.status is Status.TIMEOUT


def test_resolve(dns_server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_port(monkeypatch, dns_server)
    assert probes.resolve("192.0.2.1", [], src=LO) == ("192.0.2.1", "")
    assert probes.resolve("kb.example.test", [LO], src=LO)[0] == "203.0.113.10"
    ip, reason = probes.resolve("nx.example.test", [LO], src=LO)
    assert ip is None and "NXDOMAIN" in reason
    assert probes.resolve("kb.example.test", [], src=LO)[0] is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windowsのみ(Linuxは非特権ICMPの設定に依存)")
def test_ping_loopback_with_source() -> None:
    assert probes.ping(LO, src=LO, timeout=1, count=1).status is Status.OK
    assert probes.ping(LO, src="192.0.2.123", timeout=1, count=1).status is Status.NG
