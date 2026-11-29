"""実通信による試験(送信元IPを固定する).

送信元を固定しないとOSのルーティングで管理NIC(WiFi等)から出てしまうため、
すべての試験で送信元アドレスを明示する(docs/policy-check-design.md 4.2)。

- ping : common.ping (Windows: IcmpSendEcho2Ex)
- tcp  : socket.create_connection(source_address=...)
- https: TCP接続 → TLSハンドシェイク → HTTP応答の受信まで(ステータスコードは問わない)
- dns  : dnspython で DNSサーバを明示して問い合わせる(OSのリゾルバ・キャッシュを使わない)
"""

from __future__ import annotations

import errno
import ipaddress
import logging
import socket
import ssl
import time
from dataclasses import dataclass, replace
from enum import StrEnum

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

from policy_check.probe.verdict import PROTO_ICMP, PROTO_TCP, PROTO_UDP, Flow

logger = logging.getLogger(__name__)


class Status(StrEnum):
    OK = "OK"
    TIMEOUT = "TIMEOUT"
    NG = "NG"
    SKIP = "SKIP"


@dataclass(frozen=True, slots=True)
class ProbeOutcome:
    status: Status
    detail: str = ""
    flow: Flow | None = None  # FortiGateのログと突き合わせるための識別情報


# Windowsのソケットエラー(WSAE*)も含めた「RST/拒否」と「到達不能」の判定用
_REFUSED = {errno.ECONNREFUSED, 10061}
_UNREACH = {errno.EHOSTUNREACH, errno.ENETUNREACH, 10051, 10065}
_TIMEDOUT = {errno.ETIMEDOUT, 10060}


def is_ip(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


# ----------------------------------------------------------------------
# DNS
# ----------------------------------------------------------------------
def _free_udp_port(src: str) -> int:
    """src で使える UDP の送信元ポートを選ぶ(取得できなければ 0 = OS任せ)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((src, 0))
            return s.getsockname()[1]
    except OSError:
        return 0


def dns_query(fqdn: str, server: str, *, src: str, timeout: float = 3.0) -> tuple[ProbeOutcome, list[str]]:
    """`server` に `fqdn` の A レコードを問い合わせる. (結果, 取得したアドレス一覧)."""
    sport = _free_udp_port(src)
    outcome, addrs = _dns_query(fqdn, server, src=src, sport=sport, timeout=timeout)
    return replace(outcome, flow=Flow(PROTO_UDP, server, 53, sport or None)), addrs


def _dns_query(fqdn: str, server: str, *, src: str, sport: int, timeout: float) -> tuple[ProbeOutcome, list[str]]:
    q = dns.message.make_query(fqdn, dns.rdatatype.A)
    started = time.perf_counter()
    try:
        resp = dns.query.udp(q, server, timeout=timeout, source=src, source_port=sport)
        if resp.flags & dns.flags.TC:  # type: ignore[attr-defined]
            resp = dns.query.tcp(q, server, timeout=timeout, source=src)
    except dns.exception.Timeout:
        return ProbeOutcome(Status.TIMEOUT, f"DNS無応答({timeout:g}s)"), []
    except OSError as exc:
        return ProbeOutcome(Status.NG, _oserror_text(exc)), []
    except dns.exception.DNSException as exc:
        return ProbeOutcome(Status.NG, f"DNS応答不正: {exc}"), []
    ms = (time.perf_counter() - started) * 1000

    rcode = resp.rcode()
    if rcode != dns.rcode.NOERROR:
        return ProbeOutcome(Status.NG, f"{dns.rcode.to_text(rcode)} ({ms:.0f}ms)"), []
    addrs = [rr.address for rrset in resp.answer if rrset.rdtype == dns.rdatatype.A for rr in rrset]
    if not addrs:
        return ProbeOutcome(Status.NG, f"Aレコードなし ({ms:.0f}ms)"), []
    return ProbeOutcome(Status.OK, f"{' '.join(addrs)} ({ms:.0f}ms)"), addrs


def resolve(host: str, servers: list[str], *, src: str, timeout: float = 3.0) -> tuple[str | None, str]:
    """宛先がFQDNなら、指定DNSサーバで名前解決する. (IP, 失敗理由)."""
    if is_ip(host):
        return host, ""
    reasons = []
    for server in servers:
        outcome, addrs = dns_query(host, server, src=src, timeout=timeout)
        if addrs:
            return addrs[0], ""
        reasons.append(f"{server}: {outcome.status} {outcome.detail}")
    if not servers:
        return None, "名前解決に使うDNSサーバがありません"
    return None, "名前解決失敗 (" + " / ".join(reasons) + ")"


# ----------------------------------------------------------------------
# ping
# ----------------------------------------------------------------------
def ping(dst: str, *, src: str, timeout: float = 2.0, count: int = 3) -> ProbeOutcome:
    """`count` 回まで送り、1回でも応答があればOK."""
    from common.ping import ping as icmp_ping
    from common.ping.base import TYPE_NO_REPLY

    flow = Flow(PROTO_ICMP, dst)

    last = None
    for _ in range(max(1, count)):
        res = icmp_ping(dst, timeout=timeout, src_ip=src)
        logger.debug("ping %s -> %s : %s", src, dst, res)
        if res.ok:
            return ProbeOutcome(Status.OK, f"{(res.rtt or 0) * 1000:.0f}ms", flow)
        last = res
    assert last is not None
    if last.icmp_type == TYPE_NO_REPLY:
        return ProbeOutcome(Status.TIMEOUT, f"無応答({count}回)", flow)
    frm = f" from {last.reply_from}" if last.reply_from else ""
    detail = f"ICMP type={last.icmp_type} code={last.icmp_code}{frm} {last.message or ''}".strip()
    return ProbeOutcome(Status.NG, detail, flow)


# ----------------------------------------------------------------------
# TCP / HTTPS
# ----------------------------------------------------------------------
def _oserror_text(exc: OSError) -> str:
    code = exc.errno or getattr(exc, "winerror", None)
    if code in _REFUSED:
        return "RST受信(接続拒否)"
    if code in _UNREACH:
        return f"到達不能({exc.strerror or exc})"
    return f"{type(exc).__name__}: {exc.strerror or exc}"


# 注意: Windows は RST を受けても SYN を再送するため、接続拒否の判定までに約2秒かかる
# (ループバックで実測 2.0s)。timeout をこれより短くすると RST が TIMEOUT と誤判定される。
MIN_TCP_TIMEOUT = 3.0


def _connect(dst: str, port: int, src: str, timeout: float) -> tuple[socket.socket | None, ProbeOutcome, float]:
    """送信元を固定してTCP接続する. outcome.flow には、失敗した場合も送信元ポートを入れる."""
    started = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    flow = Flow(PROTO_TCP, dst, port)
    try:
        sock.bind((src, 0))
        flow = Flow(PROTO_TCP, dst, port, sock.getsockname()[1])
        sock.settimeout(timeout)
        sock.connect((dst, port))
    except TimeoutError:
        sock.close()
        return None, ProbeOutcome(Status.TIMEOUT, "TCP接続無応答", flow), 0.0
    except OSError as exc:
        sock.close()
        code = exc.errno or getattr(exc, "winerror", None)
        if code in _TIMEDOUT:
            return None, ProbeOutcome(Status.TIMEOUT, "TCP接続無応答", flow), 0.0
        return None, ProbeOutcome(Status.NG, _oserror_text(exc), flow), 0.0
    return sock, ProbeOutcome(Status.OK, flow=flow), (time.perf_counter() - started) * 1000


def tcp(dst: str, port: int, *, src: str, timeout: float = 5.0) -> ProbeOutcome:
    """TCP接続のみ確認する(無応答のタイムアウトとRSTを区別する)."""
    sock, outcome, ms = _connect(dst, port, src, timeout)
    if sock is None:
        return outcome
    sock.close()
    return ProbeOutcome(Status.OK, f"TCP接続成功 ({ms:.0f}ms)", outcome.flow)


def _cert_issuer(der: bytes | None) -> str:
    if not der:
        return ""
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        cn = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        org = cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        parts = [str(a.value) for a in (cn[:1] + org[:1])]
        return " / ".join(parts) or cert.issuer.rfc4514_string()
    except Exception as exc:  # noqa: BLE001 - 証明書解析失敗は試験結果に影響させない
        logger.debug("証明書の解析に失敗: %r", exc)
        return "(解析不可)"


def https(dst: str, port: int, *, src: str, host: str | None = None, timeout: float = 5.0) -> ProbeOutcome:
    """TCP接続 → TLSハンドシェイク → HTTP応答の受信までをOKとする(ステータスコードは問わない).

    証明書は検証しない(FGの自己署名証明書やSSLインスペクションでも結果を取るため)。
    代わりに issuer を詳細に記録する(SSLインスペクションの有無が分かる)。
    """
    sock, outcome, _ = _connect(dst, port, src, timeout)
    if sock is None:
        return outcome
    return replace(_tls_http(sock, dst, host), flow=outcome.flow)


def _tls_http(sock: socket.socket, dst: str, host: str | None) -> ProbeOutcome:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    server_name = host if host and not is_ip(host) else None
    try:
        with ctx.wrap_socket(sock, server_hostname=server_name) as tls:
            version = tls.version() or "?"
            issuer = _cert_issuer(tls.getpeercert(binary_form=True))
            host_hdr = host or dst
            req = f"GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: policy_check-probe\r\nConnection: close\r\n\r\n"
            tls.sendall(req.encode("ascii"))
            first = b""
            while b"\r\n" not in first and len(first) < 1024:
                chunk = tls.recv(1024)
                if not chunk:
                    break
                first += chunk
    except TimeoutError:
        return ProbeOutcome(Status.TIMEOUT, "TLS/HTTP応答待ちでタイムアウト")
    except ssl.SSLError as exc:
        return ProbeOutcome(Status.NG, f"TLS失敗: {exc.reason or exc}")
    except OSError as exc:
        return ProbeOutcome(Status.NG, f"TLS/HTTP中に切断: {_oserror_text(exc)}")
    finally:
        try:
            sock.close()
        except OSError:
            pass

    line = first.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        return ProbeOutcome(Status.NG, f"HTTP応答なし ({version}, issuer={issuer})")
    return ProbeOutcome(Status.OK, f"HTTP {parts[1]} / {version} / issuer={issuer}")
