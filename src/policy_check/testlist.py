"""probe 用の試験リスト(CSV)の読み込み.

形式(列は名前で読む。順番に依存しない):

    IF名,WAN側IF,FGアドレス,VLAN,セグメント,クライアントアドレスモード,サービス,クライアントDNS,備考

詳細は docs/policy-check-design.md 5章を参照。
"""

from __future__ import annotations

import csv
import ipaddress
import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from policy_check.lookup.targets import TargetFileError, select_source_ip

logger = logging.getLogger(__name__)

COL_IF = "IF名"
COL_WAN_IF = "WAN側IF"
COL_FG_ADDR = "FGアドレス"
COL_VLAN = "VLAN"
COL_SEGMENT = "セグメント"
COL_MODE = "クライアントアドレスモード"
COL_SERVICE = "サービス"
COL_CLIENT_DNS = "クライアントDNS"
COL_NOTE = "備考"
REQUIRED_COLUMNS = (COL_IF, COL_FG_ADDR, COL_VLAN, COL_SEGMENT, COL_MODE)

DEFAULT_DNS_FQDN = "example.org"

_FQDN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$")


class TestListError(Exception):
    """試験リストの不備."""

    __test__ = False  # pytest に収集させない


class RowKind(StrEnum):
    DHCP = "dhcp"
    STATIC = "static"  # 自動選択 または 指定IP
    DEST_ONLY = "宛先のみ"
    EXCLUDED = "対象外"
    INTERNET = "internet"


class ServiceKind(StrEnum):
    DNS = "dns"
    PING = "ping"
    HTTPS = "https"
    TCP = "tcp"


@dataclass(frozen=True, slots=True)
class Service:
    kind: ServiceKind
    port: int | None = None  # https/tcp
    fqdn: str | None = None  # dns

    @property
    def label(self) -> str:
        if self.kind is ServiceKind.DNS:
            return f"dns({self.fqdn})" if self.fqdn else "dns"
        if self.port is not None:
            return f"{self.kind}({self.port})"
        return str(self.kind)


@dataclass(slots=True)
class TestRow:
    __test__ = False

    lineno: int
    if_name: str
    kind: RowKind
    wan_if: str = ""
    vlan: int | None = None
    segment: ipaddress.IPv4Network | None = None
    fg_addr: ipaddress.IPv4Address | None = None  # 内部/WAN行: FGのIFアドレス
    target: str = ""  # internet行: 宛先(IPまたはFQDN)
    service: Service | None = None  # internet行
    static_ip: ipaddress.IPv4Interface | None = None  # static行: 使用するクライアントIP(自動選択含む)
    static_auto: bool = False
    client_dns: list[ipaddress.IPv4Address] = field(default_factory=list)
    note: str = ""

    @property
    def is_segment(self) -> bool:
        """試験vNICを接続して試験するセグメント行か."""
        return self.kind in (RowKind.DHCP, RowKind.STATIC)


@dataclass(slots=True)
class TestList:
    __test__ = False

    rows: list[TestRow]

    @property
    def segments(self) -> list[TestRow]:
        return [r for r in self.rows if r.is_segment]

    @property
    def dest_only(self) -> list[TestRow]:
        return [r for r in self.rows if r.kind is RowKind.DEST_ONLY]

    @property
    def internet(self) -> list[TestRow]:
        return [r for r in self.rows if r.kind is RowKind.INTERNET]

    @property
    def dns_fqdns(self) -> list[str]:
        """名前解決試験に使うFQDN(dns行の指定。無ければ example.org)."""
        fqdns = [r.service.fqdn for r in self.internet
                 if r.service and r.service.kind is ServiceKind.DNS and r.service.fqdn]
        return list(dict.fromkeys(fqdns)) or [DEFAULT_DNS_FQDN]


# ----------------------------------------------------------------------
# 個別の値の解析
# ----------------------------------------------------------------------
def expand_fg_address(text: str, segment: ipaddress.IPv4Network) -> ipaddress.IPv4Address:
    """`FGアドレス` の省略記法を展開する.

    `1` / `.1` → 第4オクテットのみ、`63.254` / `.63.254` → 第3.第4オクテット、完全なIPも可。
    省略した上位オクテットはセグメントのネットワークアドレスから補う。
    """
    parts = text.strip().removeprefix(".").split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        raise ValueError(f"FGアドレスの記法が不正です: {text!r}")
    base = str(segment.network_address).split(".")
    octets = base[: 4 - len(parts)] + [str(int(p)) for p in parts]
    return ipaddress.IPv4Address(".".join(octets))


_SERVICE_RE = re.compile(r"^(?P<kind>[a-z]+)\s*(?:\(\s*(?P<arg>[^)]*?)\s*\))?$")


def parse_service(text: str) -> Service:
    """`dns(<FQDN>)` / `ping` / `https(8443/tcp)` / `tcp(22)` などを解析する."""
    t = text.strip()
    m = _SERVICE_RE.match(t.lower())
    if not m:
        raise ValueError(f"サービスの記法が不正です: {text!r}")
    kind_s, arg = m.group("kind"), m.group("arg")
    try:
        kind = ServiceKind(kind_s)
    except ValueError:
        raise ValueError(f"未対応のサービスです: {text!r} (dns / ping / https / tcp)") from None

    if kind is ServiceKind.DNS:
        if not arg:
            return Service(kind)
        # FQDNは元の大文字小文字を保つ
        fqdn = t[t.index("(") + 1 : t.rindex(")")].strip()
        if not _FQDN_RE.match(fqdn):
            raise ValueError(f"dns() のFQDNが不正です: {fqdn!r}")
        return Service(kind, fqdn=fqdn.rstrip("."))
    if kind is ServiceKind.PING:
        if arg:
            raise ValueError(f"ping には引数を指定できません: {text!r}")
        return Service(kind)

    # https / tcp
    if not arg:
        if kind is ServiceKind.HTTPS:
            return Service(kind, port=443)
        raise ValueError(f"tcp にはポートを指定してください: {text!r} (例: tcp(22))")
    port_s, _, proto = arg.partition("/")
    if proto and proto.strip() != "tcp":
        raise ValueError(f"{kind} のプロトコルは tcp のみ対応です: {text!r}")
    try:
        port = int(port_s)
    except ValueError:
        port = -1
    if not 0 < port < 65536:
        raise ValueError(f"ポート番号が不正です: {text!r}")
    return Service(kind, port=port)


def _parse_mode(text: str) -> tuple[RowKind, ipaddress.IPv4Interface | None]:
    t = text.strip()
    low = t.lower()
    for kind in RowKind:
        if low == kind.value:
            return kind, None
    if "/" in t:
        try:
            return RowKind.STATIC, ipaddress.IPv4Interface(t)
        except ValueError:
            pass
    raise ValueError(
        f"クライアントアドレスモードが不正です: {text!r} "
        "(dhcp / static / <IP>/<プレフィックス長> / 宛先のみ / 対象外 / internet)"
    )


def _read_text(path: Path) -> str:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "cp932"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    raise TestListError(f"{path}: 文字コードを判定できません(UTF-8 / Shift_JIS で保存してください)")


# ----------------------------------------------------------------------
# 読み込み
# ----------------------------------------------------------------------
def is_testlist(path: Path) -> bool:
    """ヘッダから、probe の試験リスト形式かどうかを判定する."""
    lines = _read_text(path).splitlines()
    header = {h.strip() for h in next(csv.reader(lines[:1]), [])}
    return COL_IF in header and COL_MODE in header
def load_testlist(path: Path) -> TestList:
    logger.debug("試験リストを読み込みます: %s", path)
    if not path.is_file():
        raise TestListError(f"試験リストが見つかりません: {path}")

    reader = csv.DictReader(_read_text(path).splitlines())
    header = [h.strip() for h in (reader.fieldnames or [])]
    reader.fieldnames = header
    missing = [c for c in REQUIRED_COLUMNS if c not in header]
    if missing:
        raise TestListError(
            f"{path}: ヘッダに必要な列がありません: {', '.join(missing)} (実際: {','.join(header) or '(空)'})"
        )

    rows: list[TestRow] = []
    errors: list[str] = []
    for lineno, raw in enumerate(reader, start=2):
        v = {k: (raw.get(k) or "").strip() for k in header if k}
        if not any(v.values()) or v.get(COL_IF, "").startswith("#"):
            continue
        try:
            row = _parse_row(lineno, v)
        except ValueError as exc:
            errors.append(f"{lineno}行目: {exc}")
            continue
        if row is not None:
            rows.append(row)

    if errors:
        raise TestListError(f"{path}: 内容に誤りがあります\n  " + "\n  ".join(errors))

    testlist = TestList(rows)
    if not testlist.segments:
        raise TestListError(f"{path}: 試験対象のセグメント行(dhcp / static)がありません")
    _assign_static_ips(testlist)
    _check_duplicates(testlist)
    return testlist


def _parse_row(lineno: int, v: dict[str, str]) -> TestRow | None:
    if_name = v.get(COL_IF, "")
    if not if_name:
        raise ValueError(f"{COL_IF} が空です")
    mode_s = v.get(COL_MODE, "")
    if not mode_s:
        raise ValueError(f"{COL_MODE} が空です")
    kind, static_ip = _parse_mode(mode_s)
    row = TestRow(lineno=lineno, if_name=if_name, kind=kind, wan_if=v.get(COL_WAN_IF, ""),
                  note=v.get(COL_NOTE, ""))

    if kind is RowKind.EXCLUDED:
        logger.debug("%d行目: %s は対象外", lineno, if_name)
        return row

    if kind is RowKind.INTERNET:
        row.target = v.get(COL_FG_ADDR, "")
        if not row.target:
            raise ValueError(f"internet行の {COL_FG_ADDR}(宛先) が空です")
        _validate_host(row.target)
        svc = v.get(COL_SERVICE, "")
        if not svc:
            raise ValueError(f"internet行の {COL_SERVICE} が空です")
        row.service = parse_service(svc)
        if row.service.kind is ServiceKind.DNS:
            try:
                ipaddress.IPv4Address(row.target)
            except ValueError:
                raise ValueError(f"dns行の {COL_FG_ADDR} にはDNSサーバのIPアドレスを指定してください: "
                                 f"{row.target!r}") from None
        return row

    # セグメント行 / 宛先のみ行
    seg_s = v.get(COL_SEGMENT, "")
    if not seg_s:
        raise ValueError(f"{COL_SEGMENT} が空です")
    try:
        row.segment = ipaddress.IPv4Network(seg_s, strict=False)
    except ValueError as exc:
        raise ValueError(f"{COL_SEGMENT} が不正です: {seg_s!r} ({exc})") from None
    if str(row.segment.network_address) != seg_s.split("/")[0]:
        logger.warning("%d行目: %s はネットワークアドレスではないため %s として扱います", lineno, seg_s, row.segment)

    fg_s = v.get(COL_FG_ADDR, "")
    if not fg_s:
        raise ValueError(f"{COL_FG_ADDR} が空です")
    row.fg_addr = expand_fg_address(fg_s, row.segment)
    if row.fg_addr not in row.segment:
        raise ValueError(f"{COL_FG_ADDR} {row.fg_addr} がセグメント {row.segment} の範囲外です")

    if kind is RowKind.DEST_ONLY:
        return row

    vlan_s = v.get(COL_VLAN, "")
    if not vlan_s:
        raise ValueError(f"{COL_VLAN} が空です(試験vNICのVLAN IDに使います)")
    try:
        row.vlan = int(vlan_s)
    except ValueError:
        row.vlan = -1
    if not 1 <= row.vlan <= 4094:
        raise ValueError(f"{COL_VLAN} が不正です(1-4094): {vlan_s!r}")

    for d in re.split(r"[\s;/|]+", v.get(COL_CLIENT_DNS, "")):
        if d:
            try:
                row.client_dns.append(ipaddress.IPv4Address(d))
            except ValueError:
                raise ValueError(f"{COL_CLIENT_DNS} が不正です: {d!r}") from None

    if kind is RowKind.STATIC:
        if static_ip is not None:
            if static_ip.network != row.segment:
                raise ValueError(f"指定IP {static_ip} がセグメント {row.segment} と一致しません")
            if static_ip.ip == row.fg_addr:
                raise ValueError(f"指定IP {static_ip.ip} がFGアドレスと重複しています")
            row.static_ip = static_ip
        else:
            row.static_auto = True
        if not row.client_dns:
            logger.warning("%d行目: static ですが %s が空のため、DNS試験はFGアドレス(%s)宛てに行います",
                           lineno, COL_CLIENT_DNS, row.fg_addr)
    return row


def _validate_host(text: str) -> None:
    try:
        ipaddress.IPv4Address(text)
        return
    except ValueError:
        pass
    if not _FQDN_RE.match(text):
        raise ValueError(f"宛先が不正です(IPv4アドレスまたはFQDN): {text!r}")


def _assign_static_ips(testlist: TestList) -> None:
    """static(自動)の行にクライアントIPを割り当てる(FGアドレス・宛先と重複しないもの)."""
    exclude: set[ipaddress.IPv4Address] = {r.fg_addr for r in testlist.rows if r.fg_addr is not None}
    for r in testlist.rows:
        if r.kind is RowKind.INTERNET:
            try:
                exclude.add(ipaddress.IPv4Address(r.target))
            except ValueError:
                pass
    for r in testlist.segments:
        if r.kind is RowKind.STATIC and r.static_auto and r.segment is not None:
            try:
                ip = select_source_ip(r.segment, exclude)
            except TargetFileError as exc:
                raise TestListError(f"{r.lineno}行目: {exc}") from None
            r.static_ip = ipaddress.IPv4Interface(f"{ip}/{r.segment.prefixlen}")
            exclude.add(ip)
            logger.debug("%d行目: %s static IP を自動選択 -> %s", r.lineno, r.if_name, r.static_ip)


def _check_duplicates(testlist: TestList) -> None:
    seen: dict[str, int] = {}
    for r in testlist.segments + testlist.dest_only:
        if r.if_name in seen:
            raise TestListError(f"{r.lineno}行目: IF名 {r.if_name} が {seen[r.if_name]}行目と重複しています")
        seen[r.if_name] = r.lineno
