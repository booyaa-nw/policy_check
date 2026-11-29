from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from policy_check.testlist import (
    DEFAULT_DNS_FQDN,
    RowKind,
    Service,
    ServiceKind,
    TestListError,
    expand_fg_address,
    load_testlist,
    parse_service,
)

N = ipaddress.IPv4Network
A = ipaddress.IPv4Address

HEADER = "IF名,WAN側IF,FGアドレス,VLAN,セグメント,クライアントアドレスモード,サービス,クライアントDNS,備考\n"
SAMPLE = HEADER + """lan_wired,,1,10,10.1.10.0/24,dhcp,,,
lan_wireless,,.1,60,10.1.60.0/22,DHCP,,,
lan_static,,1,1530,10.3.30.0/23,static,,192.0.2.54,
lan_fixed,,1,1531,10.3.32.0/23,10.3.32.31/23,,,
wan_a,sdwan_zone,6,,198.51.100.4/30,宛先のみ,,,
l2t.root,,,,10.1.100.0/22,対象外,,,
vpn_l2tp01,,,,,対象外,,,
sdwan_zone,,192.0.2.53,,,internet,dns(probe.example.com),,
sdwan_zone,,www.example.net,,,internet,ping,,
sdwan_zone,,www.example.net,,,internet,https,,
sdwan_zone,,www.example.net,,,internet,https(8443/tcp),,
sdwan_zone,,www.example.net,,,internet,tcp(22),,
"""


def _write(tmp_path: Path, text: str, enc: str = "utf-8-sig") -> Path:
    p = tmp_path / "試験リスト.csv"
    p.write_bytes(text.encode(enc))
    return p


@pytest.mark.parametrize(
    ("text", "seg", "expected"),
    [
        ("1", "10.1.10.0/24", "10.1.10.1"),
        (".1", "10.1.60.0/22", "10.1.60.1"),
        ("63.254", "10.1.60.0/22", "10.1.63.254"),
        (".63.254", "10.1.60.0/22", "10.1.63.254"),
        ("6", "198.51.100.4/30", "198.51.100.6"),
        ("10.0.0.1", "10.0.0.0/8", "10.0.0.1"),
    ],
)
def test_expand_fg_address(text: str, seg: str, expected: str) -> None:
    assert expand_fg_address(text, N(seg)) == A(expected)


@pytest.mark.parametrize("bad", ["", "a", "1.2.3.4.5", "256", "..1"])
def test_expand_fg_address_invalid(bad: str) -> None:
    with pytest.raises(ValueError):
        expand_fg_address(bad, N("10.0.0.0/24"))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("dns(probe.example.com)", Service(ServiceKind.DNS, fqdn="probe.example.com")),
        ("DNS(Example.ORG)", Service(ServiceKind.DNS, fqdn="Example.ORG")),
        ("dns", Service(ServiceKind.DNS)),
        ("ping", Service(ServiceKind.PING)),
        ("https", Service(ServiceKind.HTTPS, port=443)),
        ("https(8443)", Service(ServiceKind.HTTPS, port=8443)),
        ("https(8443/tcp)", Service(ServiceKind.HTTPS, port=8443)),
        ("tcp(22)", Service(ServiceKind.TCP, port=22)),
        ("tcp( 22 / tcp )", Service(ServiceKind.TCP, port=22)),
    ],
)
def test_parse_service(text: str, expected: Service) -> None:
    assert parse_service(text) == expected


@pytest.mark.parametrize("bad", ["tcp", "tcp(0)", "https(70000)", "https(443/udp)", "ping(1)", "smtp", "dns(bad host)"])
def test_parse_service_invalid(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_service(bad)


def test_load_testlist(tmp_path: Path) -> None:
    t = load_testlist(_write(tmp_path, SAMPLE))
    kinds = [(r.if_name, r.kind) for r in t.rows]
    assert kinds[:4] == [("lan_wired", RowKind.DHCP), ("lan_wireless", RowKind.DHCP),
                         ("lan_static", RowKind.STATIC), ("lan_fixed", RowKind.STATIC)]
    assert [r.if_name for r in t.segments] == ["lan_wired", "lan_wireless", "lan_static", "lan_fixed"]
    assert [str(r.fg_addr) for r in t.dest_only] == ["198.51.100.6"]
    assert len(t.internet) == 5
    assert t.dns_fqdns == ["probe.example.com"]

    a = next(r for r in t.rows if r.if_name == "lan_static")
    assert a.static_auto and str(a.static_ip) == "10.3.30.128/23"
    assert [str(d) for d in a.client_dns] == ["192.0.2.54"]
    x = next(r for r in t.rows if r.if_name == "lan_fixed")
    assert not x.static_auto and str(x.static_ip) == "10.3.32.31/23"
    assert next(r for r in t.rows if r.if_name == "lan_wireless").fg_addr == A("10.1.60.1")


def test_load_testlist_cp932_and_default_fqdn(tmp_path: Path) -> None:
    text = HEADER + "lan_wired,,1,10,10.1.10.0/24,dhcp,,,\nsdwan_zone,,1.1.1.1,,,internet,ping,,\n"
    t = load_testlist(_write(tmp_path, text, "cp932"))
    assert t.dns_fqdns == [DEFAULT_DNS_FQDN]


def test_load_testlist_column_order_independent(tmp_path: Path) -> None:
    text = "クライアントアドレスモード,セグメント,VLAN,FGアドレス,IF名\ndhcp,10.1.10.0/24,10,1,lan_wired\n"
    t = load_testlist(_write(tmp_path, text))
    assert t.segments[0].if_name == "lan_wired"


@pytest.mark.parametrize(
    ("line", "msg"),
    [
        ("lan_wired,,1,,10.1.10.0/24,dhcp,,,", "VLAN"),
        ("lan_wired,,1,5000,10.1.10.0/24,dhcp,,,", "VLAN"),
        ("lan_wired,,1,10,10.1.10.0/33,dhcp,,,", "セグメント"),
        ("lan_wired,,1.1,10,10.1.10.0/24,dhcp,,,", "範囲外"),
        ("lan_wired,,1,10,10.1.10.0/24,foo,,,", "クライアントアドレスモード"),
        ("lan_wired,,1,10,10.1.10.0/24,10.1.11.5/24,,,", "一致しません"),
        ("lan_wired,,1,10,10.1.10.0/24,10.1.10.1/24,,,", "重複"),
        ("lan_wired,,1,10,10.1.10.0/24,static,,x,", "クライアントDNS"),
        ("sdwan_zone,,www.example.org,,,internet,dns(a.example),,", "DNSサーバのIP"),
        ("sdwan_zone,,bad host,,,internet,ping,,", "宛先"),
        ("sdwan_zone,,1.1.1.1,,,internet,,,", "サービス"),
    ],
)
def test_load_testlist_errors(tmp_path: Path, line: str, msg: str) -> None:
    text = HEADER + "guest,,1,90,10.1.90.0/23,dhcp,,,\n" + line + "\n"
    with pytest.raises(TestListError, match=msg):
        load_testlist(_write(tmp_path, text))


def test_load_testlist_no_segment(tmp_path: Path) -> None:
    with pytest.raises(TestListError, match="セグメント行"):
        load_testlist(_write(tmp_path, HEADER + "wan_a,sdwan_zone,6,,198.51.100.4/30,宛先のみ,,,\n"))


def test_load_testlist_duplicate_if(tmp_path: Path) -> None:
    text = HEADER + "lan_wired,,1,10,10.1.10.0/24,dhcp,,,\nlan_wired,,1,11,10.1.11.0/24,dhcp,,,\n"
    with pytest.raises(TestListError, match="重複"):
        load_testlist(_write(tmp_path, text))


def test_load_testlist_missing_header(tmp_path: Path) -> None:
    with pytest.raises(TestListError, match="必要な列"):
        load_testlist(_write(tmp_path, "IF名,VLAN\nlan_wired,10\n"))


def test_real_testlist_file_parses() -> None:
    """リポジトリ直下 tmp/試験リスト.csv があれば読めることを確認(無ければskip)."""
    from policy_check.config import find_booyaa_root

    root = find_booyaa_root()
    candidates = [root / "tmp" / n for n in ("試験リスト.csv", "試験リスト案.csv")] if root else []
    p = next((c for c in candidates if c.is_file()), None)
    if p is None:
        pytest.skip("tmp/試験リスト.csv がありません")
    t = load_testlist(p)
    assert len(t.segments) >= 1
