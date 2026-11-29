from __future__ import annotations

import csv
import ipaddress
from datetime import datetime
from pathlib import Path

import pytest

from policy_check.lookup.checker import CheckResult, PolicyChecker
from policy_check.cli import main
from policy_check.lookup.command import RESULT_HEADER, output_path, parse_protocols, write_results
from policy_check.config import ConfigError, load_fginfo
from net_config.ftnt.fgt.api import ApiAuthError, ApiError
from policy_check.lookup.targets import (
    Protocol,
    TargetFileError,
    load_targets,
    parse_protocol,
    select_source_ip,
)

SAMPLE = """送信元IF,送信元セグメント,宛先
vlan10,192.168.0.0/22,10.1.10.1
vlan11,192.168.4.0/22,10.2.0.1
vlan12,192.168.8.0/22,10.1.60.1
vlan13,10.0.0.0/23,10.2.64.1
vlan14,10.0.2.0/23,10.1.20.1
vlan15,10.0.4.1/32,10.1.30.1
"""

N = ipaddress.IPv4Network
A = ipaddress.IPv4Address


@pytest.mark.parametrize(
    ("seg", "expected"),
    [
        ("192.168.0.0/22", "192.168.0.128"),
        ("192.168.4.0/22", "192.168.4.128"),
        ("10.0.2.0/23", "10.0.2.128"),
        ("10.0.4.1/32", "10.0.4.1"),
        ("192.168.1.0/24", "192.168.1.128"),
        ("192.168.1.64/26", "192.168.1.96"),
        ("192.168.1.8/30", "192.168.1.10"),
    ],
)
def test_select_source_ip(seg: str, expected: str) -> None:
    assert select_source_ip(N(seg), set()) == A(expected)


def test_select_source_ip_avoids_destination() -> None:
    assert select_source_ip(N("192.168.0.0/22"), {A("192.168.0.128")}) == A("192.168.0.129")
    assert select_source_ip(N("192.168.0.0/22"), {A("192.168.0.128"), A("192.168.0.129")}) == A("192.168.0.127")


def test_select_source_ip_exhausted() -> None:
    with pytest.raises(TargetFileError):
        select_source_ip(N("10.0.0.0/30"), {A("10.0.0.1"), A("10.0.0.2")})


def test_load_targets(tmp_path: Path) -> None:
    p = tmp_path / "list.csv"
    p.write_text(SAMPLE, encoding="utf-8-sig")
    t = load_targets(p)
    assert [(s.interface, str(s.ip)) for s in t.sources] == [
        ("vlan10", "192.168.0.128"),
        ("vlan11", "192.168.4.128"),
        ("vlan12", "192.168.8.128"),
        ("vlan13", "10.0.0.128"),
        ("vlan14", "10.0.2.128"),
        ("vlan15", "10.0.4.1"),
    ]
    assert len(t.destinations) == 6


def test_load_targets_cp932_and_errors(tmp_path: Path) -> None:
    p = tmp_path / "list.csv"
    p.write_bytes("送信元IF,送信元セグメント,宛先\nvlan10,300.0.0.0/24,10.0.0.1\nvlan11,10.0.0.0/24,x\n".encode("cp932"))
    with pytest.raises(TargetFileError) as e:
        load_targets(p)
    assert "2行目" in str(e.value) and "3行目" in str(e.value)


def test_load_targets_missing_column(tmp_path: Path) -> None:
    p = tmp_path / "list.csv"
    p.write_text("IF,seg,dst\na,10.0.0.0/24,10.0.0.1\n", encoding="utf-8")
    with pytest.raises(TargetFileError, match="必要な列"):
        load_targets(p)


def test_parse_protocol() -> None:
    assert parse_protocol("ICMP") == Protocol("icmp")
    assert parse_protocol("tcp/443").label == "tcp/443"
    for bad in ("tcp", "tcp/0", "tcp/70000", "gre", "udp/x"):
        with pytest.raises(ValueError):
            parse_protocol(bad)
    assert [p.label for p in parse_protocols(["icmp,tcp/443", "icmp"])] == ["icmp", "tcp/443"]


def test_load_fginfo(tmp_path: Path) -> None:
    p = tmp_path / ".fginfo"
    p.write_text("[fortigate]\nhost = 192.0.2.1\napi_key = abcdefghij\nport = 8443\n", encoding="utf-8")
    info = load_fginfo(p)
    assert (info.host, info.port, info.verify, info.vdom) == ("192.0.2.1", 8443, False, None)
    assert info.masked_key() == "abc***hij"
    p.write_text("[fortigate]\nhost = 192.0.2.1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="api_key"):
        load_fginfo(p)
    with pytest.raises(ConfigError, match="見つかりません"):
        load_fginfo(tmp_path / "none")


def test_output_and_write(tmp_path: Path) -> None:
    out = output_path(tmp_path, "192.168.100.201", datetime(2026, 11, 25, 9, 8, 7))
    assert out.name == "192.168.100.201_policy_check_20261125_090807.csv"
    write_results(out, [CheckResult("vlan10", "192.168.0.128", "a", "10.0.0.1", "accept", "1", "p", "icmp")])
    raw = out.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(raw.decode("utf-8-sig").splitlines()))
    assert rows[0] == RESULT_HEADER


class FakeApi:
    def __init__(self, lookup: dict, *, raise_exc: Exception | None = None) -> None:
        self.lookup = lookup
        self.raise_exc = raise_exc

    def policies(self) -> dict:
        return {5: {"policyid": 5, "name": "allow-web", "action": "accept", "status": "enable"}}

    def interface_names(self) -> set[str]:
        return {"vlan10"}

    def zone_names(self) -> set[str]:
        return set()

    def route_lookup(self, destination: str) -> dict:
        return {"success": True, "entries": [{"interface": "port2"}]}

    def policy_lookup(self, **kw) -> dict:
        if self.raise_exc:
            raise self.raise_exc
        return self.lookup[kw["dest"]]


def _targets(tmp_path: Path):
    p = tmp_path / "l.csv"
    p.write_text("送信元IF,送信元セグメント,宛先\nvlan10,10.0.0.0/24,10.1.0.1\nvlan10,10.0.0.0/24,10.2.0.1\n"
                 "vlan10,10.0.0.0/24,10.3.0.1\n", encoding="utf-8")
    return load_targets(p)


def test_checker_maps_results(tmp_path: Path) -> None:
    api = FakeApi({
        "10.1.0.1": {"match": True, "policy_id": 5, "success": True},
        "10.2.0.1": {"match": False, "policy_id": 0, "success": True},
        "10.3.0.1": {"error_code": "error_unknown_source_route", "success": False},
    })
    c = PolicyChecker(api)  # type: ignore[arg-type]
    t = _targets(tmp_path)
    c.prepare(t)
    res = c.run(t, [Protocol("icmp")], workers=2)
    assert [(r.dst_ip, r.dst_if, r.action, r.policy_id, r.policy_name) for r in res] == [
        ("10.1.0.1", "port2", "accept", "5", "allow-web"),
        ("10.2.0.1", "port2", "deny", "0", "Implicit Deny"),
        ("10.3.0.1", "port2", "ERROR(error_unknown_source_route)", "", ""),
    ]


def test_checker_http_error_recorded(tmp_path: Path) -> None:
    c = PolicyChecker(FakeApi({}, raise_exc=ApiError("HTTP 400", status=400)))  # type: ignore[arg-type]
    t = _targets(tmp_path)
    res = c.run(t, [Protocol("icmp")])
    assert all(r.action == "ERROR(HTTP 400)" for r in res)


def test_checker_auth_error_aborts(tmp_path: Path) -> None:
    c = PolicyChecker(FakeApi({}, raise_exc=ApiAuthError("auth", status=401)))  # type: ignore[arg-type]
    with pytest.raises(ApiAuthError):
        c.run(_targets(tmp_path), [Protocol("icmp")])


def test_main_input_errors(tmp_path: Path) -> None:
    fg = tmp_path / ".fginfo"
    fg.write_text("[fortigate]\nhost = 192.0.2.1\napi_key = k\n", encoding="utf-8")
    assert main(["-f", str(tmp_path / "none.csv"), "--fginfo", str(fg)]) == 2
    assert main(["-f", "x.csv", "--fginfo", str(tmp_path / "nofile")]) == 2
    assert main(["-f", "x.csv", "--fginfo", str(fg), "-P", "gre"]) == 2
