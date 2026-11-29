"""probe と同じ試験リストを使った lookup のテスト(FG APIはフェイク)."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import pytest
from net_config.ftnt.fgt.api import ApiError

from policy_check import cli
from policy_check.lookup import command as lookup_cmd
from policy_check.lookup.from_testlist import build_jobs, build_sources
from policy_check.testlist import is_testlist, load_testlist

HEADER = "IF名,WAN側IF,FGアドレス,VLAN,セグメント,クライアントアドレスモード,サービス,クライアントDNS,備考\n"
LIST = HEADER + """lan_wired,,1,10,10.1.10.0/24,dhcp,,,
lan_static,,1,1530,10.3.30.0/23,static,,192.0.2.54,
wan_a,sdwan_zone,6,,198.51.100.4/30,宛先のみ,,,
vpn_dialup01,,,,10.1.104.0/22,対象外,,,
sdwan_zone,,192.0.2.53,,,internet,dns(probe.example.com),,
sdwan_zone,,www.example.net,,,internet,ping,,
sdwan_zone,,www.example.net,,,internet,https,,
sdwan_zone,,www.example.net,,,internet,https(8443/tcp),,
sdwan_zone,,www.example.net,,,internet,tcp(22),,
"""
OLD_LIST = "送信元IF,送信元セグメント,宛先\nlan_wired,10.1.10.0/24,192.0.2.53\n"


def _write(tmp_path: Path, text: str, name: str = "list.csv", enc: str = "utf-8-sig") -> Path:
    p = tmp_path / name
    p.write_bytes(text.encode(enc))
    return p


@pytest.mark.parametrize("enc", ["utf-8-sig", "utf-8", "cp932"])
def test_is_testlist(tmp_path: Path, enc: str) -> None:
    assert is_testlist(_write(tmp_path, LIST, enc=enc))
    assert not is_testlist(_write(tmp_path, OLD_LIST, "old.csv", enc=enc))
    assert not is_testlist(_write(tmp_path, "", "empty.csv", enc="utf-8"))


def test_build_sources_and_jobs(tmp_path: Path) -> None:
    t = load_testlist(_write(tmp_path, LIST))
    sources = build_sources(t)
    assert [(s.interface, str(s.ip)) for s in sources] == [
        ("lan_wired", "10.1.10.128"),
        ("lan_static", "10.3.30.128"),  # static は試験で使うIP
    ]
    jobs = build_jobs(t, sources, 8443)
    wired = [(d, p.label) for s, d, p in jobs if s.interface == "lan_wired"]
    assert wired == [
        ("10.1.10.1", "icmp"), ("10.1.10.1", "tcp/8443"),  # 自セグメントのGWを含む
        ("10.3.30.1", "icmp"), ("10.3.30.1", "tcp/8443"),
        ("198.51.100.6", "icmp"),  # WAN IF は icmp のみ
        ("192.0.2.53", "udp/53"),
        ("www.example.net", "icmp"),  # FQDNはそのまま渡す
        ("www.example.net", "tcp/443"),
        ("www.example.net", "tcp/8443"),
        ("www.example.net", "tcp/22"),
    ]
    static = [(d, p.label) for s, d, p in jobs if s.interface == "lan_static"]
    assert static[0] == ("192.0.2.54", "udp/53") and static[1:] == wired
    # 対象外の行や、識別名/ゾーン名は送信元にも宛先にも使わない
    assert {s.interface for s, _, _ in jobs} == {"lan_wired", "lan_static"}
    assert not any(d.startswith("10.1.104.") for _, d, _ in jobs)


def test_dhcp_source_avoids_fg_address_and_destinations(tmp_path: Path) -> None:
    text = HEADER + ("lan_wired,,128,10,10.1.10.0/24,dhcp,,,\n"
                     "sdwan_zone,,10.1.10.129,,,internet,ping,,\n")
    sources = build_sources(load_testlist(_write(tmp_path, text)))
    assert str(sources[0].ip) == "10.1.10.127"


class FakeApi:
    def __init__(self, *, sport_error: bool = False) -> None:
        self.calls: list[dict[str, Any]] = []
        self.sport_error = sport_error

    def system_status(self) -> dict[str, Any]:
        return {"version": "v7.6.8", "results": {"hostname": "LAB_FW"}}

    def policies(self) -> dict[int, dict[str, Any]]:
        return {10: {"policyid": 10, "name": "LAN-to-any", "action": "accept", "status": "enable"}}

    def interface_names(self) -> set[str]:
        return {"lan_wired", "lan_static"}

    def zone_names(self) -> set[str]:
        return set()

    def admin_sport(self) -> int:
        if self.sport_error:
            raise ApiError("HTTP 403", status=403)
        return 8443

    def route_lookup(self, destination: str) -> dict[str, Any]:
        return {"success": True, "entries": [{"interface": "port1"}]}

    def policy_lookup(self, **kw: Any) -> dict[str, Any]:
        self.calls.append(kw)
        if kw["dest"] == "www.example.net" and kw.get("destport") == 22:
            return {"success": False, "error_code": "error_unresolved_dns"}
        return {"success": True, "match": True, "policy_id": 10}


class _Client:
    def close(self) -> None:
        pass


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: FakeApi, text: str, *extra: str) -> tuple[int, list]:
    monkeypatch.setattr(lookup_cmd, "make_api", lambda info, timeout: (_Client(), api))
    out = tmp_path / "out"
    code = cli.main(["lookup", "-f", str(_write(tmp_path, text)), "-t", "192.0.2.1", "-k", "k",
                     "--fginfo", str(tmp_path / "none"), "-d", str(out), *extra])
    # 結果は実行ごとのフォルダに出る(マトリクスのCSVは除く)
    files = [f for f in out.rglob("*.csv") if not f.name.endswith("_matrix.csv")]
    rows = list(csv.reader(files[0].read_text(encoding="utf-8-sig").splitlines())) if files else []
    return code, rows


def test_lookup_command_with_testlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi()
    code, rows = _run(tmp_path, monkeypatch, api, LIST)
    assert code == 1  # tcp/22 の2件を error_unresolved_dns にしている
    assert rows[0] == ["送信元IF", "送信元IP", "宛先IF", "宛先IP", "action", "PolicyID", "Policy名", "プロトコル"]
    assert len(rows) - 1 == 21 == len(api.calls)
    assert ["lan_wired", "10.1.10.128", "port1", "www.example.net", "accept", "10", "LAN-to-any", "tcp/443"] in rows
    assert sum(1 for r in rows if r[4] == "ERROR(error_unresolved_dns)") == 2
    icmp = next(c for c in api.calls if c["protocol"] == "icmp")
    assert icmp["icmptype"] == 8 and icmp["destport"] is None


def test_lookup_admin_sport_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, rows = _run(tmp_path, monkeypatch, FakeApi(sport_error=True), LIST)
    assert any(r[3] == "10.1.10.1" and r[7] == "tcp/443" for r in rows)


def test_lookup_rejects_protocol_option_with_testlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi()
    code, rows = _run(tmp_path, monkeypatch, api, LIST, "-P", "icmp")
    assert code == 2 and rows == [] and api.calls == []


def test_lookup_old_format_still_works(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi()
    code, rows = _run(tmp_path, monkeypatch, api, OLD_LIST, "-P", "icmp,tcp/443")
    assert code == 0
    assert [(r[3], r[7]) for r in rows[1:]] == [("192.0.2.53", "icmp"), ("192.0.2.53", "tcp/443")]
