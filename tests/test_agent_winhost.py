"""LocalAgent / WinHost のテスト(PowerShell・Hyper-V は呼ばない)."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from typing import Any

import pytest

from policy_check.probe.agent import LocalAgent, ProbeSpec, SegmentSpec
from policy_check.probe.probes import Status
from policy_check.probe.winhost import HostError, VnicState, WinHost, ps_quote


# ----------------------------------------------------------------------
# WinHost.ps
# ----------------------------------------------------------------------
def _runner(stdout: str, rc: int = 0, stderr: str = ""):
    calls: list[list[str]] = []

    def run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, rc, stdout.encode("utf-8"), stderr.encode("utf-8"))

    return run, calls


def test_ps_quote() -> None:
    assert ps_quote("vEthernet (probe)") == "'vEthernet (probe)'"
    assert ps_quote("a'b") == "'a''b'"


def test_ps_ok_and_error() -> None:
    run, calls = _runner(json.dumps({"ok": True, "data": {"x": 1}}))
    h = WinHost("probe", runner=run)
    assert h.ps("@{x=1}") == {"x": 1}
    assert calls[0][0] == "powershell.exe" and "-NoProfile" in calls[0]

    run, _ = _runner("警告行\n" + json.dumps({"ok": False, "error": "権限がありません"}))
    with pytest.raises(HostError, match="権限"):
        WinHost("probe", runner=run).ps("x")

    run, _ = _runner("not json", rc=1, stderr="boom")
    with pytest.raises(HostError, match="解析できません"):
        WinHost("probe", runner=run).ps("x")


def test_ps_timeout() -> None:
    def run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(cmd, timeout)

    with pytest.raises(HostError, match="タイムアウト"):
        WinHost("probe", runner=run).ps("Start-Sleep 100", timeout=1)


def test_state_parsing() -> None:
    data = {"exists": True, "ifindex": 21, "switch": "ext", "vlan_mode": "Access", "vlan_id": 10, "dhcp": True,
            "metric": 9000, "automatic_metric": False,
            "addresses": [{"ip": "10.1.10.53", "prefix": 24, "origin": "Dhcp", "state": "Preferred"}],
            "gateways": ["10.1.10.1"], "dns": ["10.1.10.1"]}
    run, _ = _runner(json.dumps({"ok": True, "data": data}))
    st = WinHost("probe", runner=run).state()
    assert st.exists and st.alias == "vEthernet (probe)" and st.vlan_id == 10
    assert st.ipv4 == [ipaddress.IPv4Interface("10.1.10.53/24")]


# ----------------------------------------------------------------------
# LocalAgent (WinHost をフェイクに差し替え)
# ----------------------------------------------------------------------
class FakeHost:
    vnic = "probe"

    def __init__(self, *, dhcp_addr: str | None = "10.1.10.53", dup: set[str] | None = None) -> None:
        self.log: list[str] = []
        self.dhcp_addr = dhcp_addr
        self.dup = dup or set()
        self.addr: tuple[str, int, str] | None = None  # ip, prefix, state

    def state(self) -> VnicState:
        addrs = []
        if self.addr:
            addrs.append({"ip": self.addr[0], "prefix": self.addr[1], "state": self.addr[2]})
        return VnicState(exists=True, alias="vEthernet (probe)", addresses=addrs,
                         gateways=["10.1.10.1"] if self.addr and not self.addr[0].startswith("169.") else [],
                         dns=["10.1.10.1"] if self.addr else [])

    def set_metric(self, m: Any, automatic: bool = False) -> None:
        self.log.append(f"metric {m} auto={automatic}")

    def set_vlan(self, v: int) -> None:
        self.log.append(f"vlan {v}")

    def restore_vlan(self, mode: str, vid: Any) -> None:
        self.log.append(f"restore_vlan {mode} {vid}")

    def dhcp_release(self) -> None:
        self.log.append("release")

    def enable_dhcp(self) -> None:
        self.log.append("enable_dhcp")
        self.addr = None

    def dhcp_renew(self, timeout: float = 60) -> tuple[bool, str]:
        self.log.append("renew")
        if self.dhcp_addr:
            self.addr = (self.dhcp_addr, 24, "Preferred")
            return True, ""
        self.addr = ("169.254.1.2", 16, "Preferred")
        return False, "DHCPサーバーに接続できません"

    def wait_address(self, ip: str | None = None, *, timeout: float = 15, interval: float = 1) -> VnicState:
        if ip and ip in self.dup:
            raise HostError(f"{ip} は重複しています(DADで検出)")
        return self.state()

    def set_static(self, ip: ipaddress.IPv4Interface, gw: str | None, dns: list[str]) -> None:
        self.log.append(f"static {ip} gw={gw} dns={','.join(dns)}")
        self.addr = (str(ip.ip), ip.network.prefixlen, "Preferred")

    def clear_dns_cache(self) -> None:
        self.log.append("clear_dns")


def _seg(method: str = "dhcp", **kw: Any) -> SegmentSpec:
    base: dict[str, Any] = dict(if_name="lan_wired", vlan=10, method=method,
                                segment=ipaddress.IPv4Network("10.1.10.0/24"),
                                gateway=ipaddress.IPv4Address("10.1.10.1"))
    base.update(kw)
    return SegmentSpec(**base)


def test_dhcp_and_release_before_next_vlan() -> None:
    h = FakeHost()
    a = LocalAgent(h)  # type: ignore[arg-type]
    r = a.configure(_seg())
    assert r.ok and r.ip == "10.1.10.53" and r.gateway == "10.1.10.1" and r.warnings == []
    assert h.log == ["vlan 10", "enable_dhcp", "renew", "clear_dns"]
    h.log.clear()
    a.configure(_seg(vlan=11))
    assert h.log[:2] == ["release", "vlan 11"]  # 切替前に release


def test_dhcp_apipa_is_ng() -> None:
    h = FakeHost(dhcp_addr=None)
    r = LocalAgent(h).configure(_seg())  # type: ignore[arg-type]
    assert not r.ok and "APIPA" in r.detail
    assert LocalAgent(h).probe(ProbeSpec("ping", "10.1.10.1")).status is Status.SKIP  # type: ignore[arg-type]


def test_static_duplicate_retries_next_candidate() -> None:
    h = FakeHost(dup={"10.3.30.128"})
    seg = _seg("static", if_name="lan_static", vlan=1530, segment=ipaddress.IPv4Network("10.3.30.0/23"),
               gateway=ipaddress.IPv4Address("10.3.30.1"),
               static_ip=ipaddress.IPv4Interface("10.3.30.128/23"), static_auto=True,
               client_dns=(ipaddress.IPv4Address("192.0.2.54"),))
    r = LocalAgent(h).configure(seg)  # type: ignore[arg-type]
    assert r.ok and r.ip == "10.3.30.129" and "重複回避" in r.detail
    assert "static 10.3.30.128/23 gw=10.3.30.1 dns=192.0.2.54" in h.log


def test_static_fixed_duplicate_is_ng() -> None:
    h = FakeHost(dup={"10.3.30.31"})
    seg = _seg("static", segment=ipaddress.IPv4Network("10.3.30.0/23"),
               gateway=ipaddress.IPv4Address("10.3.30.1"),
               static_ip=ipaddress.IPv4Interface("10.3.30.31/23"), static_auto=False)
    r = LocalAgent(h).configure(seg)  # type: ignore[arg-type]
    assert not r.ok and "重複" in r.detail


def test_static_without_client_dns_uses_gateway() -> None:
    h = FakeHost()
    seg = _seg("static", static_ip=ipaddress.IPv4Interface("10.1.10.128/24"), static_auto=True)
    r = LocalAgent(h).configure(seg)  # type: ignore[arg-type]
    assert r.dns == ["10.1.10.1"]


def test_reset_restores_snapshot() -> None:
    h = FakeHost()
    a = LocalAgent(h)  # type: ignore[arg-type]
    a.configure(_seg())
    h.log.clear()
    orig = {"exists": True, "alias": "vEthernet (probe)", "dhcp": True, "vlan_mode": "Untagged", "vlan_id": None,
            "metric": 25, "automatic_metric": True, "addresses": [], "gateways": [], "dns": []}
    assert a.reset(orig) == []
    assert h.log == ["release", "enable_dhcp", "restore_vlan Untagged None", "metric 25 auto=True"]


def test_reset_static_original_and_continues_on_error() -> None:
    h = FakeHost()

    def boom(*a: Any) -> None:
        raise HostError("vlan error")

    h.restore_vlan = boom  # type: ignore[method-assign]
    orig = {"exists": True, "dhcp": False, "vlan_mode": "Access", "vlan_id": 5, "metric": 9000,
            "automatic_metric": False, "addresses": [{"ip": "192.168.50.10", "prefix": 24}],
            "gateways": ["192.168.50.1"], "dns": ["192.168.50.1"]}
    errors = LocalAgent(h).reset(orig)  # type: ignore[arg-type]
    assert errors == ["VLAN復元: vlan error"]
    assert "static 192.168.50.10/24 gw=192.168.50.1 dns=192.168.50.1" in h.log
    assert h.log[-1] == "metric 9000 auto=False"  # VLAN失敗後も続行
