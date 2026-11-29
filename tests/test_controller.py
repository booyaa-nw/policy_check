"""ProbeController のテスト(FG API・Agent はフェイク)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pytest

from policy_check.probe.agent import AddressResult, Agent, ProbeSpec, SegmentSpec
from policy_check.probe.controller import (
    EXIT_ABORTED,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_PRECHECK,
    EXIT_WARN,
    HostContext,
    ProbeController,
    ProbeOptions,
    merge_access,
)
from policy_check.probe.journal import Journal, config_diff, normalize_config
from policy_check.probe.probes import ProbeOutcome, Status
from policy_check.testlist import load_testlist

HEADER = "IF名,WAN側IF,FGアドレス,VLAN,セグメント,クライアントアドレスモード,サービス,クライアントDNS,備考\n"
LIST = HEADER + """lan_wired,,1,10,10.1.10.0/24,dhcp,,,
lan_static,,1,1530,10.3.30.0/23,static,,192.0.2.54,
Missing,,1,99,10.99.0.0/24,dhcp,,,
wan_a,sdwan_zone,6,,198.51.100.4/30,宛先のみ,,,
vpn_dialup01,,,,10.1.104.0/22,対象外,,,
sdwan_zone,,192.0.2.53,,,internet,dns(probe.example.com),,
sdwan_zone,,www.example.net,,,internet,ping,,
sdwan_zone,,www.example.net,,,internet,https(8443/tcp),,
"""

CONFIG = b"""#config-version=FGT60F-7.6.8-FW-build3744-250101:opmode=0:vdom=0:user=api
#conf_file_ver=123
#buildno=3744
config system admin
    edit "admin"
        set password ENC SH2abcdef
    next
end
"""


class FakeApi:
    def __init__(self) -> None:
        self.intfs: dict[str, dict[str, Any]] = {
            "lan_wired": {"name": "lan_wired", "ip": "10.1.10.1 255.255.255.0", "vlanid": 10, "type": "vlan",
                        "role": "lan", "allowaccess": "ping", "vdom": "root"},
            "lan_static": {"name": "lan_static", "ip": "10.3.30.1 255.255.254.0", "vlanid": 1530, "type": "vlan",
                         "role": "lan", "allowaccess": "ping https ssh", "vdom": "root"},
            "port1": {"name": "port1", "ip": "198.51.100.6 255.255.255.252", "vlanid": 0,
                          "type": "physical", "role": "wan", "allowaccess": "", "vdom": "root"},
        }
        self.calls: list[tuple[str, str]] = []
        self.backups = 0
        self.post_config = CONFIG
        self.fail_set: set[str] = set()

    def system_status(self) -> dict[str, Any]:
        return {"version": "v7.6.8", "build": 3744, "serial": "FGTTEST",
                "results": {"hostname": "LAB_FW", "model_name": "FortiGate"}}

    def interfaces(self) -> dict[str, dict[str, Any]]:
        return {k: dict(v) for k, v in self.intfs.items()}

    def sdwan_members(self) -> dict[str, str]:
        return {"port1": "sdwan_zone"}

    def sdwan_zones(self) -> set[str]:
        return {"sdwan_zone"}

    def zone_names(self) -> set[str]:
        return set()

    def admin_sport(self) -> int:
        return 8443

    def set_allowaccess(self, name: str, value: str) -> None:
        if name in self.fail_set:
            raise RuntimeError("PUT failed")
        self.calls.append((name, value))
        self.intfs[name]["allowaccess"] = value

    def backup_config(self) -> bytes:
        self.backups += 1
        if self.backups == 1:
            return CONFIG
        # 2回目以降: ENCの値だけ変わる(実機の挙動を模擬)
        return self.post_config.replace(b"SH2abcdef", b"SH2zzzzzz")

    def restore_config(self, data: bytes) -> dict[str, Any]:
        self.calls.append(("RESTORE", str(len(data))))
        return {}


class FakeAgent(Agent):
    def __init__(self, *, fail_on: str | None = None, interrupt_on: str | None = None) -> None:
        self.events: list[str] = []
        self.fail_on = fail_on
        self.interrupt_on = interrupt_on
        self.current: SegmentSpec | None = None

    def snapshot(self) -> dict[str, Any]:
        return {"exists": True, "alias": "vEthernet (probe)", "dhcp": True, "vlan_mode": "Untagged",
                "vlan_id": None, "metric": 25, "automatic_metric": True}

    def prepare(self) -> None:
        self.events.append("prepare")

    def configure(self, seg: SegmentSpec) -> AddressResult:
        self.events.append(f"configure {seg.if_name} vlan={seg.vlan} {seg.method}")
        if seg.if_name == self.interrupt_on:
            raise KeyboardInterrupt
        if seg.if_name == self.fail_on:
            raise RuntimeError("vlan switch failed")
        self.current = seg
        if seg.method == "dhcp":
            return AddressResult(True, "dhcp", ip="10.1.10.53", prefix=24, gateway="10.1.10.1",
                                 dns=["10.1.10.1"], detail="lease取得")
        return AddressResult(True, "static", ip=str(seg.static_ip.ip), prefix=23, gateway=str(seg.gateway),
                             dns=[str(d) for d in seg.client_dns], detail="static設定")

    def probe(self, spec: ProbeSpec) -> ProbeOutcome:
        self.events.append(f"probe {spec.kind} {spec.dst}:{spec.port} {spec.fqdn or ''}".strip())
        if spec.port == 8443 and spec.dst == "www.example.net":
            return ProbeOutcome(Status.TIMEOUT, "TCP接続無応答")
        return ProbeOutcome(Status.OK, "ok")

    def reset(self, original: dict[str, Any]) -> list[str]:
        self.events.append("reset")
        return []


def _ctx(**kw: Any) -> tuple[HostContext, list[str]]:
    log: list[str] = []
    base = dict(
        admin=True, vnic_name="probe",
        vnic_state=type("S", (), {"exists": True, "alias": "vEthernet (probe)", "switch": "ext"})(),
        mgmt_route={"ifindex": 7, "alias": "Wi-Fi", "nexthop": "0.0.0.0", "source": "192.168.100.111"},
        add_host_route=lambda d, i, n: log.append(f"add {d} {i} {n}") or True,
        remove_host_route=lambda d, i: log.append(f"del {d} {i}"),
    )
    base.update(kw)
    return HostContext(**base), log


def _make(tmp_path: Path, api: FakeApi, agent: Agent, *, confirm: bool = True, opts: ProbeOptions | None = None,
          **ctxkw: Any) -> tuple[ProbeController, list[str]]:
    p = tmp_path / "list.csv"
    p.write_text(LIST, encoding="utf-8-sig")
    ctx, routes = _ctx(**ctxkw)
    ctrl = ProbeController(api, agent, load_testlist(p), fg_host="192.168.100.201", base_dir=tmp_path / "out",
                           host_ctx=ctx, options=opts, confirm=lambda _m: confirm)
    return ctrl, routes


def _rows(out: Path) -> list[list[str]]:
    with (out / "probe_result.csv").open(encoding="utf-8-sig") as f:
        return list(csv.reader(f))


def test_merge_access() -> None:
    assert merge_access("ping ssh", ("https", "ping")) == "ping ssh https"
    assert merge_access("", ("ping",)) == "ping"


def test_normalize_config_masks_runtime_values() -> None:
    assert config_diff(CONFIG, CONFIG.replace(b"SH2abcdef", b"SH2other").replace(b"conf_file_ver=123",
                                                                                b"conf_file_ver=999")) == []
    text = "a\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nxxx\n-----END ENCRYPTED PRIVATE KEY-----\nb"
    assert normalize_config(text) == ["a", "<PEM masked>", "b"]
    assert config_diff(CONFIG, CONFIG + b"config x\nend\n")


def test_full_run(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    ctrl, routes = _make(tmp_path, api, agent)
    s = ctrl.run()
    out = s.out_dir
    assert s.exit_code == EXIT_OK, s
    assert out is not None and out.name.startswith("LAB_FW_")

    # allowaccess: 内部IFは https/ping を追加、WANは ping のみ。終了後は元に戻る
    assert api.calls[:2] == [("lan_wired", "ping https"), ("port1", "ping")]
    assert ("lan_static", "ping https ssh") not in api.calls[:2]  # 変更不要
    assert api.intfs["lan_wired"]["allowaccess"] == "ping"
    assert api.intfs["port1"]["allowaccess"] == ""
    assert routes == ["add 192.168.100.201 7 0.0.0.0", "del 192.168.100.201 7"]

    # 存在しないIF(Missing)は試験しない
    assert not any("Missing" in e for e in agent.events)
    assert agent.events[0] == "prepare" and agent.events[-1] == "reset"
    assert "configure lan_static vlan=1530 static" in agent.events

    rows = _rows(out)
    assert rows[0] == ["IF名", "VLAN", "取得方式", "取得IP", "GW", "DNS", "試験", "宛先", "結果", "詳細", "時刻",
                       "action", "PolicyID", "Policy名"]
    wired = [r for r in rows[1:] if r[0] == "lan_wired"]
    assert [(r[6], r[7], r[8]) for r in wired] == [
        ("dhcp", "", "OK"),
        ("dns", "probe.example.com@10.1.10.1", "OK"),
        ("ping", "10.1.10.1", "OK"),
        ("https", "10.1.10.1:8443", "OK"),
        ("ping", "10.3.30.1", "OK"),  # 他セグメントのFG IFもフルメッシュで試験する
        ("https", "10.3.30.1:8443", "OK"),
        ("ping", "198.51.100.6", "OK"),  # WAN IFは ping のみ
        ("dns", "probe.example.com@192.0.2.53", "OK"),
        ("ping", "www.example.net", "OK"),
        ("https", "www.example.net:8443", "TIMEOUT"),
    ]
    a13 = [r for r in rows[1:] if r[0] == "lan_static"]
    assert a13[0][2:6] == ["static", "10.3.30.128", "10.3.30.1", "192.0.2.54"]
    assert a13[1][7] == "probe.example.com@192.0.2.54"

    j = json.loads((out / "journal.json").read_text(encoding="utf-8"))
    assert j["state"] == "verified"
    assert j["allowaccess"] == {"lan_wired": "ping", "port1": ""}
    assert j["allowaccess_applied"] == []
    for f in ("backup_pre.conf", "backup_post.conf", "backup.diff", "precheck.csv", "probe_result.csv"):
        assert (out / f).is_file(), f
    assert s.diff_lines == 0

    pre = (out / "precheck.csv").read_text(encoding="utf-8-sig")
    assert "Missing" in pre and "NG" in pre


def test_segment_failure_continues_and_cleans_up(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent(fail_on="lan_wired")
    ctrl, _ = _make(tmp_path, api, agent)
    s = ctrl.run()
    rows = _rows(s.out_dir)
    wired = [r for r in rows[1:] if r[0] == "lan_wired"]
    assert wired[0][8] == "NG" and "vlan switch failed" in wired[0][9]
    assert all(r[8] == "SKIP" for r in wired[1:])
    assert any(r[0] == "lan_static" and r[8] == "OK" for r in rows[1:])
    assert api.intfs["lan_wired"]["allowaccess"] == "ping"
    assert s.exit_code == EXIT_OK


def test_interrupt_cleans_up(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent(interrupt_on="lan_static")
    ctrl, routes = _make(tmp_path, api, agent)
    s = ctrl.run()
    assert s.exit_code == EXIT_INTERRUPTED
    assert agent.events[-1] == "reset"
    assert api.intfs["lan_wired"]["allowaccess"] == "ping" and api.intfs["port1"]["allowaccess"] == ""
    assert routes[-1] == "del 192.168.100.201 7"


def test_restore_failure_is_reported_and_recoverable(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    ctrl, _ = _make(tmp_path, api, agent)
    real_set = api.set_allowaccess
    count = {"n": 0}

    def flaky(name: str, value: str) -> None:
        count["n"] += 1
        if count["n"] == 3:  # 1回目の復元(lan_wired)だけ失敗
            raise RuntimeError("PUT failed")
        real_set(name, value)

    api.set_allowaccess = flaky  # type: ignore[method-assign]
    s = ctrl.run()
    assert s.exit_code == EXIT_WARN
    assert s.cleanup_errors and "lan_wired" in s.cleanup_errors[0]
    assert api.intfs["lan_wired"]["allowaccess"] == "ping https"
    j = Journal.load(s.out_dir / "journal.json")
    assert j.data["state"] == "cleanup_failed"
    assert j.data["allowaccess_applied"] == ["lan_wired"]

    # --recover で戻せる
    api.set_allowaccess = real_set  # type: ignore[method-assign]
    agent2 = FakeAgent()
    ctx, _ = _ctx()
    rec = ProbeController(api, agent2, None, fg_host="192.168.100.201", base_dir=s.out_dir, host_ctx=ctx)  # type: ignore[arg-type]
    r = rec.recover(Journal.load(s.out_dir / "journal.json"))
    assert api.intfs["lan_wired"]["allowaccess"] == "ping"
    assert agent2.events == ["reset"]
    assert r.cleanup_errors == []
    assert Journal.load(s.out_dir / "journal.json").data["state"] == "verified"


def test_precheck_fatal_changes_nothing(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    ctrl, routes = _make(tmp_path, api, agent, admin=False)
    s = ctrl.run()
    assert s.exit_code == EXIT_PRECHECK
    assert api.calls == [] and agent.events == [] and routes == [] and api.backups == 0
    assert (s.out_dir / "precheck.csv").is_file()


def test_mgmt_route_through_vnic_is_fatal(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    ctrl, _ = _make(tmp_path, api, agent, mgmt_route={"ifindex": 9, "alias": "vEthernet (probe)"})
    assert ctrl.run().exit_code == EXIT_PRECHECK
    assert api.calls == []


def test_confirm_no_changes_nothing(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    ctrl, routes = _make(tmp_path, api, agent, confirm=False)
    assert ctrl.run().exit_code == EXIT_ABORTED
    assert api.calls == [] and agent.events == [] and routes == [] and api.backups == 0


def test_precheck_only(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    ctrl, _ = _make(tmp_path, api, agent, opts=ProbeOptions(precheck_only=True))
    s = ctrl.run()
    assert s.exit_code == EXIT_OK and api.calls == [] and agent.events == []
    assert not (s.out_dir / "backup_pre.conf").exists()


def test_diff_detected(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    api.post_config = CONFIG + b"config system interface\n    edit x\nend\n"
    ctrl, _ = _make(tmp_path, api, agent)
    s = ctrl.run()
    assert s.diff_lines and s.diff_lines > 0
    assert s.exit_code == EXIT_WARN
    assert "+config system interface" in (s.out_dir / "backup.diff").read_text(encoding="utf-8")


def test_full_restore_requires_confirm(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    ctrl, _ = _make(tmp_path, api, agent, opts=ProbeOptions(full_restore=True))
    ctrl.run()
    assert api.calls[-1][0] == "RESTORE"


@pytest.mark.parametrize("bad", ["", "{"])
def test_journal_load_errors(tmp_path: Path, bad: str) -> None:
    p = tmp_path / "journal.json"
    p.write_text(bad, encoding="utf-8")
    with pytest.raises(ValueError):
        Journal.load(p)


def test_api_error_in_precheck_is_recorded(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()

    def denied() -> dict[str, Any]:
        raise RuntimeError("認証/権限エラー(HTTP 401)")

    api.system_status = denied  # type: ignore[method-assign]
    ctrl, _ = _make(tmp_path, api, agent)
    s = ctrl.run()
    assert s.exit_code == EXIT_PRECHECK and api.calls == []
    assert s.out_dir.name.startswith("192.168.100.201_")
    assert "HTTP 401" in (s.out_dir / "precheck.csv").read_text(encoding="utf-8-sig")
