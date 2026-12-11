"""`policy_check setup` のテスト(PowerShell・Hyper-V は呼ばない)."""

from __future__ import annotations

from typing import Any

import pytest

from policy_check.probe.controller import EXIT_ABORTED, EXIT_INPUT, EXIT_OK, EXIT_PRECHECK, EXIT_WARN
from policy_check.probe.winhost import HostError
from policy_check.setup import hostnet
from policy_check.setup.command import (
    SetupSession,
    format_driver_warning,
    format_status,
)
from policy_check.setup.hostnet import (
    NicInfo,
    diagnose,
    nic_choices,
    parse_snapshot,
    plan_bind,
    plan_unbind,
)

SW, VN = "booyaa-sw", "probe"
G_USB = "{11111111-1111-1111-1111-111111111111}"
G_PCI = "{22222222-2222-2222-2222-222222222222}"
G_WIFI = "{33333333-3333-3333-3333-333333333333}"


def nic(name: str, desc: str, guid: str, **kw: Any) -> dict[str, Any]:
    d = {"name": name, "description": desc, "status": "Up", "media": "802.3", "guid": guid,
         "pnp_id": "PCI\\VEN_0000&DEV_0000\\1", "manufacturer": "Example", "driver_provider": "Example",
         "driver_version": "1.0.0.0", "driver_date": "2024-01-01", "ms_tcpip": True, "ms_tcpip6": True,
         "vms_pp": False, "dhcp": True, "ipv4": ["192.0.2.10/24"], "gateways": [],
         "vlan_id_prop": None, "prio_vlan": None, "has_default_route": False}
    d.update(kw)
    return d


def data(**kw: Any) -> dict[str, Any]:
    d: dict[str, Any] = {
        "hyperv_cmdlets": True, "vmms": {"status": "Running", "start": "Automatic"},
        "nics": [
            nic("イーサネット 2", "Generic USB Ethernet Adapter", G_USB, pnp_id="USB\\VID_1234&PID_5678\\0001",
                driver_provider="Microsoft", vlan_id_prop="", prio_vlan=3),
            nic("イーサネット", "Generic PCIe Ethernet", G_PCI, has_default_route=True, gateways=["192.0.2.1"]),
            nic("Wi-Fi", "Generic Wireless", G_WIFI, media="Native 802.11"),
        ],
        "switches": [], "mgmt_vnics": [], "veth": [],
    }
    d.update(kw)
    return d


def switch(name: str = "booyaa-sw", guid: str = G_USB, typ: str = "External", mgmt: bool = True) -> dict[str, Any]:
    return {"name": name, "type": typ, "desc": "Generic USB Ethernet Adapter", "guids": [guid], "mgmt": mgmt}


def bound_data(**kw: Any) -> dict[str, Any]:
    d = data(switches=[switch()], mgmt_vnics=[{"name": "probe", "switch": "booyaa-sw"}],
             veth=[{"name": "vEthernet (probe)", "status": "Up"}])
    d["nics"][0]["vms_pp"] = True
    d.update(kw)
    return d


# ----------------------------------------------------------------------
# 状態の解析
# ----------------------------------------------------------------------
def test_parse_snapshot_basic() -> None:
    snap = parse_snapshot(bound_data())
    usb = snap.nic("イーサネット 2")
    assert usb is not None and usb.is_usb and usb.hw_id == "VID_1234&PID_5678"
    sw = snap.switch("booyaa-sw")
    assert sw is not None and snap.nic_of_switch(sw) is usb
    assert snap.switch_of_nic(usb) is sw
    assert snap.switch_of_nic(snap.nics[1]) is None
    assert snap.mgmt_vnics == {"probe": "booyaa-sw"}
    assert snap.veth_alias("probe") == "vEthernet (probe)"


def test_parse_snapshot_single_item_is_dict() -> None:
    """PowerShellは要素が1つの配列を単体で返すことがある."""
    d = bound_data()
    d["nics"] = d["nics"][0]
    d["switches"] = d["switches"][0]
    d["mgmt_vnics"] = d["mgmt_vnics"][0]
    d["veth"] = d["veth"][0]
    d["nics"]["ipv4"] = "192.0.2.10/24"
    snap = parse_snapshot(d)
    assert len(snap.nics) == 1 and snap.nics[0].ipv4 == ("192.0.2.10/24",)
    assert len(snap.switches) == 1 and snap.mgmt_vnics == {"probe": "booyaa-sw"} and len(snap.veth) == 1


def test_parse_snapshot_guid_normalization_and_description_fallback() -> None:
    d = data(switches=[{"name": "probe", "type": "External", "desc": "Generic PCIe Ethernet", "guids": [],
                        "mgmt": True}])
    snap = parse_snapshot(d)
    sw = snap.switch("probe")
    assert sw is not None
    owner = snap.nic_of_switch(sw)
    assert owner is not None and owner.name == "イーサネット"
    # GUIDは波括弧・大小文字に依らず一致する
    d = data(switches=[switch(guid=G_USB.strip("{}").upper())])
    snap = parse_snapshot(d)
    owner = snap.nic_of_switch(snap.switches[0])
    assert owner is not None and owner.name == "イーサネット 2"


def test_nic_properties() -> None:
    assert NicInfo("a", vlan_id_prop=None).vlan_prop_set is False
    assert NicInfo("a", vlan_id_prop="").vlan_prop_set is False
    assert NicInfo("a", vlan_id_prop="0").vlan_prop_set is False
    assert NicInfo("a", vlan_id_prop="100").vlan_prop_set is True
    assert NicInfo("a", prio_vlan=3).vlan_tag_enabled is True
    assert NicInfo("a", prio_vlan=2).vlan_tag_enabled is True
    assert NicInfo("a", prio_vlan=1).vlan_tag_enabled is False
    assert NicInfo("a", prio_vlan=None).vlan_tag_enabled is None
    assert NicInfo("a", media="Native 802.11").is_wireless
    assert NicInfo("a", status="Disabled").is_disabled


# ----------------------------------------------------------------------
# 診断
# ----------------------------------------------------------------------
def test_diagnose_healthy() -> None:
    assert diagnose(parse_snapshot(bound_data()), SW, VN) == []


def test_diagnose_hyperv_missing_is_fatal_with_manual() -> None:
    issues = diagnose(parse_snapshot(data(hyperv_cmdlets=False)), SW, VN)
    assert len(issues) == 1 and issues[0].fatal and issues[0].step is None
    assert "Microsoft-Hyper-V-All" in issues[0].manual


@pytest.mark.parametrize("start, expect_set_service", [("Manual", False), ("Disabled", True)])
def test_diagnose_vmms_stopped(start: str, expect_set_service: bool) -> None:
    issues = diagnose(parse_snapshot(data(vmms={"status": "Stopped", "start": start})), SW, VN)
    assert len(issues) == 1 and issues[0].fatal and issues[0].step is not None
    script = issues[0].step.script
    assert "Start-Service -Name vmms" in script
    assert ("Set-Service -Name vmms -StartupType Automatic" in script) is expect_set_service


def test_diagnose_vm_error() -> None:
    issues = diagnose(parse_snapshot(data(vm_error="権限がありません")), SW, VN)
    assert issues[0].fatal and "権限がありません" in issues[0].message


def test_diagnose_no_switch() -> None:
    issues = diagnose(parse_snapshot(data()), SW, VN)
    assert len(issues) == 1 and not issues[0].fatal and issues[0].step is None
    assert "ありません" in issues[0].message


def test_diagnose_vms_pp_disabled_and_nic_disabled_and_veth_disabled() -> None:
    d = bound_data(veth=[{"name": "vEthernet (probe)", "status": "Disabled"}])
    d["nics"][0]["vms_pp"] = False
    d["nics"][0]["status"] = "Disabled"
    scripts = [i.step.script for i in diagnose(parse_snapshot(d), SW, VN) if i.step]
    assert any("Enable-NetAdapter -Name 'イーサネット 2'" in s for s in scripts)
    assert any("Enable-NetAdapterBinding -Name 'イーサネット 2' -ComponentID vms_pp" in s for s in scripts)
    assert any("Enable-NetAdapter -Name 'vEthernet (probe)'" in s for s in scripts)


def test_diagnose_mgmt_vnic_missing() -> None:
    d = bound_data(mgmt_vnics=[], veth=[])
    issues = diagnose(parse_snapshot(d), SW, VN)
    assert len(issues) == 1 and issues[0].step is not None
    assert "Add-VMNetworkAdapter -ManagementOS -Name 'probe' -SwitchName 'booyaa-sw'" in issues[0].step.script


def test_diagnose_vnic_on_old_switch() -> None:
    """旧版の構成(vSwitch「probe」に試験vNIC「probe」)からの移行."""
    d = data(switches=[switch(name="probe")], mgmt_vnics=[{"name": "probe", "switch": "probe"}])
    issues = diagnose(parse_snapshot(d), SW, VN)
    assert len(issues) == 1 and "旧版" in issues[0].message


def test_diagnose_vnic_on_other_switch_is_reconnected() -> None:
    d = bound_data(switches=[switch(), switch(name="probe", guid=G_PCI)],
                   mgmt_vnics=[{"name": "probe", "switch": "probe"}])
    issues = diagnose(parse_snapshot(d), SW, VN)
    assert any(i.step and "Connect-VMNetworkAdapter -ManagementOS -Name 'probe' -SwitchName 'booyaa-sw'"
               in i.step.script for i in issues)


def test_diagnose_internal_switch_is_reported() -> None:
    d = data(switches=[switch(typ="Internal")], mgmt_vnics=[{"name": "probe", "switch": "booyaa-sw"}])
    msgs = [i.message for i in diagnose(parse_snapshot(d), SW, VN)]
    assert any("Internal" in m for m in msgs)


# ----------------------------------------------------------------------
# バインド / 解除の手順
# ----------------------------------------------------------------------
def test_plan_bind_new_switch() -> None:
    snap = parse_snapshot(data())
    steps = plan_bind(snap, snap.nics[0], SW, VN)
    assert [s.script for s in steps] == [
        "New-VMSwitch -Name 'booyaa-sw' -NetAdapterName 'イーサネット 2' -AllowManagementOS $false | Out-Null",
        "Add-VMNetworkAdapter -ManagementOS -Name 'probe' -SwitchName 'booyaa-sw'",
    ]
    assert steps[0].timeout >= 300


def test_plan_bind_existing_shared_switch_only_adds_vnic() -> None:
    """test_pc_setting が作った vSwitch(booyaa-sw)に、試験vNIC だけを追加する."""
    d = bound_data(mgmt_vnics=[{"name": "booyaa-v10", "switch": "booyaa-sw"}])
    snap = parse_snapshot(d)
    steps = plan_bind(snap, snap.nics[0], SW, VN)
    assert [s.script for s in steps] == ["Add-VMNetworkAdapter -ManagementOS -Name 'probe' -SwitchName 'booyaa-sw'"]


def test_plan_bind_resets_phys_vlan_and_enables_priority_vlan() -> None:
    d = data()
    d["nics"][0].update(vlan_id_prop="100", prio_vlan=0, status="Disabled")
    snap = parse_snapshot(d)
    steps = plan_bind(snap, snap.nics[0], SW, VN)
    scripts = [s.script for s in steps]
    assert scripts[0].startswith("Enable-NetAdapter")
    assert "Reset-NetAdapterAdvancedProperty -Name 'イーサネット 2' -DisplayName $p.DisplayName" in scripts[1]
    assert "-RegistryKeyword '*PriorityVLANTag' -RegistryValue 3" in scripts[2]
    # アダプタが再起動する手順の後、vSwitch を作る前に戻るのを待つ
    assert "Get-NetAdapter -Name 'イーサネット 2'" in scripts[3] and "Start-Sleep" in scripts[3]
    assert scripts[-2].startswith("New-VMSwitch") and scripts[-1].startswith("Add-VMNetworkAdapter")
    assert len(scripts) == 6


def test_plan_bind_no_change_when_already_bound() -> None:
    snap = parse_snapshot(bound_data())
    assert plan_bind(snap, snap.nics[0], SW, VN) == []


def test_plan_bind_rebinds_existing_switch_to_another_nic() -> None:
    snap = parse_snapshot(bound_data())
    steps = plan_bind(snap, snap.nics[1], SW, VN)
    assert [s.script.split(" ")[0] for s in steps] == ["Set-VMSwitch"]
    assert "-NetAdapterName 'イーサネット'" in steps[0].script
    assert "AllowManagementOS" not in steps[0].script  # $false にするとほかの仮想NICが消える


def test_plan_bind_quotes_names() -> None:
    d = data()
    d["nics"][0]["name"] = "NIC'1"
    snap = parse_snapshot(d)
    assert "-NetAdapterName 'NIC''1'" in plan_bind(snap, snap.nics[0], SW, VN)[0].script


def test_wait_steps_quote_nic_name_in_throw_message() -> None:
    """NIC名に ' があっても throw のメッセージが壊れない(以前は構文エラーになった)."""
    d = data()
    d["nics"][0].update(name="NIC'1", status="Disabled")
    snap = parse_snapshot(d)
    wait = next(s for s in plan_bind(snap, snap.nics[0], SW, VN) if "Start-Sleep" in s.script)
    assert "throw 'アダプタ「NIC''1」が使える状態に戻りませんでした'" in wait.script
    wait = next(s for s in plan_unbind(snap, SW, snap.nics[0], VN) if "Get-NetIPInterface" in s.script)
    assert "throw 'アダプタ「NIC''1」の IPv4 インターフェイスが戻りませんでした'" in wait.script


def test_plan_unbind_full() -> None:
    d = bound_data()
    d["nics"][0].update(vlan_id_prop="100", dhcp=False, ipv4=["192.0.2.50/24"], gateways=["192.0.2.1"])
    snap = parse_snapshot(d)
    sw = snap.switch(SW)
    assert sw is not None
    steps = plan_unbind(snap, SW, snap.nic_of_switch(sw), VN)
    scripts = [s.script or " ".join(s.exe) for s in steps]
    assert scripts[0] == "Remove-VMNetworkAdapter -ManagementOS -Name 'probe'"
    assert scripts[1] == "Remove-VMSwitch -Name 'booyaa-sw' -Force"
    assert any("Enable-NetAdapterBinding -Name 'イーサネット 2' -ComponentID ms_tcpip,ms_tcpip6" in s for s in scripts)
    assert any("Disable-NetAdapterBinding" in s and "vms_pp" in s for s in scripts)
    assert any("Reset-NetAdapterAdvancedProperty" in s for s in scripts)
    assert any("-Dhcp Enabled" in s and "-ResetServerAddresses" in s and "Remove-NetIPAddress" in s for s in scripts)
    # DHCP を設定したところで終わる(LAN ケーブルを外していることが多いので、アドレスの取得は待たない)
    assert "-Dhcp Enabled" in scripts[-1] and not any(s.startswith("ipconfig") for s in scripts)
    # Remove-VMSwitch の後にアダプタ、DHCP設定の前に IPv4 インターフェイスの復帰を待つ
    assert "Get-NetAdapter -Name 'イーサネット 2'" in scripts[2]
    dhcp = next(i for i, s in enumerate(scripts) if "-Dhcp Enabled" in s)
    assert "Get-NetIPInterface -InterfaceAlias 'イーサネット 2'" in scripts[dhcp - 1] and "throw" in scripts[dhcp - 1]
    assert dhcp > next(i for i, s in enumerate(scripts) if "Reset-NetAdapterAdvancedProperty" in s)
    assert "'RegVlanID','VlanID'" in next(s for s in scripts if "Reset-NetAdapterAdvancedProperty" in s)
    assert not any(s.ignore_error for s in steps)


def test_plan_unbind_keeps_shared_switch() -> None:
    """vSwitch に test_pc_setting の仮想NICが残っていれば、試験vNIC だけを消す."""
    d = bound_data(mgmt_vnics=[{"name": "probe", "switch": "booyaa-sw"}, {"name": "booyaa-v10", "switch": "booyaa-sw"}])
    snap = parse_snapshot(d)
    steps = plan_unbind(snap, SW, snap.nics[0], VN)
    assert steps[0].script == "Remove-VMNetworkAdapter -ManagementOS -Name 'probe'"
    assert not any("Remove-VMSwitch" in s.script or "Dhcp" in s.script for s in steps)
    assert "booyaa-v10" in steps[-1].desc


def test_plan_unbind_without_switch_only_initializes_nic() -> None:
    snap = parse_snapshot(data())
    steps = plan_unbind(snap, SW, snap.nics[0], VN)
    assert not any("Remove-VMSwitch" in s.script for s in steps)
    assert plan_unbind(snap, SW, None, VN) == []


def test_plan_unbind_internal_switch_removes_only() -> None:
    snap = parse_snapshot(data(switches=[switch(typ="Internal")]))
    steps = plan_unbind(snap, SW, None, VN)
    assert len(steps) == 1 and "Remove-VMSwitch" in steps[0].script


# ----------------------------------------------------------------------
# NICの選択肢
# ----------------------------------------------------------------------
def test_nic_choices() -> None:
    d = data(switches=[switch(name="other", guid=G_PCI)])
    d["nics"][1]["has_default_route"] = True
    ch = {c.nic.name: c for c in nic_choices(parse_snapshot(d), SW)}
    assert ch["イーサネット 2"].selectable and any("Windows標準" in n for n in ch["イーサネット 2"].notes)
    assert not ch["Wi-Fi"].selectable
    assert not ch["イーサネット"].selectable and "other" in ch["イーサネット"].notes[0]
    d = data()
    ch = {c.nic.name: c for c in nic_choices(parse_snapshot(d), SW)}
    assert ch["イーサネット"].selectable and any("デフォルトゲートウェイ" in n for n in ch["イーサネット"].notes)


# ----------------------------------------------------------------------
# 表示
# ----------------------------------------------------------------------
def test_driver_warning_lists_usb_nic() -> None:
    text = "\n".join(format_driver_warning(parse_snapshot(data())))
    assert "最新ドライバー" in text and "イーサネット 2" in text and "VID_1234&PID_5678" in text
    assert "Windows標準のドライバー" in text and "1.0.0.0" in text and "2024-01-01" in text
    assert "イーサネット  " not in text.replace("イーサネット 2", "")  # 非USBのNICは載せない


def test_driver_warning_without_usb() -> None:
    d = data()
    d["nics"] = d["nics"][1:]
    assert "USB接続のNICは見つかりませんでした" in "\n".join(format_driver_warning(parse_snapshot(d)))


def test_format_status() -> None:
    text = "\n".join(format_status(parse_snapshot(bound_data()), SW, VN))
    assert "vmms" in text and "バインド先の物理NIC: イーサネット 2" in text and "vEthernet (probe)」: あり(Up)" in text
    text = "\n".join(format_status(parse_snapshot(data()), SW, VN))
    assert "[vSwitch「booyaa-sw」]\n  なし" in text
    assert "Hyper-V が有効になっていません" in "\n".join(format_status(parse_snapshot(data(hyperv_cmdlets=False)), SW, VN))
    d = data()
    d["nics"][0].update(vlan_id_prop="100", prio_vlan=1)
    text = "\n".join(format_status(parse_snapshot(d), SW, VN))
    assert "VLAN ID(100)" in text and "Priority & VLAN が無効" in text


# ----------------------------------------------------------------------
# セッション(操作の流れ)
# ----------------------------------------------------------------------
class FakeHost:
    def __init__(self, snapshots: list[dict[str, Any]], *, fail: str = "", exe_rc: int = 0) -> None:
        self.snapshots = list(snapshots)
        self.fail = fail
        self.exe_rc = exe_rc
        self.scripts: list[str] = []
        self.exes: list[list[str]] = []

    def ps(self, script: str, *, timeout: float = 60.0) -> Any:
        if script == hostnet.SNAPSHOT_SCRIPT:
            return self.snapshots.pop(0) if len(self.snapshots) > 1 else self.snapshots[0]
        self.scripts.append(script)
        if self.fail and self.fail in script:
            raise HostError("失敗しました")
        return None

    def run_exe(self, args: list[str], *, timeout: float = 90.0) -> tuple[int, str]:
        self.exes.append(args)
        return self.exe_rc, "DHCP サーバーに接続できません" if self.exe_rc else ""


class FakeIO:
    def __init__(self, answers: list[str] | None = None) -> None:
        self.answers = list(answers or [])
        self.out: list[str] = []
        self.prompts: list[str] = []

    def say(self, text: str = "") -> None:
        self.out.append(text)

    def ask(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.answers.pop(0) if self.answers else ""

    @property
    def text(self) -> str:
        return "\n".join(self.out)


def session(host: FakeHost, io: FakeIO, *, yes: bool = False, interactive: bool = True) -> SetupSession:
    return SetupSession(host, SW, io, assume_yes=yes, interactive=interactive, vnic=VN)  # type: ignore[arg-type]


def test_status_action_shows_driver_warning_first() -> None:
    host, io = FakeHost([data()]), FakeIO()
    assert session(host, io).run("status", None) == EXIT_OK
    assert io.text.index("[注意] USB接続のNIC") < io.text.index("[Hyper-V]")
    assert host.scripts == [] and host.exes == []


def test_non_interactive_without_action_only_shows_status() -> None:
    host, io = FakeHost([data()]), FakeIO()
    assert session(host, io, interactive=False).run(None, None) == EXIT_OK
    assert io.prompts == [] and host.scripts == []


def test_bind_interactive_choose_and_confirm() -> None:
    host, io = FakeHost([data(), bound_data()]), FakeIO(["1", "y"])
    assert session(host, io).run("bind", None) == EXIT_OK
    assert host.scripts == [
        "New-VMSwitch -Name 'booyaa-sw' -NetAdapterName 'イーサネット 2' -AllowManagementOS $false | Out-Null",
        "Add-VMNetworkAdapter -ManagementOS -Name 'probe' -SwitchName 'booyaa-sw'",
    ]
    assert "Windows標準ドライバー" in io.text  # 確認画面の注意
    assert "バインド先の物理NIC: イーサネット 2" in io.text  # 実行後の状態


def test_bind_wireless_nic_cannot_be_chosen() -> None:
    host, io = FakeHost([data()]), FakeIO(["3", "q"])
    assert session(host, io).run("bind", None) == EXIT_ABORTED
    assert "無線" in io.text and host.scripts == []


def test_bind_declined() -> None:
    host, io = FakeHost([data()]), FakeIO(["1", "n"])
    assert session(host, io).run("bind", None) == EXIT_ABORTED
    assert host.scripts == []


def test_bind_with_nic_option_and_yes() -> None:
    host, io = FakeHost([data(), bound_data()]), FakeIO()
    assert session(host, io, yes=True, interactive=False).run("bind", "イーサネット 2") == EXIT_OK
    assert len(host.scripts) == 2 and io.prompts == []


def test_bind_non_interactive_requires_yes() -> None:
    host, io = FakeHost([data()]), FakeIO()
    assert session(host, io, interactive=False).run("bind", "イーサネット 2") == EXIT_ABORTED
    assert host.scripts == [] and "--yes" in io.text


@pytest.mark.parametrize("nic_name, text", [("存在しない", "見つかりません"), ("Wi-Fi", "選べません")])
def test_bind_invalid_nic_option(nic_name: str, text: str) -> None:
    host, io = FakeHost([data()]), FakeIO()
    assert session(host, io, yes=True).run("bind", nic_name) == EXIT_INPUT
    assert text in io.text and host.scripts == []


def test_bind_stops_at_hyperv_missing() -> None:
    host, io = FakeHost([data(hyperv_cmdlets=False)]), FakeIO()
    assert session(host, io, yes=True).run("bind", "イーサネット 2") == EXIT_PRECHECK
    assert "Microsoft-Hyper-V-All" in io.text and host.scripts == []


def test_bind_step_failure_stops_and_reports() -> None:
    host, io = FakeHost([data()], fail="New-VMSwitch"), FakeIO()
    assert session(host, io, yes=True).run("bind", "イーサネット 2") == EXIT_WARN
    assert "[エラー]" in io.text


def test_unbind_removes_switch_and_resets_nic() -> None:
    host, io = FakeHost([bound_data(), data()]), FakeIO(["y"])
    assert session(host, io).run("unbind", None) == EXIT_OK
    assert host.scripts[:2] == ["Remove-VMNetworkAdapter -ManagementOS -Name 'probe'",
                                "Remove-VMSwitch -Name 'booyaa-sw' -Force"]
    assert host.exes == []  # DHCP の取得は待たない
    assert "probe --recover" in io.text


def test_unbind_shows_previous_static_settings() -> None:
    d = bound_data()
    d["nics"][0].update(dhcp=False, ipv4=["192.0.2.50/24"], gateways=["192.0.2.1"])
    host, io = FakeHost([d, data()]), FakeIO()
    assert session(host, io, yes=True).run("unbind", None) == EXIT_OK
    assert "固定 192.0.2.50/24 / GW 192.0.2.1" in io.text


def test_unbind_without_switch_chooses_nic() -> None:
    host, io = FakeHost([data(), data()]), FakeIO(["1", "y"])
    assert session(host, io).run("unbind", None) == EXIT_OK
    assert not any("Remove-VMSwitch" in s for s in host.scripts)
    assert any("-Dhcp Enabled" in s for s in host.scripts)


def test_unbind_rejects_nic_bound_to_other_switch() -> None:
    d = data(switches=[switch(name="other")])
    host, io = FakeHost([d]), FakeIO()
    assert session(host, io, yes=True).run("unbind", "イーサネット 2") == EXIT_INPUT
    assert "--switch other" in io.text and host.scripts == []


def test_enable_fixes_issues_after_confirmation() -> None:
    d = bound_data(veth=[{"name": "vEthernet (probe)", "status": "Disabled"}])
    host, io = FakeHost([d, bound_data()]), FakeIO(["y"])
    assert session(host, io).run("enable", None) == EXIT_OK
    assert host.scripts == ["Enable-NetAdapter -Name 'vEthernet (probe)' -Confirm:$false"]


def test_enable_nothing_to_do() -> None:
    host, io = FakeHost([bound_data()]), FakeIO()
    assert session(host, io).run("enable", None) == EXIT_OK
    assert "無効になっているものはありません" in io.text


def test_menu_flow_status_then_quit() -> None:
    host, io = FakeHost([data(), data()]), FakeIO(["x", "1", "q"])
    assert session(host, io).run(None, None) == EXIT_OK
    assert "1〜4 か q を入力してください" in io.text


def test_snapshot_failure_aborts() -> None:
    class Bad(FakeHost):
        def ps(self, script: str, *, timeout: float = 60.0) -> Any:
            raise HostError("応答なし")

    io = FakeIO()
    assert session(Bad([data()]), io).run("status", None) == EXIT_PRECHECK
    assert "応答なし" in io.text


def test_cli_registers_setup() -> None:
    from policy_check.cli import _normalize_argv, build_parser

    args = build_parser().parse_args(_normalize_argv(["setup", "--action", "bind", "--nic", "x", "-y", "--name", "v"]))
    assert (args.action, args.nic, args.yes, args.vnic) == ("bind", "x", True, "v")
    assert args.debug_log is None and args.verbose is False  # main() が setup_logging で参照する
    assert build_parser().parse_args(["setup"]).vnic == "probe"
    assert build_parser().parse_args(["setup"]).switch == "booyaa-sw"
