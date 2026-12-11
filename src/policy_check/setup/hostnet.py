"""試験PCのvSwitch/物理NICの状態取得と、構成変更の手順(Step)の組み立て.

`policy_check setup` が使う。状態は1回のPowerShell呼び出しでまとめて取得する
(Hyper-V系のコマンドが数十秒かかるPCがあるため、呼び出し回数を増やさない)。
変更は `Step`(説明 + PowerShell/外部コマンド)の並びとして組み立て、確認の後で実行する。
組み立ては状態(Snapshot)だけから決まる純粋な処理なので、PowerShellを呼ばずにテストできる。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from policy_check.probe.winhost import WinHost, ps_quote

# New-VMSwitch / Remove-VMSwitch は応答が遅いPCで数十秒かかる
SLOW_TIMEOUT = 300.0
SNAPSHOT_TIMEOUT = 180.0

_HW_ID = re.compile(r"VID_[0-9A-F]{4}&PID_[0-9A-F]{4}", re.IGNORECASE)


# ----------------------------------------------------------------------
# 状態
# ----------------------------------------------------------------------
def norm_guid(value: Any) -> str:
    return str(value or "").strip().strip("{}").lower()


def as_list(value: Any) -> list[Any]:
    """PowerShellは要素が1つの配列を単体で返すことがあるので、必ずlistにする."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


@dataclass(frozen=True, slots=True)
class NicInfo:
    name: str
    description: str = ""
    status: str = ""
    media: str = ""
    guid: str = ""
    pnp_id: str = ""
    manufacturer: str = ""
    driver_provider: str = ""
    driver_version: str = ""
    driver_date: str = ""
    ms_tcpip: bool | None = None
    ms_tcpip6: bool | None = None
    vms_pp: bool | None = None
    dhcp: bool | None = None
    ipv4: tuple[str, ...] = ()
    gateways: tuple[str, ...] = ()
    vlan_id_prop: str | None = None  # None=ドライバーに項目なし, ""=未設定
    prio_vlan: int | None = None  # *PriorityVLANTag (2,3 でVLANタグが有効)
    has_default_route: bool = False

    @property
    def is_usb(self) -> bool:
        return self.pnp_id.upper().startswith("USB\\")

    @property
    def hw_id(self) -> str:
        m = _HW_ID.search(self.pnp_id)
        return m.group(0).upper() if m else ""

    @property
    def is_wireless(self) -> bool:
        media = self.media.lower()
        return "802.11" in media or "bluetooth" in media or "wireless" in media

    @property
    def is_disabled(self) -> bool:
        return self.status.lower() == "disabled"

    @property
    def vlan_prop_set(self) -> bool:
        """物理NIC側にVLAN IDが設定されている(試験vNICのVLAN切替と競合する)."""
        return (self.vlan_id_prop or "").strip() not in ("", "0")

    @property
    def vlan_tag_enabled(self) -> bool | None:
        if self.prio_vlan is None:
            return None
        return self.prio_vlan in (2, 3)


@dataclass(frozen=True, slots=True)
class SwitchInfo:
    name: str
    switch_type: str = ""
    description: str = ""
    guids: tuple[str, ...] = ()
    allow_mgmt_os: bool = False


@dataclass(slots=True)
class Snapshot:
    hyperv_cmdlets: bool = True
    vmms_status: str = ""
    vmms_start: str = ""
    vm_error: str = ""
    nics: list[NicInfo] = field(default_factory=list)
    switches: list[SwitchInfo] = field(default_factory=list)
    mgmt_vnics: dict[str, str] = field(default_factory=dict)  # vNIC名 -> 接続先vSwitch名
    veth: dict[str, str] = field(default_factory=dict)  # "vEthernet (x)" -> Status

    def switch(self, name: str) -> SwitchInfo | None:
        return next((s for s in self.switches if s.name == name), None)

    def nic(self, name: str) -> NicInfo | None:
        return next((n for n in self.nics if n.name == name), None)

    def nic_of_switch(self, sw: SwitchInfo) -> NicInfo | None:
        """vSwitchがバインドしている物理NIC(GUID優先、無ければ説明で照合)."""
        for n in self.nics:
            if norm_guid(n.guid) and norm_guid(n.guid) in sw.guids:
                return n
        if sw.description:
            return next((n for n in self.nics if n.description == sw.description), None)
        return None

    def switch_of_nic(self, nic: NicInfo) -> SwitchInfo | None:
        for s in self.switches:
            owner = self.nic_of_switch(s)
            if owner is not None and owner.name == nic.name:
                return s
        return None

    def veth_alias(self, name: str) -> str:
        return f"vEthernet ({name})"


def parse_snapshot(data: dict[str, Any] | None) -> Snapshot:
    data = data or {}
    snap = Snapshot(
        hyperv_cmdlets=bool(data.get("hyperv_cmdlets", True)),
        vmms_status=str((data.get("vmms") or {}).get("status", "")),
        vmms_start=str((data.get("vmms") or {}).get("start", "")),
        vm_error=str(data.get("vm_error") or ""),
    )
    for d in as_list(data.get("nics")):
        prio = d.get("prio_vlan")
        vlan = d.get("vlan_id_prop")
        snap.nics.append(NicInfo(
            name=str(d.get("name", "")),
            description=str(d.get("description", "")),
            status=str(d.get("status", "")),
            media=str(d.get("media", "")),
            guid=str(d.get("guid", "")),
            pnp_id=str(d.get("pnp_id", "")),
            manufacturer=str(d.get("manufacturer") or ""),
            driver_provider=str(d.get("driver_provider") or ""),
            driver_version=str(d.get("driver_version") or ""),
            driver_date=str(d.get("driver_date") or ""),
            ms_tcpip=d.get("ms_tcpip"),
            ms_tcpip6=d.get("ms_tcpip6"),
            vms_pp=d.get("vms_pp"),
            dhcp=d.get("dhcp"),
            ipv4=tuple(str(x) for x in as_list(d.get("ipv4"))),
            gateways=tuple(str(x) for x in as_list(d.get("gateways")) if x),
            vlan_id_prop=None if vlan is None else str(vlan),
            prio_vlan=int(prio) if prio not in (None, "") else None,
            has_default_route=bool(d.get("has_default_route")),
        ))
    for d in as_list(data.get("switches")):
        snap.switches.append(SwitchInfo(
            name=str(d.get("name", "")),
            switch_type=str(d.get("type", "")),
            description=str(d.get("desc") or ""),
            guids=tuple(norm_guid(g) for g in as_list(d.get("guids")) if g),
            allow_mgmt_os=bool(d.get("mgmt")),
        ))
    for d in as_list(data.get("mgmt_vnics")):
        snap.mgmt_vnics[str(d.get("name", ""))] = str(d.get("switch") or "")
    for d in as_list(data.get("veth")):
        snap.veth[str(d.get("name", ""))] = str(d.get("status", ""))
    return snap


# 状態を1回で取得するPowerShell(読み取りのみ)
SNAPSHOT_SCRIPT = r"""
$o = @{}
$o.hyperv_cmdlets = [bool](Get-Command Get-VMSwitch -ErrorAction SilentlyContinue)
$svc = Get-Service vmms -ErrorAction SilentlyContinue
$o.vmms = $(if ($svc) { @{status="$($svc.Status)"; start="$($svc.StartType)"} } else { $null })
$defIf = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceIndex })
$o.nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object {
    $a = $_
    $b = @{}
    foreach ($c in 'ms_tcpip','ms_tcpip6','vms_pp') {
        $x = Get-NetAdapterBinding -Name $a.Name -ComponentID $c -ErrorAction SilentlyContinue
        $b[$c] = $(if ($x) { [bool]$x.Enabled } else { $null })
    }
    $ipif = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    $gws = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        ForEach-Object { "$($_.NextHop)" })
    $vp = Get-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword 'RegVlanID','VlanID' -ErrorAction SilentlyContinue |
        Select-Object -First 1
    $pp = Get-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword '*PriorityVLANTag' -ErrorAction SilentlyContinue
    $mf = $null
    try { $mf = (Get-CimInstance Win32_NetworkAdapter -Filter "GUID='$($a.InterfaceGuid)'" -ErrorAction Stop).Manufacturer } catch {}
    $dd = $null
    if ($a.DriverDate) { $dd = ([datetime]$a.DriverDate).ToString('yyyy-MM-dd') }
    @{
        name = $a.Name; description = $a.InterfaceDescription; status = "$($a.Status)"
        media = "$($a.PhysicalMediaType)"; guid = "$($a.InterfaceGuid)"; pnp_id = "$($a.PnPDeviceID)"
        manufacturer = $mf; driver_provider = "$($a.DriverProvider)"; driver_version = "$($a.DriverVersionString)"
        driver_date = $dd
        ms_tcpip = $b['ms_tcpip']; ms_tcpip6 = $b['ms_tcpip6']; vms_pp = $b['vms_pp']
        dhcp = $(if ($ipif) { "$($ipif.Dhcp)" -eq 'Enabled' } else { $null })
        ipv4 = $ips; gateways = $gws
        vlan_id_prop = $(if ($vp) { "$(@($vp.RegistryValue)[0])" } else { $null })
        prio_vlan = $(if ($pp) { @($pp.RegistryValue)[0] } else { $null })
        has_default_route = ($defIf -contains $a.ifIndex)
    }
})
$o.switches = @()
$o.mgmt_vnics = @()
if ($o.hyperv_cmdlets) {
    try {
        $o.switches = @(Get-VMSwitch -ErrorAction Stop | ForEach-Object {
            @{ name = $_.Name; type = "$($_.SwitchType)"; desc = "$($_.NetAdapterInterfaceDescription)"
               guids = @($_.NetAdapterInterfaceGuid | ForEach-Object { "$_" }); mgmt = [bool]$_.AllowManagementOS }
        })
        $o.mgmt_vnics = @(Get-VMNetworkAdapter -ManagementOS -ErrorAction Stop | ForEach-Object {
            @{ name = $_.Name; switch = "$($_.SwitchName)" }
        })
    } catch { $o.vm_error = $_.Exception.Message }
}
$o.veth = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'vEthernet (*' } |
    ForEach-Object { @{ name = $_.Name; status = "$($_.Status)" } })
$o
"""


def take_snapshot(host: WinHost) -> Snapshot:
    return parse_snapshot(host.ps(SNAPSHOT_SCRIPT, timeout=SNAPSHOT_TIMEOUT))


# ----------------------------------------------------------------------
# 変更の手順
# ----------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Step:
    desc: str
    script: str = ""  # PowerShell
    exe: tuple[str, ...] = ()  # 外部コマンド(scriptが空のとき)
    timeout: float = 60.0
    ignore_error: bool = False  # 失敗しても続行する(情報として表示)


@dataclass(frozen=True, slots=True)
class Issue:
    """vSwitch周りの問題. step があれば自動で直せる."""

    message: str
    step: Step | None = None
    manual: str = ""  # 自動では直せない場合の案内
    fatal: bool = False


def wait_nic_step(nic_name: str, timeout: float = 60.0) -> Step:
    """アダプタの再起動(プロパティ変更・有効化・vSwitch削除の後)が終わるまで待つ."""
    n = ps_quote(nic_name)
    return Step(
        f"「{nic_name}」が使える状態になるまで待つ",
        f"$d = (Get-Date).AddSeconds({int(timeout)});"
        f"while ((Get-Date) -lt $d) {{ $a = Get-NetAdapter -Name {n} -ErrorAction SilentlyContinue;"
        " if ($a -and \"$($a.Status)\" -ne 'Disabled') { return }; Start-Sleep -Seconds 2 };"
        f"throw {ps_quote(f'アダプタ「{nic_name}」が使える状態に戻りませんでした')}",
        timeout=timeout + 30)


def wait_ipv4_step(nic_name: str, timeout: float = 60.0) -> Step:
    """物理NICのIPv4インターフェイスが戻る(TCP/IPの再バインド後)まで待つ."""
    n = ps_quote(nic_name)
    return Step(
        f"「{nic_name}」の IPv4 インターフェイスが戻るまで待つ",
        f"$d = (Get-Date).AddSeconds({int(timeout)});"
        f"while ((Get-Date) -lt $d) {{ if (Get-NetIPInterface -InterfaceAlias {n} -AddressFamily IPv4"
        " -ErrorAction SilentlyContinue) { return }; Start-Sleep -Seconds 2 };"
        f"throw {ps_quote(f'アダプタ「{nic_name}」の IPv4 インターフェイスが戻りませんでした')}",
        timeout=timeout + 30)


def enable_nic_step(nic_name: str) -> Step:
    return Step(f"アダプタ「{nic_name}」を有効にする",
                f"Enable-NetAdapter -Name {ps_quote(nic_name)} -Confirm:$false", timeout=120)


def add_vnic_step(switch: str, vnic: str) -> Step:
    return Step(f"vSwitch「{switch}」に試験vNIC「{vnic}」(管理OS用の仮想NIC)を作成する",
                f"Add-VMNetworkAdapter -ManagementOS -Name {ps_quote(vnic)} -SwitchName {ps_quote(switch)}",
                timeout=SLOW_TIMEOUT)


def diagnose(snap: Snapshot, switch: str, vnic: str) -> list[Issue]:
    """vSwitch `switch` と試験vNIC `vnic` の周辺の問題点(無効・未バインド等)を洗い出す.

    vSwitch は test_pc_setting と共用する(既定 booyaa-sw)ので、試験vNIC は vSwitch と別の名前になる。
    """
    issues: list[Issue] = []
    if not snap.hyperv_cmdlets:
        issues.append(Issue(
            "Hyper-V の管理コマンドがありません(Hyper-V が有効になっていません)",
            manual=("管理者のPowerShellで次を実行し、再起動してください:\n"
                    "  Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All\n"
                    "(Windows Home では使えません)"),
            fatal=True))
        return issues
    if snap.vmms_status and snap.vmms_status != "Running":
        script = ""
        if snap.vmms_start.lower() == "disabled":
            script += "Set-Service -Name vmms -StartupType Automatic;"
        script += "Start-Service -Name vmms"
        issues.append(Issue(f"Hyper-V 仮想マシン管理サービス(vmms)が {snap.vmms_status} です",
                            Step("Hyper-V 仮想マシン管理サービス(vmms)を開始する", script, timeout=120),
                            fatal=True))
        return issues
    if snap.vm_error:
        issues.append(Issue(f"Hyper-V の情報を取得できません: {snap.vm_error}", fatal=True))
        return issues

    sw = snap.switch(switch)
    on = snap.mgmt_vnics.get(vnic)
    if sw is None:
        msg = f"vSwitch「{switch}」がありません(「物理NICをvSwitchにバインド」で作成できます)"
        if on:
            msg += f"。試験vNIC「{vnic}」は vSwitch「{on}」にあります(旧版の構成。バインドすると「{switch}」へ移します)"
        issues.append(Issue(msg))
        return issues

    nic = snap.nic_of_switch(sw)
    if sw.switch_type.lower() != "external":
        issues.append(Issue(f"vSwitch「{switch}」は {sw.switch_type} です(物理NICにバインドされていません)"))
    elif nic is None:
        issues.append(Issue(f"vSwitch「{switch}」がバインドしている物理NICを特定できません({sw.description})"))
    else:
        if nic.is_disabled:
            issues.append(Issue(f"バインド先の物理NIC「{nic.name}」が無効です", enable_nic_step(nic.name)))
        if nic.vms_pp is False:
            issues.append(Issue(
                f"物理NIC「{nic.name}」の Hyper-V 拡張仮想スイッチ(vms_pp)が無効です",
                Step(f"「{nic.name}」の vms_pp を有効にする",
                     f"Enable-NetAdapterBinding -Name {ps_quote(nic.name)} -ComponentID vms_pp")))
    if on is None:
        if sw.switch_type.lower() == "external":
            issues.append(Issue(f"試験vNIC(管理OS用の仮想NIC)「{vnic}」がありません", add_vnic_step(switch, vnic)))
    elif on != switch:
        issues.append(Issue(
            f"試験vNIC「{vnic}」が別の vSwitch「{on}」につながっています",
            Step(f"試験vNIC「{vnic}」を vSwitch「{switch}」につなぎ替える",
                 f"Connect-VMNetworkAdapter -ManagementOS -Name {ps_quote(vnic)} -SwitchName {ps_quote(switch)}",
                 timeout=SLOW_TIMEOUT)))
    else:
        alias = snap.veth_alias(vnic)
        status = snap.veth.get(alias, "")
        if status.lower() == "disabled":
            issues.append(Issue(f"{alias} が無効です", enable_nic_step(alias)))
    return issues


def _vlan_prop_reset_step(nic: NicInfo) -> Step:
    # 表示名はドライバーや言語で変わるので、RegVlanID の項目から引く
    n = ps_quote(nic.name)
    return Step(
        f"「{nic.name}」の物理NIC側 VLAN ID({nic.vlan_id_prop})を未設定に戻す(試験vNICのVLANと競合するため)",
        f"$p = Get-NetAdapterAdvancedProperty -Name {n} -RegistryKeyword 'RegVlanID','VlanID'"
        " | Select-Object -First 1;"
        f"Reset-NetAdapterAdvancedProperty -Name {n} -DisplayName $p.DisplayName",
        timeout=120)


def plan_bind(snap: Snapshot, nic: NicInfo, switch: str, vnic: str) -> list[Step]:
    """物理NIC `nic` に vSwitch `switch` を作り(既存ならつなぎ替え)、試験vNIC `vnic` をつなぐ手順.

    vSwitch は -AllowManagementOS $false で作る(test_pc_setting と同じ。物理NIC自体のタグ無しの通信には使わない)。
    """
    steps: list[Step] = []
    n = ps_quote(nic.name)
    if nic.is_disabled:
        steps.append(enable_nic_step(nic.name))
    if nic.vlan_prop_set:
        steps.append(_vlan_prop_reset_step(nic))
    if nic.prio_vlan is not None and not nic.vlan_tag_enabled:
        steps.append(Step(f"「{nic.name}」の Priority & VLAN を有効にする(VLANタグを付けるため)",
                          f"Set-NetAdapterAdvancedProperty -Name {n} -RegistryKeyword '*PriorityVLANTag' -RegistryValue 3",
                          timeout=120))
    if steps:  # いずれもアダプタが再起動する。vSwitch の作成・付け替えの前に戻るのを待つ
        steps.append(wait_nic_step(nic.name))
    sw = snap.switch(switch)
    sname = ps_quote(switch)
    if sw is None:
        steps.append(Step(f"vSwitch「{switch}」を作成し、「{nic.name}」にバインドする",
                          f"New-VMSwitch -Name {sname} -NetAdapterName {n} -AllowManagementOS $false | Out-Null",
                          timeout=SLOW_TIMEOUT))
    else:
        owner = snap.nic_of_switch(sw)
        if sw.switch_type.lower() != "external" or owner is None or owner.name != nic.name:
            # -AllowManagementOS は指定しない($false にすると、ほかの仮想NICも消える)
            steps.append(Step(f"既存の vSwitch「{switch}」のバインド先を「{nic.name}」に変更する",
                              f"Set-VMSwitch -Name {sname} -NetAdapterName {n}", timeout=SLOW_TIMEOUT))
    on = snap.mgmt_vnics.get(vnic)
    if on is None:
        steps.append(add_vnic_step(switch, vnic))
    elif on != switch:
        steps.append(Step(f"試験vNIC「{vnic}」を vSwitch「{switch}」につなぎ替える",
                          f"Connect-VMNetworkAdapter -ManagementOS -Name {ps_quote(vnic)} -SwitchName {sname}",
                          timeout=SLOW_TIMEOUT))
    return steps


def clear_ipv4_script(alias: str) -> str:
    a = ps_quote(alias)
    return (
        f"Get-NetRoute -InterfaceAlias {a} -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue"
        " | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue;"
        f"Get-NetIPAddress -InterfaceAlias {a} -AddressFamily IPv4 -ErrorAction SilentlyContinue"
        " | Where-Object { $_.PrefixOrigin -ne 'WellKnown' }"
        " | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue"
    )


def plan_unbind(snap: Snapshot, switch: str, nic: NicInfo | None, vnic: str) -> list[Step]:
    """試験vNIC `vnic` を削除し、vSwitch `switch` を削除して物理NIC `nic` を通常(DHCP)の状態に戻す手順.

    vSwitch にほかの仮想NIC(test_pc_setting の VLAN など)が残っているときは、試験vNIC だけを削除し、
    vSwitch と物理NICはそのままにする。vSwitch が無いときは、物理NICの初期化だけを行う(nic 指定が必要)。
    DHCP は設定するだけで、アドレスの取得は待たない(解除するときは LAN ケーブルを外していることが多いため)。
    """
    steps: list[Step] = []
    if snap.mgmt_vnics.get(vnic) == switch:
        steps.append(Step(f"試験vNIC「vEthernet ({vnic})」を削除する",
                          f"Remove-VMNetworkAdapter -ManagementOS -Name {ps_quote(vnic)}", timeout=SLOW_TIMEOUT))
    others = sorted(v for v, s in snap.mgmt_vnics.items() if s == switch and v != vnic)
    if snap.switch(switch) is not None:
        if others:
            steps.append(Step(f"vSwitch「{switch}」は、ほかの仮想NIC({', '.join(others)})が使っているため残す",
                              "$null"))
            return steps
        steps.append(Step(f"vSwitch「{switch}」を削除する",
                          f"Remove-VMSwitch -Name {ps_quote(switch)} -Force", timeout=SLOW_TIMEOUT))
    if nic is None:
        return steps
    n = ps_quote(nic.name)
    if nic.is_disabled:
        steps.append(enable_nic_step(nic.name))
    steps.append(wait_nic_step(nic.name))  # vSwitch削除後、アダプタが元に戻るのを待つ
    steps.append(Step(
        f"「{nic.name}」の TCP/IP を有効にし、vSwitch 用の拡張(vms_pp)を無効にする",
        f"Enable-NetAdapterBinding -Name {n} -ComponentID ms_tcpip,ms_tcpip6;"
        f"$b = Get-NetAdapterBinding -Name {n} -ComponentID vms_pp -ErrorAction SilentlyContinue;"
        f"if ($b -and $b.Enabled) {{ Disable-NetAdapterBinding -Name {n} -ComponentID vms_pp }}",
        timeout=120))
    if nic.vlan_prop_set:
        steps.append(_vlan_prop_reset_step(nic))
    steps.append(wait_ipv4_step(nic.name))  # IPv4 インターフェイスが戻ってから DHCP を設定する
    steps.append(Step(
        f"「{nic.name}」の固定IP・デフォルトゲートウェイ・DNS を消し、DHCP を有効にする",
        clear_ipv4_script(nic.name)
        + f";Set-NetIPInterface -InterfaceAlias {n} -AddressFamily IPv4 -Dhcp Enabled"
        + f";Set-DnsClientServerAddress -InterfaceAlias {n} -ResetServerAddresses"))
    return steps


# ----------------------------------------------------------------------
# NICの選択肢
# ----------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class NicChoice:
    nic: NicInfo
    selectable: bool
    notes: tuple[str, ...] = ()


def nic_choices(snap: Snapshot, name: str) -> list[NicChoice]:  # name: vSwitch 名
    """バインド先として選べる物理NICの一覧(選べないものも理由付きで返す)."""
    out: list[NicChoice] = []
    for n in snap.nics:
        notes: list[str] = []
        selectable = True
        sw = snap.switch_of_nic(n)
        if n.is_wireless:
            selectable, notes = False, ["無線(Wi-Fi/Bluetooth)は使えません"]
        elif sw is not None and sw.name != name:
            selectable, notes = False, [f"vSwitch「{sw.name}」にバインド済みです"]
        else:
            if sw is not None:
                notes.append(f"vSwitch「{name}」にバインド済み")
            if n.has_default_route:
                notes.append("デフォルトゲートウェイあり(管理用のNICの可能性)")
            if n.is_disabled:
                notes.append("無効(有効にします)")
            if n.is_usb and n.driver_provider == "Microsoft":
                notes.append("USB・Windows標準ドライバー")
        out.append(NicChoice(n, selectable, tuple(notes)))
    return out
