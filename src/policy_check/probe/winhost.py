"""試験PC(Windows / Hyper-V)の操作. PowerShell を subprocess で呼び出す.

docs/policy-check-design.md 4章の方針どおり、Hyper-V・NetTCPIP・DnsClient の操作は
`powershell.exe -NoProfile -Command ... | ConvertTo-Json` で行う。管理者権限が必要。

試験vNIC = `Add-VMNetworkAdapter -ManagementOS -Name <vnic>` で作った管理OS用の仮想NIC。
OS上のアダプタ名は `vEthernet (<vnic>)` になる。

注意: 実機(Hyper-V + Tag VLAN)での動作確認はまだ行っていない(2026-11-27時点)。
"""

from __future__ import annotations

import ctypes
import ipaddress
import json
import logging
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

# 試験vNICのメトリック。大きくしておき、送信元を固定しないOS自身の通信は管理NICへ流す(4.2)
PROBE_INTERFACE_METRIC = 9000


class HostError(Exception):
    """試験PCの操作に失敗した."""


def ps_quote(value: str) -> str:
    """PowerShell の単一引用符リテラルにする."""
    return "'" + str(value).replace("'", "''") + "'"


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return False


_WCM_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy"


def minimize_connections_policy() -> int | None:
    """「同時接続数を最小化する」ポリシー(fMinimizeConnections)の値. 未設定・取得不可は None."""
    if sys.platform != "win32":
        return None
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _WCM_POLICY_KEY) as key:
            value, _ = winreg.QueryValueEx(key, "fMinimizeConnections")
        return int(value)
    except (OSError, ValueError):
        return None


Runner = Callable[[list[str], float], subprocess.CompletedProcess]


def _default_runner(cmd: list[str], timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)


@dataclass(slots=True)
class VnicState:
    exists: bool
    alias: str = ""
    ifindex: int | None = None
    switch: str = ""
    vlan_mode: str = ""
    vlan_id: int | None = None
    dhcp: bool | None = None
    metric: int | None = None
    automatic_metric: bool | None = None
    addresses: list[dict[str, Any]] = field(default_factory=list)  # {ip, prefix, origin, state}
    gateways: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)

    @property
    def ipv4(self) -> list[ipaddress.IPv4Interface]:
        out = []
        for a in self.addresses:
            try:
                out.append(ipaddress.IPv4Interface(f"{a['ip']}/{a['prefix']}"))
            except (KeyError, ValueError):
                continue
        return out


class WinHost:
    """試験vNICの操作."""

    def __init__(self, vnic: str, *, runner: Runner | None = None, ps_exe: str = "powershell.exe") -> None:
        self.vnic = vnic
        self.alias = f"vEthernet ({vnic})"
        self._run = runner or _default_runner
        self._ps = ps_exe

    # ------------------------------------------------------------------
    def ps(self, script: str, *, timeout: float = 60.0) -> Any:
        """PowerShell スクリプトを実行し、戻り値(JSON化したもの)を返す. 失敗時は HostError."""
        wrapped = (
            "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
            "try { $r = & { " + script + " }; "
            "ConvertTo-Json -InputObject @{ok=$true; data=$r} -Depth 6 -Compress } "
            "catch { ConvertTo-Json -InputObject @{ok=$false; error=($_.Exception.Message)} -Compress }"
        )
        cmd = [self._ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", wrapped]
        logger.debug("PS> %s", script)
        try:
            cp = self._run(cmd, timeout)
        except subprocess.TimeoutExpired as exc:
            raise HostError(f"PowerShellがタイムアウトしました({timeout:g}s): {script[:120]}") from exc
        out = (cp.stdout or b"").decode("utf-8", "replace").strip()
        err = (cp.stderr or b"").decode("utf-8", "replace").strip()
        logger.debug("PS< rc=%s out=%s err=%s", cp.returncode, out[:2000], err[:500])
        try:
            res = json.loads(out.splitlines()[-1]) if out else None
        except json.JSONDecodeError:
            res = None
        if not isinstance(res, dict):
            raise HostError(f"PowerShellの応答を解析できません (rc={cp.returncode}): {err or out[:300]}")
        if not res.get("ok"):
            raise HostError(str(res.get("error")))
        return res.get("data")

    def run_exe(self, args: list[str], *, timeout: float = 90.0) -> tuple[int, str]:
        """ipconfig 等の外部コマンド. (rc, 出力)."""
        logger.debug("EXE> %s", args)
        try:
            cp = self._run(args, timeout)
        except subprocess.TimeoutExpired:
            return -1, f"timeout({timeout:g}s)"
        raw = (cp.stdout or b"") + (cp.stderr or b"")
        for enc in ("utf-8", "cp932"):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        else:
            text = raw.decode("utf-8", "replace")
        logger.debug("EXE< rc=%s %s", cp.returncode, text.strip()[:1000])
        return cp.returncode, text

    # ------------------------------------------------------------------
    # 状態取得
    # ------------------------------------------------------------------
    def state(self) -> VnicState:
        a, n = ps_quote(self.alias), ps_quote(self.vnic)
        data = self.ps(
            f"$na = Get-VMNetworkAdapter -ManagementOS | Where-Object {{ $_.Name -eq {n} }} | Select-Object -First 1;"
            "if (-not $na) { return @{exists=$false} };"
            f"$v = Get-VMNetworkAdapterVlan -ManagementOS -VMNetworkAdapterName {n};"
            f"$ad = Get-NetAdapter -Name {a};"
            f"$ipif = Get-NetIPInterface -InterfaceAlias {a} -AddressFamily IPv4;"
            f"$ips = @(Get-NetIPAddress -InterfaceAlias {a} -AddressFamily IPv4 -ErrorAction SilentlyContinue"
            " | ForEach-Object { @{ip=$_.IPAddress; prefix=$_.PrefixLength; origin=\"$($_.PrefixOrigin)\";"
            " state=\"$($_.AddressState)\"} });"
            f"$gw = @(Get-NetRoute -InterfaceAlias {a} -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue"
            " | ForEach-Object { $_.NextHop });"
            f"$dns = @((Get-DnsClientServerAddress -InterfaceAlias {a} -AddressFamily IPv4).ServerAddresses);"
            "@{exists=$true; ifindex=$ad.ifIndex; switch=$na.SwitchName;"
            " vlan_mode=\"$($v.OperationMode)\"; vlan_id=$v.AccessVlanId;"
            " dhcp=(\"$($ipif.Dhcp)\" -eq 'Enabled'); metric=$ipif.InterfaceMetric;"
            " automatic_metric=(\"$($ipif.AutomaticMetric)\" -eq 'Enabled');"
            " addresses=$ips; gateways=$gw; dns=$dns}",
            timeout=60,
        )
        if not data or not data.get("exists"):
            return VnicState(exists=False)
        return VnicState(
            exists=True,
            alias=self.alias,
            ifindex=data.get("ifindex"),
            switch=data.get("switch") or "",
            vlan_mode=data.get("vlan_mode") or "",
            vlan_id=data.get("vlan_id") or None,
            dhcp=data.get("dhcp"),
            metric=data.get("metric"),
            automatic_metric=data.get("automatic_metric"),
            addresses=list(data.get("addresses") or []),
            gateways=[g for g in (data.get("gateways") or []) if g],
            dns=list(data.get("dns") or []),
        )

    def route_to(self, dst: str) -> dict[str, Any]:
        """`Find-NetRoute` で dst への経路(出力IF・ネクストホップ・送信元IP)を調べる."""
        data = self.ps(
            f"$r = Find-NetRoute -RemoteIPAddress {ps_quote(dst)};"
            "$rt = $r | Where-Object { $_.DestinationPrefix } | Select-Object -First 1;"
            "$ip = $r | Where-Object { $_.IPAddress } | Select-Object -First 1;"
            "$na = Get-NetAdapter -InterfaceIndex $rt.InterfaceIndex -ErrorAction SilentlyContinue;"
            "@{media=\"$($na.PhysicalMediaType)\"; ifindex=$rt.InterfaceIndex; alias=$rt.InterfaceAlias;"
            " nexthop=$rt.NextHop;"
            " prefix=$rt.DestinationPrefix; source=$ip.IPAddress}"
        )
        return data or {}

    # ------------------------------------------------------------------
    # 変更操作
    # ------------------------------------------------------------------
    def set_vlan(self, vlan_id: int) -> None:
        self.ps(f"Set-VMNetworkAdapterVlan -ManagementOS -VMNetworkAdapterName {ps_quote(self.vnic)}"
                f" -Access -VlanId {int(vlan_id)}")

    def restore_vlan(self, mode: str, vlan_id: int | None) -> None:
        n = ps_quote(self.vnic)
        if mode.lower() == "access" and vlan_id:
            self.ps(f"Set-VMNetworkAdapterVlan -ManagementOS -VMNetworkAdapterName {n} -Access -VlanId {int(vlan_id)}")
        else:
            self.ps(f"Set-VMNetworkAdapterVlan -ManagementOS -VMNetworkAdapterName {n} -Untagged")

    def set_metric(self, metric: int | None, automatic: bool = False) -> None:
        a = ps_quote(self.alias)
        if automatic or metric is None:
            self.ps(f"Set-NetIPInterface -InterfaceAlias {a} -AddressFamily IPv4 -AutomaticMetric Enabled")
        else:
            self.ps(f"Set-NetIPInterface -InterfaceAlias {a} -AddressFamily IPv4 -InterfaceMetric {int(metric)}")

    def _clear_ipv4(self) -> str:
        a = ps_quote(self.alias)
        return (
            f"Get-NetRoute -InterfaceAlias {a} -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue"
            " | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue;"
            f"Get-NetIPAddress -InterfaceAlias {a} -AddressFamily IPv4 -ErrorAction SilentlyContinue"
            " | Where-Object { $_.PrefixOrigin -ne 'WellKnown' }"
            " | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue;"
        )

    def dhcp_release(self) -> None:
        """リースを解放する(VLAN切替前に必ず行う。行わないとINIT-REBOOTでNAKを受けて取得が遅れる)."""
        rc, out = self.run_exe(["ipconfig", "/release", self.alias], timeout=60)
        if rc != 0:
            logger.debug("ipconfig /release rc=%s (リース無しの場合は無視): %s", rc, out.strip()[:200])

    def enable_dhcp(self) -> None:
        a = ps_quote(self.alias)
        self.ps(
            self._clear_ipv4()
            + f"Set-NetIPInterface -InterfaceAlias {a} -AddressFamily IPv4 -Dhcp Enabled;"
            + f"Set-DnsClientServerAddress -InterfaceAlias {a} -ResetServerAddresses"
        )

    def dhcp_renew(self, timeout: float = 60.0) -> tuple[bool, str]:
        rc, out = self.run_exe(["ipconfig", "/renew", self.alias], timeout=timeout)
        return rc == 0, out.strip()

    def set_static(self, ip: ipaddress.IPv4Interface, gateway: str | None, dns_servers: list[str]) -> None:
        a = ps_quote(self.alias)
        gw = f" -DefaultGateway {ps_quote(gateway)}" if gateway else ""
        dns = ",".join(ps_quote(d) for d in dns_servers)
        dns_cmd = (f"Set-DnsClientServerAddress -InterfaceAlias {a} -ServerAddresses {dns}" if dns_servers
                   else f"Set-DnsClientServerAddress -InterfaceAlias {a} -ResetServerAddresses")
        self.ps(
            f"Set-NetIPInterface -InterfaceAlias {a} -AddressFamily IPv4 -Dhcp Disabled;"
            + self._clear_ipv4()
            + f"New-NetIPAddress -InterfaceAlias {a} -IPAddress {ps_quote(str(ip.ip))}"
            f" -PrefixLength {ip.network.prefixlen}{gw} -PolicyStore ActiveStore | Out-Null;"
            + dns_cmd
        )

    def wait_address(self, ip: str | None = None, *, timeout: float = 15.0, interval: float = 1.0) -> VnicState:
        """アドレスが Preferred になるまで待つ(static時のDAD完了待ち / DHCP取得待ち).

        `ip` 指定時はそのアドレス、未指定時はAPIPA以外の任意のアドレスを待つ。
        Duplicate(DADで重複検出)になったら HostError。
        """
        deadline = time.monotonic() + timeout
        st = self.state()
        while True:
            for a in st.addresses:
                if ip and a.get("ip") != ip:
                    continue
                if not ip and str(a.get("ip", "")).startswith("169.254."):
                    continue
                state = str(a.get("state"))
                if state == "Preferred":
                    return st
                if state == "Duplicate":
                    raise HostError(f"{a.get('ip')} は重複しています(DADで検出)")
            if time.monotonic() >= deadline:
                return st
            time.sleep(interval)
            st = self.state()

    def clear_dns_cache(self) -> None:
        self.ps("Clear-DnsClientCache")

    def add_host_route(self, dst: str, ifindex: int, nexthop: str) -> bool:
        """dst/32 のホストルートを追加する(既に存在すれば何もしない). 追加した場合 True."""
        prefix = ps_quote(f"{dst}/32")
        data = self.ps(
            f"$e = Get-NetRoute -DestinationPrefix {prefix} -InterfaceIndex {int(ifindex)} -ErrorAction SilentlyContinue;"
            "if ($e) { return $false };"
            f"New-NetRoute -DestinationPrefix {prefix} -InterfaceIndex {int(ifindex)} -NextHop {ps_quote(nexthop)}"
            " -RouteMetric 1 -PolicyStore ActiveStore | Out-Null; $true"
        )
        return bool(data)

    def remove_host_route(self, dst: str, ifindex: int) -> None:
        self.ps(
            f"Get-NetRoute -DestinationPrefix {ps_quote(f'{dst}/32')} -InterfaceIndex {int(ifindex)}"
            " -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false"
        )
