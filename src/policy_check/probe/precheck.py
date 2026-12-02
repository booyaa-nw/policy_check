"""事前チェック(docs/policy-check-design.md 3章 手順0).

- 試験PC: 管理者権限 / 試験vNICの存在 / FG APIの経路が試験vNICを通らないこと
- FG    : バージョン / admin-sport / リストとFG設定の照合(IFの存在・IP・vlanid・SD-WANゾーン・role)

結果は `precheck.csv` に出力する。NG があっても試験可能な行は続行し、NG の行(IFが存在しない等)は
試験対象から外す。PC側のNG(管理者権限なし・vNICなし)は致命的として中止する。
"""

from __future__ import annotations

import csv
import ipaddress
import logging
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from policy_check.testlist import RowKind, TestList, TestRow

logger = logging.getLogger(__name__)

PRECHECK_HEADER = ["区分", "IF名", "項目", "リストの値", "FGの値", "結果", "備考"]


class Level(StrEnum):
    OK = "OK"
    WARN = "WARN"
    NG = "NG"
    INFO = "INFO"


@dataclass(frozen=True, slots=True)
class CheckItem:
    category: str
    if_name: str
    item: str
    list_value: str
    fg_value: str
    level: Level
    note: str = ""

    def as_row(self) -> list[str]:
        return [self.category, self.if_name, self.item, self.list_value, self.fg_value, str(self.level), self.note]


@dataclass(slots=True)
class PrecheckResult:
    items: list[CheckItem] = field(default_factory=list)
    fatal: bool = False
    skip_ifs: set[str] = field(default_factory=set)  # 試験対象から外すIF
    admin_sport: int = 443
    fg_hostname: str = ""
    fg_version: str = ""
    interfaces: dict[str, dict[str, Any]] = field(default_factory=dict)
    mgmt_route: dict[str, Any] = field(default_factory=dict)

    def add(self, category: str, if_name: str, item: str, list_value: Any, fg_value: Any, level: Level,
            note: str = "") -> None:
        ci = CheckItem(category, if_name, item, _s(list_value), _s(fg_value), level, note)
        self.items.append(ci)
        log = {Level.NG: logger.error, Level.WARN: logger.warning}.get(level, logger.debug)
        log("事前チェック %s: %s %s リスト=%s FG=%s %s", level, if_name, item, ci.list_value, ci.fg_value, note)

    @property
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for i in self.items:
            out[str(i.level)] = out.get(str(i.level), 0) + 1
        return out


class _Api(Protocol):
    def system_status(self) -> dict[str, Any]: ...
    def interfaces(self) -> dict[str, dict[str, Any]]: ...
    def sdwan_members(self) -> dict[str, str]: ...
    def sdwan_zones(self) -> set[str]: ...
    def zone_names(self) -> set[str]: ...
    def admin_sport(self) -> int: ...


def _s(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple, set)):
        return " ".join(str(x) for x in v)
    return str(v)


def fg_ip(intf: dict[str, Any]) -> ipaddress.IPv4Interface | None:
    """cmdb の ip ("10.1.10.1 255.255.255.0") を IPv4Interface に."""
    raw = str(intf.get("ip", "")).strip()
    if not raw:
        return None
    try:
        ip, _, mask = raw.partition(" ")
        itf = ipaddress.IPv4Interface(f"{ip}/{mask or 32}")
    except ValueError:
        return None
    return None if str(itf.ip) == "0.0.0.0" else itf


# ----------------------------------------------------------------------
# 試験PC
# ----------------------------------------------------------------------
def check_host(result: PrecheckResult, *, admin: bool, vnic_state: Any, vnic_name: str,
               mgmt_route: dict[str, Any], fg_host: str, minimize_policy: int | None = None) -> None:
    cat = "試験PC"
    result.add(cat, "", "管理者権限", "必要", "あり" if admin else "なし", Level.OK if admin else Level.NG,
               "" if admin else "管理者として起動したPowerShellから実行してください")
    if not admin:
        result.fatal = True
        return
    if vnic_state is None or not getattr(vnic_state, "exists", False):
        result.add(cat, vnic_name, "試験vNIC", vnic_name, "なし", Level.NG,
                   "`policy_check setup` で vSwitch と試験vNICを作成してください(README参照)")
        result.fatal = True
        return
    result.add(cat, vnic_name, "試験vNIC", vnic_name, f"{vnic_state.alias} (vSwitch={vnic_state.switch})", Level.OK)

    result.mgmt_route = mgmt_route
    alias = mgmt_route.get("alias", "")
    if not alias:
        result.add(cat, "", "FG APIの経路", fg_host, "経路なし", Level.NG, "管理NIC(WiFi等)でFGに到達できません")
        result.fatal = True
    elif alias == vnic_state.alias:
        result.add(cat, alias, "FG APIの経路", fg_host, alias, Level.NG,
                   "FG APIへの通信が試験vNICを通ります。管理NIC(WiFi等)でFGと同一L2を確保してください")
        result.fatal = True
    else:
        result.add(cat, alias, "FG APIの経路", fg_host,
                   f"{alias} nexthop={mgmt_route.get('nexthop')} src={mgmt_route.get('source')}", Level.OK)
        if "802.11" in str(mgmt_route.get("media", "")) and minimize_policy != 0:
            value = "未設定" if minimize_policy is None else str(minimize_policy)
            result.add(cat, alias, "同時接続の最小化(fMinimizeConnections)", "0", value, Level.WARN,
                       "管理NICが無線です。試験中にWindowsが無線の使用を止め、FGや他のサイトに接続できなくなることが"
                       "あります(READMEの「試験中に接続できなくなる場合」を参照)")


# ----------------------------------------------------------------------
# FortiGate
# ----------------------------------------------------------------------
def check_logging(result: PrecheckResult, api: Any, device: str, *, will_change: bool = False) -> None:
    """通信の action/ポリシーをログから特定できる設定かを確認する(参照のみ。問題があってもWARN止まり)."""
    cat = "ログ"
    note_unknown = "該当する通信の action/ポリシーが分からず、画面では ? になります"

    def changeable(ok: bool, change_note: str) -> tuple[Level, str]:
        """試験中だけ変更できる項目の判定."""
        if ok:
            return Level.OK, ""
        return (Level.INFO, change_note) if will_change else (Level.WARN, note_unknown)

    def guard(item: str, fn) -> None:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            result.add(cat, "", item, "", "", Level.WARN, f"確認できません: {exc}")

    def device_status() -> None:
        status = api.log_device_status(device)
        result.add(cat, "", f"{device} ログ", "enable", status,
                   Level.OK if status == "enable" else Level.WARN, "" if status == "enable" else note_unknown)

    def settings() -> None:
        st = api.log_settings()
        for key in ("fwpolicy-implicit-log", "local-in-allow", "local-in-deny-unicast"):
            value = str(st.get(key, ""))
            if key == "fwpolicy-implicit-log":
                level, note = changeable(value == "enable", "試験中だけ enable にします")
            else:
                level, note = (Level.OK, "") if value == "enable" else (Level.WARN, note_unknown)
            result.add(cat, "", key, "enable", value, level, note)

    def policies() -> None:
        off = [f"{pid}({p.get('logtraffic')})" for pid, p in api.policies().items()
               if p.get("status") != "disable" and p.get("logtraffic", "all") != "all"]
        result.add(cat, "", "ポリシーの logtraffic", "all", " ".join(off) or "all",
                   *changeable(not off, "試験中だけ all にします"))

    def readable() -> None:
        api.traffic_logs(["srcip==0.0.0.0"], device=device, page_size=1, max_rows=1)
        result.add(cat, "", "ログの参照", "", "可", Level.OK)

    def sessions() -> None:
        api.sessions(["srcaddr==192.0.2.1"], count=20)
        result.add(cat, "", "セッションの参照", "", "可", Level.OK)

    guard("セッションの参照", sessions)
    guard(f"{device} ログ", device_status)
    guard("log setting", settings)
    guard("ポリシーの logtraffic", policies)
    guard("ログの参照", readable)


def check_fortigate(result: PrecheckResult, api: _Api, testlist: TestList) -> None:
    status = api.system_status()
    st = status.get("results", {}) or {}
    result.fg_hostname = str(st.get("hostname", "") or "")
    result.fg_version = f"{status.get('version', '?')} build{status.get('build', '?')}"
    result.add("FG", "", "バージョン", "", f"{st.get('model_name', '')} {result.fg_version}".strip(), Level.INFO,
               f"hostname={result.fg_hostname} serial={status.get('serial', '')}")

    try:
        result.admin_sport = api.admin_sport()
        level, note = Level.OK, ""
        if result.admin_sport != 443:
            level, note = Level.INFO, "GWへのHTTPS試験はこのポートで行います"
        result.add("FG", "", "admin-sport", "", result.admin_sport, level, note)
    except Exception as exc:  # noqa: BLE001
        result.add("FG", "", "admin-sport", "", "", Level.WARN, f"取得失敗のため443を使用: {exc}")

    intfs = api.interfaces()
    result.interfaces = intfs
    try:
        members = api.sdwan_members()
        zones = api.sdwan_zones()
    except Exception as exc:  # noqa: BLE001
        members, zones = {}, set()
        result.add("FG", "", "SD-WAN", "", "", Level.WARN, f"SD-WAN設定の取得に失敗: {exc}")
    other_zones = api.zone_names()

    for row in testlist.segments:
        _check_segment(result, row, intfs, members)
    for row in testlist.dest_only:
        _check_dest_only(result, row, intfs, members, zones)
    for zone in dict.fromkeys(r.if_name for r in testlist.internet):
        if zone in zones:
            result.add("internet", zone, "SD-WANゾーン", zone, zone, Level.OK)
        elif zone in intfs or zone in other_zones:
            result.add("internet", zone, "SD-WANゾーン", zone, "SD-WANゾーンではない(IF/zoneとして存在)", Level.WARN)
        else:
            result.add("internet", zone, "SD-WANゾーン", zone, "なし", Level.WARN,
                       "internet行のIF名にはSD-WANゾーン名を書きます(試験自体は実施します)")


def _check_ip(result: PrecheckResult, cat: str, row: TestRow, fg: dict[str, Any]) -> None:
    actual = fg_ip(fg)
    expected = f"{row.fg_addr}/{row.segment.prefixlen}" if row.segment else str(row.fg_addr)
    if actual is None:
        result.add(cat, row.if_name, "IPアドレス", expected, fg.get("ip", ""), Level.WARN, "FGにIPが設定されていません")
    elif actual.ip != row.fg_addr or actual.network != row.segment:
        result.add(cat, row.if_name, "IPアドレス", expected, actual.with_prefixlen, Level.WARN,
                   "リストの値で試験します")
    else:
        result.add(cat, row.if_name, "IPアドレス", expected, actual.with_prefixlen, Level.OK)


def _check_segment(result: PrecheckResult, row: TestRow, intfs: dict[str, dict[str, Any]],
                   members: dict[str, str]) -> None:
    cat = "セグメント"
    fg = intfs.get(row.if_name)
    if fg is None:
        result.add(cat, row.if_name, "IFの存在", row.if_name, "なし", Level.NG, "この行は試験しません")
        result.skip_ifs.add(row.if_name)
        return
    result.add(cat, row.if_name, "IFの存在", row.if_name, f"{fg.get('type', '')} vdom={fg.get('vdom', '')}", Level.OK)
    _check_ip(result, cat, row, fg)

    vlanid = fg.get("vlanid")
    if fg.get("type") == "vlan" or vlanid:
        level = Level.OK if int(vlanid or 0) == row.vlan else Level.WARN
        result.add(cat, row.if_name, "VLAN ID", row.vlan, vlanid, level, "" if level is Level.OK else "リストの値で試験します")
    else:
        result.add(cat, row.if_name, "VLAN ID", row.vlan, f"(type={fg.get('type', '')})", Level.INFO,
                   "VLAN IFではありません")

    if fg.get("role") == "wan" or row.if_name in members:
        result.add(cat, row.if_name, "role", "内部", f"role={fg.get('role', '')} sdwan={members.get(row.if_name, '-')}",
                   Level.WARN, "WAN系IFのようです。内部IFとして https を許可してよいか確認してください")
    if fg.get("status") == "down":
        result.add(cat, row.if_name, "status", "up", "down", Level.WARN, "IFが管理上ダウンしています")


def _check_dest_only(result: PrecheckResult, row: TestRow, intfs: dict[str, dict[str, Any]],
                     members: dict[str, str], zones: set[str]) -> None:
    cat = "宛先のみ"
    # 宛先のみ行の IF名 は wan_a/wan_b のような識別名のこともあるため、FGアドレスでIFを探す
    fg_name = row.if_name if row.if_name in intfs else None
    if fg_name is None:
        for name, intf in intfs.items():
            itf = fg_ip(intf)
            if itf is not None and itf.ip == row.fg_addr:
                fg_name = name
                break
    if fg_name is None:
        result.add(cat, row.if_name, "IFの存在", f"{row.if_name} ({row.fg_addr})", "なし", Level.NG,
                   "FGアドレスを持つIFが見つかりません。この行は試験しません")
        result.skip_ifs.add(row.if_name)
        return
    result.add(cat, row.if_name, "IFの存在", f"{row.if_name} ({row.fg_addr})", fg_name, Level.OK)
    _check_ip(result, cat, row, intfs[fg_name])

    zone = members.get(fg_name, "")
    if row.wan_if:
        if zone == row.wan_if:
            result.add(cat, row.if_name, "SD-WANゾーン", row.wan_if, zone, Level.OK)
        else:
            note = "" if row.wan_if in zones else f"ゾーン {row.wan_if} はFGにありません"
            result.add(cat, row.if_name, "SD-WANゾーン", row.wan_if, zone or "(所属なし)", Level.WARN, note)
    role = intfs[fg_name].get("role", "")
    if role != "wan" and not zone:
        result.add(cat, row.if_name, "role", "wan", role, Level.WARN,
                   "宛先のみ行ですがWAN系IFではないようです(allowaccessには ping のみ追加します)")


def resolve_fg_name(row: TestRow, intfs: dict[str, dict[str, Any]]) -> str | None:
    """行に対応するFGのIF名(宛先のみ行はFGアドレスから探す)."""
    if row.if_name in intfs:
        return row.if_name
    if row.kind is RowKind.DEST_ONLY:
        for name, intf in intfs.items():
            itf = fg_ip(intf)
            if itf is not None and itf.ip == row.fg_addr:
                return name
    return None


def write_precheck(path: Path, result: PrecheckResult) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(PRECHECK_HEADER)
        for i in result.items:
            w.writerow(i.as_row())
