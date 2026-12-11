"""`policy_check setup`: 試験用のvSwitch(と試験vNIC)の確認・作成・解除を対話形式で行う.

FortiGateへは接続しない。管理者として起動したPowerShellから実行する。
変更は、内容を表示して確認してから行う(`-y` で確認を省略)。
"""

from __future__ import annotations

import argparse
import logging
import sys
from typing import Protocol

from policy_check.cli_common import add_log_args
from policy_check.probe.controller import EXIT_ABORTED, EXIT_INPUT, EXIT_OK, EXIT_PRECHECK, EXIT_WARN
from policy_check.probe.winhost import HostError, WinHost, is_admin
from policy_check.setup.hostnet import (
    Issue,
    NicChoice,
    NicInfo,
    Snapshot,
    Step,
    diagnose,
    nic_choices,
    plan_bind,
    plan_unbind,
    take_snapshot,
)

logger = logging.getLogger("policy_check.setup")

DEFAULT_NAME = "probe"  # 試験vNIC の名前(probe の --vnic と同じ値)
# vSwitch の名前. test_pc_setting と共用する(タグVLANの仮想NICと試験vNICが同じ vSwitch に同居できる)
DEFAULT_SWITCH = "booyaa-sw"
ACTIONS = ("status", "enable", "bind", "unbind")

DESCRIPTION = (
    "試験用の vSwitch(Hyper-V 仮想スイッチ)と試験vNICを、対話形式で確認・作成・解除します。\n"
    "  1. USB NIC のドライバー(提供元・バージョン)を表示し、最新化を促します\n"
    "  2. Hyper-V と vSwitch の状態を確認し、無効になっているものを有効にします\n"
    "  3. vSwitch と物理NICのバインド状態を確認します\n"
    "  4. 物理NICを選んで vSwitch にバインドします\n"
    "  5. バインドを解除し、物理NICを DHCP で使える状態に戻します\n"
    "FortiGate には接続しません。管理者として起動したPowerShellから実行してください。"
)
EPILOG = (
    "例:\n"
    "  policy_check setup                         (メニューから選ぶ)\n"
    "  policy_check setup --action status         (状態の表示だけ)\n"
    "  policy_check setup --action bind --nic \"イーサネット 4\"\n"
    "  policy_check setup --action unbind -y\n"
)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--vnic", "--name", dest="vnic", default=DEFAULT_NAME,
                        help=f"試験vNICの名前(probe の --vnic と同じ値, default: {DEFAULT_NAME})")
    parser.add_argument("--switch", default=DEFAULT_SWITCH,
                        help=f"vSwitch名(test_pc_setting と共用, default: {DEFAULT_SWITCH})")
    parser.add_argument("--action", choices=ACTIONS,
                        help="メニューを使わず、この操作だけを行う"
                             "(status=状態表示, enable=無効なものの有効化, bind=NICのバインド, unbind=解除と初期化)")
    parser.add_argument("--nic", metavar="NAME",
                        help="物理NICの名前(bind: バインドするNIC / unbind: vSwitchが無いときに初期化するNIC)")
    parser.add_argument("-y", "--yes", action="store_true", help="変更内容の確認を省略する")
    add_log_args(parser)


# ----------------------------------------------------------------------
# 表示(純粋な文字列組み立て)
# ----------------------------------------------------------------------
def nic_warnings(n: NicInfo) -> list[str]:
    out = []
    if n.vlan_prop_set:
        out.append(f"物理NIC側にVLAN ID({n.vlan_id_prop})が設定されています(試験vNICのVLAN切替と競合します)")
    if n.vlan_tag_enabled is False:
        out.append("Priority & VLAN が無効です(VLANタグを付けられません)")
    return out


def format_driver_warning(snap: Snapshot) -> list[str]:
    lines = [
        "[注意] USB接続のNICは、ドライバーによってVLANタグが付かない(または外れる)ことがあります。",
        "       試験の前に、メーカー提供の最新ドライバーに更新してください。",
    ]
    usb = [n for n in snap.nics if n.is_usb]
    if not usb:
        lines.append("USB接続のNICは見つかりませんでした。")
        return lines
    lines.append("USB NIC:")
    for n in usb:
        lines.append(f"  {n.name}: {n.description}")
        lines.append(f"      メーカー: {n.manufacturer or '不明'} / ドライバー提供元: {n.driver_provider or '不明'}"
                     f" / バージョン: {n.driver_version or '不明'} / 日付: {n.driver_date or '不明'}"
                     f" / {n.hw_id or 'USB ID不明'}")
        if n.driver_provider == "Microsoft":
            lines.append("      ※ Windows標準のドライバーです。メーカー提供の最新版への更新を推奨します")
        lines.extend(f"      ※ {w}" for w in nic_warnings(n))
    return lines


def _nic_line(n: NicInfo, snap: Snapshot) -> str:
    sw = snap.switch_of_nic(n)
    if n.ipv4:
        ip = ("DHCP " if n.dhcp else "固定 ") + ",".join(n.ipv4)
    else:
        ip = "IPv4なし"
    bound = f" [vSwitch「{sw.name}」にバインド済み]" if sw else ""
    return f"{n.name}  {n.status}  {n.description}{bound}  ({ip})"


def format_status(snap: Snapshot, name: str, vnic: str) -> list[str]:
    lines = ["[Hyper-V]"]
    if not snap.hyperv_cmdlets:
        lines.append("  管理コマンド: なし(Hyper-V が有効になっていません)")
        return lines
    lines.append(f"  管理サービス(vmms): {snap.vmms_status or '不明'}")
    if snap.vm_error:
        lines.append(f"  情報を取得できません: {snap.vm_error}")
        return lines
    sw = snap.switch(name)
    lines.append(f"[vSwitch「{name}」]")
    if sw is None:
        lines.append("  なし")
        others = [s.name for s in snap.switches]
        if others:
            lines.append(f"  (ほかの vSwitch: {', '.join(others)})")
        if vnic in snap.mgmt_vnics:
            lines.append(f"  (試験vNIC「{vnic}」は vSwitch「{snap.mgmt_vnics[vnic]}」につながっています)")
    else:
        nic = snap.nic_of_switch(sw)
        bound = f"{nic.name} ({nic.description})" if nic else (sw.description or "なし")
        lines.append(f"  あり: {sw.switch_type} / バインド先の物理NIC: {bound}")
        alias = snap.veth_alias(vnic)
        on = snap.mgmt_vnics.get(vnic)
        if on == name:
            lines.append(f"  試験vNIC「{alias}」: あり({snap.veth.get(alias, '状態不明')})")
        elif on:
            lines.append(f"  試験vNIC「{alias}」: 別の vSwitch「{on}」につながっています")
        else:
            lines.append(f"  試験vNIC「{alias}」: なし")
        others = sorted(v for v, s in snap.mgmt_vnics.items() if s == name and v != vnic)
        if others:
            lines.append(f"  ほかの仮想NIC: {', '.join(others)}")
    lines.append("[物理NIC]")
    if not snap.nics:
        lines.append("  なし")
    for n in snap.nics:
        lines.append("  " + _nic_line(n, snap))
        lines.extend(f"      ※ {w}" for w in nic_warnings(n))
    return lines


def format_choice(i: int, c: NicChoice) -> str:
    mark = "" if c.selectable else "(選べません) "
    notes = f"  ※ {' / '.join(c.notes)}" if c.notes else ""
    return f"  {i}) {mark}{c.nic.name}  {c.nic.status}  {c.nic.description}{notes}"


# ----------------------------------------------------------------------
# 入出力
# ----------------------------------------------------------------------
class IO(Protocol):
    def say(self, text: str = "") -> None: ...
    def ask(self, prompt: str) -> str: ...


class ConsoleIO:
    def say(self, text: str = "") -> None:
        print(text, flush=True)

    def ask(self, prompt: str) -> str:
        try:
            return input(prompt)
        except EOFError:
            return ""


# ----------------------------------------------------------------------
# 操作
# ----------------------------------------------------------------------
class SetupSession:
    def __init__(self, host: WinHost, name: str, io: IO, *, assume_yes: bool = False,
                 interactive: bool = True, vnic: str = DEFAULT_NAME) -> None:
        self.host = host
        self.name = name  # vSwitch 名
        self.vnic = vnic
        self.io = io
        self.assume_yes = assume_yes
        self.interactive = interactive
        self.snap = Snapshot()

    # --- 状態 -----------------------------------------------------------
    def refresh(self, *, show: bool = True) -> bool:
        self.io.say("状態を確認しています…(Hyper-V の応答が遅いPCでは数十秒かかることがあります)")
        try:
            self.snap = take_snapshot(self.host)
        except HostError as exc:
            self.io.say(f"[エラー] 状態を取得できません: {exc}")
            return False
        if show:
            self.io.say()
            for line in format_status(self.snap, self.name, self.vnic):
                self.io.say(line)
        return True

    # --- 確認・実行 -----------------------------------------------------
    def confirm(self, title: str, steps: list[Step], extra: str = "") -> bool:
        self.io.say()
        self.io.say(title)
        for i, s in enumerate(steps, 1):
            self.io.say(f"  {i}. {s.desc}")
        if extra:
            self.io.say(extra)
        if self.assume_yes:
            self.io.say("(--yes 指定のため続行します)")
            return True
        if not self.interactive:
            self.io.say("確認できない環境のため中止します。続行するには --yes を指定してください")
            return False
        return self.io.ask("続行しますか? [y/N]: ").strip().lower() in ("y", "yes")

    def execute(self, steps: list[Step]) -> tuple[bool, list[str]]:
        """手順を順に実行する. (全て成功したか, 失敗を無視した手順の説明)."""
        ignored: list[str] = []
        for i, s in enumerate(steps, 1):
            self.io.say(f"[{i}/{len(steps)}] {s.desc} …")
            try:
                if s.script:
                    self.host.ps(s.script, timeout=s.timeout)
                else:
                    rc, out = self.host.run_exe(list(s.exe), timeout=s.timeout)
                    if rc != 0:
                        raise HostError(out.strip().splitlines()[0] if out.strip() else f"rc={rc}")
            except HostError as exc:
                if s.ignore_error:
                    self.io.say(f"    (完了しませんでした: {exc})")
                    ignored.append(s.desc)
                    continue
                self.io.say(f"[エラー] {s.desc}: {exc}")
                return False, ignored
        return True, ignored

    # --- 有効化 ---------------------------------------------------------
    def do_enable(self) -> int:
        issues = diagnose(self.snap, self.name, self.vnic)
        if not issues:
            self.io.say("無効になっているものはありません。")
            return EXIT_OK
        self._show_issues(issues)
        steps = [i.step for i in issues if i.step is not None]
        if not steps:
            return EXIT_PRECHECK if any(i.fatal for i in issues) else EXIT_OK
        if not self.confirm("次の操作で有効にします。", steps):
            return EXIT_ABORTED
        ok, _ = self.execute(steps)
        self.refresh()
        return EXIT_OK if ok and all(i.step is not None for i in issues) else EXIT_WARN

    def _show_issues(self, issues: list[Issue]) -> None:
        self.io.say()
        self.io.say("見つかった問題:")
        for i in issues:
            self.io.say(f"  - {i.message}")
            for line in i.manual.splitlines():
                self.io.say(f"      {line}")

    # --- バインド -------------------------------------------------------
    def choose_nic(self, choices: list[NicChoice], prompt: str) -> NicInfo | None:
        if not any(c.selectable for c in choices):
            self.io.say("選べる物理NICがありません。")
            return None
        if not self.interactive:
            self.io.say("NICを選べない環境です。--nic で指定してください")
            return None
        self.io.say()
        self.io.say(prompt)
        for i, c in enumerate(choices, 1):
            self.io.say(format_choice(i, c))
        while True:
            ans = self.io.ask("番号を入力してください(q で中止): ").strip().lower()
            if ans in ("q", "quit", ""):
                return None
            if ans.isdigit() and 1 <= int(ans) <= len(choices):
                c = choices[int(ans) - 1]
                if c.selectable:
                    return c.nic
                self.io.say(f"  → {c.notes[0] if c.notes else '選べません'}")
                continue
            self.io.say("  → 一覧の番号を入力してください")

    def do_bind(self, nic_name: str | None = None) -> int:
        fatal = [i for i in diagnose(self.snap, self.name, self.vnic) if i.fatal]
        if fatal:
            self._show_issues(fatal)
            if any(i.step is not None for i in fatal):
                self.io.say("先に「無効なものを有効にする」(--action enable)を実行してください。")
            return EXIT_PRECHECK
        choices = nic_choices(self.snap, self.name)
        if nic_name:
            c = next((c for c in choices if c.nic.name == nic_name), None)
            if c is None:
                self.io.say(f"[エラー] 物理NIC「{nic_name}」が見つかりません")
                return EXIT_INPUT
            if not c.selectable:
                self.io.say(f"[エラー] 「{nic_name}」は選べません: {' / '.join(c.notes)}")
                return EXIT_INPUT
            nic = c.nic
        else:
            picked = self.choose_nic(choices, "vSwitch にバインドする物理NIC(試験用のNICを選びます):")
            if picked is None:
                return EXIT_ABORTED
            nic = picked
        steps = plan_bind(self.snap, nic, self.name, self.vnic)
        if not steps:
            self.io.say(f"vSwitch「{self.name}」は、すでに「{nic.name}」にバインドされています(変更不要)。")
            return EXIT_OK
        notes = ["ネットワークが数秒〜数十秒切れます。"]
        if nic.has_default_route:
            notes.append(f"※ 「{nic.name}」はデフォルトゲートウェイを持っています。"
                         "FortiGate への接続(管理用NIC)に使っている場合は、別のNICを選んでください。")
        if nic.is_usb and nic.driver_provider == "Microsoft":
            notes.append("※ USB NIC でWindows標準ドライバーです。VLANタグが付かないことがあります。")
        notes.append("※ バインドすると、このNIC自体にはIPアドレスが付きません(試験vNICが使います)。"
                     "固定IPを使っていた場合は控えておいてください。")
        if not self.confirm(f"物理NIC「{nic.name}」を vSwitch「{self.name}」にバインドします。", steps,
                            "\n".join(notes)):
            return EXIT_ABORTED
        ok, _ = self.execute(steps)
        self.refresh()
        return EXIT_OK if ok else EXIT_WARN

    # --- 解除と初期化 ---------------------------------------------------
    def do_unbind(self, nic_name: str | None = None) -> int:
        sw = self.snap.switch(self.name)
        nic: NicInfo | None = None
        if nic_name:
            nic = self.snap.nic(nic_name)
            if nic is None:
                self.io.say(f"[エラー] 物理NIC「{nic_name}」が見つかりません")
                return EXIT_INPUT
        elif sw is not None:
            nic = self.snap.nic_of_switch(sw)  # Internal/Private の vSwitch では None(削除だけ行う)
        else:
            self.io.say(f"vSwitch「{self.name}」はありません。初期化する物理NICを選びます。")
            choices = [NicChoice(c.nic, not c.nic.is_wireless and self.snap.switch_of_nic(c.nic) is None, c.notes)
                       for c in nic_choices(self.snap, self.name)]
            nic = self.choose_nic(choices, "DHCP で使える状態に戻す物理NIC:")
            if nic is None:
                return EXIT_ABORTED
        if nic is not None:
            other = self.snap.switch_of_nic(nic)
            if other is not None and other.name != self.name:
                self.io.say(f"[エラー] 「{nic.name}」は vSwitch「{other.name}」にバインドされています。"
                            f"--switch {other.name} を指定してください")
                return EXIT_INPUT
        steps = plan_unbind(self.snap, self.name, nic, self.vnic)
        if not steps:
            self.io.say("解除する vSwitch も、初期化する物理NICもありません。")
            return EXIT_OK
        notes = ["ネットワークが数秒〜数十秒切れます。",
                 "※ probe が異常終了していた場合は、先に `policy_check probe --recover <journal.json>` を実行してください"
                 "(vSwitch を削除すると、試験vNICの復元ができなくなります)。"]
        if nic is not None and (nic.ipv4 or nic.gateways):
            now = ("DHCP " if nic.dhcp else "固定 ") + ",".join(nic.ipv4)
            gw = f" / GW {','.join(nic.gateways)}" if nic.gateways else ""
            notes.append(f"※ 現在の「{nic.name}」の設定(控え): {now}{gw}")
        if not self.confirm("バインドを解除し、物理NICを DHCP で使える状態に戻します。", steps, "\n".join(notes)):
            return EXIT_ABORTED
        ok, _ = self.execute(steps)
        self.refresh()
        return EXIT_OK if ok else EXIT_WARN

    # --- メニュー -------------------------------------------------------
    def run(self, action: str | None, nic_name: str | None) -> int:
        self.io.say("== policy_check setup ==")
        if not self.refresh(show=False):
            return EXIT_PRECHECK
        self.io.say()
        for line in format_driver_warning(self.snap):
            self.io.say(line)
        self.io.say()
        for line in format_status(self.snap, self.name, self.vnic):
            self.io.say(line)

        if action == "status" or (action is None and not self.interactive):
            return EXIT_OK
        if action:
            return self._dispatch(action, nic_name)

        rc = EXIT_OK
        table = {"1": "status", "2": "enable", "3": "bind", "4": "unbind"}
        while True:
            self.io.say()
            self.io.say("操作を選んでください:")
            self.io.say("  1) 状態を再確認する")
            self.io.say("  2) 無効なもの(Hyper-V・vSwitch・試験vNIC・NIC)を有効にする")
            self.io.say("  3) 物理NICを選んで vSwitch にバインドする")
            self.io.say("  4) バインドを解除し、物理NICを DHCP で使える状態に戻す")
            self.io.say("  q) 終了")
            ans = self.io.ask("番号: ").strip().lower()
            if ans in ("q", "quit", ""):
                return rc
            if ans not in table:
                self.io.say("  → 1〜4 か q を入力してください")
                continue
            if table[ans] == "status":
                self.refresh()
                continue
            rc = self._dispatch(table[ans], None)

    def _dispatch(self, action: str, nic_name: str | None) -> int:
        try:
            if action == "enable":
                return self.do_enable()
            if action == "bind":
                return self.do_bind(nic_name)
            if action == "unbind":
                return self.do_unbind(nic_name)
        except HostError as exc:
            self.io.say(f"[エラー] {exc}")
            return EXIT_WARN
        return EXIT_OK


def run(args: argparse.Namespace) -> int:
    if sys.platform != "win32":
        logger.error("setup は Windows でのみ使えます")
        return EXIT_INPUT
    if not is_admin():
        logger.error("管理者権限がありません。管理者として起動したPowerShellから実行してください")
        return EXIT_PRECHECK
    session = SetupSession(WinHost(args.vnic), args.switch, ConsoleIO(), assume_yes=args.yes,
                           interactive=sys.stdin.isatty(), vnic=args.vnic)
    return session.run(args.action, args.nic)
