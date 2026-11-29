"""`policy_check probe`: 試験PC(Windows + Hyper-V)から実パケットで疎通確認する.

フローは docs/policy-check-design.md 3章。FortiGateの allowaccess を一時的に変更するため、
read-write 権限のAPIキーが必要(`.fginfo` のセクションで用途別に管理する)。
"""

from __future__ import annotations

import argparse
import logging
import socket
import sys
from pathlib import Path

from common.cli import non_negative_float, positive_int
from net_config.ftnt.fgt.api import ApiError

from policy_check.cli_common import (
    DEFAULT_OUT_DIR,
    EarlyLogBuffer,
    add_connection_args,
    add_log_args,
    make_api,
    resolve_fginfo,
)
from policy_check.config import ConfigError
from policy_check.probe.agent import LocalAgent
from policy_check.probe.controller import (
    DEFAULT_LOG_WAIT,
    DEFAULT_WORKERS,
    EXIT_API,
    EXIT_INPUT,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_WARN,
    HostContext,
    ProbeController,
    ProbeOptions,
    RunSummary,
)
from policy_check.probe.journal import Journal
from policy_check.probe.tui import RichProbeUI
from policy_check.probe.winhost import HostError, WinHost, is_admin, minimize_connections_policy
from policy_check.testlist import TestListError, load_testlist

logger = logging.getLogger("policy_check.probe")

DEFAULT_VNIC = "probe"

DESCRIPTION = (
    "試験リストの各セグメントに試験vNIC(Hyper-V 管理OS用仮想NIC)をVLAN切替で接続し、"
    "DHCP/static でアドレスを取得して、GW・WAN・インターネット宛ての疎通を実パケットで確認します。\n"
    "試験中は FortiGate の allowaccess を一時的に変更し、終了時に元へ戻して差分が無いことを確認します。\n"
    "管理者として起動したPowerShellから実行してください。"
)
EPILOG = (
    "試験リスト(CSV)の形式:\n"
    "  IF名,WAN側IF,FGアドレス,VLAN,セグメント,クライアントアドレスモード,サービス,クライアントDNS,備考\n"
    "  lan_wired,,1,10,10.1.10.0/24,dhcp,,,\n"
    "  lan_static,,1,1530,10.3.30.0/23,static,,192.0.2.54,\n"
    "  wan_a,sdwan_zone,6,,198.51.100.4/30,宛先のみ,,,\n"
    "  sdwan_zone,,192.0.2.53,,,internet,dns(probe.example.com),,\n"
    "  sdwan_zone,,www.example.net,,,internet,https(8443/tcp),,\n\n"
    "例:\n"
    "  policy_check probe -f 試験リスト.csv --precheck-only\n"
    "  policy_check probe -f 試験リスト.csv --section fortigate_rw\n"
    "  policy_check probe --recover booyaa_log\\policy_check\\<FG>_<日時>\\journal.json\n"
)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("-f", "--file", help="試験リスト(CSV)のパス")
    mode.add_argument("--recover", metavar="JOURNAL",
                      help="異常終了した試験の後始末と復元確認だけを行う(journal.json を指定)")
    parser.add_argument("--precheck-only", action="store_true",
                        help="事前チェック(precheck.csv の出力)だけを行い、FG・試験PCは変更しない")
    parser.add_argument("--vnic", default=DEFAULT_VNIC,
                        help=f"試験vNIC名(Add-VMNetworkAdapter -ManagementOS -Name の値, default: {DEFAULT_VNIC})")
    add_connection_args(parser, note=" ※probe は read-write 権限のAPIキーが必要")
    parser.add_argument("-d", "--directory", default=DEFAULT_OUT_DIR,
                        help=f"結果の出力先 (default: {DEFAULT_OUT_DIR}/<FGホスト名>_<日時>/)")
    parser.add_argument("--full-restore", action="store_true",
                        help="試験後に backup_pre.conf をフルリストアする(FortiGateが再起動する)")
    parser.add_argument("-y", "--yes", action="store_true", help="変更内容の確認を省略する")
    parser.add_argument("--no-tui", action="store_true",
                        help="結果マトリクスの全画面表示を使わず、ログだけを出力する")
    logs = parser.add_argument_group("通信の action / ポリシーの確認(FortiGateのセッションとトラフィックログ)")
    logs.add_argument("--no-verdict", action="store_true", help="action/ポリシーの確認を行わない")
    logs.add_argument("--no-log-change", action="store_true",
                      help="FortiGateのログ設定を変更しない(既定は、試験中だけ全ポリシーの logtraffic all と "
                           "暗黙のdenyのログを有効にし、終了時に戻す)")
    logs.add_argument("--log-device", choices=("memory", "disk", "fortianalyzer"), default="memory",
                      help="参照するログの保存先 (default: memory。memory以外は実機未確認)")
    logs.add_argument("--log-wait", type=non_negative_float, default=DEFAULT_LOG_WAIT,
                      help=f"試験後に残りのログを待つ最大秒数 (default: {DEFAULT_LOG_WAIT:.0f})")
    tune = parser.add_argument_group("試験の調整")
    tune.add_argument("--workers", type=positive_int, default=DEFAULT_WORKERS,
                      help=f"1セグメント内で同時に実行する試験数 (default: {DEFAULT_WORKERS})")
    tune.add_argument("--dhcp-timeout", type=non_negative_float, default=60.0, help="DHCP取得の待ち秒 (default: 60)")
    tune.add_argument("--probe-timeout", type=non_negative_float, default=5.0,
                      help="1試験あたりのタイムアウト秒 (default: 5)。WindowsはRST判定に約2秒かかるため3秒以上を推奨")
    tune.add_argument("--ping-count", type=positive_int, default=3, help="pingの最大試行回数 (default: 3)")
    add_log_args(parser)


def _confirm_factory(assume_yes: bool):
    def confirm(message: str) -> bool:
        print("\n" + message, file=sys.stderr)
        if assume_yes:
            print("(--yes 指定のため続行します)\n", file=sys.stderr)
            return True
        if not sys.stdin.isatty():
            logger.error("確認できない環境のため中止します。続行するには --yes を指定してください")
            return False
        try:
            ans = input("続行しますか? [y/N]: ").strip().lower()
        except EOFError:
            return False
        return ans in ("y", "yes")

    return confirm


def _resolve_host_ip(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except OSError:
        return host


def _host_context(win: WinHost, fg_host: str, *, need_vnic: bool = True) -> HostContext:
    admin = is_admin()
    state = None
    if admin and need_vnic:
        try:
            state = win.state()
        except HostError as exc:
            logger.error("試験vNICの状態を取得できません: %s", exc)
    try:
        route = win.route_to(_resolve_host_ip(fg_host))
    except HostError as exc:
        logger.error("FGへの経路を取得できません: %s", exc)
        route = {}
    return HostContext(
        admin=admin,
        vnic_name=win.vnic,
        vnic_state=state,
        mgmt_route=route,
        add_host_route=win.add_host_route,
        remove_host_route=win.remove_host_route,
        minimize_policy=minimize_connections_policy(),
    )


def _bind_mgmt_source(client, ctx: HostContext, vnic_alias: str) -> None:
    """FG APIの通信を管理NICの送信元IPに固定する.

    試験vNICにもデフォルトGWがあるため、固定しないと、Windowsが管理NICの使用を控えたとき
    (無線のソフト切断)に、APIの新しい接続が試験vNIC側へ向かう。
    """
    source = str(ctx.mgmt_route.get("source") or "")
    if source and not source.startswith("127.") and ctx.mgmt_route.get("alias") not in ("", None, vnic_alias):
        client.bind_source(source)
        logger.debug("FG APIの送信元を固定します: %s (%s)", source, ctx.mgmt_route.get("alias"))


def run(args: argparse.Namespace) -> int:
    early = EarlyLogBuffer()
    try:
        return _run(args, early)
    finally:
        early.close()


def _run(args: argparse.Namespace, early: EarlyLogBuffer) -> int:
    try:
        info = resolve_fginfo(args)
        testlist = load_testlist(Path(args.file)) if args.file else None
        journal = Journal.load(Path(args.recover)) if args.recover else None
    except (ValueError, ConfigError, TestListError) as exc:
        logger.error("%s", exc)
        return EXIT_INPUT

    vnic = args.vnic
    if journal is not None:
        vnic = (journal.data.get("vnic") or {}).get("name") or vnic
        jhost = (journal.data.get("fg") or {}).get("host")
        if jhost and jhost != info.host:
            logger.error("ジャーナルのFG(%s)と接続先(%s)が異なります。-t / --section を確認してください", jhost, info.host)
            return EXIT_INPUT

    win = WinHost(vnic)
    agent = LocalAgent(win, dhcp_timeout=args.dhcp_timeout, probe_timeout=args.probe_timeout,
                       ping_count=args.ping_count)
    client, api = make_api(info, args.timeout)
    reported: list[bool] = []

    # 端末でない場合(リダイレクト等)は全画面表示を使わない
    ui = None if getattr(args, "no_tui", False) or not sys.stderr.isatty() else RichProbeUI()

    def on_finish(result: RunSummary) -> None:
        _report(result, ui.close_hint if ui else "")
        reported.append(True)

    try:
        if journal is not None:
            early.attach(journal.path.parent / "probe.log")
            ctx = _host_context(win, info.host, need_vnic=False)
            if not ctx.admin:
                logger.error("管理者権限が必要です(試験vNIC・ルートの復元に使います)")
                return EXIT_INPUT
            _bind_mgmt_source(client, ctx, win.alias)
            ctrl = ProbeController(api, agent, testlist=None, fg_host=info.host,  # type: ignore[arg-type]
                                   base_dir=journal.path.parent, host_ctx=ctx)
            summary = ctrl.recover(journal)
        else:
            assert testlist is not None
            logger.info("試験リスト: セグメント %d / 宛先のみ %d / internet %d / 対象外 %d",
                        len(testlist.segments), len(testlist.dest_only), len(testlist.internet),
                        sum(1 for r in testlist.rows if r.kind == "対象外"))
            ctx = _host_context(win, info.host)
            _bind_mgmt_source(client, ctx, win.alias)
            ctrl = ProbeController(
                api, agent, testlist, fg_host=info.host, base_dir=Path(args.directory), host_ctx=ctx,
                options=ProbeOptions(full_restore=args.full_restore, precheck_only=args.precheck_only,
                                     workers=args.workers, verdict=not args.no_verdict,
                                     log_device=args.log_device, log_wait=args.log_wait,
                                     log_config=not args.no_log_change),
                observer=ui,
                confirm=_confirm_factory(args.yes),
                on_finish=on_finish,
                on_out_dir=lambda d: early.attach(d / "probe.log", run_log=d / "probe_console.log"),
            )
            summary = ctrl.run()
    except ApiError as exc:
        logger.error("%s", exc)
        return EXIT_API
    finally:
        client.close()

    if not reported:  # 全画面表示がある場合は、閉じる前に出力済み
        _report(summary)
    if summary.exit_code == EXIT_OK and summary.diff_lines:
        return EXIT_WARN
    return summary.exit_code


def _report(summary: RunSummary, close_hint: str = "") -> None:
    """結果の集計と出力先を出し、最後に終わり方の1行を出す."""
    if summary.out_dir:
        logger.info("出力: %s", summary.out_dir.resolve())
    if summary.counts:
        logger.info("試験結果: %s", ", ".join(f"{k}={v}" for k, v in sorted(summary.counts.items())))
    if summary.actions:
        logger.info("FGで確認した action: %s (判定元: %s)",
                    ", ".join(f"{k}={v}" for k, v in sorted(summary.actions.items())),
                    ", ".join(f"{k}={v}" for k, v in sorted(summary.sources.items())))
    if summary.cleanup_errors:
        logger.error("後始末に失敗した操作があります。%s を確認し、必要なら --recover を実行してください",
                     (summary.out_dir or Path(".")) / "journal.json")
    if summary.out_dir and (summary.out_dir / "probe_console.log").is_file():
        logger.info("実行ログ: %s", (summary.out_dir / "probe_console.log").resolve())
    _log_end(summary, close_hint)


def _log_end(summary: RunSummary, close_hint: str = "") -> None:
    """最後に、終わり方が分かる1行を出す(中止・事前チェックNGは、その理由を出力済み)."""
    if summary.exit_code == EXIT_INTERRUPTED:
        logger.warning("中断して終了します")
    elif summary.cleanup_errors:
        logger.error("完了。ただし後始末に失敗した操作があります%s", _hint(close_hint))
    elif summary.failed:
        logger.error("エラーで終了します(後始末は実行しました)。試験は完了していません%s", _hint(close_hint))
    elif summary.exit_code in (EXIT_OK, EXIT_WARN):
        note = "(復元確認に差分があります。backup.diff を確認してください)" if summary.diff_lines else ""
        logger.info("完了。%s%s", note, _hint(close_hint))


def _hint(close_hint: str) -> str:
    return f" {close_hint}" if close_hint else ""
