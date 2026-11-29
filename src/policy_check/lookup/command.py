"""`policy_check lookup`: FortiGate policy-lookup API による静的照合.

リストファイル(CSV)の送信元と宛先を照合し、結果をCSVに出力する。リストは次のどちらの形式も使える
(ヘッダで自動判定する)。

- lookup形式: `送信元IF,送信元セグメント,宛先` (送信元 x 宛先 x -P のフルメッシュ)
- probeと同じ試験リスト: `IF名,...,クライアントアドレスモード,...` (宛先とプロトコルはリストから決まる)

終了コード:
    0 全件照合できた
    1 照合はできたが一部の組み合わせがエラー(経路なし・IF不明など)
    2 引数・接続情報ファイル・リストファイルの不備
    3 FortiGateへの接続/認証エラー
"""

from __future__ import annotations

import argparse
import csv
import logging
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from common.cli import positive_int
from net_config.ftnt.fgt.api import ApiError

from policy_check.cli_common import (
    DEFAULT_OUT_DIR,
    EarlyLogBuffer,
    add_connection_args,
    add_log_args,
    make_api,
    make_out_dir,
    resolve_fginfo,
)
from policy_check.config import ConfigError
from policy_check.lookup.checker import CheckResult, PolicyChecker
from policy_check.lookup.from_testlist import build_jobs, build_sources
from policy_check.lookup.matrix import matrix_cells
from policy_check.lookup.targets import Protocol, TargetFileError, TargetList, load_targets, parse_protocol
from policy_check.lookup.tui import RichLookupUI, list_matrix, matrix_for_testlist
from policy_check.matrix_csv import write_matrix
from policy_check.testlist import TestListError, is_testlist, load_testlist

logger = logging.getLogger("policy_check.lookup")

RESULT_HEADER = ["送信元IF", "送信元IP", "宛先IF", "宛先IP", "action", "PolicyID", "Policy名", "プロトコル"]

ERROR_HINTS = {
    "ERROR(srcintf_not_found)": "送信元IFがFortiGate上に存在しません。IF名(大文字小文字含む)・VDOMを確認してください",
    "ERROR(error_unknown_source_route)": "送信元IPへの経路がありません(送信元IFのリンクダウン・経路未設定など)",
    "ERROR(error_unresolved_dns)": "FortiGateが宛先のFQDNを名前解決できません(FQDNの誤り、FGのDNS設定を確認してください)",
    "ERROR(HTTP 400)": "FortiGateがリクエストを拒否しました(IF名・パラメータ不正など)",
}

EXIT_OK = 0
EXIT_PARTIAL = 1
EXIT_INPUT = 2
EXIT_API = 3

DESCRIPTION = (
    "リストファイルの送信元と宛先を、FortiGateのpolicy lookup APIにより照合し、結果をCSV(UTF-8 BOM)に出力します。\n"
    "リストは lookup形式 と probeと同じ試験リスト のどちらも使えます(ヘッダで自動判定)。"
)
EPILOG = (
    "リストファイル(CSV)の形式:\n"
    "  送信元IF,送信元セグメント,宛先\n"
    "  vlan10,192.168.0.0/22,10.1.10.1\n"
    "  vlan15,10.0.4.1/32,10.1.30.1\n\n"
    "probeと同じ試験リストを指定した場合は、宛先とプロトコルをリストから決めます(-P は指定できません)。\n\n"
    "例:\n"
    "  policy_check lookup -f 試験リスト.csv\n"
    "  policy_check lookup -f list.csv\n"
    "  policy_check lookup -f list.csv -P icmp,tcp/443,udp/53\n"
    "  policy_check lookup -f list.csv --fginfo D:\\work\\.fginfo --debug-log debug.log\n"
)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-f", "--file", required=True, help="リストファイル(CSV)のパス")
    parser.add_argument(
        "-P", "--protocol", action="append", default=None, metavar="PROTO",
        help="照合するプロトコル。icmp / tcp/<port> / udp/<port> / sctp/<port>。"
             "カンマ区切り・複数指定可 (default: icmp)。試験リストを指定した場合は使えません",
    )
    add_connection_args(parser)
    parser.add_argument("-d", "--directory", default=DEFAULT_OUT_DIR,
                        help=f"結果とログの出力先 (default: {DEFAULT_OUT_DIR}/<FGホスト名>_<日時>/)")
    parser.add_argument("--workers", type=positive_int, default=4, help="同時リクエスト数 (default: 4)")
    parser.add_argument("--no-tui", action="store_true",
                        help="結果マトリクスの画面表示を使わず、ログだけを出力する")
    add_log_args(parser)


def parse_protocols(values: list[str] | None) -> list[Protocol]:
    items = [p for v in (values or ["icmp"]) for p in v.split(",") if p.strip()]
    return list(dict.fromkeys(parse_protocol(p) for p in items))


def output_path(directory: Path, host: str, now: datetime | None = None) -> Path:
    ts = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    safe_host = re.sub(r'[\\/:*?"<>|]', "_", host)
    return directory / f"{safe_host}_policy_check_{ts}.csv"


def _open_out_dir(base: Path, name: str, now: datetime, early: EarlyLogBuffer) -> Path:
    """実行ごとの出力フォルダを作り、ログの出力を始める(probe と同じ構成). それまでのログも書き出す."""
    out_dir = make_out_dir(base, name, now)
    out_dir.mkdir(parents=True, exist_ok=True)
    early.attach(out_dir / "lookup.log", run_log=out_dir / "lookup_console.log")
    return out_dir


def write_results(path: Path, results: list[CheckResult]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # utf-8-sig = UTF-8 BOM付き(Excelで文字化けしない)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(RESULT_HEADER)
        for r in results:
            w.writerow(r.as_row())


def _show_result(ui: RichLookupUI | None):
    """1件ごとに結果をログに出し、画面を使う場合はマトリクスも更新する."""

    def show(index: int, r: CheckResult) -> None:
        if ui:
            ui.add_result(index, r)
        log = logger.info if r.action == "accept" else logger.warning
        log("%-12s -> %-22s %-9s %-6s policy=%s %s", r.src_if, r.dst_ip, r.protocol, r.action,
            r.policy_id or "-", r.policy_name)

    return show


def _admin_sport(api) -> int:
    """FG内部IF宛て https の照合に使うポート. 取得できなければ 443(読み取り権限が限定されたキーなど)."""
    try:
        return api.admin_sport()
    except ApiError as exc:
        logger.warning("admin-sport を取得できないため 443 で照合します: %s", exc)
        return 443


def _report(args: argparse.Namespace, results: list[CheckResult], out: Path, matrix_out: Path, run_log: Path,
            *, from_testlist: bool, close_hint: str = "") -> int:
    """結果の集計と出力先を出し、最後に「完了。」を出す. 戻り値は終了コード."""
    counts = Counter("ERROR" if r.action.startswith("ERROR") else (r.action or "(不明)") for r in results)
    logger.info("結果: %d 件 (%s)", len(results), ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    logger.info("出力: %s", out.resolve())
    logger.info("マトリクス: %s", matrix_out.resolve())
    if run_log.is_file():
        logger.info("実行ログ: %s", run_log.resolve())
    if from_testlist:
        logger.info(
            "自セグメントのFGアドレス(GW)宛ては、ポリシーで deny でも FortiGate の仕様で通信が許可されるため、"
            "probe の結果と差が出ることがあります(仕様どおりの差分)"
        )
    done = f"完了。 {close_hint}" if close_hint else "完了。"
    if counts.get("ERROR"):
        errors = Counter(r.action for r in results if r.action.startswith("ERROR"))
        logger.warning(
            "エラーになった組み合わせがあります: %s%s",
            ", ".join(f"{k}={v}" for k, v in errors.most_common()),
            " (詳細は同じフォルダの lookup.log で確認できます)",
        )
        for code, hint in ERROR_HINTS.items():
            if code in errors:
                logger.warning("  %s: %s", code, hint)
        logger.info(done)
        return EXIT_PARTIAL
    logger.info(done)
    return EXIT_OK


def run(args: argparse.Namespace) -> int:
    early = EarlyLogBuffer()
    try:
        return _run(args, early)
    finally:
        early.close()


def _run(args: argparse.Namespace, early: EarlyLogBuffer) -> int:
    path = Path(args.file)
    testlist = targets = None
    protocols: list[Protocol] = []
    try:
        info = resolve_fginfo(args)
        if path.is_file() and is_testlist(path):
            if args.protocol:
                raise ValueError("試験リストではプロトコルはリストから決まるため、-P は指定できません")
            testlist = load_testlist(path)
            targets = TargetList(sources=build_sources(testlist), destinations=[])
        else:
            protocols = parse_protocols(args.protocol)
            targets = load_targets(path)
    except (ValueError, ConfigError, TargetFileError, TestListError) as exc:
        logger.error("%s", exc)
        return EXIT_INPUT

    logger.info("送信元:")
    for src in targets.sources:
        logger.info("  %-16s %-18s -> %s", src.interface, src.segment, src.ip)
    if testlist is None:
        logger.info("宛先: %s", ", ".join(str(d) for d in targets.destinations))
        logger.info("プロトコル: %s", ", ".join(p.label for p in protocols))
    else:
        logger.info("試験リスト形式: セグメント %d / 宛先のみ %d / internet %d (宛先とプロトコルはリストから決定)",
                    len(testlist.segments), len(testlist.dest_only), len(testlist.internet))

    client, api = make_api(info, args.timeout)
    # 端末でない場合(リダイレクト等)は画面表示を使わない
    ui = None if args.no_tui or not sys.stderr.isatty() else RichLookupUI()
    started = datetime.now()
    out_dir: Path | None = None
    try:
        status = api.system_status()
        st = status.get("results", {}) or {}
        out_dir = _open_out_dir(Path(args.directory), str(st.get("hostname") or info.host), started, early)
        logger.info(
            "接続先: %s (%s %s build%s, serial=%s, vdom=%s)",
            info.host, st.get("hostname", "?"), status.get("version", "?"), status.get("build", "?"),
            status.get("serial", "?"), status.get("vdom", "?"),
        )
        checker = PolicyChecker(api)
        checker.prepare(targets)
        on_result = _show_result(ui)
        if testlist is None:
            if ui:
                ui.start(list_matrix(targets, protocols))
            results = checker.run(targets, protocols, workers=args.workers, on_result=on_result)
        else:
            admin_sport = _admin_sport(api)
            jobs = build_jobs(testlist, targets.sources, admin_sport)
            logger.info("照合件数: %d", len(jobs))
            if ui:
                ui.start(matrix_for_testlist(testlist, jobs, admin_sport))
            results = checker.run_jobs(jobs, workers=args.workers, on_result=on_result)
        out = output_path(out_dir, info.host, started)
        write_error: OSError | None = None
        matrix_out = out.with_name(f"{out.stem}_matrix.csv")
        run_log = out_dir / "lookup_console.log"
        try:
            write_results(out, results)
            write_matrix(matrix_out, matrix_cells(results))
        except OSError as exc:
            write_error = exc
        if write_error is None:
            code = _report(args, results, out, matrix_out, run_log, from_testlist=testlist is not None,
                           close_hint=ui.close_hint if ui else "")
        else:
            logger.error("結果ファイルを書き込めません: %s (%s)", out, write_error)
            if ui and ui.close_hint:
                logger.info(ui.close_hint)
            code = EXIT_INPUT
        if ui:
            ui.hold()  # 結果の出力と集計を終えてから、q か Ctrl+C を待つ
    except ApiError as exc:
        if ui:
            ui.stop()
        if out_dir is None:
            try:
                out_dir = _open_out_dir(Path(args.directory), info.host, started, early)
            except OSError as mkdir_error:
                logger.warning("ログの出力先を作れません: %s", mkdir_error)
        logger.error("%s", exc)
        if out_dir is not None:
            logger.info("ログ: %s", out_dir.resolve())
        return EXIT_API
    except OSError as exc:
        if out_dir is not None:
            raise
        if ui:
            ui.stop()
        logger.error("出力先を作れません: %s (%s)", args.directory, exc)
        return EXIT_INPUT
    finally:
        # 画面表示を終える(最終のマトリクスとログの末尾は通常の画面に残る)
        if ui:
            ui.stop()
        client.close()
    return code
