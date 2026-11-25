"""policy_check CLI エントリポイント.

リストファイル(CSV)の送信元セグメント x 宛先 をフルメッシュで、FortiGateの
policy lookup API(`/api/v2/monitor/firewall/policy-lookup`)により照合し、結果をCSVに出力する。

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

from common.cli import BaseArgumentParser, non_negative_float, positive_int

from policy_check import __version__
from policy_check.checker import CheckResult, PolicyChecker
from policy_check.config import DEFAULT_SECTION, ConfigError, FgInfo, default_fginfo_path, load_fginfo
from policy_check.fortios import ApiAuthError, ApiConnectionError, ApiError, FortiGateApi, FortiRestClient
from policy_check.targets import Protocol, TargetFileError, load_targets, parse_protocol

logger = logging.getLogger("policy_check")

RESULT_HEADER = ["送信元IF", "送信元IP", "宛先IF", "宛先IP", "action", "PolicyID", "Policy名", "プロトコル"]

ERROR_HINTS = {
    "ERROR(srcintf_not_found)": "送信元IFがFortiGate上に存在しません。IF名(大文字小文字含む)・VDOMを確認してください",
    "ERROR(error_unknown_source_route)": "送信元IPへの経路がありません(送信元IFのリンクダウン・経路未設定など)",
    "ERROR(HTTP 400)": "FortiGateがリクエストを拒否しました(IF名・パラメータ不正など)",
}

EXIT_OK = 0
EXIT_PARTIAL = 1
EXIT_INPUT = 2
EXIT_API = 3


def build_parser() -> BaseArgumentParser:
    parser = BaseArgumentParser(
        prog="policy_check",
        description=(
            "リストファイルの送信元セグメント x 宛先をフルメッシュで、FortiGateの"
            "policy lookup APIにより照合し、結果をCSV(UTF-8 BOM)に出力します。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "リストファイル(CSV)の形式:\n"
            "  送信元IF,送信元セグメント,宛先\n"
            "  vlan10,192.168.0.0/22,10.1.10.1\n"
            "  vlan15,10.0.4.1/32,10.1.30.1\n\n"
            "例:\n"
            "  policy_check -f list.csv\n"
            "  policy_check -f list.csv -P icmp,tcp/443,udp/53\n"
            "  policy_check -f list.csv --fginfo D:\\work\\.fginfo --debug-log debug.log\n"
        ),
    )
    parser.add_argument("-f", "--file", required=True, help="リストファイル(CSV)のパス")
    parser.add_argument(
        "-P", "--protocol", action="append", default=None, metavar="PROTO",
        help="照合するプロトコル。icmp / tcp/<port> / udp/<port> / sctp/<port>。"
             "カンマ区切り・複数指定可 (default: icmp)",
    )

    conn = parser.add_argument_group("接続情報 (既定: booyaaルートの .fginfo)")
    conn.add_argument("--fginfo", metavar="PATH", default=None,
                      help=f"接続情報ファイルのパス (default: {default_fginfo_path()})")
    conn.add_argument("--section", default=DEFAULT_SECTION,
                      help=f"接続情報ファイルのセクション名 (default: {DEFAULT_SECTION})")
    conn.add_argument("-t", "--target", help="FortiGateのipaddr or hostname (.fginfoのhostを上書き)")
    conn.add_argument("-k", "--api-key", help="REST APIキー (.fginfoのapi_keyを上書き)")
    conn.add_argument("--port", type=positive_int, default=None, help="HTTPSポート (default: 443)")
    conn.add_argument("--vdom", default=None, help="対象VDOM (default: 指定なし=APIユーザの既定VDOM)")
    conn.add_argument("--verify", action="store_true", default=None, help="サーバ証明書を検証する")

    parser.add_argument("-d", "--directory", default=".",
                        help="結果CSVの出力先ディレクトリ (default: カレントディレクトリ)")
    parser.add_argument("--timeout", type=non_negative_float, default=10.0,
                        help="APIリクエストのタイムアウト秒 (default: 10)")
    parser.add_argument("--workers", type=positive_int, default=4, help="同時リクエスト数 (default: 4)")
    parser.add_argument("--debug-log", metavar="PATH",
                        help="API送受信を含む詳細ログをファイルに出力する(トラブルシュート用)")
    parser.add_argument("-v", "--verbose", action="store_true", help="詳細ログを画面にも表示する")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def setup_logging(debug_log: str | None, verbose: bool) -> None:
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")
    logger.handlers.clear()
    logger.propagate = False
    logger.setLevel(logging.DEBUG)

    stream = logging.StreamHandler(sys.stderr)
    stream.setLevel(logging.DEBUG if verbose else logging.INFO)
    stream.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    logger.addHandler(stream)

    if debug_log:
        path = Path(debug_log)
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(path, mode="a", encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
        # HTTPライブラリ側の接続レベルのログもファイルにだけ残す
        for name in ("niquests", "urllib3"):
            lib = logging.getLogger(name)
            lib.setLevel(logging.DEBUG)
            lib.propagate = False
            lib.addHandler(fh)


def resolve_fginfo(args: argparse.Namespace) -> FgInfo:
    """`.fginfo` とCLI引数を合成する (CLI > .fginfo)."""
    path = Path(args.fginfo) if args.fginfo else default_fginfo_path()
    if args.target and args.api_key:
        # 両方CLIで指定されていればファイルは無くてもよい
        base = load_fginfo(path, args.section) if path.is_file() else None
    else:
        base = load_fginfo(path, args.section)

    info = FgInfo(
        host=args.target or (base.host if base else ""),
        api_key=args.api_key or (base.api_key if base else ""),
        port=args.port or (base.port if base else 443),
        vdom=args.vdom or (base.vdom if base else None),
        verify=args.verify if args.verify is not None else (base.verify if base else False),
    )
    logger.debug("使用する接続情報: host=%s port=%s vdom=%s verify=%s api_key=%s",
                 info.host, info.port, info.vdom, info.verify, info.masked_key())
    return info


def parse_protocols(values: list[str] | None) -> list[Protocol]:
    items = [p for v in (values or ["icmp"]) for p in v.split(",") if p.strip()]
    return list(dict.fromkeys(parse_protocol(p) for p in items))


def output_path(directory: Path, host: str, now: datetime | None = None) -> Path:
    ts = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    safe_host = re.sub(r'[\\/:*?"<>|]', "_", host)
    return directory / f"{safe_host}_policy_check_{ts}.csv"


def write_results(path: Path, results: list[CheckResult]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # utf-8-sig = UTF-8 BOM付き(Excelで文字化けしない)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(RESULT_HEADER)
        for r in results:
            w.writerow(r.as_row())


def _progress(done: int, total: int) -> None:
    if sys.stderr.isatty():
        sys.stderr.write(f"\r  policy lookup {done}/{total}")
        if done == total:
            sys.stderr.write("\n")
        sys.stderr.flush()


def run(args: argparse.Namespace) -> int:
    try:
        protocols = parse_protocols(args.protocol)
        info = resolve_fginfo(args)
        targets = load_targets(Path(args.file))
    except (ValueError, ConfigError, TargetFileError) as exc:
        logger.error("%s", exc)
        return EXIT_INPUT

    logger.info("送信元:")
    for s in targets.sources:
        logger.info("  %-16s %-18s -> %s", s.interface, s.segment, s.ip)
    logger.info("宛先: %s", ", ".join(str(d) for d in targets.destinations))
    logger.info("プロトコル: %s", ", ".join(p.label for p in protocols))

    client = FortiRestClient(info.host, info.api_key, port=info.port, verify=info.verify, timeout=args.timeout)
    api = FortiGateApi(client, vdom=info.vdom)
    try:
        status = api.system_status()
        st = status.get("results", {}) or {}
        logger.info(
            "接続先: %s (%s %s build%s, serial=%s, vdom=%s)",
            info.host, st.get("hostname", "?"), status.get("version", "?"), status.get("build", "?"),
            status.get("serial", "?"), status.get("vdom", "?"),
        )
        checker = PolicyChecker(api)
        checker.prepare(targets)
        results = checker.run(targets, protocols, workers=args.workers, on_progress=_progress)
    except ApiAuthError as exc:
        logger.error("%s", exc)
        return EXIT_API
    except ApiConnectionError as exc:
        logger.error("%s", exc)
        return EXIT_API
    except ApiError as exc:
        logger.error("APIエラー: %s", exc)
        return EXIT_API
    finally:
        client.close()

    out = output_path(Path(args.directory), info.host)
    try:
        write_results(out, results)
    except OSError as exc:
        logger.error("結果ファイルを書き込めません: %s (%s)", out, exc)
        return EXIT_INPUT

    counts = Counter("ERROR" if r.action.startswith("ERROR") else (r.action or "(不明)") for r in results)
    logger.info("結果: %d 件 (%s)", len(results), ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    logger.info("出力: %s", out.resolve())
    if counts.get("ERROR"):
        errors = Counter(r.action for r in results if r.action.startswith("ERROR"))
        logger.warning(
            "エラーになった組み合わせがあります: %s%s",
            ", ".join(f"{k}={v}" for k, v in errors.most_common()),
            "" if args.debug_log else " (詳細は --debug-log で確認できます)",
        )
        for code, hint in ERROR_HINTS.items():
            if code in errors:
                logger.warning("  %s: %s", code, hint)
        return EXIT_PARTIAL
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    setup_logging(args.debug_log, args.verbose)
    logger.debug("policy_check %s argv=%s", __version__, sys.argv if argv is None else argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        logger.error("中断しました")
        return 130
    except Exception:
        logger.exception("予期しないエラーが発生しました")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
