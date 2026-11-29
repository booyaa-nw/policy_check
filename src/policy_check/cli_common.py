"""サブコマンド共通の引数・ログ・接続情報の処理."""

from __future__ import annotations

import argparse
import logging
import logging.handlers
import sys
from datetime import datetime
from pathlib import Path

from common.cli import non_negative_float, positive_int
from net_config.ftnt.fgt.api import FortiGateApi, FortiRestClient

from policy_check.config import DEFAULT_SECTION, FgInfo, default_fginfo_path, load_fginfo

logger = logging.getLogger("policy_check")

# lookup と probe の出力先(この下に実行ごとのフォルダを作る)
DEFAULT_OUT_DIR = "./booyaa_log/policy_check"

# ログを出すロガー(policy_check本体 + APIクライアント)
_APP_LOGGERS = ("policy_check", "net_config")
_LIB_LOGGERS = ("niquests", "urllib3")
_RUN_FMT = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S")
_FILE_FMT = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")


def make_out_dir(base: Path, fg_name: str, now: datetime | None = None) -> Path:
    ts = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in fg_name) or "fortigate"
    return base / f"{safe}_{ts}"


def add_connection_args(parser: argparse.ArgumentParser, *, note: str = "") -> None:
    conn = parser.add_argument_group(f"接続情報 (既定: booyaaルートの .fginfo){note}")
    conn.add_argument("--fginfo", metavar="PATH", default=None,
                      help=f"接続情報ファイルのパス (default: {default_fginfo_path()})")
    conn.add_argument("--section", default=DEFAULT_SECTION,
                      help=f"接続情報ファイルのセクション名 (default: {DEFAULT_SECTION})")
    conn.add_argument("-t", "--target", help="FortiGateのipaddr or hostname (.fginfoのhostを上書き)")
    conn.add_argument("-k", "--api-key", help="REST APIキー (.fginfoのapi_keyを上書き)")
    conn.add_argument("--port", type=positive_int, default=None, help="HTTPSポート (default: 443)")
    conn.add_argument("--vdom", default=None, help="対象VDOM (default: 指定なし=APIユーザの既定VDOM)")
    conn.add_argument("--verify", action="store_true", default=None, help="サーバ証明書を検証する")


def add_log_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--timeout", type=non_negative_float, default=10.0,
                        help="APIリクエストのタイムアウト秒 (default: 10)")
    parser.add_argument("--debug-log", metavar="PATH",
                        help="API送受信を含む詳細ログをファイルに出力する(トラブルシュート用)")
    parser.add_argument("-v", "--verbose", action="store_true", help="詳細ログを画面にも表示する")


def setup_logging(debug_log: str | None, verbose: bool) -> None:
    stream = logging.StreamHandler(sys.stderr)
    # probe の全画面表示中は、この名前のハンドラを画面内のログ表示に差し替える
    stream.set_name("policy_check.console")
    stream.setLevel(logging.DEBUG if verbose else logging.INFO)
    stream.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    for name in _APP_LOGGERS:
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = False
        lg.setLevel(logging.DEBUG)
        lg.addHandler(stream)
    if debug_log:
        add_file_log(Path(debug_log))


def add_file_log(path: Path) -> logging.Handler:
    """DEBUGレベルのファイルログを追加する(HTTPライブラリの接続ログも含める)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = logging.FileHandler(path, mode="a", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(_FILE_FMT)
    for name in _APP_LOGGERS:
        logging.getLogger(name).addHandler(fh)
    for name in _LIB_LOGGERS:
        lib = logging.getLogger(name)
        lib.setLevel(logging.DEBUG)
        lib.propagate = False
        lib.addHandler(fh)
    return fh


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


def make_api(info: FgInfo, timeout: float) -> tuple[FortiRestClient, FortiGateApi]:
    client = FortiRestClient(info.host, info.api_key, port=info.port, verify=info.verify, timeout=timeout)
    return client, FortiGateApi(client, vdom=info.vdom)


def add_run_log(path: Path, earlier: list[logging.LogRecord]) -> logging.Handler | None:
    """実行ログ(画面と同じ INFO 以上の内容)をファイルに出力する. 終了後の確認用.

    `earlier` は出力先が決まる前に溜めておいたログ。書けない場合は警告だけで続行する。
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(path, mode="w", encoding="utf-8-sig")
    except OSError as exc:
        logger.warning("実行ログを書き込めません: %s (%s)", path, exc)
        return None
    fh.setLevel(logging.INFO)
    fh.setFormatter(_RUN_FMT)
    for record in earlier:
        if record.levelno >= logging.INFO:
            fh.handle(record)
    for name in _APP_LOGGERS:
        logging.getLogger(name).addHandler(fh)
    return fh


class EarlyLogBuffer:
    """出力先ディレクトリが決まるまでのDEBUGログを溜めておき、決まった時点でファイルへ書き出す."""

    def __init__(self) -> None:
        self._mem = logging.handlers.MemoryHandler(capacity=100_000, flushLevel=logging.CRITICAL + 1,
                                                   flushOnClose=False)
        self._mem.setLevel(logging.DEBUG)
        for name in _APP_LOGGERS:
            logging.getLogger(name).addHandler(self._mem)

    def attach(self, path: Path, *, run_log: Path | None = None) -> None:
        """`path` に詳細ログを出力する. `run_log` には画面と同じ内容(INFO以上)も出力する."""
        records = list(self._mem.buffer)
        fh = add_file_log(path)
        self._mem.setTarget(fh)
        self._mem.flush()
        self.close()
        if run_log is not None:
            add_run_log(run_log, records)

    def attach_run_log(self, path: Path) -> None:
        """画面と同じ内容(INFO以上)だけを `path` に出力する."""
        records = list(self._mem.buffer)
        self.close()
        add_run_log(path, records)

    def close(self) -> None:
        for name in _APP_LOGGERS:
            logging.getLogger(name).removeHandler(self._mem)
        self._mem.close()
