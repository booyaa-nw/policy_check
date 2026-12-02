"""policy_check CLI エントリポイント.

サブコマンド:
    lookup  FortiGate の policy-lookup API で「設定上どのポリシーに当たるか」を照合する
    probe   試験PC(Windows + Hyper-V)から実パケットで疎通確認する
    setup   probe 用の vSwitch・試験vNIC の確認・作成・解除(試験PC側の準備)

互換性のため、サブコマンドを省略した `policy_check -f list.csv` は `lookup` として扱う。
"""

from __future__ import annotations

import argparse
import logging
import sys

from common.cli import BaseArgumentParser

from policy_check import __version__
from policy_check.cli_common import setup_logging
from policy_check.lookup import command as lookup_cmd
from policy_check.probe import command as probe_cmd
from policy_check.setup import command as setup_cmd

logger = logging.getLogger("policy_check")

SUBCOMMANDS = ("lookup", "probe", "setup")


def build_parser() -> BaseArgumentParser:
    parser = BaseArgumentParser(
        prog="policy_check",
        description="FortiGateのポリシー照合(lookup)と、試験PCからの実通信による疎通試験(probe)を行います。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "例:\n"
            "  policy_check lookup -f list.csv\n"
            "  policy_check probe -f 試験リスト.csv --section fortigate_rw\n"
            "  policy_check probe --recover booyaa_log\\policy_check\\<FG>_<日時>\\journal.json\n"
            "  policy_check setup\n\n"
            "各サブコマンドの詳細は `policy_check <サブコマンド> -h` を参照してください。"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="{lookup,probe,setup}", parser_class=BaseArgumentParser)

    p = sub.add_parser("lookup", help="policy-lookup APIによる静的照合",
                       description=lookup_cmd.DESCRIPTION, epilog=lookup_cmd.EPILOG,
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    lookup_cmd.add_arguments(p)
    p.set_defaults(func=lookup_cmd.run)

    p = sub.add_parser("probe", help="試験PCからの実通信による疎通試験",
                       description=probe_cmd.DESCRIPTION, epilog=probe_cmd.EPILOG,
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    probe_cmd.add_arguments(p)
    p.set_defaults(func=probe_cmd.run)

    p = sub.add_parser("setup", help="試験PCの vSwitch・試験vNIC の確認・作成・解除",
                       description=setup_cmd.DESCRIPTION, epilog=setup_cmd.EPILOG,
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    setup_cmd.add_arguments(p)
    p.set_defaults(func=setup_cmd.run)
    return parser


def _normalize_argv(argv: list[str]) -> list[str]:
    """サブコマンド省略時(旧形式)は lookup とみなす."""
    if argv and argv[0] not in SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version"):
        return ["lookup", *argv]
    return argv


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(_normalize_argv(raw))
    if not getattr(args, "func", None):
        parser.print_help(sys.stderr)
        return 2
    setup_logging(args.debug_log, args.verbose)
    logger.debug("policy_check %s argv=%s", __version__, raw)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        logger.error("中断しました")
        return 130
    except Exception:
        logger.exception("予期しないエラーが発生しました")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
