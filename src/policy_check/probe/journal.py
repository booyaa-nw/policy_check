"""ジャーナル(変更前の値と実行状態)とコンフィグ差分.

ジャーナルは「変更する前に」必ず書く。プロセスが落ちても
`policy_check probe --recover <journal.json>` で後始末(手順5〜6)を実行できるようにするため。
"""

from __future__ import annotations

import difflib
import json
import logging
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

JOURNAL_VERSION = 1

# Windows では、ウイルス対策ソフトやインデクサ等が置き換え先を一瞬開いていると
# os.replace が PermissionError(WinError 5/32)になるため、間隔を空けて再試行する(合計約3秒)
_REPLACE_DELAYS = (0.05, 0.1, 0.2, 0.3, 0.5, 0.5, 0.5, 0.5, 0.5)


def replace_with_retry(src: Path, dst: Path) -> None:
    """os.replace を再試行付きで行う. 最後まで失敗した場合は PermissionError."""
    for delay in _REPLACE_DELAYS:
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            logger.debug("%s の置き換えに失敗したため再試行します: %s", dst.name, exc)
            time.sleep(delay)
    os.replace(src, dst)


class Journal:
    """journal.json の読み書き(書き込みは一時ファイル経由で置き換える)."""

    def __init__(self, path: Path, data: dict[str, Any] | None = None) -> None:
        self.path = path
        self.data: dict[str, Any] = data or {
            "version": JOURNAL_VERSION,
            "created": datetime.now().isoformat(timespec="seconds"),
            "state": "started",
            "fg": {},
            "allowaccess": {},  # IF名 -> 変更前の allowaccess
            "allowaccess_applied": [],  # 実際に変更したIF名
            "host_route": None,  # {dst, ifindex, nexthop, added}
            "vnic": None,  # {name, original: VnicState}
            "history": [],
        }

    @classmethod
    def load(cls, path: Path) -> Journal:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"ジャーナルを読み込めません: {path} ({exc})") from exc
        if data.get("version") != JOURNAL_VERSION:
            raise ValueError(f"ジャーナルのバージョンが違います: {data.get('version')}")
        return cls(path, data)

    def set_state(self, state: str, *, required: bool = False) -> None:
        """状態を記録する. required=False なら保存に失敗しても処理を続ける."""
        self.data["state"] = state
        self.data["history"].append({"time": datetime.now().isoformat(timespec="seconds"), "state": state})
        if required:
            self.save()
        else:
            self.try_save()

    def save(self) -> None:
        """ジャーナルを保存する. 保存できなければ例外(FGや試験PCを変更する前の記録に使う)."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(self.data, ensure_ascii=False, indent=2)
        tmp = self.path.with_suffix(".json.tmp")
        try:
            tmp.write_text(text, encoding="utf-8")
            replace_with_retry(tmp, self.path)
        except PermissionError as exc:
            # 置き換えができない場合は直接上書きする(これも失敗すれば例外)
            logger.warning("%s を置き換えられないため、直接上書きします: %s", self.path.name, exc)
            self.path.write_text(text, encoding="utf-8")
        logger.debug("journal saved: state=%s", self.data.get("state"))

    def try_save(self) -> bool:
        """保存を試み、失敗してもログに残して続行する(変更後や後始末の途中で、復元を止めないため)."""
        try:
            self.save()
            return True
        except OSError as exc:
            logger.error("ジャーナルを保存できません(処理は続けます): %s: %s", self.path, exc)
            return False


# ----------------------------------------------------------------------
# コンフィグ差分
# ----------------------------------------------------------------------
# 実行時に変わる値(ヘッダ・暗号化値)は比較から除外する。
# 実機で差分が出る項目が見つかったらここに追加する(docs 3.1「実機で確認」)。
_HEADER_RE = re.compile(r"^#(config-version|conf_file_ver|buildno|global_vdom)=")
_ENC_RE = re.compile(r"(\bENC\s+)\S+")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*(ENCRYPTED|PRIVATE)[A-Z ]*-----")
_PEM_END = re.compile(r"-----END [A-Z ]*-----")


def normalize_config(text: str) -> list[str]:
    out: list[str] = []
    in_pem = False
    for line in text.splitlines():
        if _HEADER_RE.match(line):
            continue
        if in_pem:
            if _PEM_END.search(line):
                in_pem = False
                out.append("<PEM masked>")
            continue
        if _PEM_BEGIN.search(line) and not _PEM_END.search(line):
            in_pem = True
            continue
        out.append(_ENC_RE.sub(r"\1<masked>", line.rstrip()))
    return out


def config_diff(pre: bytes, post: bytes) -> list[str]:
    a = normalize_config(pre.decode("utf-8", "replace"))
    b = normalize_config(post.decode("utf-8", "replace"))
    return list(difflib.unified_diff(a, b, "backup_pre.conf", "backup_post.conf", lineterm=""))
