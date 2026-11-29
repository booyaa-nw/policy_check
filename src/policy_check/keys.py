"""全画面表示中のキー入力(Windows のコンソール)."""

from __future__ import annotations

import _thread
import logging
import sys
import threading
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

# 矢印キーなどは、前置き(\x00 か \xe0)に続く1文字で届く
_SPECIAL = {"H": "up", "P": "down", "I": "pageup", "Q": "pagedown", "G": "home", "O": "end"}
_QUIT = ("q", "Q")
_CTRL_C = "\x03"


def read_key(console: Any) -> str | None:
    """押されたキーを1つ読み、操作名(up/down/pageup/pagedown/home/end/quit/interrupt)にする."""
    ch = console.getwch()
    if ch in ("\x00", "\xe0"):
        return _SPECIAL.get(console.getwch())
    if ch == _CTRL_C:
        return "interrupt"
    return "quit" if ch in _QUIT else None


class KeyReader:
    """別スレッドでキーを読み、操作を通知する.

    実行中は他の入力(確認プロンプトなど)を奪うため、全画面表示の間だけ動かす。
    """

    def __init__(self, on_key: Callable[[str], None], console: Any) -> None:
        self.on_key = on_key
        self.console = console
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="keys", daemon=True)

    @classmethod
    def create(cls, on_key: Callable[[str], None]) -> KeyReader | None:
        """キーを読める環境(Windows の対話コンソール)でなければ None."""
        if sys.platform != "win32" or sys.stdin is None or not sys.stdin.isatty():
            return None
        import msvcrt

        return cls(on_key, msvcrt)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                if not self.console.kbhit():
                    self._stop.wait(0.05)
                    continue
                action = read_key(self.console)
                if action == "interrupt":
                    _thread.interrupt_main()  # Ctrl+C を文字として読んだ場合も中断できるようにする
                elif action:
                    self.on_key(action)
            except Exception:  # noqa: BLE001 - キー操作の失敗で試験を止めない
                logger.debug("キー入力の処理に失敗", exc_info=True)
                self._stop.wait(0.5)
