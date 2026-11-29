"""全画面表示のログ欄: 履歴のスクロールとキー入力."""

from __future__ import annotations

import _thread
import io
import logging
import re
import threading

import pytest
from rich.console import Console

from policy_check.keys import KeyReader, read_key
from policy_check.matrix_ui import Column, LiveMatrix, LogBuffer, MatrixState, Row, Screen, scrollbar


def _buffer(n: int, capacity: int = 100) -> LogBuffer:
    buf = LogBuffer(capacity)
    buf.setFormatter(logging.Formatter("%(message)s"))
    for i in range(n):
        _log(buf, f"line{i}")
    return buf


def _log(buf: LogBuffer, message: str) -> None:
    buf.handle(logging.LogRecord("t", logging.INFO, "", 0, message, None, None))


def _texts(buf: LogBuffer, height: int) -> list[str]:
    return [line for _, line in buf.view(height)[0]]


def test_follows_latest_until_scrolled_then_stays() -> None:
    buf = _buffer(20)
    assert _texts(buf, 3) == ["line17", "line18", "line19"]
    buf.scroll("pageup")
    assert _texts(buf, 3) == ["line14", "line15", "line16"]
    _log(buf, "new")  # 遡っている間は表示位置を保つ
    assert _texts(buf, 3) == ["line14", "line15", "line16"]
    buf.scroll("end")
    assert _texts(buf, 3) == ["line18", "line19", "new"]
    _log(buf, "newer")
    assert _texts(buf, 3)[-1] == "newer"


def test_scroll_is_clamped() -> None:
    buf = _buffer(10)
    buf.view(4)
    buf.scroll("home")
    assert _texts(buf, 4) == ["line0", "line1", "line2", "line3"]
    buf.scroll("up")
    assert _texts(buf, 4)[0] == "line0"
    buf.scroll("down")
    assert _texts(buf, 4)[0] == "line1"
    short = _buffer(2)
    short.view(4)
    short.scroll("pageup")
    assert short.offset == 0


def test_full_buffer_keeps_offset_in_range() -> None:
    buf = _buffer(5, capacity=5)
    buf.view(2)
    buf.scroll("home")
    for i in range(10):
        _log(buf, f"x{i}")
    assert buf.offset == 3 and len(_texts(buf, 2)) == 2


@pytest.mark.parametrize("start", [0, 45, 90])
def test_scrollbar_shows_position(start: int) -> None:
    bar = scrollbar(100, 10, start)
    assert len(bar) == 10 and bar.count("#") == 1 and bar.index("#") == round(start / 10)
    assert all(c.isascii() for c in bar)


def test_scrollbar_blank_when_everything_fits() -> None:
    assert scrollbar(3, 5, 0) == [" "] * 5


def test_screen_renders_history_and_title() -> None:
    state = MatrixState([Row("lan_wired", "lan_wired")], [Column("1", (("a",),))])
    buf = _buffer(50)
    screen = Screen(state, buf)
    screen.keys_enabled = True
    console = Console(file=io.StringIO(), width=120, height=16, force_terminal=False)

    def render() -> str:
        console.file = io.StringIO()
        console.print(screen, height=16)
        return console.file.getvalue()

    out = render()
    assert "line49" in out and "# │" in out and "PgUp" in out
    buf.scroll("home")
    out = render()
    assert "line0" in out and "line49" not in out and "過去を表示中" in out


class FakeConsole:
    def __init__(self, keys: str) -> None:
        self.keys = list(keys)

    def kbhit(self) -> bool:
        return bool(self.keys)

    def getwch(self) -> str:
        return self.keys.pop(0)


@pytest.mark.parametrize(
    ("keys", "action"),
    [("\xe0H", "up"), ("\xe0P", "down"), ("\x00I", "pageup"), ("\xe0Q", "pagedown"), ("\xe0G", "home"),
     ("\xe0O", "end"), ("q", "quit"), ("Q", "quit"), ("\r", None), ("\x1b", None), ("\x03", "interrupt"), ("z", None), ("\xe0K", None)],
)
def test_read_key(keys: str, action: str | None) -> None:
    assert read_key(FakeConsole(keys)) == action


def test_ctrl_c_read_as_character_interrupts_main(monkeypatch: pytest.MonkeyPatch) -> None:
    hit = threading.Event()
    monkeypatch.setattr("policy_check.keys._thread.interrupt_main", hit.set)
    reader = KeyReader(lambda _a: None, FakeConsole("\x03"))
    reader.start()
    try:
        assert hit.wait(2)
    finally:
        reader.stop()


def _live(keys: FakeConsole | None) -> tuple[LiveMatrix, list[KeyReader]]:
    made: list[KeyReader] = []

    def factory(on_key):
        if keys is None:
            return None
        made.append(KeyReader(on_key, keys))
        return made[-1]

    ui = LiveMatrix(Console(file=io.StringIO(), width=100, height=20, force_terminal=True), key_reader=factory)
    ui.open(MatrixState([Row("a", "a")], [Column("1", (("a",),))]))
    return ui, made


def test_hold_waits_for_quit_key_and_stop_ends_reader() -> None:
    console = FakeConsole("")
    ui, made = _live(console)
    try:
        timer = threading.Timer(0.3, console.keys.append, args=("q",))
        timer.start()
        ui.hold()
        assert not console.keys
    finally:
        ui.stop()
    assert not made[0]._thread.is_alive()


def test_hold_keeps_screen_until_q_not_enter() -> None:
    console = FakeConsole("")
    ui, _ = _live(console)
    done = threading.Event()
    try:
        threading.Timer(0.2, console.keys.append, args=("\r",)).start()
        threading.Timer(0.8, lambda: (done.set(), console.keys.append("q"))).start()
        ui.hold()
        assert done.is_set()  # Enter では閉じない
        assert "q か Ctrl+C で閉じる" in ui.state.phase_text
        assert ui.close_hint == "'q' で画面を閉じます"
    finally:
        ui.stop()


def test_ctrl_c_ends_hold() -> None:
    ui, _ = _live(FakeConsole(""))
    try:
        threading.Timer(0.3, _thread.interrupt_main).start()
        ui.hold()  # KeyboardInterrupt は外へ出さず、画面を閉じる処理へ進む
    finally:
        ui.stop()


def test_hold_returns_immediately_without_keyboard() -> None:
    ui, _ = _live(None)
    try:
        assert ui.close_hint == ""  # 待たないので案内も出さない
        ui.hold()
    finally:
        ui.stop()


def test_only_last_15_log_lines_remain_after_screen_closes() -> None:
    ui, _ = _live(None)
    out = io.StringIO()
    lg = logging.getLogger("policy_check.test_history")
    parent = logging.getLogger("policy_check")
    old_level, old_propagate = parent.level, parent.propagate
    parent.setLevel(logging.DEBUG)
    parent.propagate = False  # 実行時と同じ(二重に記録しない)
    try:
        for i in range(60):
            lg.info("history-%02d", i)
        lg.warning("long " + "x" * 300)
        lg.info("完了。")
        ui.console.file = out
    finally:
        ui.stop()
        parent.setLevel(old_level)
        parent.propagate = old_propagate
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out.getvalue())  # 色などの制御文字を除く
    assert [i for i in range(60) if f"history-{i:02d}" in text] == list(range(47, 60))  # 15行 = 13 + long + 完了
    assert "x" * 300 in text and "最後の 15 行" in text
    assert text.rstrip().splitlines()[-1].endswith("完了。")
