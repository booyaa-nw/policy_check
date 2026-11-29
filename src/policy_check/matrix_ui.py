"""probe と lookup で共通の画面(rich): 上部に結果マトリクス、下部に実行ログ.

行が送信元、列が宛先。記号は日本語環境の端末で幅がずれないよう ASCII にしている。
"""

from __future__ import annotations

import itertools
import logging
import threading
from collections import Counter, deque
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass

from rich.console import Console, ConsoleOptions, Group, RenderResult
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from policy_check.keys import KeyReader

CONSOLE_HANDLER_NAME = "policy_check.console"

# セルの状態 -> (記号, スタイル)
MARKS: dict[str, tuple[str, str]] = {
    "OK": ("O", "bold green"),
    "TIMEOUT": ("T", "bold black on yellow"),  # 許可されているが応答がない
    "DENY": ("D", "bold white on red"),  # FortiGateで拒否
    "NG": ("X", "bold white on magenta"),  # 拒否以外の失敗(RST・TLS失敗・照合エラーなど)
    "UNKNOWN": ("?", "bold yellow"),  # 無応答だが action が(まだ)分からない
    "ANOMALY": ("!", "bold reverse magenta"),  # 応答があるのにログは deny
    "SKIP": ("-", "dim"),
    "pending": (".", "dim"),
    "running": (":", "bold cyan"),
}
# 複数の結果を1セルにまとめるときに優先する順(悪い順)
_SEVERITY = ("ANOMALY", "DENY", "NG", "TIMEOUT", "UNKNOWN", "SKIP", "OK")

_APP_LOGGERS = ("policy_check", "net_config")
_MIN_LOG_LINES = 4
_LOG_CAPACITY = 10_000  # 画面で遡れる行数(全件は実行ログに残る)
_FINAL_LOG_LINES = 15  # 画面を閉じた後に、通常の画面へ残すログの行数
_LABEL_WIDTH = 18
CLOSE_HINT = "'q' で画面を閉じます"

CellKey = Hashable


def cell_mark(status: str, action: str | None = None) -> str:
    """試験結果(OK/TIMEOUT/NG/SKIP など)と action(allow/deny/不明)からセルの状態を決める."""
    if status == "SKIP":
        return "SKIP"
    if action == "deny":
        return "ANOMALY" if status == "OK" else "DENY"
    if status == "TIMEOUT":
        # allow が確認できるまでは T にしない(拒否の可能性が残るため)
        return "TIMEOUT" if action == "allow" else "UNKNOWN"
    return status if status in MARKS else "UNKNOWN"


@dataclass(frozen=True, slots=True)
class Column:
    header: str
    keys: tuple[CellKey, ...]  # 複数ある場合は1文字ずつ横に並べる
    self_row: str | None = None  # この行では下線を引く(自セグメント)


SEPARATOR = None  # 列の区切り線


@dataclass(frozen=True, slots=True)
class Row:
    id: str
    label: str


class MatrixState:
    """マトリクスの状態(描画に必要な情報だけを持つ)."""

    def __init__(
        self,
        rows: list[Row],
        columns: list[Column | None],
        *,
        legend_marks: Iterable[tuple[str, str]] = (),
        legend_notes: str = "",
        legend_extra: list[str] | None = None,
        count_marks: tuple[str, ...] = ("OK", "TIMEOUT", "DENY", "NG", "UNKNOWN", "SKIP"),
        count_labels: dict[str, str] | None = None,
        uncounted: tuple[CellKey, ...] = (),
        blank_unexpected: bool = False,
    ) -> None:
        self.rows = rows
        self.columns = columns
        self.legend_marks = list(legend_marks)
        self.legend_notes = legend_notes
        self.legend_extra = legend_extra or []
        self.count_marks = count_marks
        self.count_labels = count_labels or {}
        self.uncounted = set(uncounted)
        # 予定に無いセルを空欄にする(lookup)。False なら「待ち」を表示する(probe)
        self.blank_unexpected = blank_unexpected
        self.phase_text = ""
        self.active: str | None = None
        # (行, キー) -> {試験ID: [status, action]}
        self._results: dict[tuple[str, CellKey], dict[int, list]] = {}
        self._expected: Counter[tuple[str, CellKey]] = Counter()
        self._auto_id = 0

    # ------------------------------------------------------------------
    def expect(self, row_id: str, keys: Iterable[CellKey]) -> None:
        for key in keys:
            self._expected[(row_id, key)] += 1

    def segment(self, row_id: str, keys: Iterable[CellKey]) -> None:
        self.active = row_id
        self.expect(row_id, keys)

    def result(self, row_id: str, key: CellKey, status: str, test_id: int | None = None,
               action: str | None = None) -> None:
        if test_id is None:
            self._auto_id -= 1
            test_id = self._auto_id
        self._results.setdefault((row_id, key), {})[test_id] = [status, action]

    def verdict(self, row_id: str, key: CellKey, test_id: int, action: str) -> None:
        entry = self._results.get((row_id, key), {}).get(test_id)
        if entry is not None:
            entry[1] = action

    def cell(self, row_id: str, key: CellKey) -> str:
        """セルの状態。表示するものが無い場合は空文字."""
        got = [cell_mark(s, a) for s, a in list(self._results.get((row_id, key), {}).values())]
        bad = next((m for m in _SEVERITY if m != "OK" and m in got), None)
        if bad:
            return bad
        expected = self._expected.get((row_id, key), 0)
        if got and len(got) >= expected:
            return "OK"
        if expected:
            return "running" if row_id == self.active else "pending"
        return "" if self.blank_unexpected else "pending"

    @property
    def counts(self) -> Counter[str]:
        out: Counter[str] = Counter()
        for (_, key), entries in list(self._results.items()):
            if key not in self.uncounted:
                out.update(cell_mark(s, a) for s, a in list(entries.values()))
        return out

    # ------------------------------------------------------------------
    def _glyphs(self, row_id: str, column: Column) -> Text:
        text = Text()
        for key in column.keys:
            mark = self.cell(row_id, key)
            if mark:
                text.append(MARKS[mark][0], style=MARKS[mark][1])
            else:
                text.append(" ")
        if column.self_row == row_id:
            text.stylize("underline")
        return text

    def table(self, rows: range | None = None) -> Table:
        t = Table(box=None, pad_edge=False, padding=(0, 1, 0, 0), header_style="bold", show_edge=False)
        t.add_column("送信元 \\ 宛先", no_wrap=True, overflow="ellipsis", max_width=_LABEL_WIDTH)
        for c in self.columns:
            if c is SEPARATOR:
                t.add_column("|", width=1, style="dim")
            else:
                t.add_column(c.header, no_wrap=True, overflow="crop", width=max(2, len(c.keys), len(c.header)))
        for idx in rows if rows is not None else range(len(self.rows)):
            row = self.rows[idx]
            cells: list[Text | str] = [Text(row.label, style="reverse" if row.id == self.active else "")]
            cells += ["|" if c is SEPARATOR else self._glyphs(row.id, c) for c in self.columns]
            t.add_row(*cells)
        return t

    def status_line(self) -> Text:
        text = Text(self.phase_text or "準備中", style="bold")
        text.append("   ")
        counts = self.counts
        for mark in self.count_marks:
            n = counts.get(mark, 0)
            text.append(f"{self.count_labels.get(mark, mark)}={n} ", style=MARKS[mark][1] if n else "dim")
        text.no_wrap = True
        text.overflow = "ellipsis"
        return text

    def legend(self) -> Text:
        text = Text()
        for mark, name in self.legend_marks:
            text.append(MARKS[mark][0], style=MARKS[mark][1])
            text.append(f"={name} ")
        if self.legend_notes:
            text.append("| " + self.legend_notes, style="dim")
        if self.legend_extra:
            text.append("\n" + "  ".join(self.legend_extra), style="dim")
        return text


class LogBuffer(logging.Handler):
    """直近のログを保持するハンドラ(ワーカースレッドからも書き込まれる).

    `offset` は表示位置(末尾から何行遡っているか)。0 なら最新を追いかけ、
    遡っている間は新しいログが増えても同じ行を表示し続ける。
    """

    def __init__(self, capacity: int = _LOG_CAPACITY, level: int = logging.INFO) -> None:
        super().__init__(level)
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))
        self._lines: deque[tuple[int, str]] = deque(maxlen=capacity)
        self._lines_lock = threading.Lock()
        self.offset = 0
        self.page = 1  # 直近に描画した表示行数

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record)
        except Exception:  # noqa: BLE001
            self.handleError(record)
            return
        with self._lines_lock:
            for part in line.splitlines():
                self._lines.append((record.levelno, part))
                if self.offset:
                    self.offset = self._clamp(self.offset + 1)

    def tail(self, n: int) -> list[tuple[int, str]]:
        with self._lines_lock:
            return list(self._lines)[-n:] if n > 0 else []

    def view(self, height: int) -> tuple[list[tuple[int, str]], int, int]:
        """表示する行と、(その先頭の位置, 全行数)."""
        with self._lines_lock:
            self.page = max(1, height)
            self.offset = self._clamp(self.offset)
            total = len(self._lines)
            end = total - self.offset
            start = max(0, end - self.page)
            return list(itertools.islice(self._lines, start, end)), start, total

    def scroll(self, action: str) -> None:
        with self._lines_lock:
            step = {"up": 1, "down": -1, "pageup": self.page, "pagedown": -self.page,
                    "home": len(self._lines), "end": -len(self._lines)}.get(action, 0)
            self.offset = self._clamp(self.offset + step)

    def _clamp(self, offset: int) -> int:
        return max(0, min(offset, len(self._lines) - self.page))


def scrollbar(total: int, height: int, start: int) -> list[str]:
    """高さ height のスクロールバー. 全体が表示できる場合は空白.

    日本語環境の端末で幅がずれないよう ASCII にする(# が表示中の範囲)。
    """
    if height <= 0:
        return []
    if total <= height:
        return [" "] * height
    thumb = max(1, round(height * height / total))
    top = round(start * (height - thumb) / (total - height))
    return ["#" if top <= i < top + thumb else "|" for i in range(height)]


def _log_style(level: int) -> str:
    return "red" if level >= logging.ERROR else "yellow" if level >= logging.WARNING else ""


class _LogView:
    """ログの行と、右端のスクロールバー. 長い行は省略して、バーの位置をそろえる."""

    def __init__(self, lines: list[tuple[int, str]], bar: list[str]) -> None:
        self.lines = lines
        self.bar = bar

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        width = max(1, options.max_width - 2)
        for i, mark in enumerate(self.bar):
            level, line = self.lines[i] if i < len(self.lines) else (logging.INFO, "")
            text = Text(line.expandtabs(), style=_log_style(level))
            text.truncate(width, overflow="ellipsis", pad=True)
            row = Text(no_wrap=True, end="\n")
            row.append_text(text)
            row.append(" " + mark, style="cyan")
            yield row


class Screen:
    """端末サイズに合わせて「マトリクス(上) + ログ(下)」を描画する renderable."""

    def __init__(self, state: MatrixState, logs: LogBuffer) -> None:
        self.state = state
        self.logs = logs
        self.keys_enabled = False
        self.holding = False  # 終了後、利用者が画面を閉じるのを待っている

    def _log_title(self, rows: range, total_rows: int, below: int) -> str:
        parts = ["ログ"]
        if len(rows) != total_rows:
            parts.append(f"(送信元は {rows.start + 1}-{rows.stop}/{total_rows} を表示)")
        if self.holding:
            parts.append("[終了しました: q か Ctrl+C で閉じます / Up Down PgUp PgDn Home End で履歴]")
        elif below:
            parts.append(f"[過去を表示中: この後に {below} 行 / End で最新へ]")
        elif self.keys_enabled:
            parts.append("[Up Down PgUp PgDn Home End で履歴]")
        return " ".join(parts)

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        height = options.height or console.height
        legend = self.state.legend()
        legend_lines = len(console.render_lines(legend, options.update(height=None), pad=False))
        total = len(self.state.rows)
        overhead = 1 + 1 + legend_lines + 2  # 状態行 + 表ヘッダ + 凡例 + ログ枠
        visible = max(1, min(total, height - overhead - _MIN_LOG_LINES))
        rows = self._window(total, visible)
        log_lines = max(1, height - overhead - len(rows))

        lines, start, count = self.logs.view(log_lines)
        body = _LogView(lines, scrollbar(count, log_lines, start))

        title = self._log_title(rows, total, count - start - len(lines))
        yield Group(
            self.state.status_line(),
            self.state.table(rows),
            legend,
            # タイトルの "[...]" が装飾の指定と解釈されないよう Text にする
            Panel(body, title=Text(title), title_align="left", height=log_lines + 2, padding=(0, 1)),
        )

    def _window(self, total: int, visible: int) -> range:
        """行が入りきらない場合は、実行中の行が見える範囲を表示する."""
        if visible >= total:
            return range(total)
        ids = [r.id for r in self.state.rows]
        active = ids.index(self.state.active) if self.state.active in ids else 0
        start = min(max(0, active - visible // 2), total - visible)
        return range(start, start + visible)


class LiveMatrix:
    """全画面表示の開始/終了と、表示中のログの取り回し."""

    def __init__(
        self,
        console: Console | None = None,
        key_reader: Callable[[Callable[[str], None]], KeyReader | None] = KeyReader.create,
    ) -> None:
        self.console = console or Console(stderr=True)
        self._key_factory = key_reader
        self._keys: KeyReader | None = None
        self._screen: Screen | None = None
        self._quit = threading.Event()
        self.state: MatrixState | None = None
        self.logs: LogBuffer | None = None
        self._live: Live | None = None
        self._swapped: list[tuple[logging.Logger, logging.Handler]] = []

    def open(self, state: MatrixState) -> None:
        self.state = state
        self.logs = LogBuffer()
        self._capture_logs(self.logs)
        self._screen = Screen(state, self.logs)
        self._live = Live(self._screen, console=self.console, screen=True,
                          refresh_per_second=4, redirect_stdout=True, redirect_stderr=True)
        try:
            self._live.start(refresh=True)
        except Exception:
            self._live = None
            self._restore_logs()
            raise
        self._keys = self._key_factory(self._on_key)
        if self._keys is not None:
            self._screen.keys_enabled = True
            self._keys.start()

    def _on_key(self, action: str) -> None:
        if action == "quit":
            self._quit.set()  # 終了後の待ちでのみ意味を持つ
        elif self.logs is not None:
            self.logs.scroll(action)
            self.refresh()

    @property
    def close_hint(self) -> str:
        """完了メッセージに添える案内. 終了後に画面を閉じる操作を待たない場合は空文字."""
        return CLOSE_HINT if self._live is not None and self._keys is not None else ""

    def hold(self) -> None:
        """終了後、q か Ctrl+C が押されるまで画面を保つ(キーを読めない環境では待たない)."""
        if self._live is None or self._keys is None or self._screen is None:
            return
        self._quit.clear()
        if self.state is not None:
            self.state.phase_text += " [q か Ctrl+C で閉じる]"
        self._screen.holding = True
        self.refresh()
        try:
            while not self._quit.wait(0.2):
                pass
        except KeyboardInterrupt:
            pass

    def refresh(self) -> None:
        if self._live is not None:
            self._live.refresh()

    def stop(self) -> None:
        if self._live is None:
            return
        if self._keys is not None:
            self._keys.stop()  # 後の確認プロンプトの入力を奪わないよう、先に止める
            self._keys = None
        live, self._live = self._live, None
        try:
            live.stop()
        finally:
            self._restore_logs()
        assert self.state is not None and self.logs is not None
        # 全画面表示は終了すると消えるため、最終結果とログの末尾を通常の画面に残す
        self.state.active = None
        self.console.print(self.state.status_line())
        self.console.print(self.state.table())
        self.console.print(self.state.legend())
        self._print_history(self.logs)

    def _print_history(self, logs: LogBuffer) -> None:
        self.console.rule(f"ログ (最後の {_FINAL_LOG_LINES} 行)", style="dim")
        for level, line in logs.tail(_FINAL_LOG_LINES):
            # 端末の幅で改行を入れず、そのままコピーできるようにする
            self.console.print(Text(line, style=_log_style(level)), soft_wrap=True)

    # ------------------------------------------------------------------
    # 画面表示中は、標準エラーへ直接書くハンドラを画面下部のログに差し替える
    def _capture_logs(self, buffer: LogBuffer) -> None:
        for name in _APP_LOGGERS:
            lg = logging.getLogger(name)
            for h in list(lg.handlers):
                if h.get_name() == CONSOLE_HANDLER_NAME:
                    buffer.setLevel(h.level or logging.INFO)
                    lg.removeHandler(h)
                    self._swapped.append((lg, h))
            lg.addHandler(buffer)
        # ハンドラを持たないライブラリの警告が画面に直接出ないようにする
        logging.getLogger().addHandler(buffer)

    def _restore_logs(self) -> None:
        if self.logs is not None:
            for name in (*_APP_LOGGERS, None):
                logging.getLogger(name).removeHandler(self.logs)
        for lg, h in self._swapped:
            lg.addHandler(h)
        self._swapped.clear()
