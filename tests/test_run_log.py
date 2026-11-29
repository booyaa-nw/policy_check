"""実行ログ(画面と同じ内容)のファイル出力."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

from policy_check.cli_common import EarlyLogBuffer


@pytest.fixture
def app_logger() -> Iterator[logging.Logger]:
    names = ("policy_check", "net_config", "niquests", "urllib3")
    saved = {n: list(logging.getLogger(n).handlers) for n in names}
    parent = logging.getLogger("policy_check")
    level = parent.level
    parent.setLevel(logging.DEBUG)
    try:
        yield logging.getLogger("policy_check.test_run_log")
    finally:
        for n, handlers in saved.items():
            lg = logging.getLogger(n)
            for h in lg.handlers:
                if h not in handlers:
                    h.close()
            lg.handlers[:] = handlers
        parent.setLevel(level)


def test_run_log_keeps_early_lines_and_ends_with_last_message(tmp_path: Path, app_logger: logging.Logger) -> None:
    early = EarlyLogBuffer()
    app_logger.debug("early-debug")
    app_logger.info("early-info")
    early.attach(tmp_path / "detail.log", run_log=tmp_path / "run.log")
    app_logger.debug("late-debug")
    app_logger.warning("late-warning")
    app_logger.info("完了。")
    run = (tmp_path / "run.log").read_text(encoding="utf-8-sig").splitlines()
    assert [line.split(maxsplit=2)[1:] for line in run] == [
        ["INFO", "early-info"], ["WARNING", "late-warning"], ["INFO", "完了。"],
    ]
    detail = (tmp_path / "detail.log").read_text(encoding="utf-8")
    assert all(m in detail for m in ("early-debug", "early-info", "late-debug", "完了。"))


def test_run_log_only(tmp_path: Path, app_logger: logging.Logger) -> None:
    early = EarlyLogBuffer()
    app_logger.info("a")
    early.attach_run_log(tmp_path / "run.log")
    app_logger.info("b")
    text = (tmp_path / "run.log").read_text(encoding="utf-8-sig")
    assert [line.rsplit(" ", 1)[1] for line in text.splitlines()] == ["a", "b"]
