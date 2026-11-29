"""結果マトリクスのCSV出力と、完了メッセージ."""

from __future__ import annotations

import csv
import importlib.util
import logging
from pathlib import Path

import pytest

from policy_check.lookup.checker import CheckResult
from policy_check.lookup.matrix import matrix_cells as lookup_cells
from policy_check.matrix_csv import Cell, build_matrix
from policy_check.probe.command import _log_end
from policy_check.probe.controller import EXIT_ABORTED, EXIT_INTERRUPTED, EXIT_OK, EXIT_WARN, RunSummary

_spec = importlib.util.spec_from_file_location("_pc_fakes_m", Path(__file__).with_name("test_controller.py"))
assert _spec and _spec.loader
_fakes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fakes)
FakeAgent, FakeApi, _make = _fakes.FakeAgent, _fakes.FakeApi, _fakes._make


def test_build_matrix_layout() -> None:
    cells = [
        Cell("a", "10.1.10.5", "b", "10.1.20.1", "icmp", "x"),
        Cell("a", "10.1.10.5", "", "192.0.2.53", "udp/53 (dns probe.example.com)", "d"),
        Cell("b", "10.1.20.5", "b", "10.1.20.1", "icmp", "y"),
        Cell("b", "10.1.20.5", "b", "10.1.20.1", "icmp", "z"),
    ]
    assert build_matrix(cells) == [
        ["", "", "宛先IF", "", "b"],
        ["", "", "宛先IP(FQDN)", "192.0.2.53", "10.1.20.1"],
        ["送信元IF", "送信元IP", "プロトコル", "udp/53 (dns probe.example.com)", "icmp"],
        ["a", "10.1.10.5", "", "d", "x"],
        ["b", "10.1.20.5", "", "", "y / z"],
    ]


def test_lookup_cells() -> None:
    def result(action: str, pid: str, protocol: str = "icmp") -> CheckResult:
        return CheckResult("a", "10.1.10.5", "wan_a", "www.example.net", action, pid, "name", protocol)

    cells = lookup_cells([result("accept", "10"), result("deny", "0", "tcp/443"),
                          result("ERROR(error_unresolved_dns)", "", "udp/53")])
    assert [(c.dst, c.protocol, c.value) for c in cells] == [
        ("www.example.net", "icmp", "accept(10)"),
        ("www.example.net", "tcp/443", "deny(0)"),
        ("www.example.net", "udp/53 (dns)", "ERROR(error_unresolved_dns)"),
    ]


def test_probe_writes_matrix(tmp_path: Path) -> None:
    ctrl, _ = _make(tmp_path, FakeApi(), FakeAgent())
    s = ctrl.run()
    with (s.out_dir / "probe_matrix.csv").open(encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))
    names, dsts, protos = rows[0], rows[1], rows[2]
    assert protos[:3] == ["送信元IF", "送信元IP", "プロトコル"]
    columns = {(d, p): i for i, (d, p) in enumerate(zip(dsts, protos)) if i >= 3}
    wired = next(r for r in rows[3:] if r[0] == "lan_wired")
    assert wired[1] == "10.1.10.53"
    assert wired[columns[("10.3.30.1", "icmp")]] == "OK"
    assert names[columns[("10.3.30.1", "tcp/8443 (https)")]] == "lan_static"
    assert wired[columns[("www.example.net", "tcp/8443 (https)")]] == "TIMEOUT"
    assert names[columns[("www.example.net", "icmp")]] == "sdwan_zone"
    assert wired[columns[("10.1.10.1", "udp/53 (dns probe.example.com)")]] == "OK"
    assert len(rows) == 3 + 2  # 送信元は試験した2セグメント


def test_error_during_test_is_marked_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from policy_check.probe.controller import ProbeController

    def boom(self, *args):
        raise RuntimeError("boom")

    monkeypatch.setattr(ProbeController, "_run_segment", boom)
    ctrl, _ = _make(tmp_path, FakeApi(), FakeAgent())
    s = ctrl.run()
    assert s.failed and s.exit_code == EXIT_WARN


@pytest.mark.parametrize("interrupt", [False, True])
def test_summary_is_reported_before_screen_closes(tmp_path: Path, interrupt: bool) -> None:
    """集計(on_finish)は画面を閉じる前に出し、中断でなければ画面を残して待つ."""
    from policy_check.probe.events import ProbeObserver

    order: list[str] = []

    class Observer(ProbeObserver):
        def hold(self) -> None:
            order.append("hold")

        def stop(self) -> None:
            order.append("stop")

    ctrl, _ = _make(tmp_path, FakeApi(), FakeAgent(interrupt_on="lan_static" if interrupt else None))
    ctrl.observer = Observer()
    ctrl.on_finish = lambda _s: order.append("report")
    ctrl.run()
    assert order == (["report", "stop"] if interrupt else ["report", "hold", "stop"])


def test_probe_matrix_is_written_when_interrupted(tmp_path: Path) -> None:
    ctrl, _ = _make(tmp_path, FakeApi(), FakeAgent(interrupt_on="lan_static"))
    s = ctrl.run()
    assert s.exit_code == EXIT_INTERRUPTED and (s.out_dir / "probe_matrix.csv").is_file()


def test_end_message_has_close_hint_only_when_screen_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    messages: list[str] = []
    probe_logger = logging.getLogger("policy_check.probe")
    for name in ("info", "warning", "error"):
        monkeypatch.setattr(probe_logger, name, lambda m, *a: messages.append(m % a if a else m))
    _log_end(RunSummary(exit_code=EXIT_OK), "'q' で画面を閉じます")
    _log_end(RunSummary(exit_code=EXIT_INTERRUPTED), "'q' で画面を閉じます")  # 中断時は画面を残さない
    assert messages == ["完了。 'q' で画面を閉じます", "中断して終了します"]


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        (RunSummary(exit_code=EXIT_OK), ["完了。"]),
        (RunSummary(exit_code=EXIT_WARN, diff_lines=3), ["完了。(復元確認に差分があります。backup.diff を確認してください)"]),
        (RunSummary(exit_code=EXIT_WARN, cleanup_errors=["x"]), ["完了。ただし後始末に失敗した操作があります"]),
        (RunSummary(exit_code=EXIT_INTERRUPTED), ["中断して終了します"]),
        (RunSummary(exit_code=EXIT_ABORTED), []),
        (RunSummary(exit_code=EXIT_WARN, failed=True), ["エラーで終了します(後始末は実行しました)。試験は完了していません"]),
    ],
)
def test_end_message(summary: RunSummary, expected: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    messages: list[str] = []
    probe_logger = logging.getLogger("policy_check.probe")
    monkeypatch.setattr(probe_logger, "info", lambda m, *a: messages.append(m % a if a else m))
    monkeypatch.setattr(probe_logger, "warning", lambda m, *a: messages.append(m % a if a else m))
    monkeypatch.setattr(probe_logger, "error", lambda m, *a: messages.append(m % a if a else m))
    _log_end(summary)
    assert messages == expected
