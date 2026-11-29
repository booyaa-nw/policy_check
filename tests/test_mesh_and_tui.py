"""FG IF宛てのフルメッシュ・並列実行・画面表示のテスト."""

from __future__ import annotations

import csv
import importlib.util
import io
import logging
import threading
import time
from pathlib import Path

from rich.console import Console

from policy_check.cli_common import setup_logging
from policy_check.probe.agent import ProbeSpec
from policy_check.probe.controller import EXIT_INTERRUPTED, ProbeOptions
from policy_check.probe.events import MatrixPlan, ProbeObserver
from policy_check.probe.probes import ProbeOutcome, Status
from policy_check.matrix_ui import LogBuffer, MatrixState, Screen
from policy_check.probe.tui import RichProbeUI, probe_state
from policy_check.testlist import load_testlist

# ワークスペースルートは --import-mode=importlib のためテスト同士を直接 import できない。パス指定で読み込む
_spec = importlib.util.spec_from_file_location("_pc_controller_fakes", Path(__file__).with_name("test_controller.py"))
assert _spec and _spec.loader
_fakes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fakes)
FakeAgent, FakeApi, _make, _rows = _fakes.FakeAgent, _fakes.FakeApi, _fakes._make, _fakes._rows

SEGMENTS = {"lan_wired": "10.1.10.1", "lan_static": "10.3.30.1"}
WAN_IP = "198.51.100.6"


def test_full_mesh_to_fg_interfaces(tmp_path: Path) -> None:
    api, agent = FakeApi(), FakeAgent()
    ctrl, _ = _make(tmp_path, api, agent)
    rows = _rows(ctrl.run().out_dir)[1:]
    for src in SEGMENTS:
        mine = {(r[6], r[7]) for r in rows if r[0] == src}
        for ip in SEGMENTS.values():
            assert ("ping", ip) in mine and ("https", f"{ip}:8443") in mine
        assert ("ping", WAN_IP) in mine
        assert not any(d.startswith(WAN_IP + ":") for _, d in mine)  # WANに https は試験しない
    # 存在しないIF(スキップ)や対象外の行は宛先にも含めない
    assert not any(r[7].startswith(("10.99.", "10.1.104.")) for r in rows)


class SlowAgent(FakeAgent):
    """後に実行した試験ほど早く終わる + 同時実行数を記録する."""

    def __init__(self) -> None:
        super().__init__()
        self.lock = threading.Lock()
        self.running = 0
        self.max_running = 0
        self.n = 0

    def probe(self, spec: ProbeSpec) -> ProbeOutcome:
        with self.lock:
            self.n += 1
            n = self.n
            self.running += 1
            self.max_running = max(self.max_running, self.running)
        time.sleep(0.05 if n % 2 else 0.01)
        with self.lock:
            self.running -= 1
        return ProbeOutcome(Status.OK, "ok")


class Recorder(ProbeObserver):
    def __init__(self) -> None:
        self.events: list[tuple] = []

    def start(self, plan: MatrixPlan) -> None:
        self.events.append(("start", [r.if_name for r in plan.sources], [r.if_name for r in plan.wan_targets]))

    def segment(self, if_name: str, expected: list) -> None:
        self.events.append(("segment", if_name, len(expected)))

    def result(self, if_name: str, key: tuple, status: str, test_id: int | None = None) -> None:
        assert threading.current_thread() is threading.main_thread()
        self.events.append(("result", if_name, key, status))

    def stop(self) -> None:
        self.events.append(("stop",))


def test_parallel_probes_keep_csv_order(tmp_path: Path) -> None:
    serial_agent, par_agent = SlowAgent(), SlowAgent()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    ctrl, _ = _make(tmp_path / "a", FakeApi(), serial_agent, opts=ProbeOptions(workers=1))
    serial = [(r[0], r[6], r[7]) for r in _rows(ctrl.run().out_dir)[1:]]
    ctrl, _ = _make(tmp_path / "b", FakeApi(), par_agent, opts=ProbeOptions(workers=6))
    ctrl.observer = rec = Recorder()
    parallel = [(r[0], r[6], r[7]) for r in _rows(ctrl.run().out_dir)[1:]]
    assert parallel == serial
    assert serial_agent.max_running == 1
    assert 1 < par_agent.max_running <= 6
    assert rec.events[0] == ("start", ["lan_wired", "lan_static"], ["wan_a"])
    assert rec.events[-1] == ("stop",)
    # 通知された結果の数 = CSVの行数
    assert sum(1 for e in rec.events if e[0] == "result") == len(parallel)


class InterruptAgent(FakeAgent):
    def probe(self, spec: ProbeSpec) -> ProbeOutcome:
        if spec.kind == "https" and spec.dst == SEGMENTS["lan_static"]:
            raise KeyboardInterrupt
        return super().probe(spec)


def test_interrupt_during_probes_cleans_up_and_keeps_results(tmp_path: Path) -> None:
    api, agent = FakeApi(), InterruptAgent()
    ctrl, _ = _make(tmp_path, api, agent, opts=ProbeOptions(workers=1))
    ctrl.observer = rec = Recorder()
    s = ctrl.run()
    assert s.exit_code == EXIT_INTERRUPTED
    assert agent.events[-1] == "reset"
    assert api.intfs["lan_wired"]["allowaccess"] == "ping" and api.intfs["port1"]["allowaccess"] == ""
    assert rec.events[-1] == ("stop",)
    with (s.out_dir / "probe_result.csv").open(encoding="utf-8-sig") as f:
        done = [r for r in csv.reader(f)][1:]
    assert any(r[6] == "ping" and r[7] == SEGMENTS["lan_wired"] for r in done)


def test_observer_not_started_when_aborted(tmp_path: Path) -> None:
    ctrl, _ = _make(tmp_path, FakeApi(), FakeAgent(), confirm=False)
    ctrl.observer = rec = Recorder()
    ctrl.run()
    assert rec.events == []


# ----------------------------------------------------------------------
# 画面
# ----------------------------------------------------------------------
def _plan(tmp_path: Path, n: int = 19) -> MatrixPlan:
    lines = ["IF名,WAN側IF,FGアドレス,VLAN,セグメント,クライアントアドレスモード,サービス,クライアントDNS,備考"]
    lines += [f"lan_segment_{i:02d},,1,{100 + i},10.1.{i}.0/24,dhcp,,," for i in range(n)]
    lines += [
        "wan_a,sdwan_zone,6,,198.51.100.4/30,宛先のみ,,,",
        "wan_b,sdwan_zone,163,,203.0.113.160/29,宛先のみ,,,",
        "sdwan_zone,,192.0.2.53,,,internet,dns(probe.example.com),,",
        "sdwan_zone,,www.example.net,,,internet,ping,,",
        "sdwan_zone,,www.example.net,,,internet,https,,",
        "sdwan_zone,,www.example.net,,,internet,https(8443/tcp),,",
    ]
    p = tmp_path / "l.csv"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    t = load_testlist(p)
    return MatrixPlan(t.segments, t.dest_only, t.internet)


def _render(state: MatrixState, logs: LogBuffer, width: int, height: int) -> list[str]:
    out = io.StringIO()
    console = Console(width=width, height=height, file=out, force_terminal=False, color_system=None)
    console.print(Screen(state, logs), height=height)
    return out.getvalue().rstrip("\n").split("\n")


def test_matrix_cell_states(tmp_path: Path) -> None:
    state = probe_state(_plan(tmp_path, 2))
    name = "lan_segment_00"
    assert state.cell(name, ("dns",)) == "pending"
    state.segment(name, [("dns",), ("dns",), ("inet", 0)])
    assert state.cell(name, ("dns",)) == "running"
    state.result(name, ("dns",), "OK")
    assert state.cell(name, ("dns",)) == "running"  # 2件中1件
    state.result(name, ("dns",), "TIMEOUT", 7)
    assert state.cell(name, ("dns",)) == "UNKNOWN"  # action が分かるまで T にしない
    state.verdict(name, ("dns",), 7, "deny")
    assert state.cell(name, ("dns",)) == "DENY"
    state.verdict(name, ("dns",), 7, "allow")
    assert state.cell(name, ("dns",)) == "TIMEOUT"
    state.result(name, ("inet", 0), "OK")
    assert state.cell(name, ("inet", 0)) == "OK"
    assert state.counts == {"OK": 2, "TIMEOUT": 1}


def test_screen_fits_120x30(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    state, logs = probe_state(plan), LogBuffer()
    state.phase_text = "試験中 [1/19] lan_segment_00"
    first = "lan_segment_00"
    keys = [("fg", r.if_name, k) for r in plan.sources for k in ("ping", "https")]
    state.segment(first, keys)
    state.result(first, ("ip",), "OK")
    state.result(first, ("fg", first, "ping"), "OK")
    state.result(first, ("fg", first, "https"), "NG")
    for i in range(50):
        logs.emit(logging.LogRecord("x", logging.INFO, "", 0, f"log line {i} [192.0.2.1]", None, None))

    out = _render(state, logs, 120, 30)
    text = "\n".join(out)
    assert len(out) <= 30
    # 19行すべてと、下部のログ(最新行)が1画面に収まる
    for r in plan.sources:
        assert r.if_name[:12] in text
    assert "log line 49 [192.0.2.1]" in text
    header = next(line for line in out if "IP" in line and "DN" in line)
    for col in ("1 ", "19", "W1", "W2", "I1", "I4"):
        assert col in header
    row1 = next(line for line in out if line.strip().startswith("1 lan_segment_00"))
    assert "OX" in row1 and ".." not in row1.split("|")[0]


def test_screen_small_terminal_follows_active_row(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    state = probe_state(plan)
    state.segment("lan_segment_15", [("ip",)])
    out = "\n".join(_render(state, LogBuffer(), 120, 20))
    assert "lan_segment_15" in out and "lan_segment_00" not in out
    assert "/19" in out
    assert len(out.split("\n")) <= 20


def test_ui_captures_and_restores_log_handlers(tmp_path: Path, capsys) -> None:
    setup_logging(None, False)
    app = logging.getLogger("policy_check")
    before = list(app.handlers)
    console = Console(width=120, height=30, force_terminal=True, file=open(tmp_path / "scr.txt", "w", encoding="utf-8"))
    ui = RichProbeUI(console)
    ui.start(_plan(tmp_path, 2))
    try:
        assert not any(h.get_name() == "policy_check.console" for h in app.handlers)
        logging.getLogger("policy_check.probe").warning("復元確認: 差分があります [x]")
        assert any("差分があります" in line for _, line in ui.logs.tail(10))
    finally:
        ui.stop()
        ui.stop()  # 2回呼んでもよい
        console.file.close()
    assert sorted(map(id, app.handlers)) == sorted(map(id, before))
    assert ui.logs not in logging.getLogger().handlers
    assert "差分があります" in (tmp_path / "scr.txt").read_text(encoding="utf-8")
    for h in list(app.handlers):
        app.removeHandler(h)
    for h in list(logging.getLogger("net_config").handlers):
        logging.getLogger("net_config").removeHandler(h)
