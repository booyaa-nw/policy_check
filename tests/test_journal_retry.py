"""journal.json の保存が一時的/恒久的に失敗する場合(Windows の PermissionError)のテスト."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

from policy_check.probe import journal as journal_mod
from policy_check.probe.controller import EXIT_OK, EXIT_WARN, ProbeOptions
from policy_check.probe.journal import Journal

_spec = importlib.util.spec_from_file_location("_pc_fakes_j", Path(__file__).with_name("test_controller.py"))
assert _spec and _spec.loader
_fakes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fakes)
FakeAgent, FakeApi, _make = _fakes.FakeAgent, _fakes.FakeApi, _fakes._make

_real_replace = os.replace


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(journal_mod, "_REPLACE_DELAYS", (0, 0, 0))


def _flaky_replace(monkeypatch: pytest.MonkeyPatch, fail: int) -> list[int]:
    """置き換えが fail 回続けて拒否されてから成功する(を繰り返す)."""
    calls = [0]

    def replace(src, dst):
        calls[0] += 1
        if calls[0] % (fail + 1):
            raise PermissionError(5, "アクセスが拒否されました。")
        _real_replace(src, dst)

    monkeypatch.setattr(journal_mod.os, "replace", replace)
    return calls


def test_save_retries_transient_permission_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _flaky_replace(monkeypatch, 2)
    j = Journal(tmp_path / "journal.json")
    j.set_state("journaled", required=True)
    assert calls[0] == 3
    assert json.loads(j.path.read_text(encoding="utf-8"))["state"] == "journaled"


def test_save_falls_back_to_direct_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _flaky_replace(monkeypatch, 10_000)
    j = Journal(tmp_path / "journal.json")
    j.data["state"] = "x"
    j.save()
    assert json.loads(j.path.read_text(encoding="utf-8"))["state"] == "x"


def test_probe_completes_with_transient_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _flaky_replace(monkeypatch, 2)
    api, agent = FakeApi(), FakeAgent()
    ctrl, _ = _make(tmp_path, api, agent)
    s = ctrl.run()
    assert s.exit_code == EXIT_OK and any(e.startswith("probe ") for e in agent.events)
    assert api.intfs["lan_wired"]["allowaccess"] == "ping"


def _break_saves_after(monkeypatch: pytest.MonkeyPatch, ok: int) -> None:
    """journal の保存が ok 回成功した後、置き換えも直接上書きも失敗し続ける."""
    real_save = Journal.save
    count = [0]

    def save(self: Journal) -> None:
        count[0] += 1
        if count[0] > ok:
            raise PermissionError(5, "アクセスが拒否されました。")
        real_save(self)

    monkeypatch.setattr(Journal, "save", save)


def test_cannot_record_before_change_means_no_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _break_saves_after(monkeypatch, 0)
    api, agent = FakeApi(), FakeAgent()
    ctrl, routes = _make(tmp_path, api, agent)
    with pytest.raises(PermissionError):
        ctrl.run()
    assert api.calls == [] and routes == [] and agent.events == []


@pytest.mark.parametrize("ok", range(1, 9))
def test_everything_restored_whenever_saving_starts_failing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ok: int
) -> None:
    """どの時点から保存できなくなっても、変更したものはすべて元に戻り、vNICも復元される."""
    _break_saves_after(monkeypatch, ok)
    api, agent = FakeApi(), FakeAgent()
    ctrl, routes = _make(tmp_path, api, agent, opts=ProbeOptions(log_wait=0, log_settle=0))
    s = ctrl.run()
    assert s.exit_code in (EXIT_OK, EXIT_WARN)
    assert api.intfs["lan_wired"]["allowaccess"] == "ping" and api.intfs["port1"]["allowaccess"] == ""
    assert agent.events[-1] == "reset"
    assert sum(r.startswith("add ") for r in routes) == sum(r.startswith("del ") for r in routes)
