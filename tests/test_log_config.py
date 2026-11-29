"""試験中だけのログ設定の変更と復元."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from net_config.ftnt.fgt.api import ApiConnectionError, ApiError
from policy_check.probe.controller import EXIT_ABORTED, EXIT_OK, EXIT_WARN, ProbeOptions
from policy_check.probe.journal import Journal

_spec = importlib.util.spec_from_file_location("_pc_fakes_l", Path(__file__).with_name("test_controller.py"))
assert _spec and _spec.loader
_fakes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fakes)
FakeAgent, FakeApi, _make = _fakes.FakeAgent, _fakes.FakeApi, _fakes._make

ORIGINAL_SETTINGS = {"fwpolicy-implicit-log": "disable", "local-in-allow": "enable"}
ORIGINAL_POLICIES = {10: "utm", 11: "disable", 12: "all", 13: "utm"}
OPTS = {"log_wait": 0, "log_settle": 0, "restore_wait": 0}


class LogApi(FakeApi):
    def __init__(self) -> None:
        super().__init__()
        self.settings = dict(ORIGINAL_SETTINGS)
        self.logtraffic = dict(ORIGINAL_POLICIES)
        self.reject: set[int] = set()
        self.timeline: list[str] = []
        self.down = 0  # system_time が接続エラーになる残り回数

    def log_settings(self) -> dict[str, Any]:
        return dict(self.settings)

    def policies(self) -> dict[int, dict[str, Any]]:
        return {i: {"policyid": i, "name": f"p{i}", "action": "accept",
                    "status": "disable" if i == 13 else "enable", "logtraffic": v}
                for i, v in self.logtraffic.items()}

    def system_time(self) -> int:
        if self.down:
            self.down -= 1
            raise ApiConnectionError("unreachable")
        return 1_000_000

    def set_log_settings(self, values: dict[str, str]) -> None:
        self.timeline += [f"setting {k}={v}" for k, v in values.items()]
        self.settings.update(values)

    def set_policy_logtraffic(self, pid: int, value: str) -> None:
        if pid in self.reject:
            raise ApiError("HTTP 424", status=424)
        self.timeline.append(f"policy {pid}={value}")
        self.logtraffic[pid] = value

    def log_device_status(self, device: str) -> str:
        return "enable"

    def sessions(self, filters: list[str], *, count: int = 1000) -> list[dict[str, Any]]:
        return []

    def traffic_logs(self, filters: list[str], **kw: Any) -> list[dict[str, Any]]:
        self.timeline.append("logs")
        return []

    def backup_config(self) -> bytes:
        self.timeline.append("backup")
        return super().backup_config()


def _run(tmp_path: Path, api: LogApi, agent=None, confirm: bool = True, **opts: Any):
    ctrl, _ = _make(tmp_path, api, agent or FakeAgent(), confirm=confirm, opts=ProbeOptions(**{**OPTS, **opts}))
    messages: list[str] = []
    ctrl.confirm = lambda m: messages.append(m) or confirm
    return ctrl.run(), messages


def _assert_restored(api: LogApi) -> None:
    assert api.settings == ORIGINAL_SETTINGS and api.logtraffic == ORIGINAL_POLICIES


def test_changes_only_what_is_needed_and_restores_after_log_check(tmp_path: Path) -> None:
    api = LogApi()
    s, messages = _run(tmp_path, api)
    assert s.exit_code == EXIT_OK and s.diff_lines == 0
    _assert_restored(api)
    t = api.timeline
    # 変更対象: 暗黙のdeny、logtraffic が all でない有効なポリシーだけ(12 は all、13 は無効)
    assert [e for e in t if e.startswith(("setting", "policy"))] == [
        "setting fwpolicy-implicit-log=enable", "policy 10=all", "policy 11=all",
        "setting fwpolicy-implicit-log=disable", "policy 10=utm", "policy 11=disable",
    ]
    # バックアップ → 変更 → (試験とログの確認) → 復元 → 復元確認のバックアップ(最初の "logs" は事前チェック)
    assert t.index("backup") < t.index("setting fwpolicy-implicit-log=enable") and t[-1] == "backup"
    last_log = len(t) - 1 - t[::-1].index("logs")
    assert last_log < t.index("policy 10=utm")
    assert "policy 10 p10 logtraffic: 'utm' -> 'all'" in messages[0]
    assert "fwpolicy-implicit-log: 'disable' -> 'enable'" in messages[0]
    j = json.loads((s.out_dir / "journal.json").read_text(encoding="utf-8"))
    assert j["log_config"] == {"settings": {}, "policies": {}} and j["state"] == "verified"
    assert "試験中だけ all にします" in (s.out_dir / "precheck.csv").read_text(encoding="utf-8-sig")


@pytest.mark.parametrize("opts", [{"log_config": False}, {"verdict": False}])
def test_opt_out_changes_nothing(tmp_path: Path, opts: dict[str, Any]) -> None:
    api = LogApi()
    s, _ = _run(tmp_path, api, **opts)
    assert s.exit_code == EXIT_OK
    assert not [e for e in api.timeline if e.startswith(("setting", "policy"))]


def test_declined_confirmation_changes_nothing(tmp_path: Path) -> None:
    api = LogApi()
    s, _ = _run(tmp_path, api, confirm=False)
    assert s.exit_code == EXIT_ABORTED and api.timeline == ["logs"]  # 事前チェックの参照だけ


def test_interrupt_restores_log_settings(tmp_path: Path) -> None:
    api = LogApi()
    _run(tmp_path, api, FakeAgent(interrupt_on="lan_static"))
    _assert_restored(api)


@pytest.mark.parametrize("error", [KeyboardInterrupt, RuntimeError])
def test_restored_even_if_log_wait_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: type) -> None:
    from policy_check.probe.controller import ProbeController

    def boom(self, writer, **kw):
        raise error

    monkeypatch.setattr(ProbeController, "_wait_verdicts", boom)
    api = LogApi()
    with pytest.raises(error):
        _run(tmp_path, api)
    _assert_restored(api)


def test_rejected_policy_is_skipped(tmp_path: Path) -> None:
    api = LogApi()
    api.reject = {10}
    s, _ = _run(tmp_path, api)
    assert s.exit_code == EXIT_OK and not s.cleanup_errors
    _assert_restored(api)
    assert "policy 11=all" in api.timeline


def test_connection_error_while_applying_restores_everything(tmp_path: Path) -> None:
    class Dropping(LogApi):
        dropped = False

        def set_policy_logtraffic(self, pid: int, value: str) -> None:
            super().set_policy_logtraffic(pid, value)
            if pid == 11 and value == "all" and not self.dropped:
                self.dropped = True  # 変更は反映されたが応答が届かない
                raise ApiConnectionError("timeout")

    api = Dropping()
    s, _ = _run(tmp_path, api)
    assert s.exit_code == EXIT_WARN
    _assert_restored(api)


def test_failed_restore_is_reported_and_recoverable(tmp_path: Path) -> None:
    class Failing(LogApi):
        broken = True

        def set_policy_logtraffic(self, pid: int, value: str) -> None:
            if self.broken and pid == 10 and value == "utm":
                raise ApiConnectionError("timeout")
            super().set_policy_logtraffic(pid, value)

    api = Failing()
    s, _ = _run(tmp_path, api)
    assert s.exit_code == EXIT_WARN and any("policy 10" in e for e in s.cleanup_errors)
    assert api.logtraffic[10] == "all" and api.logtraffic[11] == "disable"
    journal = Journal.load(s.out_dir / "journal.json")
    assert journal.data["state"] == "cleanup_failed" and journal.data["log_config"]["policies"] == {"10": "utm"}

    api.broken = False
    ctrl, _ = _make(tmp_path, api, FakeAgent(), opts=ProbeOptions(**OPTS))
    r = ctrl.recover(journal)
    assert r.exit_code == EXIT_OK and not r.cleanup_errors
    _assert_restored(api)


def test_restore_waits_for_fortigate_to_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("policy_check.probe.controller.RESTORE_RETRY_INTERVAL", 0.01)
    api = LogApi()
    ctrl, _ = _make(tmp_path, api, FakeAgent(), opts=ProbeOptions(**{**OPTS, "restore_wait": 5}))
    journal = Journal(tmp_path / "journal.json")
    journal.data["allowaccess"] = {"lan_wired": "ping"}
    journal.data["allowaccess_applied"] = ["lan_wired"]
    api.down = 3
    assert ctrl._cleanup(journal) == []
    assert api.down == 0 and api.calls == [("lan_wired", "ping")]


def test_old_journal_without_log_config_can_be_recovered(tmp_path: Path) -> None:
    api = LogApi()
    ctrl, _ = _make(tmp_path, api, FakeAgent(), opts=ProbeOptions(**OPTS))
    journal = Journal(tmp_path / "journal.json")
    journal.save()
    assert ctrl.recover(journal).cleanup_errors == []
    assert not [e for e in api.timeline if e.startswith(("setting", "policy"))]
