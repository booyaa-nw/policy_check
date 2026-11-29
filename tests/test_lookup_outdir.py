"""lookup の出力先は probe と同じく booyaa_log 配下の実行フォルダ."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from net_config.ftnt.fgt.api import ApiConnectionError
from policy_check import cli
from policy_check.lookup import command

LIST = "送信元IF,送信元セグメント,宛先\nlan_wired,10.1.20.0/24,10.1.30.1\n"


class Api:
    fail = False

    def system_status(self) -> dict[str, Any]:
        if self.fail:
            raise ApiConnectionError("接続できません")
        return {"results": {"hostname": "LAB_FW"}, "version": "v7.6.8", "build": 1}

    def policies(self) -> dict[int, dict[str, Any]]:
        return {10: {"action": "accept", "name": "p10"}}

    def interface_names(self) -> set[str]:
        return {"lan_wired"}

    def zone_names(self) -> set[str]:
        return set()

    def route_lookup(self, dst: str) -> dict[str, Any]:
        return {"success": True, "entries": [{"interface": "port1"}]}

    def policy_lookup(self, **kw: Any) -> dict[str, Any]:
        return {"success": True, "match": True, "policy_id": 10}


class Client:
    def close(self) -> None:
        pass


@pytest.fixture
def run_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    names = ("policy_check", "net_config", "niquests", "urllib3")
    saved = {n: (list(lg.handlers), lg.level, lg.propagate) for n in names for lg in [logging.getLogger(n)]}
    monkeypatch.chdir(tmp_path)
    (tmp_path / "list.csv").write_text(LIST, encoding="utf-8")
    (tmp_path / ".fginfo").write_text("[fortigate]\nhost = 192.168.100.201\napi_key = dummy\n", encoding="utf-8")
    api = Api()
    monkeypatch.setattr(command, "make_api", lambda info, timeout: (Client(), api))

    def run(*extra: str) -> int:
        return cli.main(["lookup", "-f", "list.csv", "--fginfo", ".fginfo", "--no-tui", *extra])

    run.api = api  # type: ignore[attr-defined]
    try:
        yield run
    finally:
        for n, (handlers, level, propagate) in saved.items():
            lg = logging.getLogger(n)
            for h in lg.handlers:
                if h not in handlers:
                    h.close()
            lg.handlers[:], lg.level, lg.propagate = handlers, level, propagate


def _only_dir(base: Path) -> Path:
    dirs = list(base.iterdir())
    assert len(dirs) == 1
    return dirs[0]


def test_all_outputs_go_to_a_run_folder(run_lookup, tmp_path: Path) -> None:
    assert run_lookup() == 0
    out = _only_dir(tmp_path / "booyaa_log" / "policy_check")
    assert out.name.startswith("LAB_FW_")
    names = sorted(p.name for p in out.iterdir())
    stamp = out.name.removeprefix("LAB_FW_")
    assert names == [
        f"192.168.100.201_policy_check_{stamp}.csv", f"192.168.100.201_policy_check_{stamp}_matrix.csv",
        "lookup.log", "lookup_console.log",
    ]
    assert [p.name for p in tmp_path.glob("*.csv")] == ["list.csv"]  # 実行ディレクトリ直下には出さない
    console = (out / "lookup_console.log").read_text(encoding="utf-8-sig").splitlines()
    assert "送信元:" in console[0] and console[-1].endswith("完了。")  # 出力先が決まる前のログも残る
    assert any("-> 10.1.30.1" in line and "accept" in line for line in console)  # 画面を使わなくても1件ごとに残る
    assert "DEBUG" in (out / "lookup.log").read_text(encoding="utf-8")


def test_directory_option_changes_base(run_lookup, tmp_path: Path) -> None:
    assert run_lookup("-d", "other") == 0
    assert (_only_dir(tmp_path / "other") / "lookup_console.log").is_file()


def test_connection_error_is_also_logged(run_lookup, tmp_path: Path) -> None:
    run_lookup.api.fail = True
    assert run_lookup() == command.EXIT_API
    out = _only_dir(tmp_path / "booyaa_log" / "policy_check")
    assert out.name.startswith("192.168.100.201_")
    assert "接続できません" in (out / "lookup_console.log").read_text(encoding="utf-8-sig")
