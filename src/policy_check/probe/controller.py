"""probe の Controller: 試験フロー全体(docs/policy-check-design.md 3章).

0. 事前チェック → 1. バックアップ → 2. ジャーナル → 3. 管理アクセス許可
→ 4. セグメントごとの試験 → 5. 後始末 → 6. 復元確認 → 7.(任意)フルリストア → 8. レポート

4〜5 は try/finally で囲み、Ctrl+C や例外が起きても必ず後始末を行う。
プロセス自体が落ちた場合は `policy_check probe --recover <journal.json>` で 5〜6 だけを実行する。
"""

from __future__ import annotations

import csv
import ipaddress
import itertools
import logging
import time
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO

from net_config.ftnt.fgt.api import ApiAuthError, ApiConnectionError, ApiError
from policy_check.probe.agent import Agent, AddressResult, ProbeSpec, SegmentSpec
from policy_check.probe.events import CellKey, MatrixPlan, ProbeObserver
from policy_check.cli_common import make_out_dir
from policy_check.matrix_csv import write_matrix
from policy_check.probe.journal import Journal, config_diff, replace_with_retry
from policy_check.probe.matrix import matrix_cells
from policy_check.probe.precheck import (
    Level,
    PrecheckResult,
    check_fortigate,
    check_host,
    check_logging,
    resolve_fg_name,
    write_precheck,
)
from policy_check.probe.probes import ProbeOutcome, Status
from policy_check.probe.verdict import DENY, Flow, Verdict, VerdictSource
from policy_check.testlist import RowKind, ServiceKind, TestList, TestRow

logger = logging.getLogger(__name__)

RESULT_HEADER = ["IF名", "VLAN", "取得方式", "取得IP", "GW", "DNS", "試験", "宛先", "結果", "詳細", "時刻",
                 "action", "PolicyID", "Policy名"]
DEFAULT_LOG_WAIT = 200.0  # 許可された UDP のログはセッション終了時(約180秒後)に出る
LOG_POLL_INTERVAL = 10.0
# 無応答の TCP は半開タイマ(実機の設定は10秒)で消えるため、試験中は短い間隔でセッションを参照する
SESSION_POLL_INTERVAL = 1.0
# 復元の前に FortiGate の応答を待つ(試験PCのNIC切替直後は、一時的に接続できないことがある)
DEFAULT_RESTORE_WAIT = 90.0
RESTORE_RETRY_INTERVAL = 5.0
IMPLICIT_LOG_KEY = "fwpolicy-implicit-log"

INTERNAL_ACCESS = ("https", "ping")  # 内部IF(dhcp/static行)に一時的に追加する
WAN_ACCESS = ("ping",)  # WAN/internet IF(宛先のみ行)。https は絶対に追加しない

EXIT_OK = 0
EXIT_WARN = 1  # 試験は完了したが、復元差分あり・後始末の一部失敗など
EXIT_INPUT = 2
EXIT_API = 3
EXIT_PRECHECK = 4
EXIT_ABORTED = 5  # 確認で中止
EXIT_INTERRUPTED = 130


DEFAULT_WORKERS = 8


@dataclass(slots=True)
class ProbeOptions:
    full_restore: bool = False
    precheck_only: bool = False
    workers: int = DEFAULT_WORKERS  # 1セグメント内で同時に実行する試験数
    verdict: bool = True  # 通信の action/ポリシーをFortiGateのセッションとログで確認する
    log_device: str = "memory"
    log_wait: float = DEFAULT_LOG_WAIT  # 試験後、残りのログを待つ最大秒数
    log_settle: float = 2.0  # セグメントの試験後、ログを引くまでの待ち秒数
    log_config: bool = True  # 試験中だけ、全ポリシーの logtraffic all と暗黙のdenyのログを有効にする
    restore_wait: float = DEFAULT_RESTORE_WAIT  # 復元の前に FortiGate の応答を待つ最大秒数


@dataclass(frozen=True, slots=True)
class PlannedTest:
    test: str  # CSVの「試験」列
    dest: str  # CSVの「宛先」列
    spec: ProbeSpec
    key: CellKey  # 画面のマトリクス上の位置(events参照)


@dataclass(slots=True)
class HostContext:
    """試験PC側の事前チェックに使う情報(LocalAgent 用)."""

    admin: bool
    vnic_name: str
    vnic_state: Any
    mgmt_route: dict[str, Any]
    add_host_route: Callable[[str, int, str], bool] | None = None
    remove_host_route: Callable[[str, int], None] | None = None
    minimize_policy: int | None = None  # Windows の fMinimizeConnections(未設定は None)


@dataclass(slots=True)
class RunSummary:
    exit_code: int = EXIT_OK
    failed: bool = False  # 試験の途中でエラーになった
    counts: dict[str, int] = field(default_factory=dict)
    diff_lines: int | None = None
    cleanup_errors: list[str] = field(default_factory=list)
    out_dir: Path | None = None
    actions: dict[str, int] = field(default_factory=dict)  # allow / deny / 不明 の件数
    sources: dict[str, int] = field(default_factory=dict)  # 判定元(session / log)の件数


@dataclass(slots=True)
class LogPlan:
    """試験中だけ変更するログ設定(値は変更前のもの)."""

    settings: dict[str, str] = field(default_factory=dict)  # config log setting の項目 -> 変更前
    policies: dict[int, tuple[str, str]] = field(default_factory=dict)  # policyid -> (変更前 logtraffic, 名前)

    def __bool__(self) -> bool:
        return bool(self.settings or self.policies)


@dataclass(frozen=True, slots=True)
class PendingVerdict:
    """まだ action/ポリシーが分かっていない試験."""

    if_name: str
    src_ip: str
    test: str
    dest: str
    key: CellKey
    test_id: int
    row_index: int
    status: str
    flow: Flow


def merge_access(current: str, add: tuple[str, ...]) -> str:
    items = current.split()
    for a in add:
        if a not in items:
            items.append(a)
    return " ".join(items)


def _log_config_pending(journal: Journal) -> bool:
    """まだ元に戻していないログ設定があるか."""
    saved = journal.data.get("log_config") or {}
    return bool(saved.get("settings") or saved.get("policies"))


class ResultWriter:
    """probe_result.csv の出力.

    途中で落ちても結果が残るよう、1行ごとに追記して flush する。action/ポリシーは後から分かるため、
    分かった分は `save()` でファイル全体を書き直す。
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.rows: list[list[Any]] = []
        self.counts: dict[str, int] = {}
        self._closed = False
        self._dirty = False
        self._f: TextIO | None = path.open("w", encoding="utf-8-sig", newline="")
        csv.writer(self._f).writerow(RESULT_HEADER)
        self._f.flush()

    def write(self, row: TestRow, addr: AddressResult | None, test: str, dest: str, outcome: ProbeOutcome,
              at: datetime | None = None) -> int:
        record = [
            row.if_name,
            row.vlan if row.vlan is not None else "",
            addr.method if addr else ("dhcp" if row.kind is RowKind.DHCP else "static"),
            addr.ip if addr else "",
            addr.gateway if addr else "",
            " ".join(addr.dns) if addr else "",
            test,
            dest,
            str(outcome.status),
            outcome.detail,
            (at or datetime.now()).strftime("%Y-%m-%d %H:%M:%S"),
            "", "", "",
        ]
        self.rows.append(record)
        if self._f is not None:
            csv.writer(self._f).writerow(record)
            self._f.flush()
        self.counts[str(outcome.status)] = self.counts.get(str(outcome.status), 0) + 1
        log = logger.info if outcome.status is Status.OK else logger.warning
        log("  %-6s %-8s %-32s %s", outcome.status, test, dest, outcome.detail)
        return len(self.rows) - 1

    def set_verdict(self, index: int, verdict: Verdict) -> None:
        self.rows[index][-3:] = [verdict.action, verdict.policy_id, verdict.policy_name]
        self._dirty = True

    def save(self) -> None:
        """action/ポリシーを反映してファイル全体を書き直す."""
        if not self._dirty:
            return
        tmp = self.path.with_suffix(".csv.tmp")
        try:
            with tmp.open("w", encoding="utf-8-sig", newline="") as f:
                w = csv.writer(f)
                w.writerow(RESULT_HEADER)
                w.writerows(self.rows)
            self._close_handle()
            replace_with_retry(tmp, self.path)
            self._dirty = False
        except OSError as exc:  # Excelで開いている場合など。次の機会に再度書き込む
            logger.warning("%s を更新できません(開いている場合は閉じてください): %s", self.path.name, exc)
        finally:
            if not self._closed and self._f is None:
                self._f = self.path.open("a", encoding="utf-8", newline="")

    def _close_handle(self) -> None:
        if self._f is not None:
            self._f.close()
            self._f = None

    def close(self) -> None:
        self._closed = True
        self._close_handle()


class ProbeController:
    def __init__(
        self,
        api: Any,
        agent: Agent,
        testlist: TestList,
        *,
        fg_host: str,
        base_dir: Path,
        host_ctx: HostContext,
        options: ProbeOptions | None = None,
        confirm: Callable[[str], bool] | None = None,
        on_out_dir: Callable[[Path], None] | None = None,
        observer: ProbeObserver | None = None,
        on_finish: Callable[[RunSummary], None] | None = None,
    ) -> None:
        self.api = api
        self.agent = agent
        self.testlist = testlist
        self.fg_host = fg_host
        self.base_dir = base_dir
        self.host_ctx = host_ctx
        self.opt = options or ProbeOptions()
        self.confirm = confirm or (lambda _msg: True)
        self.on_out_dir = on_out_dir
        self.observer = observer or ProbeObserver()
        self.on_finish = on_finish  # 試験と復元の後、画面を閉じる前に呼ぶ(集計の出力)
        self.out_dir: Path | None = None
        self._verdicts: VerdictSource | None = None
        self._pending: list[PendingVerdict] = []
        self._actions: dict[str, int] = {}
        self._sources: dict[str, int] = {"session": 0, "log": 0}
        self._test_ids = itertools.count(1)

    # ------------------------------------------------------------------
    def run(self) -> RunSummary:
        summary = RunSummary()

        # ---- 0. 事前チェック ------------------------------------------------
        pre = PrecheckResult()
        hc = self.host_ctx
        check_host(pre, admin=hc.admin, vnic_state=hc.vnic_state, vnic_name=hc.vnic_name,
                   mgmt_route=hc.mgmt_route, fg_host=self.fg_host, minimize_policy=hc.minimize_policy)
        try:
            check_fortigate(pre, self.api, self.testlist)
            if self.opt.verdict:
                check_logging(pre, self.api, self.opt.log_device, will_change=self.opt.log_config)
        except Exception as exc:  # noqa: BLE001 - 認証エラー等も precheck.csv に残してから中止する
            pre.add("FG", "", "API接続", self.fg_host, "", Level.NG, str(exc))
            pre.fatal = True

        self.out_dir = make_out_dir(self.base_dir, pre.fg_hostname or self.fg_host)
        summary.out_dir = self.out_dir
        self.out_dir.mkdir(parents=True, exist_ok=True)
        if self.on_out_dir:
            self.on_out_dir(self.out_dir)
        write_precheck(self.out_dir / "precheck.csv", pre)
        logger.info("事前チェック: %s -> %s", pre.counts, self.out_dir / "precheck.csv")
        if pre.fatal:
            logger.error("事前チェックで致命的なNGがあるため中止します")
            summary.exit_code = EXIT_PRECHECK
            return summary
        if self.opt.precheck_only:
            return summary

        segments = [r for r in self.testlist.segments if r.if_name not in pre.skip_ifs]
        wan_rows = [r for r in self.testlist.dest_only if r.if_name not in pre.skip_ifs]
        if not segments:
            logger.error("試験できるセグメントがありません(事前チェックのNGを確認してください)")
            summary.exit_code = EXIT_PRECHECK
            return summary

        changes = self._plan_allowaccess(pre, segments, wan_rows)
        log_plan = self._plan_log_config()
        msg = self._describe_changes(changes, pre, log_plan)
        if not self.confirm(msg):
            logger.info("中止しました(FG・試験PCとも変更していません)")
            summary.exit_code = EXIT_ABORTED
            return summary

        try:
            self.observer.start(MatrixPlan(segments, wan_rows, self.testlist.internet))
            backup_pre = self._execute(summary, pre, changes, log_plan, segments, wan_rows)
            if self.on_finish:
                self.on_finish(summary)
            if summary.exit_code != EXIT_INTERRUPTED:  # 中断(Ctrl+C)の場合は画面を残さない
                self.observer.hold()  # 復元まで終わってから、画面の履歴を確認できるようにする
        finally:
            # フルリストアの確認プロンプトより前に画面表示を終える
            self.observer.stop()
        if self.opt.full_restore:
            self._full_restore(backup_pre)
        return summary

    def _execute(self, summary: RunSummary, pre: PrecheckResult, changes: dict[str, tuple[str, str]],
                 log_plan: LogPlan, segments: list[TestRow], wan_rows: list[TestRow]) -> bytes:
        """手順1〜6(バックアップから復元確認まで). 戻り値は試験前のコンフィグ."""
        hc = self.host_ctx
        # ---- 1. バックアップ ------------------------------------------------
        self.observer.phase("FGのコンフィグをバックアップ中")
        logger.info("FGのコンフィグをバックアップします")
        backup_pre = self.api.backup_config()
        (self.out_dir / "backup_pre.conf").write_bytes(backup_pre)

        # ---- 2. ジャーナル --------------------------------------------------
        journal = Journal(self.out_dir / "journal.json")
        journal.data["fg"] = {"host": self.fg_host, "hostname": pre.fg_hostname, "version": pre.fg_version,
                              "vdom": getattr(self.api, "vdom", None)}
        journal.data["vnic"] = {"name": hc.vnic_name, "original": self.agent.snapshot()}
        journal.set_state("journaled", required=True)

        writer = ResultWriter(self.out_dir / "probe_result.csv")
        interrupted = False
        try:
            self.observer.phase("allowaccess を変更中")
            self._apply_host_route(journal, pre)
            if log_plan:
                self.observer.phase("ログ設定を変更中")
                self._apply_log_config(journal, log_plan)
            self._apply_allowaccess(journal, changes)
            journal.set_state("probing")
            self.agent.prepare()
            self._start_verdicts()
            # ---- 4. セグメントごとの試験 -------------------------------------
            for i, row in enumerate(segments, 1):
                logger.info("[%d/%d] %s (VLAN %s, %s)", i, len(segments), row.if_name, row.vlan, row.kind)
                self.observer.phase(f"試験中 [{i}/{len(segments)}] {row.if_name}")
                self._run_segment(row, segments, wan_rows, pre, writer)
                if self._pending:
                    time.sleep(self.opt.log_settle)  # 拒否のログはすぐに出る
                    self._resolve_verdicts(writer)
                writer.save()
        except KeyboardInterrupt:
            interrupted = True
            logger.warning("中断されました。後始末を行います")
        except Exception:
            logger.exception("試験中にエラーが発生しました。後始末を行います")
            summary.failed = True
            summary.exit_code = EXIT_WARN
        finally:
            summary.counts = writer.counts
            # ---- 5. 後始末 ---------------------------------------------------
            self.observer.phase("後始末中(試験vNIC・allowaccess を復元)")
            summary.cleanup_errors = self._cleanup(journal)

        # ---- 6. 復元確認 / 残りの action・ポリシーの確認 ------------------------------
        # 許可された通信のログはセッション終了時に出るため、ログ設定はログを確認した後で戻す。
        # ログ設定を変更していない場合は、先に復元確認を済ませる。
        logs_changed = _log_config_pending(journal)
        try:
            if not logs_changed:
                self.observer.phase("復元確認中")
                summary.diff_lines = self._verify_restore(journal)
            if not interrupted:
                self._wait_verdicts(writer, logs_changed=logs_changed)
        finally:
            try:
                if logs_changed:  # 待ちの途中で中断やエラーになっても必ず戻す
                    self.observer.phase("ログ設定を復元中")
                    summary.cleanup_errors += self._restore_log_config(journal)
                    self.observer.phase("復元確認中")
                    summary.diff_lines = self._verify_restore(journal)
            finally:
                writer.save()
                writer.close()
                self._write_matrix(writer)
        if self._verdicts is not None:
            unknown = len(self._pending)
            summary.actions = {**self._actions, **({"不明": unknown} if unknown else {})}
            summary.sources = dict(self._sources)
            if unknown:
                logger.warning("action/ポリシーを確認できなかった試験が %d 件あります(画面の ? 。CSVは空欄)", unknown)

        if interrupted:
            summary.exit_code = EXIT_INTERRUPTED
        elif summary.cleanup_errors or summary.diff_lines:
            summary.exit_code = max(summary.exit_code, EXIT_WARN)
        self.observer.phase("完了")
        return backup_pre

    # ------------------------------------------------------------------
    def _write_matrix(self, writer: ResultWriter) -> None:
        assert self.out_dir is not None
        path = self.out_dir / "probe_matrix.csv"
        try:
            write_matrix(path, matrix_cells(writer.rows, self.testlist))
            logger.info("マトリクス: %s", path)
        except OSError as exc:
            logger.warning("%s を書き込めません: %s", path.name, exc)

    # ------------------------------------------------------------------
    def recover(self, journal: Journal) -> RunSummary:
        """ジャーナルから後始末(手順5)と復元確認(手順6)だけを行う."""
        self.out_dir = journal.path.parent
        summary = RunSummary(out_dir=self.out_dir)
        logger.info("ジャーナルから復旧します: %s (state=%s)", journal.path, journal.data.get("state"))
        summary.cleanup_errors = self._cleanup(journal, recovering=True)
        summary.cleanup_errors += self._restore_log_config(journal)
        summary.diff_lines = self._verify_restore(journal)
        if summary.cleanup_errors or summary.diff_lines:
            summary.exit_code = EXIT_WARN
        return summary

    # ------------------------------------------------------------------
    # 3. 管理アクセス許可
    # ------------------------------------------------------------------
    def _plan_allowaccess(self, pre: PrecheckResult, segments: list[TestRow],
                          wan_rows: list[TestRow]) -> dict[str, tuple[str, str]]:
        """IF名 -> (変更前, 変更後). 変更不要なIFは含まない."""
        plan: dict[str, tuple[str, str]] = {}
        need: dict[str, tuple[str, ...]] = {}
        for r in segments:
            name = resolve_fg_name(r, pre.interfaces)
            if name:
                need[name] = INTERNAL_ACCESS
        for r in wan_rows:
            name = resolve_fg_name(r, pre.interfaces)
            if name and name not in need:
                need[name] = WAN_ACCESS
        for name, add in need.items():
            cur = str(pre.interfaces.get(name, {}).get("allowaccess", "") or "")
            new = merge_access(cur, add)
            if new != cur:
                plan[name] = (cur, new)
        return plan

    def _describe_changes(self, plan: dict[str, tuple[str, str]], pre: PrecheckResult,
                          log_plan: LogPlan) -> str:
        lines = [f"FortiGate {self.fg_host} ({pre.fg_hostname}) の設定を一時的に変更して試験します。"]
        if plan:
            lines.append("allowaccess を変更するIF(試験後に元へ戻します):")
            for name, (cur, new) in plan.items():
                lines.append(f"  {name}: '{cur}' -> '{new}'")
        else:
            lines.append("allowaccess の変更はありません。")
        if log_plan:
            lines.append("ログ設定を変更します(通信のログを確認した後で元へ戻します):")
            for key, cur in log_plan.settings.items():
                lines.append(f"  log setting {key}: '{cur}' -> 'enable'")
            for pid, (cur, name) in log_plan.policies.items():
                lines.append(f"  policy {pid} {name} logtraffic: '{cur}' -> 'all'")
        elif self.opt.verdict and self.opt.log_config:
            lines.append("ログ設定の変更はありません。")
        lines.append(f"試験vNIC '{self.host_ctx.vnic_name}' のVLAN/IPを切り替えます。")
        if self.opt.full_restore:
            lines.append("試験後に backup_pre.conf をフルリストアします(FortiGateが再起動します)。")
        return "\n".join(lines)

    def _apply_allowaccess(self, journal: Journal, plan: dict[str, tuple[str, str]]) -> None:
        for name, (cur, new) in plan.items():
            journal.data["allowaccess"][name] = cur  # 変更前に必ず記録
            journal.save()
            logger.info("allowaccess 変更: %s '%s' -> '%s'", name, cur, new)
            self.api.set_allowaccess(name, new)
            journal.data["allowaccess_applied"].append(name)
            journal.try_save()
        journal.set_state("allowaccess_changed")

    def _plan_log_config(self) -> LogPlan:
        """試験中だけ変更するログ設定を調べる. 読めない場合は変更しない."""
        plan = LogPlan()
        if not (self.opt.verdict and self.opt.log_config):
            return plan
        try:
            value = str(self.api.log_settings().get(IMPLICIT_LOG_KEY, ""))
            if value and value != "enable":
                plan.settings[IMPLICIT_LOG_KEY] = value
        except Exception as exc:  # noqa: BLE001
            logger.warning("log setting を確認できないため変更しません: %s", exc)
        try:
            for pid, p in sorted(self.api.policies().items()):
                value = str(p.get("logtraffic") or "")
                if p.get("status") != "disable" and value and value != "all":
                    plan.policies[pid] = (value, str(p.get("name", "")))
        except Exception as exc:  # noqa: BLE001
            logger.warning("ポリシー一覧を確認できないため logtraffic は変更しません: %s", exc)
        return plan

    def _apply_log_config(self, journal: Journal, plan: LogPlan) -> None:
        """変更前の値を記録してから、1件ずつ変更する.

        FortiGateがエラーを返した項目は変更せずに続行する(その通信の判定が ? になるだけのため)。
        接続・認証のエラーは中止する。変更できたか分からない項目は記録が残るので、後始末で元の値に戻す。
        """
        saved = journal.data["log_config"] = {"settings": {}, "policies": {}}

        def change(group: str, key: str, original: str, desc: str, fn: Callable[[], None]) -> None:
            saved[group][key] = original
            journal.save()  # 変更前に必ず記録
            logger.info("%s 変更 (変更前 '%s')", desc, original)
            try:
                fn()
            except (ApiConnectionError, ApiAuthError):
                raise
            except ApiError as exc:
                logger.warning("%s を変更できません(このまま試験を続けます): %s", desc, exc)
                del saved[group][key]
                journal.try_save()

        for key, original in plan.settings.items():
            change("settings", key, original, f"log setting {key}",
                   lambda k=key: self.api.set_log_settings({k: "enable"}))
        for pid, (original, name) in plan.policies.items():
            change("policies", str(pid), original, f"policy {pid} {name} logtraffic",
                   lambda i=pid: self.api.set_policy_logtraffic(i, "all"))
        journal.set_state("log_config_changed")

    def _restore_log_config(self, journal: Journal) -> list[str]:
        """変更したログ設定を元に戻す. 戻せたものは記録から消す."""
        if not _log_config_pending(journal):
            return []
        saved = journal.data["log_config"]
        self._wait_api()
        targets: list[tuple[str, str, str, str, Callable[[], None]]] = [
            ("settings", k, v, f"log setting {k}", lambda k=k, v=v: self.api.set_log_settings({k: v}))
            for k, v in saved.get("settings", {}).items()
        ]
        targets += [
            ("policies", k, v, f"policy {k} logtraffic",
             lambda k=k, v=v: self.api.set_policy_logtraffic(int(k), v))
            for k, v in saved.get("policies", {}).items()
        ]
        errors: list[str] = []
        for group, key, original, desc, fn in targets:
            try:
                fn()
                del saved[group][key]
                logger.info("%s 復元: -> '%s'", desc, original)
            except Exception as exc:  # noqa: BLE001
                logger.error("%s の復元に失敗: %s", desc, exc)
                errors.append(f"{desc}: {exc}")
            journal.try_save()
        if errors:
            journal.data["cleanup_errors"] = [*journal.data.get("cleanup_errors", []), *errors]
            journal.set_state("cleanup_failed")
            logger.error("ログ設定の復元に失敗しました。--recover を実行するか、手動で戻してください: %s", errors)
        return errors

    def _wait_api(self) -> None:
        """FortiGateが応答するまで待つ(最大 restore_wait 秒). 応答が無くても復元は試みる."""
        deadline = time.monotonic() + self.opt.restore_wait
        while True:
            try:
                self.api.system_time()
                return
            except ApiConnectionError as exc:
                left = deadline - time.monotonic()
                if left <= 0:
                    logger.error("FortiGateに接続できないまま復元を試みます: %s", exc)
                    return
                logger.warning("FortiGateに接続できないため、復元の前に待ちます(最大あと %.0f 秒)", left)
                time.sleep(min(RESTORE_RETRY_INTERVAL, left))
            except Exception as exc:  # noqa: BLE001
                logger.debug("FortiGateの応答確認に失敗(復元は続けます): %s", exc)
                return

    def _apply_host_route(self, journal: Journal, pre: PrecheckResult) -> None:
        """FG管理IPへのホストルート(/32、管理NIC経由)を追加する(2.1)."""
        r = pre.mgmt_route
        add = self.host_ctx.add_host_route
        if add is None or not r.get("ifindex"):
            return
        try:
            dst = str(ipaddress.IPv4Address(self.fg_host))
        except ValueError:
            logger.warning("FGのhostがIPアドレスではないためホストルートは追加しません: %s", self.fg_host)
            return
        nexthop = str(r.get("nexthop") or "0.0.0.0")
        journal.data["host_route"] = {"dst": dst, "ifindex": int(r["ifindex"]), "nexthop": nexthop, "added": False}
        journal.save()
        added = add(dst, int(r["ifindex"]), nexthop)
        journal.data["host_route"]["added"] = bool(added)
        journal.try_save()
        logger.info("ホストルート %s/32 via %s (%s): %s", dst, r.get("alias"), nexthop, "追加" if added else "既存")

    # ------------------------------------------------------------------
    # 4. セグメントの試験
    # ------------------------------------------------------------------
    def _run_segment(self, row: TestRow, segments: list[TestRow], wan_rows: list[TestRow], pre: PrecheckResult,
                     writer: ResultWriter) -> None:
        assert row.segment is not None and row.fg_addr is not None and row.vlan is not None
        spec = SegmentSpec(
            if_name=row.if_name,
            vlan=row.vlan,
            method="dhcp" if row.kind is RowKind.DHCP else "static",
            segment=row.segment,
            gateway=row.fg_addr,
            static_ip=row.static_ip,
            static_auto=row.static_auto,
            client_dns=tuple(row.client_dns),
            avoid=frozenset(r.fg_addr for r in self.testlist.rows if r.fg_addr is not None),
        )
        self.observer.segment(row.if_name, [("ip",)])
        try:
            addr = self.agent.configure(spec)
        except Exception as exc:  # noqa: BLE001 - 1セグメントの失敗で全体を止めない
            logger.exception("%s: アドレス設定に失敗", row.if_name)
            addr = AddressResult(False, spec.method, detail=f"設定失敗: {exc}")
        detail = "; ".join([addr.detail, *addr.warnings]).strip("; ")
        status = Status.OK if addr.ok else Status.NG
        writer.write(row, addr, spec.method, "", ProbeOutcome(status, detail))
        self.observer.result(row.if_name, ("ip",), str(status))

        tests = self._plan_tests(row, addr, segments, wan_rows, pre)
        self.observer.segment(row.if_name, [t.key for t in tests])
        if not addr.ok:
            for t in tests:
                writer.write(row, addr, t.test, t.dest, ProbeOutcome(Status.SKIP, "アドレス未取得のため未実施"))
                self.observer.result(row.if_name, t.key, str(Status.SKIP))
            return
        self._run_tests(row, addr, tests, writer)

    def _probe_one(self, t: PlannedTest) -> tuple[ProbeOutcome, datetime]:
        try:
            outcome = self.agent.probe(t.spec)
        except Exception as exc:  # noqa: BLE001
            logger.exception("試験エラー %s %s", t.test, t.dest)
            outcome = ProbeOutcome(Status.NG, f"試験エラー: {exc}")
        return outcome, datetime.now()

    def _run_tests(self, row: TestRow, addr: AddressResult, tests: list[PlannedTest],
                   writer: ResultWriter) -> None:
        """1セグメント内の試験を並列実行する(送信元は同じ試験vNICのアドレス).

        画面への通知は完了順、CSVは計画順に書く。書き込みと通知はメインスレッドだけで行う。
        """
        done: dict[int, tuple[ProbeOutcome, datetime]] = {}
        written = 0
        ids = [next(self._test_ids) for _ in tests]

        def flush(*, skip_gaps: bool = False) -> None:
            nonlocal written
            while written < len(tests):
                if written in done:
                    outcome, at = done[written]
                    t = tests[written]
                    index = writer.write(row, addr, t.test, t.dest, outcome, at)
                    if self._verdicts is not None and outcome.flow is not None:
                        self._pending.append(PendingVerdict(row.if_name, addr.ip, t.test, t.dest, t.key,
                                                            ids[written], index, str(outcome.status), outcome.flow))
                elif not skip_gaps:
                    return
                written += 1

        pool = ThreadPoolExecutor(max_workers=max(1, self.opt.workers), thread_name_prefix="probe")
        futures: dict[Future, int] = {}
        try:
            for i, t in enumerate(tests):
                futures[pool.submit(self._probe_one, t)] = i
            pending = set(futures)
            next_poll = 0.0
            while pending:
                if self._verdicts is not None and time.monotonic() >= next_poll:
                    self._verdicts.poll_sessions(addr.ip)
                    next_poll = time.monotonic() + SESSION_POLL_INTERVAL
                    self._resolve_from_sessions(writer)
                # Ctrl+C を受け付けられるよう、短いタイムアウトで待つ
                finished, pending = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
                for f in finished:
                    i = futures[f]
                    done[i] = f.result()
                    self.observer.result(row.if_name, tests[i].key, str(done[i][0].status), ids[i])
                flush()
                self._resolve_from_sessions(writer)
            if self._verdicts is not None:
                self._verdicts.poll_sessions(addr.ip)  # 最後の結果の直後にもう一度参照する
                self._resolve_from_sessions(writer)
                logger.info("  %s: FGで確認できたセッション %d 件", row.if_name,
                            self._verdicts.session_count(addr.ip))
        finally:
            # 実行中の試験の終了を待ってから次へ進む(未開始の試験は取り消す)
            pool.shutdown(wait=True, cancel_futures=True)
            # 中断時も完了済みの結果はCSVに残す
            for f, i in futures.items():
                if i not in done and f.done() and not f.cancelled() and f.exception() is None:
                    done[i] = f.result()
            flush(skip_gaps=True)

    def _plan_tests(self, row: TestRow, addr: AddressResult, segments: list[TestRow], wan_rows: list[TestRow],
                    pre: PrecheckResult) -> list[PlannedTest]:
        tests: list[PlannedTest] = []
        if addr.dns:
            servers = list(addr.dns)
        elif row.client_dns:
            servers = [str(d) for d in row.client_dns]
        else:
            servers = [str(row.fg_addr)]
        resolvers = tuple(servers)

        def add(test: str, dest: str, key: CellKey, spec: ProbeSpec) -> None:
            tests.append(PlannedTest(test, dest, spec, key))

        # 4-4 名前解決(セグメントのDNSで)
        for fqdn in self.testlist.dns_fqdns:
            for s in servers:
                add("dns", f"{fqdn}@{s}", ("dns",), ProbeSpec("dns", s, fqdn=fqdn))
        # 4-5 FGの内部IF(全セグメント。自セグメントのGWを含む): ping / https
        for dst in segments:
            ip = str(dst.fg_addr)
            add("ping", ip, ("fg", dst.if_name, "ping"), ProbeSpec("ping", ip))
            add("https", f"{ip}:{pre.admin_sport}", ("fg", dst.if_name, "https"),
                ProbeSpec("https", ip, port=pre.admin_sport))
        # 4-6 FGのWAN IF(宛先のみ行): ping のみ(https は試験しない)
        for w in wan_rows:
            ip = str(w.fg_addr)
            add("ping", ip, ("fg", w.if_name, "ping"), ProbeSpec("ping", ip))
        # 4-7 インターネット試験
        for n, r in enumerate(self.testlist.internet):
            svc = r.service
            assert svc is not None
            key = ("inet", n)
            if svc.kind is ServiceKind.DNS:
                fqdn = svc.fqdn or self.testlist.dns_fqdns[0]
                add("dns", f"{fqdn}@{r.target}", key, ProbeSpec("dns", r.target, fqdn=fqdn))
            elif svc.kind is ServiceKind.PING:
                add("ping", r.target, key, ProbeSpec("ping", r.target, resolvers=resolvers))
            else:
                add(str(svc.kind), f"{r.target}:{svc.port}", key,
                    ProbeSpec(str(svc.kind), r.target, port=svc.port, resolvers=resolvers))
        return tests

    # ------------------------------------------------------------------
    # 通信の action / ポリシー(FortiGateのセッションとログ)
    # ------------------------------------------------------------------
    def _start_verdicts(self) -> None:
        if not self.opt.verdict:
            return
        source = VerdictSource(self.api, device=self.opt.log_device)
        try:
            source.start()
        except Exception as exc:  # noqa: BLE001 - 確認できなくても試験は続ける
            logger.warning("FortiGateのログ確認を使えないため、action/ポリシーは確認しません: %s", exc)
            return
        self._verdicts = source

    def _apply_verdict(self, writer: ResultWriter, p: PendingVerdict, verdict: Verdict) -> None:
        writer.set_verdict(p.row_index, verdict)
        self._actions[verdict.action] = self._actions.get(verdict.action, 0) + 1
        self._sources[verdict.source] = self._sources.get(verdict.source, 0) + 1
        self.observer.verdict(p.if_name, p.key, p.test_id, verdict.action)
        if verdict.action == DENY and p.status == str(Status.OK):
            logger.warning("  応答があるのにログは deny です。内容を確認してください: %s %s", p.test, p.dest)
        log = logger.warning if verdict.action == DENY else logger.info
        log("  FG %-12s %-7s %-5s %-32s %s", p.if_name, p.status, p.test, p.dest, verdict.label)

    def _resolve_from_sessions(self, writer: ResultWriter) -> None:
        """控えたセッションで分かるものを確定する(FortiGateへの問い合わせはしない)."""
        source = self._verdicts
        if source is None:
            return
        remaining: list[PendingVerdict] = []
        for p in self._pending:
            verdict = source.match_session(p.src_ip, p.flow)
            if verdict is None:
                remaining.append(p)
            else:
                self._apply_verdict(writer, p, verdict)
        self._pending = remaining

    def _resolve_verdicts(self, writer: ResultWriter) -> None:
        """確認待ちの試験を、セッション→送信元IPごとのログ の順に突き合わせる(メインスレッドで実行)."""
        source = self._verdicts
        if source is None:
            return
        self._resolve_from_sessions(writer)
        remaining: list[PendingVerdict] = []
        by_src: dict[str, list[PendingVerdict]] = {}
        for p in self._pending:
            by_src.setdefault(p.src_ip, []).append(p)
        for src_ip, items in by_src.items():
            try:
                entries = source.fetch(src_ip)
            except Exception as exc:  # noqa: BLE001
                logger.warning("FortiGateのログを取得できません(送信元 %s): %s", src_ip, exc)
                remaining += items
                continue
            for p in items:
                verdict = source.match(entries, p.flow)
                if verdict is None:
                    remaining.append(p)
                    continue
                self._apply_verdict(writer, p, verdict)
        self._pending = remaining
        writer.save()

    def _wait_verdicts(self, writer: ResultWriter, *, logs_changed: bool = False) -> None:
        """残りのログ(許可された通信はセッション終了後に出る)を、最大 log_wait 秒まで待つ."""
        if self._verdicts is None or not self._pending:
            return
        deadline = time.monotonic() + self.opt.log_wait
        try:
            while True:
                self._resolve_verdicts(writer)
                left = deadline - time.monotonic()
                if not self._pending or left <= 0:
                    return
                message = f"FGのログ待ち: 残り {len(self._pending)} 件(最大あと {left:.0f} 秒。Ctrl+C で打ち切り)"
                self.observer.phase(message)
                logger.info(message)
                time.sleep(min(LOG_POLL_INTERVAL, left))
        except KeyboardInterrupt:
            rest = "ログ設定はこのあと元に戻します" if logs_changed else "試験と設定の復元は完了しています"
            logger.warning("ログ待ちを打ち切りました(%s)", rest)

    # ------------------------------------------------------------------
    # 5. 後始末 / 6. 復元確認 / 7. フルリストア
    # ------------------------------------------------------------------
    def _cleanup(self, journal: Journal, *, recovering: bool = False) -> list[str]:
        errors: list[str] = []
        logger.info("後始末: 試験vNIC・ホストルート・allowaccess を元に戻します")

        vnic = journal.data.get("vnic") or {}
        if vnic.get("original"):
            try:
                errors += self.agent.reset(vnic["original"])
            except Exception as exc:  # noqa: BLE001
                logger.exception("試験vNICの復元に失敗")
                errors.append(f"試験vNIC: {exc}")

        hr = journal.data.get("host_route")
        if hr and hr.get("added") and self.host_ctx.remove_host_route:
            try:
                self.host_ctx.remove_host_route(hr["dst"], int(hr["ifindex"]))
                hr["added"] = False
                journal.try_save()
            except Exception as exc:  # noqa: BLE001
                logger.error("ホストルートの削除に失敗: %s", exc)
                errors.append(f"ホストルート {hr['dst']}/32: {exc}")

        # 変更前に記録した値で戻す。--recover 時は「記録はあるが変更したか不明」なIFも戻す
        names = list(journal.data.get("allowaccess", {})) if recovering else list(journal.data.get("allowaccess_applied", []))
        restored = []
        if names:
            self._wait_api()  # 試験vNICを戻した直後は、接続が回復するまで時間がかかることがある
        for name in names:
            orig = journal.data["allowaccess"].get(name)
            if orig is None:
                continue
            try:
                self.api.set_allowaccess(name, orig)
                restored.append(name)
                logger.info("allowaccess 復元: %s -> '%s'", name, orig)
            except Exception as exc:  # noqa: BLE001
                logger.error("allowaccess の復元に失敗: %s: %s", name, exc)
                errors.append(f"allowaccess {name}: {exc}")
        journal.data["allowaccess_applied"] = [n for n in journal.data.get("allowaccess_applied", [])
                                               if n not in restored]
        journal.data["cleanup_errors"] = errors
        journal.set_state("cleaned" if not errors else "cleanup_failed")
        if errors:
            logger.error("後始末で失敗した操作があります。手動で確認してください: %s", errors)
        return errors

    def _verify_restore(self, journal: Journal) -> int | None:
        out = journal.path.parent
        pre_path = out / "backup_pre.conf"
        if not pre_path.is_file():
            logger.warning("backup_pre.conf が無いため復元確認を行いません")
            return None
        try:
            post = self.api.backup_config()
        except Exception as exc:  # noqa: BLE001
            logger.error("復元確認用のバックアップ取得に失敗: %s", exc)
            return None
        (out / "backup_post.conf").write_bytes(post)
        diff = config_diff(pre_path.read_bytes(), post)
        (out / "backup.diff").write_text("\n".join(diff) + ("\n" if diff else ""), encoding="utf-8")
        changed = sum(1 for d in diff if d[:1] in "+-" and not d.startswith(("+++", "---")))
        journal.data["verify"] = {"diff_lines": changed,
                                  "time": datetime.now().isoformat(timespec="seconds")}
        if changed:
            logger.warning("復元確認: backup_pre と backup_post に %d 行の差分があります -> %s", changed, out / "backup.diff")
        else:
            logger.info("復元確認: 差分なし(設定は試験前と同じです)")
        # 後始末に失敗している場合は cleanup_failed のまま残す(--recover の対象であることを示す)
        if journal.data.get("state") == "cleaned":
            journal.set_state("verified" if not changed else "verified_with_diff")
        else:
            journal.try_save()
        return changed

    def _full_restore(self, backup_pre: bytes) -> None:
        if not self.confirm("backup_pre.conf をフルリストアします。FortiGateが再起動します(数分の断)。"):
            logger.info("フルリストアは行いませんでした")
            return
        logger.warning("フルリストアを実行します(FortiGateが再起動します)")
        self.api.restore_config(backup_pre)
