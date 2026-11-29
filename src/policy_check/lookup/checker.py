"""送信元 x 宛先 x プロトコル のフルメッシュで policy lookup を実行する."""

from __future__ import annotations

import ipaddress
import logging
import threading
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from net_config.ftnt.fgt.api import ApiAuthError, ApiConnectionError, ApiError, FortiGateApi
from policy_check.lookup.targets import Protocol, Source, TargetList

logger = logging.getLogger(__name__)

IMPLICIT_DENY_NAME = "Implicit Deny"


@dataclass(frozen=True, slots=True)
class CheckResult:
    src_if: str
    src_ip: str
    dst_if: str
    dst_ip: str
    action: str
    policy_id: str
    policy_name: str
    protocol: str

    def as_row(self) -> list[str]:
        return [
            self.src_if, self.src_ip, self.dst_if, self.dst_ip,
            self.action, self.policy_id, self.policy_name, self.protocol,
        ]


class PolicyChecker:
    def __init__(self, api: FortiGateApi) -> None:
        self.api = api
        self._policies: dict[int, dict[str, Any]] = {}
        self._route_cache: dict[str, str] = {}
        self._route_lock = threading.Lock()
        self._unknown_intf: set[str] = set()

    def prepare(self, targets: TargetList) -> None:
        """ポリシー一覧の取得と、送信元IFの存在確認."""
        self._policies = self.api.policies()
        logger.debug("ファイアウォールポリシー %d 件を取得", len(self._policies))

        known = self.api.interface_names() | self.api.zone_names()
        for intf in dict.fromkeys(s.interface for s in targets.sources):
            if intf not in known:
                self._unknown_intf.add(intf)
                logger.warning(
                    "送信元IF '%s' はFortiGate上に存在しません(interface/zone)。"
                    "該当行は照合せず ERROR(srcintf_not_found) とします", intf
                )

    def _dst_interface(self, dst: str) -> str:
        with self._route_lock:
            if dst in self._route_cache:
                return self._route_cache[dst]
        try:
            res = self.api.route_lookup(dst)
            entries = res.get("entries") or []
            if res.get("success") and entries:
                intf = str(entries[0].get("interface", ""))
            else:
                intf = ""
                logger.debug("宛先 %s の経路が見つかりません: %s", dst, res)
        except (ApiAuthError, ApiConnectionError):
            raise
        except ApiError as exc:
            logger.warning("宛先 %s のルート検索に失敗しました: %s", dst, exc)
            intf = ""
        with self._route_lock:
            self._route_cache[dst] = intf
        return intf

    def check_one(self, src: Source, dst: ipaddress.IPv4Address | str, proto: Protocol) -> CheckResult:
        """1件照合する. dst はIPアドレスまたはFQDN(FQDNはFortiGate側で名前解決される)."""
        dst_s = str(dst)
        dst_if = self._dst_interface(dst_s)

        def result(action: str, pid: str = "", name: str = "") -> CheckResult:
            return CheckResult(src.interface, str(src.ip), dst_if, dst_s, action, pid, name, proto.label)

        if src.interface in self._unknown_intf:
            return result("ERROR(srcintf_not_found)")

        try:
            res = self.api.policy_lookup(
                srcintf=src.interface,
                sourceip=str(src.ip),
                dest=dst_s,
                protocol=proto.name,
                destport=proto.port,
                icmptype=8 if proto.name == "icmp" else None,
                icmpcode=0 if proto.name == "icmp" else None,
            )
        except (ApiAuthError, ApiConnectionError):
            raise
        except ApiError as exc:
            logger.debug("policy lookup 失敗 %s(%s) -> %s %s: %s", src.interface, src.ip, dst_s, proto.label, exc)
            return result(f"ERROR(HTTP {exc.status})" if exc.status else "ERROR(api)")

        if not res.get("success"):
            code = str(res.get("error_code") or "unknown")
            logger.debug("policy lookup エラー %s(%s) -> %s %s: %s", src.interface, src.ip, dst_s, proto.label, code)
            return result(f"ERROR({code})")

        pid = int(res.get("policy_id") or 0)
        if not res.get("match") or pid == 0:
            return result("deny", "0", IMPLICIT_DENY_NAME)

        policy = self._policies.get(pid)
        if policy is None:
            logger.warning("policy_id %d がファイアウォールポリシー一覧にありません", pid)
            return result("", str(pid), "")
        action = str(policy.get("action", ""))
        if policy.get("status") == "disable":
            logger.warning("policy_id %d は無効(status=disable)です", pid)
        return result(action, str(pid), str(policy.get("name", "")))

    def run(
        self,
        targets: TargetList,
        protocols: list[Protocol],
        *,
        workers: int = 4,
        on_progress: Callable[[int, int], None] | None = None,
        on_result: Callable[[int, CheckResult], None] | None = None,
    ) -> list[CheckResult]:
        """送信元 x 宛先 x プロトコル のフルメッシュで照合する."""
        jobs = [(s, d, p) for s in targets.sources for d in targets.destinations for p in protocols]
        return self.run_jobs(jobs, workers=workers, on_progress=on_progress, on_result=on_result)

    def run_jobs(
        self,
        jobs: list[tuple[Source, ipaddress.IPv4Address | str, Protocol]],
        *,
        workers: int = 4,
        on_progress: Callable[[int, int], None] | None = None,
        on_result: Callable[[int, CheckResult], None] | None = None,
    ) -> list[CheckResult]:
        """(送信元, 宛先, プロトコル) の一覧を照合し、入力順で結果を返す.

        `on_progress` と `on_result(ジョブ番号, 結果)` は呼び出し元のスレッドで、完了した順に呼ぶ。
        """
        total = len(jobs)
        logger.debug("policy lookup を %d 件実行します (workers=%d)", total, workers)
        abort = threading.Event()

        def task(job: tuple[Source, ipaddress.IPv4Address | str, Protocol]) -> CheckResult:
            if abort.is_set():
                raise _Aborted
            try:
                return self.check_one(*job)
            except ApiError:
                # 認証/接続エラーは継続しても無駄なので残りのジョブを打ち切る
                abort.set()
                raise

        results: dict[int, CheckResult] = {}
        first_error: BaseException | None = None
        pool = ThreadPoolExecutor(max_workers=max(1, workers))
        try:
            futures = {pool.submit(task, j): i for i, j in enumerate(jobs)}
            pending = set(futures)
            while pending:
                # Ctrl+C を受け付けられるよう、短いタイムアウトで待つ
                finished, pending = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
                for f in sorted(finished, key=futures.__getitem__):
                    i = futures[f]
                    try:
                        results[i] = f.result()
                    except _Aborted:
                        continue
                    except BaseException as exc:
                        if first_error is None:
                            first_error = exc
                        continue
                    if on_result:
                        on_result(i, results[i])
                    if on_progress:
                        on_progress(len(results), total)
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
        if first_error is not None:
            raise first_error
        return [results[i] for i in sorted(results)]


class _Aborted(Exception):
    """先行ジョブの致命的エラーにより打ち切られたジョブ."""
