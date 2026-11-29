"""lookup の結果マトリクス. 画面の部品は `policy_check.matrix_ui`.

試験リストを指定した場合は probe と同じ列、lookup形式のリストでは宛先ごとの列(D1, D2, ...)を作る。
"""

from __future__ import annotations

import ipaddress

from rich.console import Console

from policy_check.columns import segment_columns, segment_rows, target_legend
from policy_check.lookup.checker import CheckResult
from policy_check.lookup.from_testlist import DNS_PROTOCOL, Job
from policy_check.lookup.targets import Protocol, Source, TargetList
from policy_check.matrix_ui import CellKey, Column, LiveMatrix, MatrixState, Row
from policy_check.testlist import ServiceKind, TestList

_LEGEND_MARKS = (("OK", "accept"), ("DENY", "deny"), ("NG", "照合エラー"), ("UNKNOWN", "action不明"),
                 ("pending", "待ち"))
_COUNT_MARKS = ("OK", "DENY", "NG", "UNKNOWN")
_COUNT_LABELS = {"OK": "accept", "DENY": "deny", "NG": "ERROR", "UNKNOWN": "不明"}


def result_mark(result: CheckResult) -> str:
    if result.action.startswith("ERROR"):
        return "NG"
    return {"accept": "OK", "deny": "DENY"}.get(result.action, "UNKNOWN")


class LookupMatrix:
    """照合ジョブとマトリクスのセルの対応."""

    def __init__(self, state: MatrixState, cells: list[tuple[str, list[CellKey]]]) -> None:
        self.state = state
        self.cells = cells  # ジョブ番号 -> (行ID, セルのキー)
        for row_id, keys in cells:
            state.expect(row_id, keys)

    def add_result(self, index: int, result: CheckResult) -> None:
        row_id, keys = self.cells[index]
        for key in keys:
            self.state.result(row_id, key, result_mark(result), index)


def _state(rows: list[Row], columns: list[Column | None], notes: str, extra: list[str]) -> MatrixState:
    return MatrixState(rows, columns, legend_marks=_LEGEND_MARKS, legend_notes=notes, legend_extra=extra,
                       count_marks=_COUNT_MARKS, count_labels=_COUNT_LABELS, blank_unexpected=True)


def matrix_for_testlist(testlist: TestList, jobs: list[Job], admin_sport: int) -> LookupMatrix:
    """試験リスト用. 同じ宛先・プロトコルの照合1件が複数のセルに対応することがある."""
    segments, wan, internet = testlist.segments, testlist.dest_only, testlist.internet
    client_dns = {r.if_name: {str(d) for d in r.client_dns} for r in segments}
    https = Protocol("tcp", admin_sport)

    def keys_for(src: Source, dst: str, proto: Protocol) -> list[CellKey]:
        keys: list[CellKey] = []
        if proto == DNS_PROTOCOL and dst in client_dns.get(src.interface, set()):
            keys.append(("dns",))
        for r in segments:
            if str(r.fg_addr) == dst:
                if proto.name == "icmp":
                    keys.append(("fg", r.if_name, "ping"))
                elif proto == https:
                    keys.append(("fg", r.if_name, "https"))
        if proto.name == "icmp":
            keys += [("fg", w.if_name, "ping") for w in wan if str(w.fg_addr) == dst]
        for n, r in enumerate(internet):
            svc = r.service
            assert svc is not None
            if svc.kind is ServiceKind.PING:
                expected = Protocol("icmp")
            elif svc.kind is ServiceKind.DNS:
                expected = DNS_PROTOCOL
            else:
                expected = Protocol("tcp", svc.port)
            if r.target == dst and proto == expected:
                keys.append(("inet", n))
        return keys

    state = _state(
        segment_rows(segments),
        segment_columns(segments, wan, internet, show_ip=False, show_dns=any(client_dns.values())),
        f"番号列: 左=icmp 右=tcp/{admin_sport}  W=icmp  DN=クライアントDNS(udp/53)",
        target_legend(wan, internet),
    )
    return LookupMatrix(state, [(src.interface, keys_for(src, dst, proto)) for src, dst, proto in jobs])


def list_matrix(targets: TargetList, protocols: list[Protocol]) -> LookupMatrix:
    """lookup形式のリスト用. ジョブの順は 送信元 x 宛先 x プロトコル(PolicyChecker.run と同じ)."""
    rows = [Row(str(i), f"{i + 1:>2} {s.interface}") for i, s in enumerate(targets.sources)]
    destinations: list[ipaddress.IPv4Address] = targets.destinations
    columns: list[Column | None] = [
        Column(f"D{n + 1}", tuple(("dst", n, p.label) for p in protocols)) for n in range(len(destinations))
    ]
    state = _state(rows, columns, "各セルの並び: " + " ".join(p.label for p in protocols),
                   [f"D{n + 1}={d}" for n, d in enumerate(destinations)])
    cells = [(str(i), [("dst", n, p.label)])
             for i in range(len(targets.sources)) for n in range(len(destinations)) for p in protocols]
    return LookupMatrix(state, cells)


class RichLookupUI(LiveMatrix):
    def __init__(self, console: Console | None = None) -> None:
        super().__init__(console)
        self.matrix: LookupMatrix | None = None
        self.total = 0
        self.done = 0

    def start(self, matrix: LookupMatrix) -> None:
        self.matrix = matrix
        self.total, self.done = len(matrix.cells), 0
        matrix.state.phase_text = f"policy lookup 0/{self.total}"
        self.open(matrix.state)

    def add_result(self, index: int, result: CheckResult) -> None:
        if self.matrix is None:
            return
        self.matrix.add_result(index, result)
        self.done += 1
        done = "完了" if self.done == self.total else "policy lookup"
        self.matrix.state.phase_text = f"{done} {self.done}/{self.total}"
