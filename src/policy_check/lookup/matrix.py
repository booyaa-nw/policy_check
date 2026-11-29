"""lookup の結果からマトリクスCSVのセルを作る. 値は `action(PolicyID)`."""

from __future__ import annotations

from collections.abc import Iterable

from policy_check.lookup.checker import CheckResult
from policy_check.matrix_csv import Cell


def cell_value(r: CheckResult) -> str:
    if r.action.startswith("ERROR"):
        return r.action
    action = r.action or "action不明"
    return f"{action}({r.policy_id})" if r.policy_id else action


def matrix_cells(results: Iterable[CheckResult]) -> list[Cell]:
    # DNS の列は先頭にまとめるため、udp/53 には (dns) を付ける
    return [
        Cell(r.src_if, r.src_ip, r.dst_if, r.dst_ip,
             f"{r.protocol} (dns)" if r.protocol == "udp/53" else r.protocol, cell_value(r))
        for r in results
    ]
