"""試験リストから作るマトリクスの列(probe と lookup で共通).

列: [IP] DN | 1 2 ... (FGの内部IF: ping/https) | W1 ... (WAN IF: ping) | I1 ... (internet行)

セルのキーは `probe.events` を参照。番号の列は同じ番号の行の IF を表す。
"""

from __future__ import annotations

from policy_check.matrix_ui import SEPARATOR, Column, Row
from policy_check.testlist import TestRow


def segment_rows(segments: list[TestRow]) -> list[Row]:
    return [Row(r.if_name, f"{i + 1:>2} {r.if_name}") for i, r in enumerate(segments)]


def segment_columns(segments: list[TestRow], wan: list[TestRow], internet: list[TestRow], *,
                    show_ip: bool = True, show_dns: bool = True) -> list[Column | None]:
    columns: list[Column | None] = []
    if show_ip:
        columns.append(Column("IP", (("ip",),)))
    if show_dns:
        columns.append(Column("DN", (("dns",),)))
    if columns:
        columns.append(SEPARATOR)
    columns += [
        Column(str(i + 1), (("fg", r.if_name, "ping"), ("fg", r.if_name, "https")), self_row=r.if_name)
        for i, r in enumerate(segments)
    ]
    if wan:
        columns.append(SEPARATOR)
        columns += [Column(f"W{i + 1}", (("fg", w.if_name, "ping"),)) for i, w in enumerate(wan)]
    if internet:
        columns.append(SEPARATOR)
        columns += [Column(f"I{i + 1}", (("inet", i),)) for i in range(len(internet))]
    return columns


def target_legend(wan: list[TestRow], internet: list[TestRow]) -> list[str]:
    """W / I の列が何を指すかの説明."""
    items = [f"W{i + 1}={w.if_name}" for i, w in enumerate(wan)]
    for i, r in enumerate(internet):
        assert r.service is not None
        port = f":{r.service.port}" if r.service.port else ""
        items.append(f"I{i + 1}={r.service.kind} {r.target}{port}")
    return items
