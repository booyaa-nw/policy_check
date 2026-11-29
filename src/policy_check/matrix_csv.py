"""結果マトリクスのCSV出力(lookup と probe で共通).

行が送信元、列が「宛先とプロトコル」の組み合わせ。見出しは3行:

    ,,宛先IF,<宛先IF>...
    ,,宛先IP(FQDN),<宛先>...
    送信元IF,送信元IP,プロトコル,<プロトコル>...
"""

from __future__ import annotations

import csv
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Cell:
    src_if: str
    src_ip: str
    dst_if: str
    dst: str  # IPアドレスまたはFQDN
    protocol: str
    value: str


def build_matrix(cells: Iterable[Cell]) -> list[list[str]]:
    """CSVの行を組み立てる. 列は名前解決(DNS)を先頭にし、それ以外は現れた順."""
    sources: dict[tuple[str, str], None] = {}
    columns: dict[tuple[str, str], str] = {}  # (宛先, プロトコル) -> 宛先IF
    values: dict[tuple[tuple[str, str], tuple[str, str]], list[str]] = {}
    for c in cells:
        row, col = (c.src_if, c.src_ip), (c.dst, c.protocol)
        sources.setdefault(row)
        columns[col] = columns.get(col) or c.dst_if
        got = values.setdefault((row, col), [])
        if c.value not in got:
            got.append(c.value)
    order = sorted(columns, key=lambda col: "dns" not in col[1])  # sorted は同順位の並びを保つ
    out = [
        ["", "", "宛先IF", *(columns[c] for c in order)],
        ["", "", "宛先IP(FQDN)", *(dst for dst, _ in order)],
        ["送信元IF", "送信元IP", "プロトコル", *(proto for _, proto in order)],
    ]
    for row in sources:
        out.append([*row, "", *(" / ".join(values.get((row, col), [])) for col in order)])
    return out


def write_matrix(path: Path, cells: Iterable[Cell]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        csv.writer(f).writerows(build_matrix(cells))
