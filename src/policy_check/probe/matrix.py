"""probe の結果(probe_result.csv の行)からマトリクスCSVのセルを作る.

値は `結果 action(PolicyID)`(例: `OK allow(10)`、`TIMEOUT deny(0)`)。action が分からないものは結果だけ。
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from policy_check.matrix_csv import Cell
from policy_check.testlist import TestList


def _destination(test: str, dest: str) -> tuple[str, str]:
    """(宛先のIPまたはFQDN, プロトコルの表示)."""
    if test == "dns":
        fqdn, _, server = dest.rpartition("@")
        return server, f"udp/53 (dns {fqdn})"
    if test == "ping":
        return dest, "icmp"
    host, _, port = dest.rpartition(":")
    return host, f"tcp/{port} (https)" if test == "https" else f"tcp/{port}"


def destination_interfaces(testlist: TestList) -> dict[str, str]:
    """宛先 -> IF名. FGのアドレスはそのIF、internet行の宛先はリストのIF名(SD-WANゾーン)."""
    names = {r.target: r.if_name for r in testlist.internet}
    names.update({str(r.fg_addr): r.if_name for r in [*testlist.segments, *testlist.dest_only]})
    return names


def matrix_cells(rows: Sequence[Sequence[Any]], testlist: TestList) -> list[Cell]:
    names = destination_interfaces(testlist)
    cells: list[Cell] = []
    for row in rows:
        src_if, src_ip, test, dest, status = row[0], row[3], row[6], row[7], row[8]
        if not dest:  # アドレス取得(dhcp / static)の行
            continue
        action, policy_id = row[11], row[12]
        value = status
        if action:
            value += f" {action}({policy_id})" if str(policy_id) != "" else f" {action}"
        dst, protocol = _destination(test, dest)
        cells.append(Cell(str(src_if), str(src_ip), names.get(dst, ""), dst, protocol, value))
    return cells
