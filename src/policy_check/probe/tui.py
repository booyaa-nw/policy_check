"""probe の実行画面. 画面の部品は `policy_check.matrix_ui`.

FG IF列の2文字は左が ping、右が https(WAN IF は ping のみ)。
FortiGate のログで action が分かると、無応答のセルは T(許可・無応答)か D(拒否)に変わる。
"""

from __future__ import annotations

from rich.console import Console

from policy_check.columns import segment_columns, segment_rows, target_legend
from policy_check.matrix_ui import LiveMatrix, MatrixState
from policy_check.probe.events import CellKey, MatrixPlan, ProbeObserver

_LEGEND_MARKS = (
    ("OK", "応答あり"), ("TIMEOUT", "許可・無応答"), ("DENY", "拒否"), ("NG", "NG"),
    ("UNKNOWN", "無応答・未確認"), ("SKIP", "未実施"), ("running", "実行中"), ("pending", "待ち"),
)


def probe_state(plan: MatrixPlan) -> MatrixState:
    return MatrixState(
        segment_rows(plan.sources),
        segment_columns(plan.sources, plan.wan_targets, plan.internet),
        legend_marks=_LEGEND_MARKS,
        legend_notes="番号列: 左=ping 右=https  W=ping  DN=名前解決",
        legend_extra=target_legend(plan.wan_targets, plan.internet),
        uncounted=(("ip",),),
    )


class RichProbeUI(LiveMatrix, ProbeObserver):
    """`ProbeObserver` の rich 実装."""

    def __init__(self, console: Console | None = None) -> None:
        super().__init__(console)

    def start(self, plan: MatrixPlan) -> None:
        self.open(probe_state(plan))

    def phase(self, text: str) -> None:
        if self.state:
            self.state.phase_text = text
            self.refresh()

    def segment(self, if_name: str, expected: list[CellKey]) -> None:
        if self.state:
            self.state.segment(if_name, expected)
            self.refresh()

    def result(self, if_name: str, key: CellKey, status: str, test_id: int | None = None) -> None:
        if self.state:
            self.state.result(if_name, key, status, test_id)

    def verdict(self, if_name: str, key: CellKey, test_id: int, action: str) -> None:
        if self.state:
            self.state.verdict(if_name, key, test_id, action)
