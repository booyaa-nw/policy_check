"""probe の進行状況を画面などへ通知するためのイベント定義.

Controller は表示方法を知らない。画面表示(`probe.tui`)はこの `ProbeObserver` を実装する。
通知はすべてメインスレッドから呼ばれる。

セルのキー:
    ("ip",)                    アドレス取得(DHCP/static)
    ("dns",)                   セグメントのDNSでの名前解決(複数件をまとめる)
    ("fg", <IF名>, "ping")     FGのIFアドレスへの ping
    ("fg", <IF名>, "https")    FGのIFアドレスへの https
    ("inet", <番号>)           internet行の試験
"""

from __future__ import annotations

from dataclasses import dataclass

from policy_check.testlist import TestRow

CellKey = tuple


@dataclass(frozen=True, slots=True)
class MatrixPlan:
    sources: list[TestRow]  # 送信元(試験するセグメント)。FG IF宛ての列にもなる
    wan_targets: list[TestRow]  # 宛先のみ行(ping のみ)
    internet: list[TestRow]


class ProbeObserver:
    """何もしない既定の実装."""

    def start(self, plan: MatrixPlan) -> None:
        """変更の確認後、試験を始める直前に呼ばれる."""

    def phase(self, text: str) -> None:
        """全体の進行状況(バックアップ中、後始末中など)."""

    def segment(self, if_name: str, expected: list[CellKey]) -> None:
        """セグメントの試験開始。expected は実施予定の試験のキー(同じキーが複数回現れる場合がある)."""

    def result(self, if_name: str, key: CellKey, status: str, test_id: int | None = None) -> None:
        """1試験の結果(OK / TIMEOUT / NG / SKIP)."""

    def verdict(self, if_name: str, key: CellKey, test_id: int, action: str) -> None:
        """FortiGateのセッションまたはログから、その試験の通信の action(allow / deny)が分かった."""

    def hold(self) -> None:
        """試験と復元が終わった後、利用者が画面を確認し終えるまで待つ."""

    def stop(self) -> None:
        """試験終了(後始末・復元確認の後)。複数回呼ばれてもよい."""
