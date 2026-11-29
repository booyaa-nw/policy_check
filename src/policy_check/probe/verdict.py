"""probe の各通信が FortiGate でどう扱われたか(action とポリシー番号)を特定する.

1. **セッション**(`monitor/firewall/sessions`): 試験中に繰り返し参照する。通信と同時に確認でき、
   ポリシーのログ設定に依存しない。見つかれば allow。
2. **トラフィックログ**: セッションで見つからないものを補う。拒否された通信はセッションにならない
   (`ses-denied-traffic` が disable の場合)ため、deny はログで確認する。

どちらにも無い場合は不明とする(セッションが無いことだけで deny とは判定しない)。
FortiGate の設定は変更しない。

ログに出るタイミングは、拒否はすぐ、許可は **セッションの終了時**(正常に閉じた TCP は数秒、
応答の無い TCP は半開タイマ後、ICMP は約60秒後、UDP は約180秒後)。そのため、
セグメントの直後に1回照合し、残りは後のセグメントの後と最後にもう一度照合する。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

ALLOW = "allow"
DENY = "deny"

# `deny` 以外で「ポリシーに許可されてセッションが作られた」ことを示す action
_ALLOW_ACTIONS = {"accept", "close", "timeout", "client-rst", "server-rst", "ip-conn", "start", "dns"}

IMPLICIT_DENY_NAME = "Implicit Deny"
LOCAL_IN = "local-in-policy"

# FortiGateの時計との比較に持たせる余裕(秒)。ログの duration は秒単位に丸められる
CLOCK_MARGIN = 10


@dataclass(frozen=True, slots=True)
class Flow:
    """ログと突き合わせるための通信の識別情報(送信元IPは別に持つ)."""

    proto: int
    dst: str  # 実際に接続した宛先IP
    dport: int | None = None
    sport: int | None = None  # TCP/UDP の送信元ポート。分かる場合は一致を必須にする


@dataclass(frozen=True, slots=True)
class Verdict:
    action: str  # allow / deny
    policy_id: int
    policy_type: str  # policy / local-in-policy
    policy_name: str
    log_action: str  # ログの action の値(accept / close / timeout / deny ...)。セッションの場合は空
    source: str = "log"  # 判定元: session / log

    @property
    def label(self) -> str:
        kind = " (local-in)" if self.policy_type == LOCAL_IN else ""
        detail = f"({self.log_action})" if self.log_action else ""
        return f"policy={self.policy_id} {self.policy_name}{kind} action={self.action}{detail} src={self.source}"


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def started_at(entry: dict[str, Any]) -> float | None:
    """ログのセッション開始時刻(FortiGateの時計, UNIX秒). eventtime はナノ秒."""
    event = _int(entry.get("eventtime"))
    if not event:
        return None
    return event / 1_000_000_000 - (_int(entry.get("duration")) or 0)


_PROTO_NAMES = {"icmp": PROTO_ICMP, "tcp": PROTO_TCP, "udp": PROTO_UDP}


def _first(entry: dict[str, Any], *names: str) -> Any:
    for name in names:
        if entry.get(name) not in (None, ""):
            return entry[name]
    return None


def session_proto(entry: dict[str, Any]) -> int | None:
    value = _first(entry, "proto", "protocol")
    if isinstance(value, str) and value.lower() in _PROTO_NAMES:
        return _PROTO_NAMES[value.lower()]
    return _int(value)


def match_session(entries: list[dict[str, Any]], flow: Flow, *, policy_names: dict[int, str]) -> Verdict | None:
    """flow に一致するセッションがあれば allow とする.

    policyid が 0 のセッションは使わない(`ses-denied-traffic` が有効だと拒否された通信も
    セッションに載るため、許可とは言えない。ログで判定する)。
    項目名は FortiOS 7.6.8 で saddr / daddr / sport / dport / policyid を確認した。別名も受け付ける。
    """
    for e in entries:
        if session_proto(e) != flow.proto or _first(e, "daddr", "dstaddr", "dst", "dstip") != flow.dst:
            continue
        if flow.proto != PROTO_ICMP:
            if _int(_first(e, "dport", "dstport")) != flow.dport:
                continue
            if flow.sport is not None and _int(_first(e, "sport", "srcport")) != flow.sport:
                continue
        pid = _int(_first(e, "policyid", "policy_id"))
        if not pid:
            continue
        return Verdict(ALLOW, pid, "policy", policy_names.get(pid, ""), "", "session")
    return None


def classify(action: str) -> str | None:
    if action == "deny":
        return DENY
    return ALLOW if action in _ALLOW_ACTIONS else None


def match_log(entries: list[dict[str, Any]], flow: Flow, *, since: float,
              policy_names: dict[int, str]) -> Verdict | None:
    """flow に一致するログ(プロトコル・宛先IP・宛先ポート・送信元ポート)のうち、最も新しいものから判定する.

    since(FortiGateの時計)より前に始まったセッションは使わない。memoryログには過去の試験の分も残り、
    DHCPで同じアドレスを再び取得することがあるため。
    """
    best: tuple[float, str, dict[str, Any]] | None = None
    for e in entries:
        if _int(e.get("proto")) != flow.proto or e.get("dstip") != flow.dst:
            continue
        if flow.proto != PROTO_ICMP:
            if _int(e.get("dstport")) != flow.dport:
                continue
            if flow.sport is not None and _int(e.get("srcport")) != flow.sport:
                continue
        start = started_at(e)
        if start is None or start < since - CLOCK_MARGIN:
            continue
        action = classify(str(e.get("action", "")))
        if action is None:
            continue
        if best is None or start > best[0]:
            best = (start, action, e)
    if best is None:
        return None
    _, action, entry = best
    pid = _int(entry.get("policyid")) or 0
    ptype = str(entry.get("policytype") or "policy")
    if ptype == LOCAL_IN:
        name = "local-in"
    elif pid == 0:
        name = IMPLICIT_DENY_NAME if action == DENY else str(entry.get("policyname") or "")
    else:
        name = policy_names.get(pid) or str(entry.get("policyname") or "")
    return Verdict(action, pid, ptype, name, str(entry.get("action", "")))


class VerdictSource:
    """FortiGateのセッションとトラフィックログから判定を引く."""

    def __init__(self, api: Any, *, device: str = "memory") -> None:
        self.api = api
        self.device = device
        self.since: float = 0.0
        self.policy_names: dict[int, str] = {}
        self.sessions_enabled = True
        # 送信元IP -> 試験中に見えたセッション(消える前に控えておく)
        self._sessions: dict[str, dict[tuple, dict[str, Any]]] = {}
        self._sample_logged: set[str] = set()

    def poll_sessions(self, src_ip: str) -> None:
        """src_ip のセッションを参照して控える. 参照できない場合は以後使わない(ログだけで判定する)."""
        if not self.sessions_enabled:
            return
        try:
            details = self.api.sessions([f"srcaddr=={src_ip}"])
        except Exception as exc:  # noqa: BLE001
            self.sessions_enabled = False
            logger.warning("FortiGateのセッションを参照できないため、ログだけで判定します: %s", exc)
            return
        if details and src_ip not in self._sample_logged:
            self._sample_logged.add(src_ip)
            logger.debug("セッション明細の例(送信元 %s, %d 件): %s", src_ip, len(details), details[0])
        seen = self._sessions.setdefault(src_ip, {})
        for e in details:
            key = (session_proto(e), _first(e, "daddr", "dstaddr", "dst", "dstip"),
                   _first(e, "sport", "srcport"), _first(e, "dport", "dstport"))
            seen[key] = e

    def session_count(self, src_ip: str) -> int:
        return len(self._sessions.get(src_ip, {}))

    def match_session(self, src_ip: str, flow: Flow) -> Verdict | None:
        return match_session(list(self._sessions.get(src_ip, {}).values()), flow, policy_names=self.policy_names)

    def start(self) -> None:
        """試験の開始前に呼ぶ(FortiGateの現在時刻とポリシー名を取得する)."""
        self.since = float(self.api.system_time())
        self.policy_names = {pid: str(p.get("name", "")) for pid, p in self.api.policies().items()}

    def fetch(self, src_ip: str) -> list[dict[str, Any]]:
        return self.api.traffic_logs([f"srcip=={src_ip}"], device=self.device)

    def match(self, entries: list[dict[str, Any]], flow: Flow) -> Verdict | None:
        return match_log(entries, flow, since=self.since, policy_names=self.policy_names)
