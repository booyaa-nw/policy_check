"""FortiGateのトラフィックログとの突き合わせ(action/ポリシー)と、画面表示のテスト."""

from __future__ import annotations

import importlib.util
import io
import socket
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from net_config.ftnt.fgt.api import FortiGateApi
from policy_check.lookup.checker import CheckResult
from policy_check.lookup.from_testlist import build_jobs, build_sources
from policy_check.lookup.targets import load_targets, parse_protocol
from policy_check.lookup.tui import list_matrix, matrix_for_testlist
from policy_check.matrix_ui import LogBuffer, Screen, cell_mark
from policy_check.probe import probes
from policy_check.probe.agent import ProbeSpec
from policy_check.probe.controller import ProbeOptions
from policy_check.probe.events import ProbeObserver
from policy_check.probe.precheck import PrecheckResult, check_logging
from policy_check.probe.probes import ProbeOutcome, Status
from policy_check.probe.verdict import PROTO_ICMP, PROTO_TCP, PROTO_UDP, Flow, match_log, match_session
from policy_check.testlist import load_testlist

_spec = importlib.util.spec_from_file_location("_pc_fakes_v", Path(__file__).with_name("test_controller.py"))
assert _spec and _spec.loader
_fakes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fakes)
FakeAgent, FakeApi, _make, _rows, LIST = (_fakes.FakeAgent, _fakes.FakeApi, _fakes._make, _fakes._rows,
                                          _fakes.LIST)

NOW = 1_800_000_000  # FortiGateの時計(UNIX秒)
NS = 1_000_000_000


def entry(dst: str, proto: int, action: str, *, dport: int | None = None, sport: int | None = None,
          policyid: int = 10, policytype: str = "policy", start: float = NOW + 5, duration: int = 0,
          **extra: Any) -> dict[str, Any]:
    return {"dstip": dst, "proto": proto, "dstport": dport, "srcport": sport, "action": action,
            "policyid": policyid, "policytype": policytype, "duration": duration,
            "eventtime": int((start + duration) * NS), **extra}


def _match(entries: list, flow: Flow, since: float = NOW):
    return match_log(entries, flow, since=since, policy_names={10: "LAN-to-any", 20: "block-guest"})


# ----------------------------------------------------------------------
@pytest.mark.parametrize(
    ("status", "action", "mark"),
    [("OK", "allow", "OK"), ("OK", None, "OK"), ("TIMEOUT", "allow", "TIMEOUT"), ("TIMEOUT", "deny", "DENY"),
     ("TIMEOUT", None, "UNKNOWN"), ("NG", "allow", "NG"), ("NG", "deny", "DENY"), ("OK", "deny", "ANOMALY"),
     ("SKIP", None, "SKIP")],
)
def test_cell_mark(status: str, action: str | None, mark: str) -> None:
    assert cell_mark(status, action) == mark


@pytest.mark.parametrize("log_action", ["accept", "close", "timeout", "client-rst", "server-rst", "ip-conn"])
def test_match_allow_actions(log_action: str) -> None:
    v = _match([entry("192.0.2.1", PROTO_TCP, log_action, dport=443)], Flow(PROTO_TCP, "192.0.2.1", 443))
    assert v and v.action == "allow" and v.policy_id == 10 and v.policy_name == "LAN-to-any"


def test_match_deny_names() -> None:
    f = Flow(PROTO_ICMP, "192.0.2.1")
    v = _match([entry("192.0.2.1", 1, "deny", policyid=0)], f)
    assert v and (v.action, v.policy_id, v.policy_name) == ("deny", 0, "Implicit Deny")
    v = _match([entry("192.0.2.1", 1, "deny", policyid=20)], f)
    assert v and v.policy_name == "block-guest"
    v = _match([entry("192.0.2.1", 1, "accept", policyid=0, policytype="local-in-policy")], f)
    assert v and (v.action, v.policy_name) == ("allow", "local-in") and "(local-in)" in v.label


def test_match_requires_all_keys() -> None:
    logs = [entry("192.0.2.1", PROTO_TCP, "deny", dport=60000, sport=5000),  # OSのバックグラウンド通信
            entry("192.0.2.1", PROTO_UDP, "deny", dport=443, sport=5000),
            entry("192.0.2.2", PROTO_TCP, "deny", dport=443, sport=5000),
            entry("192.0.2.1", PROTO_TCP, "deny", dport=443, sport=4999)]
    assert _match(logs, Flow(PROTO_TCP, "192.0.2.1", 443, 5000)) is None
    logs.append(entry("192.0.2.1", PROTO_TCP, "close", dport=443, sport=5000))
    assert _match(logs, Flow(PROTO_TCP, "192.0.2.1", 443, 5000)).action == "allow"
    assert _match(logs, Flow(PROTO_ICMP, "192.0.2.1")) is None


def test_match_ignores_old_sessions_and_unknown_actions() -> None:
    f = Flow(PROTO_ICMP, "192.0.2.1")
    old = entry("192.0.2.1", 1, "deny", start=NOW - 600)  # 前回の試験の分
    assert _match([old], f) is None
    assert _match([entry("192.0.2.1", 1, "something-new")], f) is None
    # 終了時刻が新しくても、開始が試験前なら使わない
    assert _match([entry("192.0.2.1", 1, "accept", start=NOW - 300, duration=400)], f) is None
    newest = _match([entry("192.0.2.1", 1, "deny", start=NOW + 1),
                     entry("192.0.2.1", 1, "accept", start=NOW + 30, duration=60)], f)
    assert newest.action == "allow"


# ----------------------------------------------------------------------
class PagedClient:
    """非同期のログAPIを模擬: 最初の応答は部分的で、session_id を付けて問い合わせ直すと完了する."""

    def __init__(self, total: int) -> None:
        self.total = total
        self.calls: list[dict] = []

    def get(self, path: str, params: dict) -> dict:
        self.calls.append(dict(params))
        rows = list(range(params["start"], min(self.total, params["start"] + params["rows"])))
        if "session_id" not in params:
            return {"results": rows[:3], "completed": 9, "session_id": 41}
        return {"results": rows, "completed": 100, "session_id": 41}


def test_traffic_logs_polls_until_completed_and_pages() -> None:
    client = PagedClient(250)
    rows = FortiGateApi(client).traffic_logs(["srcip==192.0.2.1"], page_size=100, poll_interval=0)
    assert rows == list(range(250))
    assert [c["start"] for c in client.calls] == [0, 0, 100, 100, 200, 200]
    assert client.calls[1]["session_id"] == 41 and "session_id" not in client.calls[2]
    assert client.calls[0]["filter"] == ["srcip==192.0.2.1"]


def test_traffic_logs_full_page_does_not_wait_for_completed() -> None:
    calls: list[int] = []

    class Client:
        def get(self, path: str, params: dict) -> dict:
            calls.append(params["start"])
            if params["start"] == 0:  # 1ページが埋まり続きがある: completed は100にならない
                return {"results": [1, 2], "completed": 6, "session_id": 1}
            return {"results": [3], "completed": 100, "session_id": 2}

    assert FortiGateApi(Client()).traffic_logs(["x"], page_size=2, poll_interval=0) == [1, 2, 3]
    assert calls == [0, 2]


# ----------------------------------------------------------------------
def test_probe_flows_record_source_port() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    try:
        o = probes.tcp("127.0.0.1", port, src="127.0.0.1", timeout=3)
        conn, peer = srv.accept()
        conn.close()
    finally:
        srv.close()
    assert o.flow == Flow(PROTO_TCP, "127.0.0.1", port, peer[1])
    # 拒否された場合も送信元ポートが分かる
    o = probes.tcp("127.0.0.1", port, src="127.0.0.1", timeout=5)
    assert o.status is not Status.OK and o.flow.sport


# ----------------------------------------------------------------------
class LogApi(FakeApi):
    """試験した通信に応じてログを返す FG. 許可された UDP は delay 回目の参照から現れる."""

    def __init__(self, agent: "FlowAgent", *, delay: int = 0, never: tuple[str, ...] = ()) -> None:
        super().__init__()
        self.agent = agent
        self.delay = delay
        self.never = never
        self.fetches: dict[str, int] = {}

    def system_time(self) -> int:
        return NOW

    def policies(self) -> dict[int, dict[str, Any]]:
        return {10: {"name": "LAN-to-any", "logtraffic": "all", "status": "enable"}}

    def log_settings(self) -> dict[str, str]:
        return {"fwpolicy-implicit-log": "enable", "local-in-allow": "enable", "local-in-deny-unicast": "disable"}

    def log_device_status(self, device: str = "memory") -> str:
        return "enable"

    def sessions(self, filters: list[str], *, count: int = 1000) -> list[dict[str, Any]]:
        """既定ではセッションなし(ログだけで判定する経路を試す)."""
        return []

    def traffic_logs(self, filters: list[str], **kw: Any) -> list[dict[str, Any]]:
        src = filters[0].split("==")[1]
        if src == "0.0.0.0":
            return []
        n = self.fetches[src] = self.fetches.get(src, 0) + 1
        out = []
        for source, flow, denied in self.agent.flows:
            if source != src or flow.dst in self.never or (flow.proto == PROTO_UDP and n <= self.delay):
                continue
            out.append(entry(flow.dst, flow.proto, "deny" if denied else "accept", dport=flow.dport,
                             sport=flow.sport, policyid=0 if denied else 10))
        return out


class FlowAgent(FakeAgent):
    """lan_static の FG IF 宛ては拒否(無応答)、8443 は許可・無応答."""

    def __init__(self) -> None:
        super().__init__()
        self.flows: list[tuple[str, Flow, bool]] = []
        self.sport = 40000

    def probe(self, spec: ProbeSpec) -> ProbeOutcome:
        self.sport += 1
        ip = {"www.example.net": "198.51.100.80"}.get(spec.dst, spec.dst)
        proto = {"ping": PROTO_ICMP, "dns": PROTO_UDP}.get(spec.kind, PROTO_TCP)
        port = None if proto == PROTO_ICMP else 53 if proto == PROTO_UDP else spec.port
        flow = Flow(proto, ip, port, None if proto == PROTO_ICMP else self.sport)
        denied = ip == "10.3.30.1" and self.current.if_name == "lan_wired"
        src = "10.1.10.53" if self.current.method == "dhcp" else str(self.current.static_ip.ip)
        self.flows.append((src, flow, denied))
        status = Status.TIMEOUT if denied or spec.port == 8443 and ip == "198.51.100.80" else Status.OK
        return ProbeOutcome(status, "x", flow)


class VerdictRecorder(ProbeObserver):
    def __init__(self) -> None:
        self.results: dict[int, tuple] = {}
        self.actions: dict[int, str] = {}
        self.stopped_with: int | None = None

    def result(self, if_name: str, key: tuple, status: str, test_id: int | None = None) -> None:
        if test_id is not None:
            self.results[test_id] = (if_name, key, status)

    def verdict(self, if_name: str, key: tuple, test_id: int, action: str) -> None:
        assert self.results[test_id][:2] == (if_name, key)
        self.actions[test_id] = action

    def stop(self) -> None:
        self.stopped_with = len(self.actions)


def _run(tmp_path: Path, api: LogApi, agent: FlowAgent, **opts: Any):
    options = ProbeOptions(log_settle=0, **{"log_wait": 0, **opts})
    ctrl, _ = _make(tmp_path, api, agent, opts=options)
    ctrl.observer = rec = VerdictRecorder()
    return ctrl.run(), rec


def test_verdicts_are_written_to_csv_and_notified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("policy_check.probe.controller.LOG_POLL_INTERVAL", 0.01)
    agent = FlowAgent()
    api = LogApi(agent, delay=3)  # UDP の許可ログは後から出る
    s, rec = _run(tmp_path, api, agent, log_wait=30)
    rows = _rows(s.out_dir)
    assert rows[0][-3:] == ["action", "PolicyID", "Policy名"]
    body = rows[1:]
    probes_rows = [r for r in body if r[6] not in ("dhcp", "static")]
    assert all(r[11] in ("allow", "deny") for r in probes_rows), probes_rows
    denied = [r for r in probes_rows if r[11] == "deny"]
    assert {(r[0], r[7].split(":")[0], r[8], r[12], r[13]) for r in denied} == {
        ("lan_wired", "10.3.30.1", "TIMEOUT", "0", "Implicit Deny")}
    t8443 = next(r for r in probes_rows if r[7] == "www.example.net:8443")
    assert t8443[8:9] == ["TIMEOUT"] and t8443[11:] == ["allow", "10", "LAN-to-any"]
    assert s.actions == {"allow": len(probes_rows) - len(denied), "deny": len(denied)}
    assert len(rec.actions) == len(probes_rows) == rec.stopped_with  # 画面を閉じる前にすべて通知
    assert api.intfs["lan_wired"]["allowaccess"] == "ping"
    assert not list(s.out_dir.glob("*.tmp"))


def test_unresolved_stay_blank(tmp_path: Path) -> None:
    agent = FlowAgent()
    api = LogApi(agent, never=("198.51.100.80",))
    s, rec = _run(tmp_path, api, agent)
    rows = _rows(s.out_dir)[1:]
    unknown = [r for r in rows if r[6] not in ("dhcp", "static") and not r[11]]
    assert unknown and all("www." in r[7] for r in unknown)
    assert s.actions["不明"] == len(unknown)


def test_no_verdict_option_and_missing_api(tmp_path: Path) -> None:
    agent = FlowAgent()
    api = LogApi(agent)
    s, rec = _run(tmp_path, api, agent, verdict=False)
    assert api.fetches == {} and rec.actions == {} and s.actions == {}
    assert all(r[11] == "" for r in _rows(s.out_dir)[1:])
    # ログ確認が使えない FG でも試験は完了する
    (tmp_path / "b").mkdir()
    plain = FlowAgent()
    ctrl, _ = _make(tmp_path / "b", FakeApi(), plain, opts=ProbeOptions(log_settle=0, log_wait=0))
    s = ctrl.run()
    assert s.actions == {} and len(_rows(s.out_dir)) > 1


def test_log_fetch_error_does_not_stop_probe(tmp_path: Path) -> None:
    agent = FlowAgent()
    api = LogApi(agent)

    def boom(filters: list[str], **kw: Any) -> list:
        raise RuntimeError("log search failed")

    api.traffic_logs = boom  # type: ignore[method-assign]
    s, _ = _run(tmp_path, api, agent)
    assert s.actions.get("不明") and api.intfs["lan_wired"]["allowaccess"] == "ping"


def test_precheck_logging_warns(tmp_path: Path) -> None:
    result = PrecheckResult()
    api = LogApi(FlowAgent())
    api.policies = lambda: {10: {"logtraffic": "utm", "status": "enable"}}  # type: ignore[method-assign]
    check_logging(result, api, "memory")
    warns = {i.item for i in result.items if str(i.level) == "WARN"}
    assert warns == {"local-in-deny-unicast", "ポリシーの logtraffic"}
    assert not result.fatal


# ----------------------------------------------------------------------
# lookup のマトリクス
# ----------------------------------------------------------------------
def _screen(state, width: int = 120, height: int = 30) -> str:
    out = io.StringIO()
    Console(width=width, height=height, file=out, color_system=None).print(Screen(state, LogBuffer()),
                                                                          height=height)
    return out.getvalue()


def _result(src: str, dst: str, proto: str, action: str) -> CheckResult:
    return CheckResult(src, "x", "", dst, action, "1", "p", proto)


def test_lookup_testlist_matrix(tmp_path: Path) -> None:
    p = tmp_path / "l.csv"
    p.write_text(LIST, encoding="utf-8")
    t = load_testlist(p)
    sources = build_sources(t)
    jobs = build_jobs(t, sources, 8443)
    m = matrix_for_testlist(t, jobs, 8443)
    assert all(keys for _, keys in m.cells), "どのジョブもいずれかのセルに対応する"
    for i, (src, dst, proto) in enumerate(jobs):
        action = "deny" if dst == "10.3.30.1" and src.interface == "lan_wired" else "accept"
        if proto.label == "tcp/8443" and dst.startswith("www."):
            action = "ERROR(error_unresolved_dns)"
        m.add_result(i, _result(src.interface, dst, proto.label, action))
    st = m.state
    assert st.cell("lan_wired", ("fg", "lan_static", "ping")) == "DENY"
    assert st.cell("lan_wired", ("fg", "lan_wired", "https")) == "OK"
    assert st.cell("lan_wired", ("fg", "wan_a", "ping")) == "OK"
    assert st.cell("lan_static", ("dns",)) == "OK"  # static はクライアントDNSあり
    assert st.cell("lan_wired", ("dns",)) == ""  # 照合しないセルは空欄
    assert "NG" in {st.cell("lan_wired", ("inet", n)) for n in range(len(t.internet))}
    text = _screen(st)
    header = next(line for line in text.splitlines() if "DN" in line and "W1" in line)
    assert "IP" not in header
    row = next(line for line in text.splitlines() if line.strip().startswith("1 lan_wired"))
    assert "OO DD" in row


def test_lookup_list_matrix(tmp_path: Path) -> None:
    p = tmp_path / "old.csv"
    p.write_text("送信元IF,送信元セグメント,宛先\nlan_a,10.1.10.0/24,192.0.2.53\nlan_a,10.1.11.0/24,192.0.2.54\n",
                 encoding="utf-8")
    targets = load_targets(p)
    protocols = [parse_protocol("icmp"), parse_protocol("tcp/443")]
    m = list_matrix(targets, protocols)
    order = [(s, d, pr) for s in targets.sources for d in targets.destinations for pr in protocols]
    assert len(m.cells) == len(order)
    for i, (s, d, pr) in enumerate(order):
        deny = s.segment.network_address.packed[2] == 11 and pr.label == "tcp/443"
        m.add_result(i, _result(s.interface, str(d), pr.label, "deny" if deny else "accept"))
    lines = _screen(m.state).splitlines()
    assert any("OO OO" in line for line in lines if line.strip().startswith("1 lan_a"))
    assert any("OD OD" in line for line in lines if line.strip().startswith("2 lan_a"))
    assert any("D1=192.0.2.53" in line for line in lines)


# ----------------------------------------------------------------------
# セッション
# ----------------------------------------------------------------------
@pytest.mark.parametrize(
    "session",
    [
        {"proto": "tcp", "saddr": "10.1.10.53", "daddr": "192.0.2.1", "sport": 5000, "dport": 443, "policyid": 10},
        {"proto": 6, "srcaddr": "10.1.10.53", "dstaddr": "192.0.2.1", "srcport": "5000", "dstport": "443",
         "policy_id": 10},
    ],
)
def test_match_session_allow(session: dict) -> None:
    v = match_session([session], Flow(PROTO_TCP, "192.0.2.1", 443, 5000), policy_names={10: "LAN-to-any"})
    assert v and (v.action, v.policy_id, v.policy_name, v.source) == ("allow", 10, "LAN-to-any", "session")
    assert "src=session" in v.label


def test_match_session_requires_keys_and_policy() -> None:
    base = {"proto": "tcp", "daddr": "192.0.2.1", "sport": 5000, "dport": 443, "policyid": 10}
    flow = Flow(PROTO_TCP, "192.0.2.1", 443, 5000)
    for wrong in ({"sport": 4999}, {"dport": 8443}, {"daddr": "192.0.2.2"}, {"proto": "udp"}, {"policyid": 0}):
        assert match_session([{**base, **wrong}], flow, policy_names={}) is None, wrong
    # ICMP はポートを比較しない
    icmp = {"proto": "icmp", "daddr": "192.0.2.1", "dport": 8, "sport": 1, "policyid": 10}
    assert match_session([icmp], Flow(PROTO_ICMP, "192.0.2.1"), policy_names={})


class SessionApi(LogApi):
    """許可された通信はセッションに見え、拒否はログにだけ出る. ログに allow は出ない."""

    def sessions(self, filters: list[str], *, count: int = 1000) -> list[dict[str, Any]]:
        src = filters[0].split("==")[1]
        return [{"proto": f.proto, "daddr": f.dst, "dport": f.dport, "sport": f.sport, "policyid": 10}
                for s, f, denied in list(self.agent.flows) if s == src and not denied]

    def traffic_logs(self, filters: list[str], **kw: Any) -> list[dict[str, Any]]:
        return [e for e in super().traffic_logs(filters, **kw) if e["action"] == "deny"]


def test_sessions_first_then_deny_from_log(tmp_path: Path) -> None:
    agent = FlowAgent()
    s, rec = _run(tmp_path, SessionApi(agent), agent)  # log_wait=0 でも許可はすべて分かる
    probes_rows = [r for r in _rows(s.out_dir)[1:] if r[6] not in ("dhcp", "static")]
    assert all(r[11] in ("allow", "deny") for r in probes_rows)
    assert s.sources["session"] == s.actions["allow"] and s.sources["log"] == s.actions["deny"] > 0
    assert len(rec.actions) == len(probes_rows)


def test_missing_session_is_not_deny(tmp_path: Path) -> None:
    agent = FlowAgent()
    api = LogApi(agent, never=("10.3.30.1",))  # 拒否の通信はセッションにもログにも無い
    s, rec = _run(tmp_path, api, agent)
    rows = [r for r in _rows(s.out_dir)[1:] if r[0] == "lan_wired" and r[7].startswith("10.3.30.1")]
    assert rows and all(r[8] == "TIMEOUT" and r[11] == "" for r in rows)
    assert "deny" not in rec.actions.values()


def test_session_error_falls_back_to_log(tmp_path: Path) -> None:
    agent = FlowAgent()
    api = LogApi(agent)
    calls: list[int] = []

    def forbidden(filters: list[str], *, count: int = 1000) -> list:
        calls.append(1)
        raise RuntimeError("HTTP 403")

    api.sessions = forbidden  # type: ignore[method-assign]
    s, _ = _run(tmp_path, api, agent)
    assert len(calls) == 2  # 事前チェックの1回 + 試験中の1回(一度失敗したら以後は参照しない)
    assert s.sources == {"session": 0, "log": sum(s.actions.values())}


def test_sessions_api_params() -> None:
    seen: dict = {}

    class Client:
        def get(self, path: str, params: dict) -> dict:
            seen.update(path=path, params=params)
            return {"results": {"summary": {}, "details": [{"proto": "tcp"}]}}

    assert FortiGateApi(Client()).sessions(["srcaddr==192.0.2.1", "dstaddr==192.0.2.2"]) == [{"proto": "tcp"}]
    assert seen["path"].endswith("/monitor/firewall/sessions")
    assert seen["params"]["filter"] == ["srcaddr==192.0.2.1", "dstaddr==192.0.2.2"] and seen["params"]["count"] == 1000
