"""Agent: 試験vNICの切替と試験の実行を担う(Controller から呼ばれる).

Phase 1 は同じプロセス内で呼び出す `LocalAgent` のみ。将来(Phase 3)は管理NIC経由の
HTTPS+JSON で別PCを操作する `RemoteAgent` を同じインタフェースで差し込む。
結果やログは Agent 側では持たず、すべて Controller に返す(docs/policy-check-design.md 2.3)。
"""

from __future__ import annotations

import ipaddress
import logging
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from policy_check.lookup.targets import TargetFileError, select_source_ip
from policy_check.probe import probes
from policy_check.probe.probes import MIN_TCP_TIMEOUT, ProbeOutcome, Status
from policy_check.probe.winhost import PROBE_INTERFACE_METRIC, HostError, VnicState, WinHost

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class SegmentSpec:
    if_name: str
    vlan: int
    method: str  # "dhcp" / "static"
    segment: ipaddress.IPv4Network
    gateway: ipaddress.IPv4Address  # FGアドレス
    static_ip: ipaddress.IPv4Interface | None = None
    static_auto: bool = False
    client_dns: tuple[ipaddress.IPv4Address, ...] = ()
    avoid: frozenset[ipaddress.IPv4Address] = frozenset()  # 自動選択で避けるアドレス


@dataclass(slots=True)
class AddressResult:
    ok: bool
    method: str
    ip: str = ""
    prefix: int | None = None
    gateway: str = ""
    dns: list[str] = field(default_factory=list)
    detail: str = ""
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class ProbeSpec:
    kind: str  # ping / tcp / https / dns
    dst: str  # IP または FQDN (dns の場合はDNSサーバのIP)
    port: int | None = None
    fqdn: str | None = None  # dns: 問い合わせるFQDN
    resolvers: tuple[str, ...] = ()  # dst がFQDNの場合に名前解決に使うDNSサーバ


class Agent(ABC):
    @abstractmethod
    def snapshot(self) -> dict[str, Any]:
        """試験vNICの現在の状態(後で reset に渡して元に戻すためのもの)."""

    @abstractmethod
    def prepare(self) -> None:
        """試験開始前の準備(メトリック変更など)."""

    @abstractmethod
    def configure(self, seg: SegmentSpec) -> AddressResult:
        """VLAN切替とアドレス設定(DHCP/static)."""

    @abstractmethod
    def probe(self, spec: ProbeSpec) -> ProbeOutcome:
        """設定済みのアドレスを送信元にして試験する."""

    @abstractmethod
    def reset(self, original: dict[str, Any]) -> list[str]:
        """試験vNICを snapshot の状態に戻す. 失敗した操作の説明を返す(空なら成功)."""


class LocalAgent(Agent):
    def __init__(
        self,
        host: WinHost,
        *,
        dhcp_timeout: float = 60.0,
        dad_timeout: float = 10.0,
        probe_timeout: float = 5.0,
        ping_count: int = 3,
        static_retries: int = 3,
    ) -> None:
        self.host = host
        self.dhcp_timeout = dhcp_timeout
        self.dad_timeout = dad_timeout
        self.probe_timeout = probe_timeout
        self.ping_count = ping_count
        self.static_retries = static_retries
        self._src: str | None = None
        self._dhcp_active = False

    # ------------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        st = self.host.state()
        if not st.exists:
            raise HostError(f"試験vNIC '{self.host.vnic}' がありません")
        return asdict(st)

    def prepare(self) -> None:
        self.host.set_metric(PROBE_INTERFACE_METRIC)

    def configure(self, seg: SegmentSpec) -> AddressResult:
        self._src = None
        # 4-1: VLAN切替(DHCPの場合は切替前に release)
        if self._dhcp_active:
            self.host.dhcp_release()
            self._dhcp_active = False
        self.host.set_vlan(seg.vlan)

        result = self._configure_dhcp(seg) if seg.method == "dhcp" else self._configure_static(seg)
        if result.ok:
            self._src = result.ip
            # 4-3: DNSキャッシュ削除
            try:
                self.host.clear_dns_cache()
            except HostError as exc:
                result.warnings.append(f"DNSキャッシュ削除失敗: {exc}")
        return result

    def _configure_dhcp(self, seg: SegmentSpec) -> AddressResult:
        self.host.enable_dhcp()
        self._dhcp_active = True
        ok, out = self.host.dhcp_renew(timeout=self.dhcp_timeout)
        st = self.host.wait_address(timeout=10.0 if ok else 2.0)
        addr = _first_usable(st, seg.segment)
        if addr is None:
            apipa = any(str(a.ip).startswith("169.254.") for a in st.ipv4)
            reason = "APIPA(DHCP応答なし)" if apipa else "IP未取得"
            return AddressResult(False, "dhcp", detail=f"{reason} {_short(out)}".strip())
        res = AddressResult(True, "dhcp", ip=str(addr.ip), prefix=addr.network.prefixlen,
                            gateway=st.gateways[0] if st.gateways else "", dns=list(st.dns), detail="lease取得")
        if addr.ip not in seg.segment:
            res.warnings.append(f"取得IP {addr} がセグメント {seg.segment} の範囲外")
        if not res.gateway:
            res.warnings.append("GW未取得")
        elif res.gateway != str(seg.gateway):
            res.warnings.append(f"GW {res.gateway} がFGアドレス {seg.gateway} と異なる")
        if not res.dns:
            res.warnings.append("DNS未取得")
        return res

    def _configure_static(self, seg: SegmentSpec) -> AddressResult:
        dns = [str(d) for d in seg.client_dns] or [str(seg.gateway)]
        candidate = seg.static_ip
        avoid = set(seg.avoid) | {seg.gateway}
        last_err = ""
        for attempt in range(1, (self.static_retries if seg.static_auto else 1) + 1):
            assert candidate is not None
            logger.debug("%s: static %s を設定 (attempt %d)", seg.if_name, candidate, attempt)
            self.host.set_static(candidate, str(seg.gateway), dns)
            try:
                st = self.host.wait_address(str(candidate.ip), timeout=self.dad_timeout)
            except HostError as exc:  # Duplicate
                last_err = str(exc)
                logger.warning("%s: %s", seg.if_name, exc)
                if not seg.static_auto:
                    break
                avoid.add(candidate.ip)
                try:
                    nxt = select_source_ip(seg.segment, avoid)
                except TargetFileError:
                    break
                candidate = ipaddress.IPv4Interface(f"{nxt}/{seg.segment.prefixlen}")
                continue
            state = next((a.get("state") for a in st.addresses if a.get("ip") == str(candidate.ip)), None)
            if state != "Preferred":
                return AddressResult(False, "static", ip=str(candidate.ip), prefix=candidate.network.prefixlen,
                                     detail=f"アドレスが有効になりません(state={state})")
            detail = "static設定" + (f" (重複回避: {last_err})" if last_err else "")
            return AddressResult(True, "static", ip=str(candidate.ip), prefix=candidate.network.prefixlen,
                                 gateway=str(seg.gateway), dns=dns, detail=detail)
        return AddressResult(False, "static", detail=last_err or "static設定失敗")

    # ------------------------------------------------------------------
    def probe(self, spec: ProbeSpec) -> ProbeOutcome:
        if not self._src:
            return ProbeOutcome(Status.SKIP, "アドレス未設定のため未実施")
        src, t = self._src, self.probe_timeout
        if spec.kind == "dns":
            outcome, _ = probes.dns_query(spec.fqdn or "", spec.dst, src=src, timeout=t)
            return outcome

        dst_ip, reason = probes.resolve(spec.dst, list(spec.resolvers), src=src, timeout=t)
        if dst_ip is None:
            return ProbeOutcome(Status.NG, reason)
        suffix = f" [{dst_ip}]" if dst_ip != spec.dst else ""
        if spec.kind == "ping":
            o = probes.ping(dst_ip, src=src, timeout=min(t, 2.0), count=self.ping_count)
        elif spec.kind == "tcp":
            o = probes.tcp(dst_ip, spec.port or 0, src=src, timeout=max(t, MIN_TCP_TIMEOUT))
        elif spec.kind == "https":
            o = probes.https(dst_ip, spec.port or 443, src=src, host=spec.dst, timeout=max(t, MIN_TCP_TIMEOUT))
        else:
            return ProbeOutcome(Status.NG, f"未対応の試験: {spec.kind}")
        return replace(o, detail=o.detail + suffix)

    # ------------------------------------------------------------------
    def reset(self, original: dict[str, Any]) -> list[str]:
        """DHCPのrelease → IP設定・VLAN・メトリックを snapshot の状態へ戻す."""
        errors: list[str] = []
        self._src = None

        def step(desc: str, fn, *a) -> None:
            try:
                fn(*a)
            except Exception as exc:  # noqa: BLE001 - 後始末は可能な限り続行する
                logger.error("試験vNICの復元に失敗: %s: %s", desc, exc)
                errors.append(f"{desc}: {exc}")

        if self._dhcp_active:
            step("DHCP release", self.host.dhcp_release)
            self._dhcp_active = False

        orig = VnicState(**{k: v for k, v in original.items() if k in VnicState.__slots__})
        if orig.dhcp or not orig.ipv4:
            step("DHCP有効化", self.host.enable_dhcp)
        else:
            first = orig.ipv4[0]
            gw = orig.gateways[0] if orig.gateways else None
            step("static復元", self.host.set_static, first, gw, list(orig.dns))
        step("VLAN復元", self.host.restore_vlan, orig.vlan_mode, orig.vlan_id)
        step("メトリック復元", self.host.set_metric, orig.metric, bool(orig.automatic_metric))
        return errors


def _first_usable(st: VnicState, segment: ipaddress.IPv4Network) -> ipaddress.IPv4Interface | None:
    usable = [a for a in st.ipv4 if not str(a.ip).startswith("169.254.")]
    for a in usable:
        if a.ip in segment:
            return a
    return usable[0] if usable else None


def _short(text: str, n: int = 120) -> str:
    t = " ".join(text.split())
    return t if len(t) <= n else t[:n] + "..."
