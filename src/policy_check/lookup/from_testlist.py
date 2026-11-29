"""probe と同じ試験リストから lookup の照合内容を組み立てる.

旧形式(送信元 x 宛先 x -P のフルメッシュ)と違い、プロトコルは宛先ごとに決まるため、
(送信元, 宛先, プロトコル) の一覧を直接作る。宛先の範囲は probe の試験内容に合わせる。

| 宛先 | プロトコル |
|---|---|
| クライアントDNS(static行で指定がある場合) | udp/53 |
| 全セグメント行のFGアドレス(自セグメントを含む) | icmp, tcp/<admin-sport> |
| 宛先のみ行のFGアドレス | icmp のみ |
| internet行 | ping=icmp, https/tcp=tcp/<port>, dns=udp/53 |
"""

from __future__ import annotations

import ipaddress
import logging

from policy_check.lookup.targets import Protocol, Source, TargetFileError, select_source_ip
from policy_check.testlist import RowKind, ServiceKind, TestList, TestListError

logger = logging.getLogger(__name__)

Job = tuple[Source, str, Protocol]  # (送信元, 宛先IPまたはFQDN, プロトコル)

DNS_PROTOCOL = Protocol("udp", 53)


def build_sources(testlist: TestList) -> list[Source]:
    """セグメント行(dhcp / static)を送信元にする.

    static 行は試験で使うIP(指定または自動選択済み)をそのまま使う。dhcp 行は実際の割り当てが
    分からないため、セグメント内から自動選択する(FGアドレス・IP指定の宛先・static のIPを避ける)。
    """
    used: set[ipaddress.IPv4Address] = {r.fg_addr for r in testlist.rows if r.fg_addr is not None}
    for r in testlist.internet:
        try:
            used.add(ipaddress.IPv4Address(r.target))
        except ValueError:
            pass
    used.update(r.static_ip.ip for r in testlist.segments if r.static_ip is not None)
    for r in testlist.segments:
        used.update(r.client_dns)

    sources: list[Source] = []
    for r in testlist.segments:
        assert r.segment is not None
        if r.kind is RowKind.STATIC:
            assert r.static_ip is not None
            ip = r.static_ip.ip
        else:
            try:
                ip = select_source_ip(r.segment, used)
            except TargetFileError as exc:
                raise TestListError(f"{r.lineno}行目: {exc}") from None
        sources.append(Source(r.if_name, r.segment, ip))
    return sources


def build_jobs(testlist: TestList, sources: list[Source], admin_sport: int) -> list[Job]:
    rows = {r.if_name: r for r in testlist.segments}
    jobs: list[Job] = []
    for src in sources:
        checks: list[tuple[str, Protocol]] = []
        checks += [(str(d), DNS_PROTOCOL) for d in rows[src.interface].client_dns]
        for r in testlist.segments:
            checks += [(str(r.fg_addr), Protocol("icmp")), (str(r.fg_addr), Protocol("tcp", admin_sport))]
        # WAN IFは probe と同じく ping のみ(宛先のみ行の IF名 は識別名のことがあるため、アドレスだけを使う)
        checks += [(str(r.fg_addr), Protocol("icmp")) for r in testlist.dest_only]
        for r in testlist.internet:
            svc = r.service
            assert svc is not None
            if svc.kind is ServiceKind.PING:
                checks.append((r.target, Protocol("icmp")))
            elif svc.kind is ServiceKind.DNS:
                checks.append((r.target, DNS_PROTOCOL))
            else:
                assert svc.port is not None
                checks.append((r.target, Protocol("tcp", svc.port)))
        # 同じ宛先・プロトコルは1回だけ照合する
        jobs += [(src, dst, proto) for dst, proto in dict.fromkeys(checks)]
    return jobs
