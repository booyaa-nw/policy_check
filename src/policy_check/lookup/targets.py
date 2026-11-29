"""リストファイル(CSV)の読み込み、送信元IPの自動選択、プロトコル指定の解析."""

from __future__ import annotations

import csv
import ipaddress
import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

COL_SRC_IF = "送信元IF"
COL_SRC_SEG = "送信元セグメント"
COL_DST = "宛先"
REQUIRED_COLUMNS = (COL_SRC_IF, COL_SRC_SEG, COL_DST)


class TargetFileError(Exception):
    """リストファイルの不備."""


@dataclass(frozen=True, slots=True)
class Source:
    interface: str
    segment: ipaddress.IPv4Network
    ip: ipaddress.IPv4Address


@dataclass(frozen=True, slots=True)
class TargetList:
    sources: list[Source]
    destinations: list[ipaddress.IPv4Address]


@dataclass(frozen=True, slots=True)
class Protocol:
    """policy lookup に渡すプロトコル指定."""

    name: str  # icmp / tcp / udp / sctp
    port: int | None = None

    @property
    def label(self) -> str:
        return self.name if self.port is None else f"{self.name}/{self.port}"


def parse_protocol(text: str) -> Protocol:
    """`icmp` / `tcp/443` / `udp/53` / `sctp/2905` を解析する."""
    t = text.strip().lower()
    if t == "icmp":
        return Protocol("icmp")
    name, sep, port_s = t.partition("/")
    if name in {"tcp", "udp", "sctp"} and sep:
        try:
            port = int(port_s)
        except ValueError:
            port = -1
        if 0 < port < 65536:
            return Protocol(name, port)
    raise ValueError(f"プロトコル指定が不正です: {text!r} (例: icmp, tcp/443, udp/53)")


def select_source_ip(
    segment: ipaddress.IPv4Network, exclude: set[ipaddress.IPv4Address]
) -> ipaddress.IPv4Address:
    """セグメントから送信元IPを1つ選ぶ.

    - /32 はそのアドレスを使う
    - それ以外は「セグメントのネットワークアドレスと同じ第3オクテット」の範囲
      (/24より大きいセグメントはその先頭/24、/24以下はセグメント自身)の中間付近のホストを選ぶ
      例: 192.168.0.0/22 -> 192.168.0.128、10.0.2.0/23 -> 10.0.2.128、192.168.1.64/26 -> 192.168.1.96
    - exclude(宛先IP等)と重複する場合は中間から上下交互に1つずつずらして探す
    """
    if segment.prefixlen == 32:
        ip = segment.network_address
        if ip in exclude:
            logger.warning("送信元 %s は宛先と重複していますが /32 指定のためそのまま使用します", ip)
        return ip

    if segment.prefixlen < 24:
        block = ipaddress.IPv4Network(f"{segment.network_address}/24")
    else:
        block = segment

    if block.prefixlen >= 31:
        candidates_lo, candidates_hi = int(block.network_address), int(block.broadcast_address)
    else:
        candidates_lo, candidates_hi = int(block.network_address) + 1, int(block.broadcast_address) - 1

    mid = candidates_lo + (candidates_hi - candidates_lo + 1) // 2
    for offset in range(0, candidates_hi - candidates_lo + 1):
        for cand in (mid + offset, mid - offset) if offset else (mid,):
            if candidates_lo <= cand <= candidates_hi:
                ip = ipaddress.IPv4Address(cand)
                if ip not in exclude:
                    return ip
    raise TargetFileError(f"セグメント {segment} から宛先と重複しない送信元IPを選べません")


def load_targets(path: Path) -> TargetList:
    """リストファイルを読み込み、送信元(IF/IP)と宛先IPの一覧を返す."""
    logger.debug("リストファイルを読み込みます: %s", path)
    if not path.is_file():
        raise TargetFileError(f"リストファイルが見つかりません: {path}")

    raw = path.read_bytes()
    for enc in ("utf-8-sig", "cp932"):
        try:
            text = raw.decode(enc)
            logger.debug("リストファイルの文字コード: %s", enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise TargetFileError(f"{path}: 文字コードを判定できません(UTF-8 / Shift_JIS で保存してください)")

    reader = csv.DictReader(text.splitlines())
    header = [h.strip() for h in (reader.fieldnames or [])]
    reader.fieldnames = header
    missing = [c for c in REQUIRED_COLUMNS if c not in header]
    if missing:
        raise TargetFileError(
            f"{path}: ヘッダに必要な列がありません: {', '.join(missing)} "
            f"(必要な列: {','.join(REQUIRED_COLUMNS)} / 実際: {','.join(header) or '(空)'})"
        )

    rows: list[tuple[int, str, ipaddress.IPv4Network, ipaddress.IPv4Address]] = []
    errors: list[str] = []
    for lineno, row in enumerate(reader, start=2):
        values = {k: (row.get(k) or "").strip() for k in REQUIRED_COLUMNS}
        if not any(values.values()) or values[COL_SRC_IF].startswith("#"):
            continue
        if not values[COL_SRC_IF]:
            errors.append(f"{lineno}行目: {COL_SRC_IF} が空です")
            continue
        try:
            seg = ipaddress.IPv4Network(values[COL_SRC_SEG], strict=False)
            if str(seg.network_address) != values[COL_SRC_SEG].split("/")[0] and seg.prefixlen != 32:
                logger.warning(
                    "%d行目: %s はネットワークアドレスではないため %s として扱います",
                    lineno, values[COL_SRC_SEG], seg,
                )
        except ValueError as exc:
            errors.append(f"{lineno}行目: {COL_SRC_SEG} が不正です: {values[COL_SRC_SEG]!r} ({exc})")
            continue
        try:
            dst = ipaddress.IPv4Address(values[COL_DST])
        except ValueError:
            errors.append(f"{lineno}行目: {COL_DST} が不正です(IPv4アドレスを指定): {values[COL_DST]!r}")
            continue
        rows.append((lineno, values[COL_SRC_IF], seg, dst))

    if errors:
        raise TargetFileError(f"{path}: 内容に誤りがあります\n  " + "\n  ".join(errors))
    if not rows:
        raise TargetFileError(f"{path}: データ行がありません")

    # 宛先は出現順を保って重複排除
    destinations = list(dict.fromkeys(dst for _, _, _, dst in rows))
    exclude = set(destinations)

    sources: list[Source] = []
    seen: set[tuple[str, ipaddress.IPv4Network]] = set()
    for lineno, intf, seg, _ in rows:
        if (intf, seg) in seen:
            continue
        seen.add((intf, seg))
        ip = select_source_ip(seg, exclude)
        logger.debug("%d行目: 送信元 %s %s -> %s", lineno, intf, seg, ip)
        sources.append(Source(intf, seg, ip))

    logger.debug("送信元 %d 件 / 宛先 %d 件", len(sources), len(destinations))
    return TargetList(sources=sources, destinations=destinations)
