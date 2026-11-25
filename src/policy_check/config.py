"""接続情報ファイル(`.fginfo`)の探索・読み込み.

`.fginfo` は INI 形式。既定では booyaa ルートディレクトリ直下の `.fginfo` を読む。

```
[fortigate]
host = 192.0.2.1
api_key = xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
# 以下は省略可
port = 443
vdom = root
verify = false
```
"""

from __future__ import annotations

import configparser
import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

FGINFO_FILENAME = ".fginfo"
DEFAULT_SECTION = "fortigate"


class ConfigError(Exception):
    """接続情報ファイルの不備."""


@dataclass(frozen=True, slots=True)
class FgInfo:
    host: str
    api_key: str
    port: int = 443
    vdom: str | None = None
    verify: bool = False

    def masked_key(self) -> str:
        """ログ出力用にマスクしたAPIキー."""
        if len(self.api_key) <= 6:
            return "***"
        return f"{self.api_key[:3]}***{self.api_key[-3:]}"


def find_booyaa_root(start: Path | None = None) -> Path | None:
    """`[tool.uv.workspace]` を持つ pyproject.toml を上方向に探して booyaa ルートを返す."""
    here = (start or Path(__file__)).resolve()
    for d in [here, *here.parents]:
        pyproject = d / "pyproject.toml"
        if pyproject.is_file():
            try:
                if "[tool.uv.workspace]" in pyproject.read_text(encoding="utf-8"):
                    return d
            except OSError:
                continue
    return None


def default_fginfo_path() -> Path:
    root = find_booyaa_root()
    if root is None:
        logger.debug("booyaaルートを特定できないため、カレントディレクトリの%sを使用します", FGINFO_FILENAME)
        return Path.cwd() / FGINFO_FILENAME
    return root / FGINFO_FILENAME


def _parse_bool(value: str, *, field: str, path: Path) -> bool:
    v = value.strip().lower()
    if v in {"1", "true", "yes", "on"}:
        return True
    if v in {"0", "false", "no", "off", ""}:
        return False
    raise ConfigError(f"{path}: '{field}' の値が不正です(true/false): {value!r}")


def load_fginfo(path: Path, section: str = DEFAULT_SECTION) -> FgInfo:
    """`.fginfo` を読み込む. 不備があれば ConfigError."""
    logger.debug("接続情報ファイルを読み込みます: %s [section=%s]", path, section)
    if not path.is_file():
        raise ConfigError(f"接続情報ファイルが見つかりません: {path}")

    parser = configparser.ConfigParser()
    try:
        # BOM付きで保存された場合にも対応する
        parser.read(path, encoding="utf-8-sig")
    except configparser.Error as exc:
        raise ConfigError(f"{path}: INI形式として読み込めません: {exc}") from exc

    if not parser.has_section(section):
        found = ", ".join(parser.sections()) or "(なし)"
        raise ConfigError(f"{path}: セクション [{section}] がありません (存在するセクション: {found})")
    sec = parser[section]

    missing = [k for k in ("host", "api_key") if not sec.get(k, "").strip()]
    if missing:
        raise ConfigError(f"{path}: [{section}] に必須項目がありません: {', '.join(missing)}")

    port_raw = sec.get("port", "443").strip() or "443"
    try:
        port = int(port_raw)
        if not 0 < port < 65536:
            raise ValueError
    except ValueError as exc:
        raise ConfigError(f"{path}: 'port' の値が不正です: {port_raw!r}") from exc

    info = FgInfo(
        host=sec["host"].strip(),
        api_key=sec["api_key"].strip(),
        port=port,
        vdom=(sec.get("vdom", "").strip() or None),
        verify=_parse_bool(sec.get("verify", "false"), field="verify", path=path),
    )
    logger.debug(
        "接続情報: host=%s port=%s vdom=%s verify=%s api_key=%s",
        info.host, info.port, info.vdom, info.verify, info.masked_key(),
    )
    return info
