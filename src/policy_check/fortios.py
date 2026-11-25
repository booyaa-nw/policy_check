"""Fortinet製品 REST API の薄いクライアント(niquestsベース).

既存のPyPI製FortiGate APIライブラリは製品ごとに作りが異なり FAZ/FSW 等へ流用できないため、
「ベースURL + APIトークン + JSON」という共通部分だけを `FortiRestClient` にまとめ、
FortiOS(FortiGate)固有のエンドポイントは `FortiGateApi` 側に置く。
FortiSwitch(スタンドアロン)など同じ `/api/v2/...` 形式の製品は `FortiRestClient` をそのまま流用できる。
"""

from __future__ import annotations

import logging
import time
from typing import Any

import niquests

logger = logging.getLogger(__name__)

# レスポンス本文をdebugログに残す最大文字数
_BODY_LOG_LIMIT = 2000


class ApiError(Exception):
    """API呼び出しの失敗(HTTPエラー/応答不正)."""

    def __init__(self, message: str, *, status: int | None = None, path: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.path = path


class ApiConnectionError(ApiError):
    """接続できない(タイムアウト・名前解決・TLS等)."""


class ApiAuthError(ApiError):
    """認証・認可エラー(401/403)."""


class FortiRestClient:
    """Bearerトークン認証のREST APIクライアント(製品非依存)."""

    def __init__(
        self,
        host: str,
        api_key: str,
        *,
        port: int = 443,
        verify: bool = False,
        timeout: float = 10.0,
        retries: int = 2,
    ) -> None:
        self.host = host
        self.base_url = f"https://{host}" if port == 443 else f"https://{host}:{port}"
        self.timeout = timeout
        self.retries = retries
        self._session = niquests.Session()
        self._session.headers.update({"Authorization": f"Bearer {api_key}", "Accept": "application/json"})
        self._session.verify = verify
        if not verify:
            # 自己署名証明書の機器が大半のため、警告を毎リクエスト表示しない
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> FortiRestClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """GETしてJSONを返す. 接続エラーは retries 回まで再試行する."""
        url = f"{self.base_url}{path}"
        last_exc: Exception | None = None
        for attempt in range(1, self.retries + 2):
            started = time.perf_counter()
            logger.debug("GET %s params=%s (attempt %d)", path, params, attempt)
            try:
                resp = self._session.get(url, params=params, timeout=self.timeout)
            except niquests.exceptions.RequestException as exc:
                last_exc = exc
                logger.debug("GET %s 接続失敗: %r", path, exc)
                if attempt <= self.retries:
                    time.sleep(min(2.0, 0.5 * attempt))
                    continue
                raise ApiConnectionError(
                    f"{self.base_url} に接続できません: {exc}", path=path
                ) from exc

            elapsed = (time.perf_counter() - started) * 1000
            body = resp.text or ""
            logger.debug(
                "GET %s -> HTTP %s (%.0fms) body=%s",
                path, resp.status_code, elapsed,
                body if len(body) <= _BODY_LOG_LIMIT else body[:_BODY_LOG_LIMIT] + "...(truncated)",
            )
            return self._handle(resp, path)
        # ここには到達しない
        raise ApiConnectionError(f"{self.base_url} に接続できません: {last_exc}", path=path)

    @staticmethod
    def _handle(resp: niquests.Response, path: str) -> dict[str, Any]:
        status = resp.status_code or 0
        if status in (401, 403):
            raise ApiAuthError(
                f"認証エラー(HTTP {status}): APIキー、trusthost、またはAPI管理者の権限を確認してください",
                status=status, path=path,
            )
        try:
            data = resp.json()
        except ValueError:
            data = None
        if status >= 400:
            detail = ""
            if isinstance(data, dict):
                detail = " ".join(
                    f"{k}={data[k]}" for k in ("error", "cli_error", "status") if k in data
                )
            raise ApiError(f"HTTP {status} {path} {detail}".rstrip(), status=status, path=path)
        if not isinstance(data, dict):
            raise ApiError(f"JSON以外の応答を受信しました: {path}", status=status, path=path)
        return data


class FortiGateApi:
    """FortiOS(FortiGate)固有のAPI呼び出し."""

    def __init__(self, client: FortiRestClient, *, vdom: str | None = None) -> None:
        self.client = client
        self.vdom = vdom

    def _params(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        p = dict(params or {})
        if self.vdom:
            p["vdom"] = self.vdom
        return p

    def system_status(self) -> dict[str, Any]:
        """`/monitor/system/status`. 戻り値はトップレベル(version/serial等を含む)."""
        return self.client.get("/api/v2/monitor/system/status", self._params())

    def interface_names(self) -> set[str]:
        data = self.client.get("/api/v2/cmdb/system/interface", self._params({"format": "name"}))
        return {i["name"] for i in data.get("results", []) if "name" in i}

    def zone_names(self) -> set[str]:
        try:
            data = self.client.get("/api/v2/cmdb/system/zone", self._params({"format": "name"}))
        except ApiError as exc:
            logger.debug("zone一覧の取得に失敗(無視): %s", exc)
            return set()
        return {i["name"] for i in data.get("results", []) if "name" in i}

    def policies(self) -> dict[int, dict[str, Any]]:
        """policyid -> {name, action, status, ...}."""
        data = self.client.get(
            "/api/v2/cmdb/firewall/policy",
            self._params({"format": "policyid|name|action|status|service"}),
        )
        return {int(p["policyid"]): p for p in data.get("results", []) if "policyid" in p}

    def route_lookup(self, destination: str) -> dict[str, Any]:
        """`/monitor/router/lookup`. 戻り値は results 部."""
        data = self.client.get("/api/v2/monitor/router/lookup", self._params({"destination": destination}))
        return data.get("results", {}) or {}

    def policy_lookup(
        self,
        *,
        srcintf: str,
        sourceip: str,
        dest: str,
        protocol: str,
        destport: int | None = None,
        icmptype: int | None = None,
        icmpcode: int | None = None,
    ) -> dict[str, Any]:
        """`/monitor/firewall/policy-lookup`. 戻り値は results 部.

        成功例: {"match": true, "policy_id": 199, "success": true}
        経路なし: {"error_code": "error_unknown_source_route", "success": false}
        """
        params: dict[str, Any] = {
            "srcintf": srcintf,
            "sourceip": sourceip,
            "dest": dest,
            "protocol": protocol,
        }
        if destport is not None:
            params["destport"] = destport
        if icmptype is not None:
            params["icmptype"] = icmptype
        if icmpcode is not None:
            params["icmpcode"] = icmpcode
        data = self.client.get("/api/v2/monitor/firewall/policy-lookup", self._params(params))
        return data.get("results", {}) or {}
