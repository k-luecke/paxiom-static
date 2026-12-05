"""Zero-dependency Paxiom Cloud Audit Vault sink (`on_receipt=paxiom_cloud(api_key=...)`)."""
from __future__ import annotations

import json
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from .client import DEFAULT_PAXIOM_API_URL, _NoRedirectHandler, resolve_safe_api_origin

DEFAULT_PAXIOM_CLOUD_URL = DEFAULT_PAXIOM_API_URL
DEFAULT_VAULT_TIMEOUT_SECONDS = 8.0
MAX_VAULT_RESPONSE_BYTES = 2 * 1024 * 1024
_SENTINEL = object()


def resolve_cloud_vault_origin(raw_base_url: str = DEFAULT_PAXIOM_CLOUD_URL) -> str:
    return resolve_safe_api_origin(raw_base_url)


def _is_receipt_candidate(item: Any) -> bool:
    return bool(
        isinstance(item, dict)
        and (
            item.get("receiptVersion") == "paxiom.receipt.v0"
            or (isinstance(item.get("payload"), dict) and isinstance(item.get("signature"), dict))
        )
    )


def _vault_http_request(
    url: str,
    *,
    method: str,
    headers: dict[str, str],
    body_bytes: bytes | None = None,
    timeout: float = DEFAULT_VAULT_TIMEOUT_SECONDS,
    opener: Callable[..., Any] | None = None,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    effective_timeout = timeout if timeout > 0 else DEFAULT_VAULT_TIMEOUT_SECONDS
    try:
        if opener is not None:
            resp = opener(req, timeout=effective_timeout)
        else:
            strict_opener = urllib.request.build_opener(_NoRedirectHandler())
            resp = strict_opener.open(req, timeout=effective_timeout)
        with resp:
            raw = resp.read(MAX_VAULT_RESPONSE_BYTES + 1)
            if len(raw) > MAX_VAULT_RESPONSE_BYTES:
                raise ValueError(f"Vault response exceeded {MAX_VAULT_RESPONSE_BYTES} bytes")
            status = getattr(resp, "status", 200)
            return int(status), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as http_err:
        raw_err = http_err.read(MAX_VAULT_RESPONSE_BYTES) if http_err.fp else b""
        return int(http_err.code), raw_err.decode("utf-8", errors="replace")


class CloudVaultSink:
    """Callable Paxiom Cloud Audit Vault sink usable directly as `on_receipt=paxiom_cloud(api_key=...)`."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = DEFAULT_PAXIOM_CLOUD_URL,
        project: str | None = None,
        environment: str | None = None,
        alert_webhook_url: str | None = None,
        auto_settle_check: bool = False,
        timeout: float = DEFAULT_VAULT_TIMEOUT_SECONDS,
        throw_on_error: bool = False,
        on_error: Callable[[Any], Any] | None = None,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise TypeError("create_cloud_vault_sink requires a non-empty string api_key")
        self._api_key = api_key.strip()
        self._origin = resolve_cloud_vault_origin(base_url)
        self._project = project.strip() if isinstance(project, str) and project.strip() else None
        self._environment = environment.strip() if isinstance(environment, str) and environment.strip() else None
        self._alert_webhook_url = (
            alert_webhook_url.strip() if isinstance(alert_webhook_url, str) and alert_webhook_url.strip() else None
        )
        self._auto_settle_check = bool(auto_settle_check)
        self._timeout = float(timeout) if timeout and timeout > 0 else DEFAULT_VAULT_TIMEOUT_SECONDS
        self._throw_on_error = bool(throw_on_error)
        self._on_error = on_error
        self._opener = opener

    def _auth_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        base = {
            "Authorization": f"Bearer {self._api_key}",
            "X-API-Key": self._api_key,
        }
        if extra:
            base.update(extra)
        return base

    def _send_ingest(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            status, text = _vault_http_request(
                f"{self._origin}/v1/vault/ingest",
                method="POST",
                headers=self._auth_headers({"Content-Type": "application/json"}),
                body_bytes=body_bytes,
                timeout=self._timeout,
                opener=self._opener,
            )
            parsed = None
            if text:
                try:
                    parsed = json.loads(text)
                except ValueError:
                    parsed = None
            if 200 <= status < 300 and isinstance(parsed, dict):
                return {"ok": True, "status": status, **parsed}
            err_obj = (
                parsed.get("error")
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict)
                else {"code": "vault_http_error", "message": f"HTTP {status}"}
            )
            if self._on_error is not None:
                try:
                    self._on_error(err_obj)
                except Exception:
                    pass
            if self._throw_on_error:
                raise RuntimeError(err_obj.get("message") or f"Vault ingest failed ({status})")
            return {"ok": False, "status": status, "error": err_obj}
        except Exception as exc:
            if self._throw_on_error:
                raise
            if self._on_error is not None:
                try:
                    self._on_error(exc)
                except Exception:
                    pass
            return {
                "ok": False,
                "status": 0,
                "error": {"code": "vault_network_error", "message": str(exc)},
            }

    def ingest_receipt(
        self,
        receipt: Any,
        *,
        output: Any = _SENTINEL,
        expected_issuer_public_keys: list[str] | None = None,
        expected_pay_to: str | None = None,
        project: str | None = None,
        environment: str | None = None,
        alert_webhook_url: str | None = None,
        auto_settle_check: bool | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "kind": "receipt",
            "receipt": receipt,
            "autoSettleCheck": self._auto_settle_check if auto_settle_check is None else bool(auto_settle_check),
        }
        if output is not _SENTINEL:
            payload["output"] = output
        if expected_issuer_public_keys is not None:
            payload["expectedIssuerPublicKeys"] = list(expected_issuer_public_keys)
        if expected_pay_to:
            payload["expectedPayTo"] = expected_pay_to
        eff_proj = project or self._project
        eff_env = environment or self._environment
        eff_wh = alert_webhook_url or self._alert_webhook_url
        if eff_proj:
            payload["project"] = eff_proj
        if eff_env:
            payload["environment"] = eff_env
        if eff_wh:
            payload["alertWebhookUrl"] = eff_wh
        return self._send_ingest(payload)

    def ingest_guard_event(
        self,
        event: Any,
        *,
        project: str | None = None,
        environment: str | None = None,
        alert_webhook_url: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"kind": "guard_event", "event": event}
        eff_proj = project or self._project
        eff_env = environment or self._environment
        eff_wh = alert_webhook_url or self._alert_webhook_url
        if eff_proj:
            payload["project"] = eff_proj
        if eff_env:
            payload["environment"] = eff_env
        if eff_wh:
            payload["alertWebhookUrl"] = eff_wh
        return self._send_ingest(payload)

    def __call__(self, item: Any, **kwargs: Any) -> dict[str, Any]:
        if _is_receipt_candidate(item):
            return self.ingest_receipt(item, **kwargs)
        return self.ingest_guard_event(item, **kwargs)

    def list_entries(
        self,
        *,
        kind: str | None = None,
        trust_state: str | None = None,
        project: str | None = None,
        environment: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, str] = {}
        if kind:
            params["kind"] = kind
        if trust_state:
            params["trustState"] = trust_state
        if project:
            params["project"] = project
        if environment:
            params["environment"] = environment
        if limit is not None:
            params["limit"] = str(limit)
        qs = urllib.parse.urlencode(params)
        status, text = _vault_http_request(
            f"{self._origin}/v1/vault/entries{f'?{qs}' if qs else ''}",
            method="GET",
            headers=self._auth_headers(),
            timeout=self._timeout,
            opener=self._opener,
        )
        parsed = None
        if text:
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
        if 200 <= status < 300 and isinstance(parsed, dict):
            return {"ok": True, "status": status, **parsed}
        err_obj = (
            parsed.get("error")
            if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict)
            else {"code": "vault_query_error", "message": f"HTTP {status}"}
        )
        return {"ok": False, "status": status, "error": err_obj}

    def export_audit(
        self,
        *,
        format: str = "json",
        kind: str | None = None,
        project: str | None = None,
        environment: str | None = None,
    ) -> dict[str, Any]:
        fmt = "csv" if format == "csv" else "json"
        params: dict[str, str] = {"format": fmt}
        if kind:
            params["kind"] = kind
        if project:
            params["project"] = project
        if environment:
            params["environment"] = environment
        qs = urllib.parse.urlencode(params)
        status, text = _vault_http_request(
            f"{self._origin}/v1/vault/export?{qs}",
            method="GET",
            headers=self._auth_headers(),
            timeout=self._timeout,
            opener=self._opener,
        )
        if fmt == "csv":
            if 200 <= status < 300:
                return {"ok": True, "status": status, "format": "csv", "csv": text}
            return {"ok": False, "status": status, "format": "csv", "error": {"code": "vault_export_error", "message": f"HTTP {status}"}}
        parsed = None
        if text:
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
        if 200 <= status < 300 and isinstance(parsed, dict):
            return {"ok": True, "status": status, "format": "json", **parsed}
        err_obj = (
            parsed.get("error")
            if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict)
            else {"code": "vault_export_error", "message": f"HTTP {status}"}
        )
        return {"ok": False, "status": status, "format": "json", "error": err_obj}


def create_cloud_vault_sink(**kwargs: Any) -> CloudVaultSink:
    return CloudVaultSink(**kwargs)


def paxiom_cloud(**kwargs: Any) -> CloudVaultSink:
    return CloudVaultSink(**kwargs)
