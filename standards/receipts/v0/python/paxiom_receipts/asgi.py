"""Zero-dependency ASGI 3.0 middleware (FastAPI / Starlette / Litestar) for paxiom.receipt.v0."""
from __future__ import annotations

import asyncio
import base64
from collections.abc import Sequence
import inspect
import json
import re
import threading
import time
from typing import Any, Callable

from .attestation import (
    ATTESTATION_HEADER_NAME,
    _parse_rfc3339_ms,
    decode_attestation_header,
    encode_attestation_header,
    verify_trust_attestation,
)
from .canonicalize import sha256_hex
from .client import (
    DEFAULT_PAXIOM_API_URL,
    RECEIPT_HEADER_NAME,
    STANDARD_RECEIPT_HEADER_NAME,
    get_seller_reputation,
    resolve_safe_api_origin,
)
from .ed25519_pure import extract_ed25519_seed
from .issue import issue_receipt, normalize_transaction_id
from .proofs import find_canonical_evm_token

_SAFE_HOST_RE = re.compile(r"\A(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::\d{1,5})?\Z")
_DEC_UINT_RE = re.compile(r"\A[0-9]+\Z")
MAX_ASGI_CAPTURE_BYTES = 256 * 1024  # 256 KiB safety bound matching FERMI-PAX-04


def _decode_b64_json(raw_b64: str | None) -> dict[str, Any] | None:
    if not raw_b64 or not isinstance(raw_b64, str) or not raw_b64.strip():
        return None
    trimmed = raw_b64.strip()
    pad = "=" * ((4 - (len(trimmed) % 4)) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = json.loads(decoder(trimmed + pad).decode("utf-8"))
            if isinstance(decoded, dict):
                return decoded
        except Exception:
            continue
    return None


def _normalize_caip2_network(raw_net: Any) -> str | None:
    if not isinstance(raw_net, str) or not raw_net.strip():
        return None
    trimmed = raw_net.strip()
    lower = trimmed.lower()
    if lower == "base":
        return "eip155:8453"
    if lower == "base-sepolia":
        return "eip155:84532"
    if lower in ("arc", "arc-mainnet"):
        return "eip155:5042"
    if lower == "arc-testnet":
        return "eip155:5042002"
    if lower in ("tempo", "tempo-mainnet"):
        return "eip155:4217"
    if lower in ("tempo-moderato", "moderato", "tempo-testnet"):
        return "eip155:42431"
    if lower in ("solana", "solana-mainnet"):
        return "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
    if lower == "solana-devnet":
        return "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"
    return trimmed


def _format_token_display(atomic_str: str, decimals: int = 6) -> str:
    if not _DEC_UINT_RE.match(atomic_str):
        return "0"
    d = decimals if isinstance(decimals, int) and 0 <= decimals <= 36 else 6
    n = int(atomic_str)
    if d == 0:
        return str(n)
    scale = 10 ** d
    whole = n // scale
    frac = f"{n % scale:0{d}d}".rstrip("0")
    return f"{whole}.{frac}" if frac else str(whole)


def _extract_hdr(hdrs: Any, name: str) -> str:
    if not hdrs:
        return ""
    if hasattr(hdrs, "get") and not isinstance(hdrs, dict):
        val = hdrs.get(name)
        return str(val) if val is not None else ""
    if isinstance(hdrs, dict):
        lower = name.lower()
        for k, v in hdrs.items():
            if str(k).lower() == lower and v is not None:
                return str(v[0] if isinstance(v, list) and v else v)
    return ""


def _extract_x402_settlement(res_obj: dict[str, Any] | None) -> tuple[str | None, bool]:
    if not isinstance(res_obj, dict):
        return None, False
    tx_hash: str | None = None
    raw_tx = res_obj.get("transaction") or res_obj.get("txHash") or res_obj.get("transactionHash")
    if isinstance(raw_tx, str) and raw_tx.strip():
        try:
            tx_hash = normalize_transaction_id(raw_tx.strip())
        except Exception:
            tx_hash = None
    settlement_failed = bool(res_obj.get("success") is False or res_obj.get("errorReason"))
    return tx_hash, settlement_failed


def parse_x402_headers(
    request_headers: Any = None,
    response_headers: Any = None,
    *,
    payment_signature: str = "",
    payment_response: str = "",
    payment_required: str = "",
) -> dict[str, Any]:
    if request_headers is not None or response_headers is not None:
        payment_signature = payment_signature or _extract_hdr(request_headers, "payment-signature") or _extract_hdr(request_headers, "x-payment")
        payment_required = payment_required or _extract_hdr(request_headers, "payment-required") or _extract_hdr(response_headers, "payment-required")
        payment_response = payment_response or _extract_hdr(response_headers, "payment-response") or _extract_hdr(response_headers, "x-payment-response") or _extract_hdr(request_headers, "payment-response")
    sig_obj = _decode_b64_json(payment_signature)
    res_obj = _decode_b64_json(payment_response)
    req_obj = _decode_b64_json(payment_required)

    accepted = None
    if sig_obj and isinstance(sig_obj.get("accepted"), dict):
        accepted = sig_obj["accepted"]
    elif req_obj and isinstance(req_obj.get("accepts"), list) and req_obj["accepts"]:
        first_acc = req_obj["accepts"][0]
        if isinstance(first_acc, dict):
            accepted = first_acc

    auth = None
    if sig_obj and isinstance(sig_obj.get("payload"), dict):
        maybe_auth = sig_obj["payload"].get("authorization")
        if isinstance(maybe_auth, dict):
            auth = maybe_auth

    tx_hash, settlement_failed = _extract_x402_settlement(res_obj)

    raw_net = (
        (res_obj and (res_obj.get("network") or res_obj.get("networkId")))
        or (accepted and accepted.get("network"))
        or (sig_obj and sig_obj.get("network"))
    )
    network = _normalize_caip2_network(raw_net)

    scheme = (accepted and accepted.get("scheme")) or (sig_obj and sig_obj.get("scheme"))
    asset = accepted and accepted.get("asset")
    raw_amount = None
    if accepted:
        raw_amount = accepted.get("amount") if accepted.get("amount") is not None else accepted.get("maxAmountRequired")
    if raw_amount is None and auth:
        raw_amount = auth.get("value")
    amount_atomic = str(raw_amount) if raw_amount is not None and _DEC_UINT_RE.match(str(raw_amount)) else None

    pay_to = (accepted and accepted.get("payTo")) or (auth and auth.get("to"))
    payer = (res_obj and res_obj.get("payer")) or (auth and auth.get("from"))

    return {
        "txHash": tx_hash,
        "transactionHash": tx_hash,
        "settlementFailed": settlement_failed,
        "network": network,
        "scheme": str(scheme) if isinstance(scheme, str) and scheme else None,
        "asset": str(asset) if isinstance(asset, str) and asset else None,
        "amountAtomic": amount_atomic,
        "amountDisplay": _format_token_display(amount_atomic, int((find_canonical_evm_token(network, asset) or {}).get("decimals") or 6)) if amount_atomic else None,
        "payer": str(payer) if isinstance(payer, str) and payer else None,
        "payTo": str(pay_to) if isinstance(pay_to, str) and pay_to else None,
    }


def decode_mpp_receipt_header(raw_header: str | None) -> dict[str, Any] | None:
    parsed = _decode_b64_json(raw_header)
    if not parsed or parsed.get("receiptVersion"):
        return None
    if isinstance(parsed.get("status"), str) and (
        isinstance(parsed.get("method"), str) or isinstance(parsed.get("reference"), str)
    ):
        return parsed
    return None


def parse_mpp_headers(request_headers: Any = None, response_headers: Any = None) -> dict[str, Any]:
    auth_hdr = _extract_hdr(request_headers, "authorization") or _extract_hdr(request_headers, "payment-authorization")
    mpp_cred_raw = ""
    if isinstance(auth_hdr, str) and auth_hdr.strip().lower().startswith("payment "):
        mpp_cred_raw = auth_hdr.strip()[8:].strip()
    elif _extract_hdr(request_headers, "payment-authorization"):
        mpp_cred_raw = _extract_hdr(request_headers, "payment-authorization").strip()

    upstream_raw = _extract_hdr(response_headers, STANDARD_RECEIPT_HEADER_NAME).strip()
    mpp_receipt = decode_mpp_receipt_header(upstream_raw) if upstream_raw else None
    if not mpp_receipt and not mpp_cred_raw:
        return {"isMpp": False, "hasUpstreamMppReceipt": False}

    method = str((mpp_receipt.get("method") if mpp_receipt else None) or "mpp").strip().lower()
    reference = str(mpp_receipt["reference"]).strip() if mpp_receipt and isinstance(mpp_receipt.get("reference"), str) else ""
    tx_hash: str | None = None
    if reference:
        try:
            tx_hash = normalize_transaction_id(reference)
        except Exception:
            tx_hash = None

    network = (
        "eip155:4217"
        if method == "tempo"
        else ("stripe" if method == "stripe" else (_normalize_caip2_network(method) or "eip155:4217"))
    )
    asset = (
        mpp_receipt["fundingCurrency"].strip()
        if mpp_receipt and isinstance(mpp_receipt.get("fundingCurrency"), str) and mpp_receipt["fundingCurrency"].strip()
        else ("USD" if method == "stripe" else "USDC")
    )
    settlement_failed = bool(mpp_receipt and str(mpp_receipt.get("status", "")).lower() == "failed")
    evidence = (
        [
            {
                "type": "attestation",
                "status": "provided",
                "hash": sha256_hex(upstream_raw.encode("utf-8")),
                "uri": f"urn:mpp:{method}:{reference}" if reference else f"urn:mpp:{method}",
            }
        ]
        if mpp_receipt
        else None
    )
    return {
        "isMpp": True,
        "hasUpstreamMppReceipt": bool(mpp_receipt),
        "mppReceipt": mpp_receipt,
        "upstreamReceiptRaw": upstream_raw,
        "mppCredentialRaw": mpp_cred_raw,
        "method": method,
        "reference": reference or None,
        "txHash": tx_hash,
        "network": network,
        "scheme": "mpp",
        "asset": asset,
        "settlementFailed": settlement_failed,
        "evidence": evidence,
    }


def _is_json_ct(ct: str) -> bool:
    return not ct or ct == "application/json" or ct.endswith("+json")


def _normalize_attestation_token_input(attestation: str | dict[str, Any]) -> str:
    if isinstance(attestation, dict):
        return encode_attestation_header(attestation)
    if isinstance(attestation, str):
        trimmed = attestation.strip()
        if trimmed and decode_attestation_header(trimmed) is not None:
            return trimmed
        raise ValueError("attestation string is not a valid base64/base64url JSON attestation token")
    raise TypeError("attestation must be a paxiom.attestation.v0 dict or base64/base64url token string")


def attach_paxiom_mcp_badge(
    tool_def: dict[str, Any],
    attestation: str | dict[str, Any],
) -> dict[str, Any]:
    """Return a copy of an MCP Tool definition with `_meta.paxiom.attestation` attached."""
    if not isinstance(tool_def, dict):
        raise TypeError("tool_def must be a dict")
    token = _normalize_attestation_token_input(attestation)
    existing_meta = dict(tool_def["_meta"]) if isinstance(tool_def.get("_meta"), dict) else {}
    existing_paxiom = dict(existing_meta["paxiom"]) if isinstance(existing_meta.get("paxiom"), dict) else {}
    existing_paxiom["attestation"] = token
    existing_meta["paxiom"] = existing_paxiom
    return {
        **tool_def,
        "_meta": existing_meta,
    }


def inject_attestation_into_402_challenge(
    challenge: dict[str, Any],
    attestation: str | dict[str, Any],
) -> dict[str, Any]:
    """Return a copy of an x402 `PaymentRequired` challenge dict with `extensions['delivery-receipt']['attestation']` attached."""
    if not isinstance(challenge, dict):
        raise TypeError("challenge must be a dict")
    token = _normalize_attestation_token_input(attestation)
    existing_exts = dict(challenge["extensions"]) if isinstance(challenge.get("extensions"), dict) else {}
    existing_dr = (
        dict(existing_exts["delivery-receipt"])
        if isinstance(existing_exts.get("delivery-receipt"), dict)
        else {}
    )
    existing_dr["attestation"] = token
    existing_exts["delivery-receipt"] = existing_dr
    return {
        **challenge,
        "extensions": existing_exts,
    }


_MPP_PAXIOM_ATT_PARAM_RE = re.compile(r'(?i)\bpaxiom_attestation\s*=\s*(?:"[^"]*"|[^\s,]+)')


def _inject_attestation_into_www_authenticate(raw_www_auth: str, token: str) -> str:
    trimmed = raw_www_auth.strip()
    if not trimmed.lower().startswith("payment "):
        return raw_www_auth
    replacement = f'paxiom_attestation="{token}"'
    if _MPP_PAXIOM_ATT_PARAM_RE.search(trimmed):
        return _MPP_PAXIOM_ATT_PARAM_RE.sub(lambda _m: replacement, trimmed, count=1)
    return f"{trimmed}, {replacement}"


def _apply_402_attestation_headers(
    hdrs: list[tuple[bytes, bytes]],
    att_token: str,
) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    att_bytes = att_token.encode("ascii")
    replaced_att_hdr = False
    expose_idx: int | None = None
    expose_needed = ["X-Paxiom-Attestation"]

    for k, v in hdrs:
        k_low = k.lower()
        if k_low == ATTESTATION_HEADER_NAME.encode("ascii"):
            if not replaced_att_hdr:
                out.append((b"x-paxiom-attestation", att_bytes))
                replaced_att_hdr = True
            continue
        if k_low in (b"payment-required", b"x-payment-required"):
            decoded_pr = _decode_b64_json(v.decode("latin-1"))
            if isinstance(decoded_pr, dict):
                injected = inject_attestation_into_402_challenge(decoded_pr, att_token)
                reencoded = base64.b64encode(
                    json.dumps(injected, separators=(",", ":")).encode("utf-8")
                )
                out.append((k, reencoded))
                if "Payment-Required" not in expose_needed:
                    expose_needed.append("Payment-Required")
                continue
        if k_low == b"www-authenticate":
            raw_val = v.decode("latin-1")
            if raw_val.strip().lower().startswith("payment "):
                updated_www = _inject_attestation_into_www_authenticate(raw_val, att_token)
                out.append((k, updated_www.encode("latin-1")))
                if "WWW-Authenticate" not in expose_needed:
                    expose_needed.append("WWW-Authenticate")
                continue
        if k_low == b"access-control-expose-headers":
            expose_idx = len(out)
        out.append((k, v))

    if not replaced_att_hdr:
        out.append((b"x-paxiom-attestation", att_bytes))

    if expose_idx is None:
        out.append((b"access-control-expose-headers", ", ".join(expose_needed).encode("ascii")))
    else:
        cur_exp = out[expose_idx][1].decode("latin-1")
        parts = [p.strip() for p in cur_exp.split(",") if p.strip()]
        lower_parts = {p.lower() for p in parts}
        for hname in expose_needed:
            if hname.lower() not in lower_parts:
                parts.append(hname)
        out[expose_idx] = (out[expose_idx][0], ", ".join(parts).encode("latin-1"))

    return out


class AutoAttestationClient:
    """Opt-in, fail-open, non-blocking rolling trust attestation cache & renewer for sellers."""

    def __init__(
        self,
        *,
        origin: str,
        pay_to: str | None = None,
        api_url: str = DEFAULT_PAXIOM_API_URL,
        api_key: str | None = None,
        refresh_before_expiry_ms: int = 10 * 60 * 1000,
        retry_backoff_ms: int = 30 * 1000,
        timeout_ms: int = 5000,
        trusted_attester_public_keys: Sequence[str] | set[str] | None = None,
        allow_loopback_http: bool = False,
        verify_fetched: bool = True,
        initial_attestation: str | dict[str, Any] | None = None,
        on_error: Callable[[Any], Any] | None = None,
        opener: Any = None,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.origin = resolve_safe_api_origin(origin).lower()
        self.pay_to = pay_to.strip() if isinstance(pay_to, str) and pay_to.strip() else None
        self.api_url = resolve_safe_api_origin(api_url)
        self._api_key = api_key
        self._refresh_before_expiry_ms = max(0, int(refresh_before_expiry_ms))
        self._retry_backoff_ms = max(0, int(retry_backoff_ms))
        self._timeout_ms = max(100, int(timeout_ms))
        self._trusted_keys = trusted_attester_public_keys
        self._allow_loopback = bool(allow_loopback_http or self.origin.startswith("http://"))
        self._verify_fetched = bool(verify_fetched)
        self._on_error = on_error
        self._opener = opener
        self._clock_ms = clock_ms

        self._lock = threading.Lock()
        self._token: str | None = None
        self._attestation: dict[str, Any] | None = None
        self._expires_at_ms: int = 0
        self._next_retry_at_ms: int = 0
        self._refresh_in_flight: bool = False
        self._last_error: Any = None

        if initial_attestation is not None:
            self._ingest_attestation(initial_attestation)

    def _now_ms(self, now_ms: int | None) -> int:
        if now_ms is not None:
            return int(now_ms)
        if callable(self._clock_ms):
            return int(self._clock_ms())
        return int(time.time() * 1000)

    def _notify_error(self, err: Any) -> None:
        self._last_error = err
        if callable(self._on_error):
            try:
                self._on_error(err)
            except Exception:
                pass

    def _ingest_attestation(
        self,
        raw_att: str | dict[str, Any],
        *,
        now_ms: int | None = None,
    ) -> bool:
        t = self._now_ms(now_ms)
        try:
            if isinstance(raw_att, dict):
                att_obj = raw_att
                tok = encode_attestation_header(raw_att)
            elif isinstance(raw_att, str) and raw_att.strip():
                tok = raw_att.strip()
                maybe_obj = decode_attestation_header(tok)
                if maybe_obj is None:
                    self._notify_error({"code": "malformed_attestation", "message": "Could not decode attestation token"})
                    return False
                att_obj = maybe_obj
            else:
                return False
        except Exception as exc:
            self._notify_error(exc)
            return False

        if self._verify_fetched:
            ver = verify_trust_attestation(
                att_obj,
                expected_origin=self.origin,
                expected_pay_to=self.pay_to,
                trusted_attester_public_keys=self._trusted_keys,
                allow_loopback_http=self._allow_loopback,
                now_ms=t,
            )
            if not ver["valid"]:
                self._notify_error({"code": ver["code"], "message": ver["reason"]})
                return False

        exp_str = ((att_obj.get("payload") or {}) if isinstance(att_obj.get("payload"), dict) else {}).get("expiresAt")
        exp_ms = _parse_rfc3339_ms(exp_str)
        if exp_ms is None or exp_ms <= t:
            self._notify_error({"code": "attestation_expired", "message": "Fetched attestation is already expired"})
            return False

        with self._lock:
            self._token = tok
            self._attestation = att_obj
            self._expires_at_ms = exp_ms
            self._next_retry_at_ms = 0
            self._last_error = None
        return True

    def get_cached_token(self, *, now_ms: int | None = None) -> str | None:
        t = self._now_ms(now_ms)
        with self._lock:
            if self._token is None:
                return None
            if self._expires_at_ms > 0 and t >= self._expires_at_ms:
                return None
            return self._token

    def get_cached_attestation(self, *, now_ms: int | None = None) -> dict[str, Any] | None:
        t = self._now_ms(now_ms)
        with self._lock:
            if self._attestation is None:
                return None
            if self._expires_at_ms > 0 and t >= self._expires_at_ms:
                return None
            return self._attestation

    def needs_refresh(self, *, now_ms: int | None = None) -> bool:
        t = self._now_ms(now_ms)
        with self._lock:
            if t < self._next_retry_at_ms:
                return False
            if self._token is None or self._expires_at_ms <= 0:
                return True
            return t >= (self._expires_at_ms - self._refresh_before_expiry_ms)

    def refresh(self, *, now_ms: int | None = None) -> str | None:
        """Fetch/renew attestation from `/v1/reputation`. Fail-open: never raises."""
        t = self._now_ms(now_ms)
        try:
            rep = get_seller_reputation(
                origin=self.origin,
                pay_to=self.pay_to,
                api_url=self.api_url,
                timeout_ms=self._timeout_ms,
                opener=self._opener,
                api_key=self._api_key,
                trusted_attester_public_keys=list(self._trusted_keys) if self._trusted_keys is not None else None,
                allow_loopback_http=self._allow_loopback,
                now_ms=t,
            )
            cand = rep.get("attestation") or rep.get("attestationToken")
            if rep.get("ok") and cand is not None and self._ingest_attestation(cand, now_ms=t):
                return self.get_cached_token(now_ms=t)
            err = rep.get("error") or {"code": "missing_attestation", "message": "No valid attestation returned"}
            with self._lock:
                self._next_retry_at_ms = t + self._retry_backoff_ms
            self._notify_error(err)
        except Exception as exc:
            with self._lock:
                self._next_retry_at_ms = t + self._retry_backoff_ms
            self._notify_error(exc)
        return self.get_cached_token(now_ms=t)

    def _run_single_flight_refresh(self, now_ms: int | None = None) -> str | None:
        with self._lock:
            if self._refresh_in_flight:
                return self._token if (self._expires_at_ms == 0 or self._now_ms(now_ms) < self._expires_at_ms) else None
            self._refresh_in_flight = True
        try:
            return self.refresh(now_ms=now_ms)
        finally:
            with self._lock:
                self._refresh_in_flight = False

    def get_token(self, *, now_ms: int | None = None) -> str | None:
        t = self._now_ms(now_ms)
        if self.needs_refresh(now_ms=t):
            return self._run_single_flight_refresh(t)
        return self.get_cached_token(now_ms=t)

    async def get_token_async(self, *, now_ms: int | None = None) -> str | None:
        t = self._now_ms(now_ms)
        cached = self.get_cached_token(now_ms=t)
        should_refresh = self.needs_refresh(now_ms=t)
        if cached is not None:
            if should_refresh:
                try:
                    loop = asyncio.get_running_loop()
                    loop.run_in_executor(None, self._run_single_flight_refresh, t)
                except Exception:
                    pass
            return cached
        if should_refresh:
            try:
                loop = asyncio.get_running_loop()
                return await loop.run_in_executor(None, self._run_single_flight_refresh, t)
            except Exception:
                return None
        return None

    def __call__(self, *, now_ms: int | None = None) -> str | None:
        return self.get_token(now_ms=now_ms)


class PaxiomReceiptMiddleware:
    """ASGI 3.0 middleware that signs 2xx JSON (`jcs-sha256`) and non-JSON (`raw-sha256`) responses with Payment-Receipt + X-Paxiom-Receipt and optionally badges 402 challenges with Paxiom Rolling Trust Attestations."""

    def __init__(
        self,
        app: Callable[..., Any],
        *,
        private_key: Any,
        issuer: dict[str, Any],
        service_name: str | None = None,
        base_url: str = "",
        payment_defaults: dict[str, Any] | None = None,
        on_receipt: Callable[[dict[str, Any]], Any] | None = None,
        attestation: str | dict[str, Any] | Callable[..., Any] | None = None,
        auto_attest: bool | dict[str, Any] | AutoAttestationClient | None = None,
    ) -> None:
        if not isinstance(issuer, dict) or not issuer.get("name") or not issuer.get("keyId"):
            raise TypeError("PaxiomReceiptMiddleware requires issuer={'name': ..., 'keyId': ...}")
        self._seed = extract_ed25519_seed(private_key)
        self.app = app
        self.issuer = issuer
        self.service_name = service_name or str(issuer["name"])
        self.base_url = base_url.rstrip("/")
        self.payment_defaults = dict(payment_defaults or {})
        self.on_receipt = on_receipt
        self.attestation = attestation
        self._auto_attest_client: AutoAttestationClient | None = None

        if isinstance(auto_attest, AutoAttestationClient):
            self._auto_attest_client = auto_attest
        elif isinstance(auto_attest, dict):
            cfg = dict(auto_attest)
            eff_origin = cfg.pop("origin", None) or self.base_url or issuer.get("uri")
            eff_pay_to = cfg.pop("pay_to", cfg.pop("payTo", None)) or issuer.get("payTo") or self.payment_defaults.get("payTo")
            if not eff_origin:
                raise TypeError("auto_attest dict requires 'origin' (or base_url / issuer['uri'])")
            self._auto_attest_client = AutoAttestationClient(origin=str(eff_origin), pay_to=eff_pay_to, **cfg)
        elif auto_attest is True:
            eff_origin = self.base_url or issuer.get("uri")
            eff_pay_to = issuer.get("payTo") or self.payment_defaults.get("payTo")
            if not eff_origin:
                raise TypeError("auto_attest=True requires base_url or issuer['uri']")
            self._auto_attest_client = AutoAttestationClient(origin=str(eff_origin), pay_to=eff_pay_to)

    async def _resolve_402_attestation_token(self) -> str | None:
        try:
            if self.attestation is not None:
                if isinstance(self.attestation, AutoAttestationClient):
                    return await self.attestation.get_token_async()
                raw_val = self.attestation() if callable(self.attestation) else self.attestation
                if inspect.isawaitable(raw_val):
                    raw_val = await raw_val
                if raw_val is not None:
                    return _normalize_attestation_token_input(raw_val)
            if self._auto_attest_client is not None:
                return await self._auto_attest_client.get_token_async()
        except Exception:
            return None
        return None

    def _resolve_resource(self, scope: dict[str, Any], req_headers: dict[str, str]) -> str:
        raw_path = str(scope.get("path") or "/")
        safe_path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
        qs = scope.get("query_string") or b""
        suffix = f"{safe_path}?{qs.decode('latin-1')}" if qs else safe_path
        if self.base_url:
            return f"{self.base_url}{suffix}"
        host = req_headers.get("host", "").strip()
        scheme = "https" if scope.get("scheme") == "https" else "http"
        if host and _SAFE_HOST_RE.match(host):
            return f"{scheme}://{host}{suffix}"
        return f"http://localhost{suffix}"

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        req_chunks: list[bytes] = []
        req_total = 0
        req_capped = False

        async def wrapped_receive() -> dict[str, Any]:
            nonlocal req_total, req_capped
            msg = await receive()
            if msg.get("type") == "http.request" and not req_capped:
                chunk = bytes(msg.get("body") or b"")
                if req_total + len(chunk) > MAX_ASGI_CAPTURE_BYTES:
                    req_capped = True
                    req_chunks.clear()
                else:
                    req_chunks.append(chunk)
                    req_total += len(chunk)
            return msg

        start_msg: dict[str, Any] | None = None
        res_chunks: list[bytes] = []
        res_total = 0
        passthrough = False

        async def wrapped_send(msg: dict[str, Any]) -> None:
            nonlocal start_msg, res_total, passthrough
            mtype = msg.get("type")
            if mtype == "http.response.start":
                status = int(msg.get("status", 200))
                hdrs = [(bytes(k), bytes(v)) for k, v in (msg.get("headers") or [])]
                if status == 402:
                    att_tok = await self._resolve_402_attestation_token()
                    if att_tok:
                        hdrs = _apply_402_attestation_headers(hdrs, att_tok)
                    passthrough = True
                    await send({"type": "http.response.start", "status": status, "headers": hdrs})
                elif req_capped or status < 200 or status >= 300:
                    passthrough = True
                    await send(msg)
                else:
                    start_msg = {"type": "http.response.start", "status": status, "headers": hdrs}
                return

            if mtype == "http.response.body":
                if passthrough or start_msg is None:
                    await send(msg)
                    return
                body_part = bytes(msg.get("body") or b"")
                more_body = bool(msg.get("more_body", False))
                if res_total + len(body_part) > MAX_ASGI_CAPTURE_BYTES:
                    passthrough = True
                    await send(start_msg)
                    for prev in res_chunks:
                        await send({"type": "http.response.body", "body": prev, "more_body": True})
                    res_chunks.clear()
                    await send(msg)
                    return

                res_chunks.append(body_part)
                res_total += len(body_part)
                if more_body:
                    return

                full_res_bytes = b"".join(res_chunks)
                hdrs = list(start_msg["headers"])
                try:
                    res_headers_map = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in hdrs}
                    ct_raw = res_headers_map.get("content-type", "").split(";")[0].strip().lower()
                    json_mode = _is_json_ct(ct_raw)
                    skip_sign = False
                    if json_mode:
                        try:
                            output_for_issue: Any = json.loads(full_res_bytes.decode("utf-8"))
                            canon_mode = "jcs-sha256"
                        except Exception:
                            if not ct_raw:
                                output_for_issue = full_res_bytes
                                canon_mode = "raw-sha256"
                            else:
                                skip_sign = True
                    else:
                        output_for_issue = full_res_bytes
                        canon_mode = "raw-sha256"

                    if not skip_sign:
                        req_headers = {
                            bytes(k).decode("latin-1").lower(): bytes(v).decode("latin-1")
                            for k, v in (scope.get("headers") or [])
                        }
                        pay_sig = req_headers.get("payment-signature") or req_headers.get("x-payment") or ""
                        pay_res = res_headers_map.get("payment-response") or res_headers_map.get("x-payment-response") or ""
                        pay_req = res_headers_map.get("payment-required") or ""
                        parsed_x402 = parse_x402_headers(
                            payment_signature=pay_sig,
                            payment_response=pay_res,
                            payment_required=pay_req,
                        )
                        parsed_mpp = parse_mpp_headers(req_headers, res_headers_map)
                        use_mpp = bool(parsed_mpp["isMpp"] and not pay_sig and not pay_res)
                        tx_hash = parsed_mpp["txHash"] if use_mpp else parsed_x402["txHash"]

                        default_settlement = dict(self.payment_defaults.get("settlement") or {})
                        eff_payload_tok = pay_sig or (parsed_mpp["mppCredentialRaw"] if use_mpp and parsed_mpp.get("mppCredentialRaw") else "none")
                        payment_cfg: dict[str, Any] = {
                            "scheme": (parsed_mpp["scheme"] if use_mpp else parsed_x402["scheme"]) or "x402",
                            "network": (parsed_mpp["network"] if use_mpp else parsed_x402["network"]) or "eip155:8453",
                            "asset": (parsed_mpp["asset"] if use_mpp else parsed_x402["asset"]) or "USDC",
                            "amountAtomic": parsed_x402["amountAtomic"] or "0",
                            "amountDisplay": parsed_x402["amountDisplay"] or "0",
                            "paymentPayload": eff_payload_tok,
                        }
                        if parsed_x402["payer"]:
                            payment_cfg["payer"] = parsed_x402["payer"]
                        if parsed_x402["payTo"]:
                            payment_cfg["payTo"] = parsed_x402["payTo"]
                        if pay_req:
                            payment_cfg["paymentRequirements"] = pay_req
                        payment_cfg.update(self.payment_defaults)
                        settle_status = (
                            "failed"
                            if (parsed_mpp["settlementFailed"] if use_mpp else parsed_x402.get("settlementFailed"))
                            else (
                                "claimed_not_checked"
                                if tx_hash
                                else (
                                    "verify_only"
                                    if (pay_sig or (use_mpp and (parsed_mpp["hasUpstreamMppReceipt"] or parsed_mpp.get("mppCredentialRaw"))))
                                    else "not_required"
                                )
                            )
                        )
                        payment_cfg["settlement"] = {
                            "status": settle_status,
                            "transactionHash": tx_hash,
                            "checkedByVerifier": False,
                            **default_settlement,
                        }

                        method = str(scope.get("method") or "GET").upper()
                        resource = self._resolve_resource(scope, req_headers)
                        req_body_bytes = b"".join(req_chunks)
                        mime = ct_raw or ("application/json" if canon_mode == "jcs-sha256" else "application/octet-stream")
                        issued = issue_receipt(
                            private_key=self._seed,
                            issuer=self.issuer,
                            service={"name": self.service_name, "resource": resource, "method": method},
                            request={
                                "method": method,
                                "resource": resource,
                                "body": req_body_bytes if req_body_bytes else "",
                            },
                            payment=payment_cfg,
                            output=output_for_issue,
                            mime_type=mime,
                            canonicalization=canon_mode,
                            status_code=start_msg["status"],
                            evidence=parsed_mpp["evidence"] if use_mpp and parsed_mpp.get("evidence") else None,
                        )
                        hdr_val_bytes = issued["receiptHeader"].encode("ascii")
                        if not parsed_mpp.get("hasUpstreamMppReceipt"):
                            hdrs.append((STANDARD_RECEIPT_HEADER_NAME.encode("ascii"), hdr_val_bytes))
                        hdrs.append((RECEIPT_HEADER_NAME.encode("ascii"), hdr_val_bytes))
                        expose_idx = next(
                            (i for i, (k, _) in enumerate(hdrs) if k.lower() == b"access-control-expose-headers"),
                            None,
                        )
                        expose_pair = "Payment-Receipt, X-Paxiom-Receipt"
                        if expose_idx is None:
                            hdrs.append((b"access-control-expose-headers", expose_pair.encode("ascii")))
                        else:
                            cur_exp = hdrs[expose_idx][1].decode("latin-1")
                            parts = [p.strip() for p in cur_exp.split(",") if p.strip()]
                            lower_parts = {p.lower() for p in parts}
                            for hname in ("Payment-Receipt", "X-Paxiom-Receipt"):
                                if hname.lower() not in lower_parts:
                                    parts.append(hname)
                            hdrs[expose_idx] = (hdrs[expose_idx][0], ", ".join(parts).encode("latin-1"))

                        if callable(self.on_receipt):
                            try:
                                self.on_receipt(issued["receipt"])
                            except Exception:
                                pass
                except Exception:
                    pass

                await send({"type": "http.response.start", "status": start_msg["status"], "headers": hdrs})
                await send({"type": "http.response.body", "body": full_res_bytes, "more_body": False})
                return

            await send(msg)

        await self.app(scope, wrapped_receive, wrapped_send)
