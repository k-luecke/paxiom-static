"""Zero-dependency buyer client helpers matching standards/receipts/v0/src/client.mjs."""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from .attestation import (
    ATTESTATION_HEADER_NAME,
    ATTESTATION_VERSION,
    decode_attestation_header,
    encode_attestation_header,
    verify_trust_attestation,
)
from .canonicalize import sha256_hex
from .issue import decode_receipt_header
from .verify import verify_receipt
from .witness import encode_witness_token

STANDARD_RECEIPT_HEADER_NAME = "payment-receipt"
RECEIPT_HEADER_NAME = "x-paxiom-receipt"
DEFAULT_PAXIOM_API_URL = "https://api.paxiom.org"
PAXIOM_LIVE_VERIFIER_PUBLIC_KEY = "hsRfDKd2AWxv0KwTs3gsDLMY7nPtVGky1Tc6NWgSxIY="
PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS: tuple[str, ...] = (PAXIOM_LIVE_VERIFIER_PUBLIC_KEY,)
PAXIOM_TRUSTED_PUBLIC_KEYS: tuple[str, ...] = PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS

DEFAULT_CLIENT_TIMEOUT_SECONDS = 15.0
MAX_CLIENT_RESPONSE_BYTES = 1024 * 1024  # 1 MiB safety cap
MAX_KEYS_RESPONSE_BYTES = 64 * 1024  # 64 KiB cap for /.well-known key manifests
_ALLOWED_PREFLIGHT_METHODS = frozenset({"POST", "GET", "HEAD"})
_DEC_UINT_RE = re.compile(r"\A[0-9]+\Z")
_EVM_ADDRESS_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
_STRICT_BASE64_32_RE = re.compile(r"\A[A-Za-z0-9+/]{43}=\Z")
_SENTINEL = object()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(req.full_url, code, f"Refusing HTTP {code} redirect", headers, fp)


def _is_loopback_host(hostname: str | None) -> bool:
    bare = (hostname or "").strip("[]").lower()
    return bare in ("127.0.0.1", "localhost", "::1")


def resolve_safe_api_origin(raw_base_url: str = DEFAULT_PAXIOM_API_URL) -> str:
    if not isinstance(raw_base_url, str) or not raw_base_url.strip():
        raise TypeError("base_url must be a non-empty URL string")
    parsed = urllib.parse.urlsplit(raw_base_url.strip())
    if not parsed.scheme or not parsed.netloc or not parsed.hostname:
        raise TypeError(f"Invalid base_url: {raw_base_url}")
    if parsed.username or parsed.password:
        raise TypeError("base_url must not contain embedded credentials")
    scheme = parsed.scheme.lower()
    if scheme != "https" and not (scheme == "http" and _is_loopback_host(parsed.hostname)):
        raise TypeError("base_url must use https:// (plaintext http:// is permitted only on loopback for local tests)")
    return f"{scheme}://{parsed.netloc}"


def _extract_header_value(response_or_headers: Any, header_name: str) -> str | None:
    if response_or_headers is None:
        return None
    target = getattr(response_or_headers, "headers", None)
    if target is None and isinstance(response_or_headers, dict):
        maybe_hdrs = response_or_headers.get("headers")
        target = maybe_hdrs if isinstance(maybe_hdrs, dict) else response_or_headers
    elif target is None:
        target = response_or_headers
    lower = header_name.lower()
    if isinstance(target, dict):
        for k, v in target.items():
            if str(k).lower() == lower and v is not None:
                return str(v[0]) if isinstance(v, (list, tuple)) and v else str(v)
        return None
    if hasattr(target, "items") and callable(target.items):
        for k, v in target.items():
            if str(k).lower() == lower and v is not None:
                return str(v)
    if hasattr(target, "get") and callable(target.get):
        val = target.get(header_name) or target.get(lower)
        return None if val is None else str(val)
    return None


def _decode_base64_json_object(raw: str | None) -> dict[str, Any] | None:
    if not raw or not isinstance(raw, str) or not raw.strip():
        return None
    trimmed = raw.strip()
    pad = "=" * ((4 - (len(trimmed) % 4)) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            parsed = json.loads(decoder(trimmed + pad).decode("utf-8"))
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            continue
    return None


def _default_urllib_request(
    url: str,
    headers: dict[str, str],
    body_bytes: bytes | None,
    timeout_seconds: float,
    max_bytes: int,
    method: str = "POST",
) -> tuple[int, dict[str, str], str]:
    opener = urllib.request.build_opener(_NoRedirectHandler)
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)

    def _read_bounded(stream: Any) -> str:
        raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"Response exceeded {max_bytes} bytes")
        return raw.decode("utf-8")

    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            status = int(getattr(resp, "status", 200))
            if 300 <= status < 400:
                raise RuntimeError(f"Refusing HTTP {status} redirect from endpoint")
            resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return status, resp_headers, _read_bounded(resp)
    except urllib.error.HTTPError as http_err:
        status = int(http_err.code)
        if 300 <= status < 400:
            raise RuntimeError(f"Refusing HTTP {status} redirect from endpoint") from http_err
        resp_headers = {str(k).lower(): str(v) for k, v in (http_err.headers.items() if http_err.headers else [])}
        body_text = _read_bounded(http_err.fp) if http_err.fp is not None else ""
        return status, resp_headers, body_text


def _default_urllib_transport(
    url: str,
    headers: dict[str, str],
    body_bytes: bytes,
    timeout_seconds: float,
    max_bytes: int,
) -> tuple[int, dict[str, str], str]:
    return _default_urllib_request(url, headers, body_bytes, timeout_seconds, max_bytes, method="POST")


def _build_json_headers(api_key: str | None, payment_header: str | None) -> dict[str, str]:
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "user-agent": "paxiom-receipts-python/0.10.0",
    }
    if api_key is not None and str(api_key).strip():
        headers["x-api-key"] = str(api_key).strip()
    if payment_header is not None and str(payment_header).strip():
        headers["payment-signature"] = str(payment_header).strip()
    return headers


def _extract_did_web_ed25519_keys(parsed: Any) -> list[dict[str, str]]:
    if not isinstance(parsed, dict) or not isinstance(parsed.get("verificationMethod"), list):
        return []
    out: list[dict[str, str]] = []
    b64u_re = re.compile(r"\A[A-Za-z0-9_-]{43}\Z")
    for vm in parsed["verificationMethod"]:
        if not isinstance(vm, dict) or not isinstance(vm.get("publicKeyJwk"), dict):
            continue
        jwk = vm["publicKeyJwk"]
        if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
            continue
        x_trim = jwk["x"].strip()
        if not b64u_re.match(x_trim):
            continue
        raw = base64.urlsafe_b64decode(x_trim + "=")
        if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != x_trim:
            continue
        pub_b64 = base64.b64encode(raw).decode("ascii")
        if not _STRICT_BASE64_32_RE.match(pub_b64):
            continue
        kid = jwk.get("kid").strip() if isinstance(jwk.get("kid"), str) and jwk.get("kid").strip() else ""
        if not kid and isinstance(vm.get("id"), str):
            vm_id = vm["id"]
            kid = vm_id.split("#", 1)[1] if "#" in vm_id else vm_id
        out.append({
            "keyId": kid or "did-web-ed25519",
            "algorithm": "ed25519",
            "publicKey": pub_b64,
        })
    return out


def discover_issuer_keys(
    origin_or_resource_url: str,
    *,
    timeout_seconds: float = DEFAULT_CLIENT_TIMEOUT_SECONDS,
    transport: Callable[[str, dict[str, str], bytes | None, float, int], tuple[int, dict[str, str], str]] | None = None,
    get_transport: Callable[[str, dict[str, str], float, int], tuple[int, dict[str, str], str]] | None = None,
) -> dict[str, Any]:
    """Discover authorized Ed25519 seller keys via /.well-known/x402-keys.json, W3C did:web (/.well-known/did.json), or /.well-known/paxiom-keys.json."""
    origin = resolve_safe_api_origin(origin_or_resource_url)
    eff_timeout = float(timeout_seconds) if timeout_seconds > 0 else DEFAULT_CLIENT_TIMEOUT_SECONDS
    for path in ("/.well-known/x402-keys.json", "/.well-known/did.json", "/.well-known/paxiom-keys.json"):
        url = f"{origin}{path}"
        if transport is not None:
            status, _hdrs, body_text = transport(
                url,
                {"accept": "application/json", "user-agent": "paxiom-receipts-python/0.10.0"},
                None,
                eff_timeout,
                MAX_KEYS_RESPONSE_BYTES,
            )
        elif get_transport is not None:
            status, _hdrs, body_text = get_transport(
                url,
                {"accept": "application/json", "user-agent": "paxiom-receipts-python/0.10.0"},
                eff_timeout,
                MAX_KEYS_RESPONSE_BYTES,
            )
        else:
            status, _hdrs, body_text = _default_urllib_request(
                url,
                {"accept": "application/json", "user-agent": "paxiom-receipts-python/0.10.0"},
                None,
                eff_timeout,
                MAX_KEYS_RESPONSE_BYTES,
                method="GET",
            )
        if status == 404:
            continue
        if status < 200 or status >= 300:
            return {"ok": False, "status": status, "origin": origin, "keysUrl": url, "keys": [], "publicKeys": []}
        try:
            parsed = json.loads(body_text)
        except Exception:
            return {"ok": False, "status": status, "origin": origin, "keysUrl": url, "keys": [], "publicKeys": []}
        raw_keys = parsed.get("keys") if isinstance(parsed, dict) and isinstance(parsed.get("keys"), list) else []
        manifest_keys = [
            k
            for k in raw_keys
            if isinstance(k, dict)
            and k.get("algorithm", "ed25519") == "ed25519"
            and isinstance(k.get("publicKey"), str)
            and bool(_STRICT_BASE64_32_RE.match(k["publicKey"]))
            and len(base64.b64decode(k["publicKey"])) == 32
        ]
        valid_keys = manifest_keys if manifest_keys else _extract_did_web_ed25519_keys(parsed)
        if path == "/.well-known/did.json" and not valid_keys:
            continue
        issuer_val = None
        if isinstance(parsed, dict):
            if isinstance(parsed.get("issuer"), str):
                issuer_val = parsed["issuer"]
            elif isinstance(parsed.get("id"), str):
                issuer_val = parsed["id"]
        return {
            "ok": len(valid_keys) > 0,
            "status": status,
            "origin": origin,
            "keysUrl": url,
            "issuer": issuer_val,
            "payTo": parsed.get("payTo") if isinstance(parsed, dict) and isinstance(parsed.get("payTo"), str) else None,
            "keys": valid_keys,
            "publicKeys": [k["publicKey"] for k in valid_keys],
        }
    return {"ok": False, "status": 404, "origin": origin, "keysUrl": None, "keys": [], "publicKeys": []}


def _decode_mpp_receipt_obj(raw_hdr: str | None) -> dict[str, Any] | None:
    parsed = _decode_base64_json_object(raw_hdr)
    if not parsed or parsed.get("receiptVersion"):
        return None
    if isinstance(parsed.get("status"), str) and (
        isinstance(parsed.get("method"), str) or isinstance(parsed.get("reference"), str)
    ):
        return parsed
    return None


def verify_response_receipt(
    response_or_headers: Any,
    *,
    output: Any = _SENTINEL,
    expected_issuer_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
    expected_pay_to: str | None = None,
    expected_payer: str | None = None,
    trusted_tx_receipt: Any = None,
    trusted_token: Any = None,
    trusted_token_address: str | None = None,
    expected_asset: str | None = None,
    trusted_tokens: Any = None,
    allow_routed_settlement: bool = True,
    min_confirmations: int | str | None = None,
    latest_block_number: int | str | None = None,
    trusted_verifier_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
    trusted_paxiom_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
) -> dict[str, Any]:
    """Inspect a response or headers mapping for Payment-Receipt or X-Paxiom-Receipt and verify offline. Never raises."""
    std_hdr = (_extract_header_value(response_or_headers, STANDARD_RECEIPT_HEADER_NAME) or "").strip()
    pax_hdr = (_extract_header_value(response_or_headers, RECEIPT_HEADER_NAME) or "").strip()
    if not std_hdr and not pax_hdr:
        return {
            "present": False,
            "valid": False,
            "trustState": None,
            "receipt": None,
            "verdict": None,
        }
    mpp_receipt: dict[str, Any] | None = None
    if std_hdr and pax_hdr and std_hdr != pax_hdr:
        mpp_receipt = _decode_mpp_receipt_obj(std_hdr)
        if mpp_receipt is None:
            return {
                "present": True,
                "valid": False,
                "trustState": "malformed_header",
                "receipt": None,
                "verdict": None,
                "error": "Conflicting Payment-Receipt and X-Paxiom-Receipt headers on response",
            }
        raw_hdr = pax_hdr
    elif std_hdr and not pax_hdr:
        maybe_mpp = _decode_mpp_receipt_obj(std_hdr)
        if maybe_mpp is not None:
            return {
                "present": False,
                "mppReceiptPresent": True,
                "mppReceipt": maybe_mpp,
                "valid": False,
                "trustState": None,
                "receipt": None,
                "verdict": None,
                "error": "Response contains an unsigned MPP Payment-Receipt without a Paxiom delivery proof (X-Paxiom-Receipt)",
            }
        raw_hdr = std_hdr
    else:
        raw_hdr = std_hdr or pax_hdr

    try:
        receipt = decode_receipt_header(raw_hdr)
    except Exception as err:
        return {
            "present": True,
            "valid": False,
            "trustState": "malformed_header",
            "receipt": None,
            "verdict": None,
            "error": str(err),
        }

    if mpp_receipt is not None:
        expected_mpp_hash = sha256_hex(std_hdr.encode("utf-8"))
        ev_list = receipt.get("payload", {}).get("evidence") or []
        settle_tx = receipt.get("payload", {}).get("payment", {}).get("settlement", {}).get("transactionHash")
        ref_str = str(mpp_receipt["reference"]).strip() if isinstance(mpp_receipt.get("reference"), str) else ""
        hash_matched = any(isinstance(e, dict) and e.get("hash") == expected_mpp_hash for e in ev_list)
        ref_matched = bool(
            ref_str
            and (
                any(isinstance(e, dict) and isinstance(e.get("uri"), str) and e["uri"].endswith(f":{ref_str}") for e in ev_list)
                or (isinstance(settle_tx, str) and settle_tx.lower() == ref_str.lower())
            )
        )
        if not hash_matched and not ref_matched:
            return {
                "present": True,
                "valid": False,
                "trustState": "settlement_failed",
                "receipt": receipt,
                "mppReceipt": mpp_receipt,
                "verdict": None,
                "error": "MPP Payment-Receipt header does not match signed X-Paxiom-Receipt evidence binding",
            }

    raw_trusted = trusted_verifier_public_keys if trusted_verifier_public_keys is not None else trusted_paxiom_public_keys
    trusted = raw_trusted if raw_trusted is not None else PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS

    kwargs: dict[str, Any] = {
        "expected_issuer_public_keys": expected_issuer_public_keys,
        "expected_pay_to": expected_pay_to,
        "expected_payer": expected_payer,
        "trusted_tx_receipt": trusted_tx_receipt,
        "trusted_token": trusted_token,
        "trusted_token_address": trusted_token_address,
        "expected_asset": expected_asset,
        "trusted_tokens": trusted_tokens,
        "allow_routed_settlement": allow_routed_settlement,
        "min_confirmations": min_confirmations,
        "latest_block_number": latest_block_number,
        "trusted_verifier_public_keys": trusted,
    }
    if output is not _SENTINEL:
        kwargs["output"] = output
    verdict = verify_receipt(receipt, **kwargs)
    res_out: dict[str, Any] = {
        "present": True,
        "valid": verdict["valid"],
        "trustState": verdict["trustState"],
        "checks": verdict["checks"],
        "receipt": receipt,
        "verdict": verdict,
    }
    if mpp_receipt is not None:
        res_out["mppReceipt"] = mpp_receipt
    return res_out


def preflight_x402(
    target_url: str,
    *,
    method: str = "POST",
    max_budget_atomic: str | int | None = None,
    expected_network: str | None = None,
    base_url: str = DEFAULT_PAXIOM_API_URL,
    api_key: str | None = None,
    payment_header: str | None = None,
    timeout_seconds: float = DEFAULT_CLIENT_TIMEOUT_SECONDS,
    trusted_verifier_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
    trusted_paxiom_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
    transport: Callable[[str, dict[str, str], bytes, float, int], tuple[int, dict[str, str], str]] | None = None,
) -> dict[str, Any]:
    if not isinstance(target_url, str) or not target_url.strip():
        raise TypeError("target_url must be a non-empty https:// URL string")
    parsed_target = urllib.parse.urlsplit(target_url.strip())
    if parsed_target.scheme.lower() != "https" or not parsed_target.hostname:
        raise TypeError("target_url must use https://")

    origin = resolve_safe_api_origin(base_url)
    method_upper = str(method).upper()
    if method_upper not in _ALLOWED_PREFLIGHT_METHODS:
        raise TypeError("method must be POST, GET, or HEAD")

    req_body: dict[str, Any] = {"url": target_url.strip(), "method": method_upper}
    if max_budget_atomic is not None and str(max_budget_atomic) != "":
        budget_str = str(max_budget_atomic)
        if not _DEC_UINT_RE.match(budget_str):
            raise TypeError("max_budget_atomic must be a non-negative base-10 integer string")
        req_body["maxBudgetAtomic"] = budget_str
    if expected_network is not None and str(expected_network) != "":
        req_body["expectedNetwork"] = str(expected_network)

    call_fn = transport or _default_urllib_transport
    status, resp_headers, body_text = call_fn(
        f"{origin}/v1/x402/preflight",
        _build_json_headers(api_key, payment_header),
        json.dumps(req_body).encode("utf-8"),
        float(timeout_seconds) if timeout_seconds > 0 else DEFAULT_CLIENT_TIMEOUT_SECONDS,
        MAX_CLIENT_RESPONSE_BYTES,
    )
    if 300 <= status < 400:
        raise RuntimeError(f"Refusing HTTP {status} redirect from Paxiom verifier endpoint")
    if len(body_text.encode("utf-8")) > MAX_CLIENT_RESPONSE_BYTES:
        raise ValueError(f"Verifier response exceeded {MAX_CLIENT_RESPONSE_BYTES} bytes")

    try:
        body_json = json.loads(body_text) if body_text else None
    except Exception:
        body_json = None

    if status == 402:
        hdr_challenge = _decode_base64_json_object(_extract_header_value(resp_headers, "payment-required"))
        return {
            "ok": False,
            "status": 402,
            "paymentRequired": True,
            "challenge": hdr_challenge or body_json,
            "report": None,
            "receiptVerification": None,
            "paymentResponse": None,
        }

    if status < 200 or status >= 300 or not isinstance(body_json, dict):
        err_obj = body_json.get("error") if isinstance(body_json, dict) else None
        return {
            "ok": False,
            "status": status,
            "paymentRequired": False,
            "error": err_obj or {"code": "preflight_http_error", "message": f"HTTP {status}"},
            "report": None,
            "receiptVerification": None,
            "paymentResponse": None,
        }

    raw_trusted = trusted_verifier_public_keys if trusted_verifier_public_keys is not None else trusted_paxiom_public_keys
    receipt_ver = verify_response_receipt(
        resp_headers,
        output=body_json,
        trusted_verifier_public_keys=raw_trusted,
    )
    pay_resp = _decode_base64_json_object(
        _extract_header_value(resp_headers, "payment-response")
        or _extract_header_value(resp_headers, "x-payment-response")
    )
    return {
        "ok": True,
        "status": status,
        "paymentRequired": False,
        "verdict": body_json.get("verdict"),
        "riskLevel": body_json.get("riskLevel"),
        "report": body_json,
        "receiptVerification": receipt_ver,
        "paymentResponse": pay_resp,
    }


def verify_receipt_live(
    receipt: dict[str, Any],
    *,
    output: Any = _SENTINEL,
    expected_pay_to: str | None = None,
    expected_payer: str | None = None,
    trusted_token: Any = None,
    trusted_token_address: str | None = None,
    expected_asset: str | None = None,
    allow_routed_settlement: bool | None = None,
    include_settlement_proof: bool | None = None,
    base_url: str = DEFAULT_PAXIOM_API_URL,
    api_key: str | None = None,
    payment_header: str | None = None,
    timeout_seconds: float = DEFAULT_CLIENT_TIMEOUT_SECONDS,
    trusted_verifier_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
    trusted_paxiom_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
    transport: Callable[[str, dict[str, str], bytes, float, int], tuple[int, dict[str, str], str]] | None = None,
) -> dict[str, Any]:
    if not isinstance(receipt, dict):
        raise TypeError("receipt must be a parsed paxiom.receipt.v0 dict")

    origin = resolve_safe_api_origin(base_url)
    req_body: dict[str, Any] = {"receipt": receipt}
    has_output = output is not _SENTINEL
    if has_output:
        req_body["output"] = output
    if expected_pay_to is not None and str(expected_pay_to) != "":
        pay_to_str = str(expected_pay_to)
        if not _EVM_ADDRESS_RE.match(pay_to_str):
            raise TypeError("expected_pay_to must be a 0x-prefixed 20-byte EVM hex address")
        req_body["expectedPayTo"] = pay_to_str
    if expected_payer is not None and str(expected_payer) != "":
        payer_str = str(expected_payer)
        if not _EVM_ADDRESS_RE.match(payer_str):
            raise TypeError("expected_payer must be a 0x-prefixed 20-byte EVM hex address")
        req_body["expectedPayer"] = payer_str
    if include_settlement_proof is not None:
        req_body["includeSettlementProof"] = bool(include_settlement_proof)
    if trusted_token is not None and trusted_token != "":
        req_body["trustedToken"] = trusted_token
    if trusted_token_address is not None and str(trusted_token_address).strip() != "":
        tok_str = str(trusted_token_address).strip()
        if not _EVM_ADDRESS_RE.match(tok_str):
            raise TypeError("trusted_token_address must be a 0x-prefixed 20-byte EVM hex address")
        req_body["trustedTokenAddress"] = tok_str
    if expected_asset is not None and str(expected_asset).strip() != "":
        req_body["expectedAsset"] = str(expected_asset).strip()
    if allow_routed_settlement is not None:
        req_body["allowRoutedSettlement"] = bool(allow_routed_settlement)

    call_fn = transport or _default_urllib_transport
    status, resp_headers, body_text = call_fn(
        f"{origin}/v1/receipt/verify-live",
        _build_json_headers(api_key, payment_header),
        json.dumps(req_body).encode("utf-8"),
        float(timeout_seconds) if timeout_seconds > 0 else DEFAULT_CLIENT_TIMEOUT_SECONDS,
        MAX_CLIENT_RESPONSE_BYTES,
    )
    if 300 <= status < 400:
        raise RuntimeError(f"Refusing HTTP {status} redirect from Paxiom verifier endpoint")
    if len(body_text.encode("utf-8")) > MAX_CLIENT_RESPONSE_BYTES:
        raise ValueError(f"Verifier response exceeded {MAX_CLIENT_RESPONSE_BYTES} bytes")

    try:
        body_json = json.loads(body_text) if body_text else None
    except Exception:
        body_json = None

    if status == 402:
        hdr_challenge = _decode_base64_json_object(_extract_header_value(resp_headers, "payment-required"))
        return {
            "ok": False,
            "status": 402,
            "paymentRequired": True,
            "challenge": hdr_challenge or body_json,
            "result": None,
            "counterAttestedReceipt": None,
            "counterAttestedVerification": None,
            "paymentResponse": None,
        }

    if status < 200 or status >= 300 or not isinstance(body_json, dict):
        err_obj = body_json.get("error") if isinstance(body_json, dict) else None
        return {
            "ok": False,
            "status": status,
            "paymentRequired": False,
            "error": err_obj or {"code": "verify_live_http_error", "message": f"HTTP {status}"},
            "result": None,
            "counterAttestedReceipt": None,
            "counterAttestedVerification": None,
            "paymentResponse": None,
        }

    raw_trusted = trusted_verifier_public_keys if trusted_verifier_public_keys is not None else trusted_paxiom_public_keys
    trusted = raw_trusted if raw_trusted is not None else PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS
    counter_rcpt = body_json.get("counterAttestedReceipt")
    counter_ver = (
        (
            verify_receipt(counter_rcpt, output=output, trusted_verifier_public_keys=trusted)
            if has_output
            else verify_receipt(counter_rcpt, trusted_verifier_public_keys=trusted)
        )
        if isinstance(counter_rcpt, dict)
        else None
    )
    pay_resp = _decode_base64_json_object(
        _extract_header_value(resp_headers, "payment-response")
        or _extract_header_value(resp_headers, "x-payment-response")
    )
    return {
        "ok": True,
        "status": status,
        "paymentRequired": False,
        "valid": bool(body_json.get("valid")),
        "trustState": body_json.get("trustState"),
        "result": body_json,
        "counterAttestedReceipt": counter_rcpt,
        "counterAttestedVerification": counter_ver,
        "paymentResponse": pay_resp,
    }


def _execute_request_with_opener(
    url: str,
    headers: dict[str, str],
    body_bytes: bytes | None,
    timeout_seconds: float,
    max_bytes: int,
    *,
    method: str = "GET",
    opener: Any = None,
) -> tuple[int, dict[str, str], str]:
    if opener is None:
        return _default_urllib_request(url, headers, body_bytes, timeout_seconds, max_bytes, method=method)

    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)

    def _read_bounded(stream: Any) -> str:
        raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"Response exceeded {max_bytes} bytes")
        return raw.decode("utf-8")

    def _hdr_map(obj: Any) -> dict[str, str]:
        raw_h = getattr(obj, "headers", None)
        if isinstance(raw_h, dict):
            return {str(k).lower(): str(v) for k, v in raw_h.items() if v is not None}
        if raw_h is not None and hasattr(raw_h, "items"):
            return {str(k).lower(): str(v) for k, v in raw_h.items() if v is not None}
        return {}

    try:
        ctx = opener.open(req, timeout=timeout_seconds) if hasattr(opener, "open") and callable(opener.open) else opener(req, timeout=timeout_seconds)
        with ctx as resp:
            status = int(getattr(resp, "status", getattr(resp, "code", 200)))
            if 300 <= status < 400:
                raise RuntimeError(f"Refusing HTTP {status} redirect from Paxiom endpoint")
            return status, _hdr_map(resp), _read_bounded(resp)
    except urllib.error.HTTPError as http_err:
        status = int(http_err.code)
        if 300 <= status < 400:
            raise RuntimeError(f"Refusing HTTP {status} redirect from Paxiom endpoint") from http_err
        body_text = _read_bounded(http_err.fp) if http_err.fp is not None else ""
        return status, _hdr_map(http_err), body_text


def _execute_get_with_opener(
    url: str,
    headers: dict[str, str],
    timeout_seconds: float,
    max_bytes: int,
    opener: Any = None,
) -> tuple[int, dict[str, str], str]:
    return _execute_request_with_opener(
        url,
        headers,
        None,
        timeout_seconds,
        max_bytes,
        method="GET",
        opener=opener,
    )


def get_seller_reputation(
    *,
    origin: str | None = None,
    pay_to: str | None = None,
    api_url: str = DEFAULT_PAXIOM_API_URL,
    timeout_ms: int = 10000,
    opener: Any = None,
    api_key: str | None = None,
    trusted_attester_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
    allow_loopback_http: bool = False,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Query `GET /v1/reputation` with SSRF-safe URL resolution and offline attestation verification."""
    norm_origin: str | None = None
    if origin is not None and str(origin).strip():
        norm_origin = resolve_safe_api_origin(str(origin).strip()).lower()

    clean_pay_to: str | None = None
    if pay_to is not None and str(pay_to).strip():
        clean_pay_to = str(pay_to).strip()
        if re.search(r"\s", clean_pay_to):
            raise TypeError("pay_to must not contain whitespace")

    if not norm_origin and not clean_pay_to:
        raise TypeError("get_seller_reputation requires origin and/or pay_to")

    api_origin = resolve_safe_api_origin(api_url)
    params: dict[str, str] = {}
    if norm_origin:
        params["origin"] = norm_origin
    if clean_pay_to:
        params["payTo"] = clean_pay_to
    target_url = f"{api_origin}/v1/reputation?{urllib.parse.urlencode(params)}"

    req_headers: dict[str, str] = {
        "accept": "application/json",
        "user-agent": "paxiom-receipts-python/0.10.0",
    }
    if api_key is not None and str(api_key).strip():
        req_headers["x-api-key"] = str(api_key).strip()

    eff_timeout_sec = max(0.1, float(timeout_ms) / 1000.0) if timeout_ms and timeout_ms > 0 else DEFAULT_CLIENT_TIMEOUT_SECONDS
    status, resp_headers, body_text = _execute_get_with_opener(
        target_url,
        req_headers,
        eff_timeout_sec,
        MAX_CLIENT_RESPONSE_BYTES,
        opener=opener,
    )
    if 300 <= status < 400:
        raise RuntimeError(f"Refusing HTTP {status} redirect from Paxiom reputation endpoint")

    try:
        body_json = json.loads(body_text) if body_text else None
    except Exception:
        body_json = None

    if status < 200 or status >= 300 or not isinstance(body_json, dict):
        err_obj = (
            body_json.get("error")
            if isinstance(body_json, dict) and isinstance(body_json.get("error"), dict)
            else {"code": "reputation_http_error", "message": f"HTTP {status}"}
        )
        return {
            "ok": False,
            "status": status,
            "error": err_obj,
            "reputation": None,
            "attestation": None,
            "attestationToken": None,
            "attestationVerification": None,
        }

    raw_att: Any = (
        body_json.get("attestation")
        or body_json.get("attestationToken")
        or body_json.get("attestationHeader")
        or (body_json if body_json.get("attestationVersion") == ATTESTATION_VERSION else None)
        or _extract_header_value(resp_headers, ATTESTATION_HEADER_NAME)
    )
    att_obj: dict[str, Any] | None = None
    att_tok: str | None = None
    att_ver: dict[str, Any] | None = None

    if isinstance(raw_att, dict):
        att_obj = raw_att
        att_tok = encode_attestation_header(raw_att)
    elif isinstance(raw_att, str) and raw_att.strip():
        att_tok = raw_att.strip()
        att_obj = decode_attestation_header(att_tok)

    if att_tok is not None:
        eff_allow_loopback = allow_loopback_http or bool(norm_origin and norm_origin.startswith("http://"))
        att_ver = verify_trust_attestation(
            att_tok,
            expected_origin=norm_origin,
            expected_pay_to=clean_pay_to,
            trusted_attester_public_keys=trusted_attester_public_keys,
            allow_loopback_http=eff_allow_loopback,
            now_ms=now_ms,
        )

    rep_summary = body_json["reputation"] if isinstance(body_json.get("reputation"), dict) else body_json

    return {
        **(rep_summary if isinstance(rep_summary, dict) else {}),
        **body_json,
        "ok": bool(body_json.get("ok", True)),
        "status": status,
        "reputation": rep_summary,
        "attestation": att_obj,
        "attestationToken": att_tok,
        "attestationVerification": att_ver,
    }


def submit_fraud_proof(
    *,
    origin: str,
    receipt: dict[str, Any] | None = None,
    observed_body_bytes: bytes | bytearray | memoryview | None = None,
    observed_body_base64: str | None = None,
    observed_output: Any = _SENTINEL,
    witness_token: str | dict[str, Any] | None = None,
    buyer_recipient: str | None = None,
    fraud_evidence: dict[str, Any] | None = None,
    api_url: str = DEFAULT_PAXIOM_API_URL,
    api_key: str | None = None,
    timeout_ms: int = 10000,
    opener: Any = None,
) -> dict[str, Any]:
    """Submit a cryptographic delivery fraud proof to `POST /v1/reputation/fraud-proof` with SSRF-safe URL resolution."""
    if not isinstance(origin, str) or not origin.strip():
        raise TypeError("submit_fraud_proof requires a non-empty seller origin URL")
    norm_origin = resolve_safe_api_origin(origin.strip()).lower()

    if receipt is not None and not isinstance(receipt, dict):
        raise TypeError("receipt must be a parsed paxiom.receipt.v0 dict")
    if fraud_evidence is not None and not isinstance(fraud_evidence, dict):
        raise TypeError("fraud_evidence must be a dict")
    if receipt is None and fraud_evidence is None:
        raise TypeError("submit_fraud_proof requires receipt and/or fraud_evidence")

    req_body: dict[str, Any] = {"origin": norm_origin}
    if receipt is not None:
        req_body["receipt"] = receipt

    if observed_body_bytes is not None:
        if not isinstance(observed_body_bytes, (bytes, bytearray, memoryview)):
            raise TypeError("observed_body_bytes must be bytes, bytearray, or memoryview")
        req_body["observedBodyBase64"] = base64.b64encode(bytes(observed_body_bytes)).decode("ascii")
    elif observed_body_base64 is not None:
        if not isinstance(observed_body_base64, str):
            raise TypeError("observed_body_base64 must be an RFC 4648 base64 string")
        trimmed_b64 = observed_body_base64.strip()
        if trimmed_b64 == "":
            req_body["observedBodyBase64"] = ""
        else:
            if len(trimmed_b64) % 4 != 0 or not re.match(r"\A[A-Za-z0-9+/]+={0,2}\Z", trimmed_b64):
                raise TypeError("observed_body_base64 must be valid RFC 4648 base64")
            try:
                raw_obs = base64.b64decode(trimmed_b64, validate=True)
            except Exception as exc:
                raise TypeError("observed_body_base64 must be valid RFC 4648 base64") from exc
            req_body["observedBodyBase64"] = base64.b64encode(raw_obs).decode("ascii")

    if observed_output is not _SENTINEL:
        if isinstance(observed_output, (bytes, bytearray, memoryview)):
            req_body.setdefault("observedBodyBase64", base64.b64encode(bytes(observed_output)).decode("ascii"))
        else:
            req_body["observedOutput"] = observed_output

    if witness_token is not None:
        if isinstance(witness_token, dict):
            req_body["witnessToken"] = encode_witness_token(witness_token)
        elif isinstance(witness_token, str):
            if witness_token.strip():
                req_body["witnessToken"] = witness_token.strip()
        else:
            raise TypeError("witness_token must be a base64url string or paxiom.witness.v0 dict")

    if buyer_recipient is not None and str(buyer_recipient).strip():
        clean_buyer = str(buyer_recipient).strip()
        if not _EVM_ADDRESS_RE.match(clean_buyer):
            raise TypeError("buyer_recipient must be a 0x-prefixed 20-byte EVM hex address")
        req_body["buyerRecipient"] = clean_buyer

    if fraud_evidence is not None:
        req_body["fraudEvidence"] = fraud_evidence

    api_origin = resolve_safe_api_origin(api_url)
    eff_timeout_sec = max(0.1, float(timeout_ms) / 1000.0) if timeout_ms and timeout_ms > 0 else DEFAULT_CLIENT_TIMEOUT_SECONDS
    status, _resp_headers, body_text = _execute_request_with_opener(
        f"{api_origin}/v1/reputation/fraud-proof",
        _build_json_headers(api_key, None),
        json.dumps(req_body).encode("utf-8"),
        eff_timeout_sec,
        MAX_CLIENT_RESPONSE_BYTES,
        method="POST",
        opener=opener,
    )
    if 300 <= status < 400:
        raise RuntimeError(f"Refusing HTTP {status} redirect from Paxiom fraud-proof endpoint")

    try:
        body_json = json.loads(body_text) if body_text else None
    except Exception:
        body_json = None

    if status < 200 or status >= 300 or not isinstance(body_json, dict):
        err_obj = (
            body_json.get("error")
            if isinstance(body_json, dict) and isinstance(body_json.get("error"), dict)
            else {"code": "fraud_proof_http_error", "message": f"HTTP {status}"}
        )
        return {
            "ok": False,
            "status": status,
            "slashed": False,
            "disputeRecorded": False,
            "reasonCode": None,
            "voucherSkippedReason": None,
            "refundVoucher": None,
            "reputation": None,
            "result": body_json if isinstance(body_json, dict) else None,
            "error": err_obj,
        }

    voucher = body_json.get("refundVoucher") if isinstance(body_json.get("refundVoucher"), dict) else None
    rep = body_json.get("reputation") if isinstance(body_json.get("reputation"), dict) else None
    err_obj = body_json.get("error") if isinstance(body_json.get("error"), dict) else None
    reason_code = body_json.get("reasonCode") if isinstance(body_json.get("reasonCode"), str) else None
    voucher_skipped = (
        body_json.get("voucherSkippedReason")
        if isinstance(body_json.get("voucherSkippedReason"), str)
        else None
    )
    return {
        "ok": bool(body_json.get("ok", True)),
        "status": status,
        "slashed": bool(body_json.get("slashed", False)),
        "disputeRecorded": bool(body_json.get("disputeRecorded", False)),
        "reasonCode": reason_code,
        "voucherSkippedReason": voucher_skipped,
        "refundVoucher": voucher,
        "reputation": rep,
        "result": body_json,
        "error": err_obj,
    }


def get_bond_status(
    *,
    origin: str | None = None,
    pay_to: str | None = None,
    api_url: str = DEFAULT_PAXIOM_API_URL,
    api_key: str | None = None,
    timeout_ms: int = 10000,
    opener: Any = None,
) -> dict[str, Any]:
    """Query `GET /v1/bonds/status` with SSRF-safe URL resolution."""
    norm_origin: str | None = None
    if origin is not None and str(origin).strip():
        norm_origin = resolve_safe_api_origin(str(origin).strip()).lower()

    clean_pay_to: str | None = None
    if pay_to is not None and str(pay_to).strip():
        clean_pay_to = str(pay_to).strip()
        if re.search(r"\s", clean_pay_to):
            raise TypeError("pay_to must not contain whitespace")

    if not norm_origin and not clean_pay_to:
        raise TypeError("get_bond_status requires origin and/or pay_to")

    api_origin = resolve_safe_api_origin(api_url)
    params: dict[str, str] = {}
    if norm_origin:
        params["origin"] = norm_origin
    if clean_pay_to:
        params["payTo"] = clean_pay_to
    target_url = f"{api_origin}/v1/bonds/status?{urllib.parse.urlencode(params)}"

    req_headers: dict[str, str] = {
        "accept": "application/json",
        "user-agent": "paxiom-receipts-python/0.10.0",
    }
    if api_key is not None and str(api_key).strip():
        req_headers["x-api-key"] = str(api_key).strip()

    eff_timeout_sec = max(0.1, float(timeout_ms) / 1000.0) if timeout_ms and timeout_ms > 0 else DEFAULT_CLIENT_TIMEOUT_SECONDS
    status, _resp_headers, body_text = _execute_request_with_opener(
        target_url,
        req_headers,
        None,
        eff_timeout_sec,
        MAX_CLIENT_RESPONSE_BYTES,
        method="GET",
        opener=opener,
    )
    if 300 <= status < 400:
        raise RuntimeError(f"Refusing HTTP {status} redirect from Paxiom bond status endpoint")

    try:
        body_json = json.loads(body_text) if body_text else None
    except Exception:
        body_json = None

    if status < 200 or status >= 300 or not isinstance(body_json, dict):
        err_obj = (
            body_json.get("error")
            if isinstance(body_json, dict) and isinstance(body_json.get("error"), dict)
            else {"code": "bond_status_http_error", "message": f"HTTP {status}"}
        )
        return {
            "ok": False,
            "status": status,
            "origin": norm_origin,
            "payTo": clean_pay_to,
            "bonded": False,
            "tier": None,
            "bondedMaxPerCallAtomic": "0",
            "availableBondAtomic": None,
            "bond": None,
            "result": body_json if isinstance(body_json, dict) else None,
            "error": err_obj,
        }

    ok_flag = bool(body_json.get("ok", True))
    bond_summary = body_json["bond"] if isinstance(body_json.get("bond"), dict) else body_json
    tier_val = (
        bond_summary.get("tier")
        if isinstance(bond_summary.get("tier"), str)
        else (body_json.get("tier") if isinstance(body_json.get("tier"), str) else None)
    )
    raw_max_val = (
        bond_summary["bondedMaxPerCallAtomic"]
        if bond_summary.get("bondedMaxPerCallAtomic") is not None
        else (body_json["bondedMaxPerCallAtomic"] if body_json.get("bondedMaxPerCallAtomic") is not None else "0")
    )
    max_per_call_str = str(raw_max_val).strip()
    cap_positive = bool(_DEC_UINT_RE.match(max_per_call_str) and int(max_per_call_str, 10) > 0)
    raw_avail = (
        bond_summary.get("availableBondAtomic")
        if bond_summary.get("availableBondAtomic") is not None
        else (
            bond_summary.get("availableAtomic")
            if bond_summary.get("availableAtomic") is not None
            else bond_summary.get("collateralAtomic")
        )
    )
    avail_str = str(raw_avail) if raw_avail is not None else None
    is_bonded = bool(
        ok_flag
        and (
            bond_summary.get("bonded") is True
            or body_json.get("bonded") is True
            or tier_val == "bonded"
            or cap_positive
        )
    )
    err_obj = (
        None
        if ok_flag
        else (
            body_json.get("error")
            if isinstance(body_json.get("error"), dict)
            else {"code": "bond_status_http_error", "message": f"HTTP {status}"}
        )
    )
    return {
        **(bond_summary if isinstance(bond_summary, dict) else {}),
        **body_json,
        "ok": ok_flag,
        "status": status,
        "origin": bond_summary.get("origin") or body_json.get("origin") or norm_origin,
        "payTo": bond_summary.get("payTo") or body_json.get("payTo") or clean_pay_to,
        "bonded": is_bonded,
        "tier": tier_val,
        "bondedMaxPerCallAtomic": max_per_call_str,
        "availableBondAtomic": avail_str,
        "bond": bond_summary if ok_flag else None,
        "result": body_json,
        "error": err_obj,
    }


def get_ratings_summary(
    *,
    base_url: str = DEFAULT_PAXIOM_API_URL,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Fetch the empirical x402 seller ratings macro summary (GET /v1/ratings/summary)."""
    origin = resolve_safe_api_origin(base_url)
    status, _hdrs, body = _http_request(
        "GET",
        f"{origin}/v1/ratings/summary",
        headers={"accept": "application/json", "user-agent": "paxiom-receipts-python/0.10.0"},
        timeout=timeout,
    )
    parsed = _safe_json_loads(body)
    return {"ok": status == 200 and bool(isinstance(parsed, dict) and parsed.get("ok")), "status": status, "summary": parsed}


def get_seller_rating(
    *,
    domain: str | None = None,
    origin: str | None = None,
    pay_to: str | None = None,
    base_url: str = DEFAULT_PAXIOM_API_URL,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Look up an empirical x402 seller rating by domain, origin, or payTo wallet (GET /v1/ratings/seller)."""
    params: dict[str, str] = {}
    if isinstance(domain, str) and domain.strip():
        params["domain"] = domain.strip()
    if isinstance(origin, str) and origin.strip():
        params["origin"] = origin.strip()
    if isinstance(pay_to, str) and pay_to.strip():
        params["payTo"] = pay_to.strip()
    if not params:
        raise ValueError("get_seller_rating requires domain, origin, or pay_to")
    api_origin = resolve_safe_api_origin(base_url)
    qs = urllib.parse.urlencode(params)
    status, _hdrs, body = _http_request(
        "GET",
        f"{api_origin}/v1/ratings/seller?{qs}",
        headers={"accept": "application/json", "user-agent": "paxiom-receipts-python/0.10.0"},
        timeout=timeout,
    )
    parsed = _safe_json_loads(body)
    return {
        "ok": status == 200 and bool(isinstance(parsed, dict) and parsed.get("ok")),
        "found": bool(isinstance(parsed, dict) and parsed.get("found")),
        "status": status,
        "matchType": parsed.get("matchType") if isinstance(parsed, dict) else None,
        "rating": parsed.get("rating") if isinstance(parsed, dict) else None,
        "raw": parsed,
    }


def get_ratings_leaderboard(
    *,
    grade: str | None = None,
    flag: str | None = None,
    cohort: str | None = None,
    sort: str = "score",
    limit: int = 40,
    offset: int = 0,
    base_url: str = DEFAULT_PAXIOM_API_URL,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Query the empirical x402 seller ratings leaderboard (GET /v1/ratings/leaderboard)."""
    params: dict[str, str] = {"sort": str(sort), "limit": str(limit), "offset": str(offset)}
    if isinstance(grade, str) and grade.strip():
        params["grade"] = grade.strip()
    if isinstance(flag, str) and flag.strip():
        params["flag"] = flag.strip()
    if isinstance(cohort, str) and cohort.strip():
        params["cohort"] = cohort.strip()
    api_origin = resolve_safe_api_origin(base_url)
    qs = urllib.parse.urlencode(params)
    status, _hdrs, body = _http_request(
        "GET",
        f"{api_origin}/v1/ratings/leaderboard?{qs}",
        headers={"accept": "application/json", "user-agent": "paxiom-receipts-python/0.10.0"},
        timeout=timeout,
    )
    parsed = _safe_json_loads(body)
    return {
        "ok": status == 200 and bool(isinstance(parsed, dict) and parsed.get("ok")),
        "status": status,
        "totalMatched": parsed.get("totalMatched", 0) if isinstance(parsed, dict) else 0,
        "count": parsed.get("count", 0) if isinstance(parsed, dict) else 0,
        "sellers": parsed.get("sellers", []) if isinstance(parsed, dict) else [],
        "raw": parsed,
    }
