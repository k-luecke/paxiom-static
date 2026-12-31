"""Zero-dependency Buyer Policy Firewall (Gate 1) & AuthCaptureEscrow Delivery Arbiter (Gate 2)."""
from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
import urllib.error
from urllib.parse import urlsplit
import urllib.request

from .attestation import (
    ATTESTATION_HEADER_NAME,
    PAYMENT_ATTESTATION_HEADER_NAME,
    encode_attestation_header,
    verify_trust_attestation,
)
from .canonicalize import hash_canonical, sha256_hex
from .client import DEFAULT_PAXIOM_API_URL, resolve_safe_api_origin, submit_fraud_proof
from .issue import decode_receipt_header
from .proofs import find_canonical_evm_token, parse_caip19_erc20_asset, resolve_expected_evm_token
from .verify import verify_receipt
from .witness import verify_delivery_witness

DEC_UINT_RE = re.compile(r"^[0-9]+$")
EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_EVM_ADDR_RE = EVM_ADDRESS_RE
HEX32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")

STANDARD_RECEIPT_HEADER_NAME = "payment-receipt"
RECEIPT_HEADER_NAME = "x-paxiom-receipt"

ESCROW_SCHEMES = ("auth-capture", "auth_capture", "commerce-escrow", "escrow")
DEFAULT_ALLOWED_SCHEMES = ("exact", "auth-capture", "upto", "batch-settlement", "mpp", "mpp-charge", "mpp-session")

STRICT_BUYER_PADLOCK_POLICY: dict[str, Any] = {
    "requireTrustAttestationAboveAtomic": "50000",
    "minSellerOrganicScore": 50,
    "minSellerFulfillmentBps": 9800,
}

DEFAULT_WINDOW_MS = 60 * 60 * 1000
DEFAULT_COOLDOWN_MS = 5 * 60 * 1000
DECIMAL_BOMB_THRESHOLD_6DEC = 1_000_000_000_000  # $1,000,000 ceiling on 6-dec USDC
DEFAULT_MAX_CONSECUTIVE_FAILURES = 3
DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024
DEFAULT_MIN_AUTH_WINDOW_SEC = 30
DEFAULT_MAX_AUTH_WINDOW_SEC = 7 * 24 * 60 * 60
MAX_FEE_BPS_CEILING = 10_000


class _GuardNoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(req.full_url, code, f"Refusing HTTP {code} redirect", headers, fp)


def _get_policy_opt(policy: dict[str, Any], camel: str, snake: str, default: Any = None) -> Any:
    if camel in policy and policy[camel] is not None:
        return policy[camel]
    if snake in policy and policy[snake] is not None:
        return policy[snake]
    return default


def _coerce_attestation_token(raw_val: Any) -> str | None:
    if isinstance(raw_val, str) and raw_val.strip():
        return raw_val.strip()
    if isinstance(raw_val, dict):
        return encode_attestation_header(raw_val)
    return None


def _normalize_pay_to(addr: str) -> str:
    s = str(addr).strip()
    return s.lower() if EVM_ADDRESS_RE.match(s) else s


def _canonical_scheme(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    low = raw.strip().lower()
    return "auth-capture" if low in ESCROW_SCHEMES else low


def normalize_caip2_network_id(raw_net: Any) -> str | None:
    if not isinstance(raw_net, str) or not raw_net.strip():
        return None
    trimmed = raw_net.strip()
    low = trimmed.lower()
    if low in ("base", "base-mainnet"):
        return "eip155:8453"
    if low == "base-sepolia":
        return "eip155:84532"
    if low in ("ethereum", "mainnet", "eth"):
        return "eip155:1"
    if low in ("sepolia", "ethereum-sepolia"):
        return "eip155:11155111"
    if low in ("arbitrum", "arbitrum-one"):
        return "eip155:42161"
    if low == "arbitrum-sepolia":
        return "eip155:421614"
    if low in ("optimism", "op-mainnet"):
        return "eip155:10"
    if low in ("polygon", "polygon-pos"):
        return "eip155:137"
    if low in ("arc", "arc-mainnet"):
        return "eip155:5042"
    if low == "arc-testnet":
        return "eip155:5042002"
    if low in ("tempo", "tempo-mainnet"):
        return "eip155:4217"
    if low in ("tempo-moderato", "moderato", "tempo-testnet"):
        return "eip155:42431"
    if low in ("stripe", "stripe-spt"):
        return "stripe"
    if low in ("solana", "solana-mainnet"):
        return "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
    if low == "solana-devnet":
        return "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"
    if low.startswith("eip155:"):
        return low
    return trimmed


def parse_atomic_int(value: Any, label: str = "amount") -> int:
    if isinstance(value, bool):
        raise TypeError(f"{label} must be an int or decimal string, not bool")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"{label} must be non-negative")
        return value
    if isinstance(value, str):
        trimmed = value.strip()
        if not DEC_UINT_RE.match(trimmed):
            raise TypeError(f'{label} must be a canonical non-negative integer string, got "{value}"')
        return int(trimmed, 10)
    raise TypeError(f"{label} must be a non-negative int or integer string")


def _try_parse_atomic_int(value: Any) -> int | None:
    try:
        return parse_atomic_int(value)
    except (TypeError, ValueError):
        return None


def resolve_firewall_origin(raw_url: str, *, allow_loopback_http: bool = False) -> dict[str, Any]:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return {"ok": False, "code": "invalid_origin", "reason": "Target URL must be a non-empty string."}
    parsed = urlsplit(raw_url.strip())
    if not parsed.scheme or not parsed.netloc or not parsed.hostname:
        return {"ok": False, "code": "invalid_origin", "reason": f"Invalid target URL: {raw_url}"}
    if parsed.username or parsed.password:
        return {"ok": False, "code": "invalid_origin", "reason": "Target URL must not contain embedded credentials."}
    host_low = parsed.hostname.strip("[]").lower()
    is_loopback = host_low in ("127.0.0.1", "localhost", "::1")
    scheme_low = parsed.scheme.lower()
    if scheme_low != "https" and not (allow_loopback_http and scheme_low == "http" and is_loopback):
        return {
            "ok": False,
            "code": "insecure_transport",
            "reason": "Target URL must use https:// (http:// is allowed only on loopback when allow_loopback_http is True).",
        }
    port_suffix = f":{parsed.port}" if parsed.port and not (
        (scheme_low == "https" and parsed.port == 443) or (scheme_low == "http" and parsed.port == 80)
    ) else ""
    host_fmt = f"[{host_low}]" if ":" in host_low else host_low
    origin = f"{scheme_low}://{host_fmt}{port_suffix}"
    return {"ok": True, "origin": origin, "parsed": parsed}


def _decode_flexible_b64_json(raw: str) -> dict[str, Any] | None:
    s = raw.strip()
    if not s:
        return None
    pad = "=" * ((4 - len(s) % 4) % 4)
    for candidate in (s + pad, s.replace("-", "+").replace("_", "/") + pad):
        try:
            decoded = base64.b64decode(candidate, validate=False).decode("utf-8")
            parsed = json.loads(decoded)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            continue
    return None


def _extract_header(headers_or_resp: Any, name: str) -> str | None:
    if headers_or_resp is None:
        return None
    hdrs = getattr(headers_or_resp, "headers", None)
    if hdrs is None and isinstance(headers_or_resp, dict):
        hdrs = headers_or_resp.get("headers", headers_or_resp)
    if not isinstance(hdrs, dict) and hasattr(hdrs, "items"):
        hdrs = dict(hdrs.items())
    if not isinstance(hdrs, dict):
        return None
    target = name.lower()
    for k, v in hdrs.items():
        if str(k).lower() == target and v is not None:
            return str(v[0] if isinstance(v, list) else v)
    return None


def _extract_attestation_from_x402_obj(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    exts = obj.get("extensions")
    if isinstance(exts, dict):
        dr = exts.get("delivery-receipt")
        if isinstance(dr, dict):
            tok = _coerce_attestation_token(dr.get("attestation"))
            if tok:
                return tok
            info = dr.get("info")
            if isinstance(info, dict):
                tok = _coerce_attestation_token(info.get("attestation"))
                if tok:
                    return tok
    extra = obj.get("extra")
    if isinstance(extra, dict):
        tok = _coerce_attestation_token(extra.get("paxiomAttestation"))
        if tok:
            return tok
        pay_info = extra.get("paymentInfo")
        if isinstance(pay_info, dict):
            tok = _coerce_attestation_token(pay_info.get("paxiomAttestation"))
            if tok:
                return tok
    return _coerce_attestation_token(obj.get("paxiomAttestation") or obj.get("attestation"))


def _normalize_single_requirement(
    req_obj: Any,
    envelope: dict[str, Any] | None = None,
    fallback_attestation_token: str | None = None,
) -> dict[str, Any] | None:
    if not isinstance(req_obj, dict):
        return None
    env = envelope or {}
    scheme = _canonical_scheme(req_obj.get("scheme") or env.get("scheme"))
    network = normalize_caip2_network_id(req_obj.get("network") or req_obj.get("networkId") or env.get("network"))
    raw_asset = req_obj.get("asset") if req_obj.get("asset") is not None else req_obj.get("token")
    asset = raw_asset.strip() if isinstance(raw_asset, str) and raw_asset.strip() else None
    extra = req_obj.get("extra") if isinstance(req_obj.get("extra"), dict) else {}
    pay_info = extra.get("paymentInfo") if isinstance(extra.get("paymentInfo"), dict) else extra
    raw_pay_to = req_obj.get("payTo") or req_obj.get("receiver") or extra.get("receiver")
    pay_to = raw_pay_to.strip() if isinstance(raw_pay_to, str) and raw_pay_to.strip() else None

    raw_amt = (
        req_obj.get("amount")
        if req_obj.get("amount") is not None
        else (
            req_obj.get("maxAmountRequired")
            if req_obj.get("maxAmountRequired") is not None
            else (req_obj.get("maxAmount") if req_obj.get("maxAmount") is not None else extra.get("maxAmount"))
        )
    )
    amt_int = _try_parse_atomic_int(raw_amt) if raw_amt is not None else None

    auth_capture = None
    if scheme == "auth-capture" or pay_info.get("operator") or req_obj.get("operator"):
        raw_op = pay_info.get("operator") or req_obj.get("operator")
        raw_min_fee = pay_info.get("minFeeBps", req_obj.get("minFeeBps", 0))
        raw_max_fee = pay_info.get("maxFeeBps", req_obj.get("maxFeeBps"))
        raw_auth_exp = pay_info.get("authorizationExpiry", req_obj.get("authorizationExpiry"))
        raw_info_hash = pay_info.get("paymentInfoHash") or extra.get("paymentInfoHash") or req_obj.get("paymentInfoHash")
        auth_capture = {
            "operator": raw_op.strip() if isinstance(raw_op, str) and raw_op.strip() else None,
            "minFeeBps": _try_parse_atomic_int(raw_min_fee) if raw_min_fee is not None else None,
            "maxFeeBps": _try_parse_atomic_int(raw_max_fee) if raw_max_fee is not None else None,
            "authorizationExpiry": _try_parse_atomic_int(raw_auth_exp) if raw_auth_exp is not None else None,
            "paymentInfoHash": raw_info_hash.strip().lower()
            if isinstance(raw_info_hash, str) and HEX32_RE.match(raw_info_hash.strip())
            else None,
        }

    attestation_token = (
        _extract_attestation_from_x402_obj(req_obj)
        or _extract_attestation_from_x402_obj(env)
        or fallback_attestation_token
    )

    return {
        "scheme": scheme,
        "network": network,
        "asset": asset,
        "payTo": pay_to,
        "amountAtomic": amt_int,
        "amountAtomicString": str(amt_int) if amt_int is not None else None,
        "authCapture": auth_capture,
        "attestationToken": attestation_token,
        "rawRequirement": req_obj,
    }


_WWW_AUTH_PARAM_RE = re.compile(r'([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^\s,]+))')


def _parse_mpp_www_authenticate_challenges(
    raw_www_auth: str,
    fallback_attestation_token: str | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(raw_www_auth, str) or not raw_www_auth.strip():
        return []
    trimmed = raw_www_auth.strip()
    if not trimmed.lower().startswith("payment "):
        return []
    params_part = trimmed[8:].strip()
    params: dict[str, str] = {}
    for m in _WWW_AUTH_PARAM_RE.finditer(params_part):
        params[m.group(1).lower()] = m.group(2) if m.group(2) is not None else (m.group(3) or "")
    req_decoded = _decode_flexible_b64_json(params["request"]) if "request" in params else None
    method_low = str(
        params.get("method") or (req_decoded.get("method") if isinstance(req_decoded, dict) else "") or ""
    ).strip().lower()
    intent_low = str(
        params.get("intent") or (req_decoded.get("intent") if isinstance(req_decoded, dict) else "charge") or "charge"
    ).strip().lower()
    scheme = "mpp-session" if intent_low == "session" else "mpp"

    raw_net = None
    if isinstance(req_decoded, dict):
        raw_net = req_decoded.get("network") or req_decoded.get("networkId") or req_decoded.get("chainId")
    if raw_net is None:
        raw_net = "eip155:4217" if method_low == "tempo" else (method_low or None)
    net_norm = (
        normalize_caip2_network_id(f"eip155:{raw_net}" if isinstance(raw_net, int) else str(raw_net))
        if raw_net is not None
        else None
    )

    raw_asset = None
    if isinstance(req_decoded, dict):
        raw_asset = req_decoded.get("asset") or req_decoded.get("token") or req_decoded.get("currency")
    if raw_asset is None:
        raw_asset = params.get("currency") or ("USD" if method_low == "stripe" else None)

    raw_pay_to = None
    if isinstance(req_decoded, dict):
        raw_pay_to = req_decoded.get("payTo") or req_decoded.get("recipient") or req_decoded.get("receiver")
    if raw_pay_to is None:
        raw_pay_to = params.get("realm")

    atomic_val: Any = None
    if isinstance(req_decoded, dict):
        for k in ("amountAtomic", "maxAmountRequired", "unitAmount"):
            if req_decoded.get(k) is not None:
                atomic_val = req_decoded.get(k)
                break
    if atomic_val is None:
        raw_price = (req_decoded.get("amount") if isinstance(req_decoded, dict) else None)
        if raw_price is None:
            raw_price = params.get("price") or params.get("amount")
        if raw_price is not None:
            s = str(raw_price).strip()
            if DEC_UINT_RE.match(s):
                atomic_val = s
            elif re.match(r"^[0-9]+\.[0-9]+$", s):
                whole, frac = s.split(".", 1)
                canon_tok = find_canonical_evm_token(net_norm, str(raw_asset)) if (net_norm and raw_asset) else None
                decimals = 2 if str(raw_asset or "").upper() == "USD" else (int(canon_tok["decimals"]) if canon_tok else 6)
                padded_frac = frac[:decimals].ljust(decimals, "0")
                atomic_val = str(int(whole) * (10 ** decimals) + int(padded_frac))

    mpp_att = (
        _coerce_attestation_token(params.get("paxiom_attestation") or params.get("attestation"))
        or (
            _extract_attestation_from_x402_obj(req_decoded)
            or _coerce_attestation_token(req_decoded.get("paxiom_attestation"))
            if isinstance(req_decoded, dict)
            else None
        )
        or fallback_attestation_token
    )

    norm = _normalize_single_requirement(
        {
            "scheme": scheme,
            "network": net_norm,
            "asset": str(raw_asset) if raw_asset else None,
            "payTo": str(raw_pay_to) if raw_pay_to else None,
            "amount": str(atomic_val) if atomic_val is not None else None,
        },
        fallback_attestation_token=mpp_att,
    )
    return [norm] if norm is not None else []


def extract_payment_challenges(source: Any) -> list[dict[str, Any]]:
    if not source:
        return []
    obj: dict[str, Any] | None = None
    hdr_att: str | None = None
    if isinstance(source, str):
        if source.strip().lower().startswith("payment "):
            return _parse_mpp_www_authenticate_challenges(source)
        obj = _decode_flexible_b64_json(source)
        if obj is None:
            try:
                parsed = json.loads(source)
                if isinstance(parsed, dict):
                    obj = parsed
            except Exception:
                obj = None
    elif isinstance(source, dict):
        hdr_att = _coerce_attestation_token(
            _extract_header(source, ATTESTATION_HEADER_NAME)
            or _extract_header(source, PAYMENT_ATTESTATION_HEADER_NAME)
        )
        hdr = _extract_header(source, "payment-required") or _extract_header(source, "x-payment-required")
        if hdr:
            obj = _decode_flexible_b64_json(hdr)
        if obj is None:
            www_auth = _extract_header(source, "www-authenticate")
            if www_auth and www_auth.strip().lower().startswith("payment "):
                mpp_ch = _parse_mpp_www_authenticate_challenges(www_auth, fallback_attestation_token=hdr_att)
                if mpp_ch:
                    return mpp_ch
        if obj is None and isinstance(source.get("body"), dict):
            obj = source["body"]
        if obj is None and "headers" not in source:
            obj = source
    else:
        hdr_att = _coerce_attestation_token(
            _extract_header(source, ATTESTATION_HEADER_NAME)
            or _extract_header(source, PAYMENT_ATTESTATION_HEADER_NAME)
        )
        hdr = _extract_header(source, "payment-required") or _extract_header(source, "x-payment-required")
        if hdr:
            obj = _decode_flexible_b64_json(hdr)
        if obj is None:
            www_auth = _extract_header(source, "www-authenticate")
            if www_auth and www_auth.strip().lower().startswith("payment "):
                mpp_ch = _parse_mpp_www_authenticate_challenges(www_auth, fallback_attestation_token=hdr_att)
                if mpp_ch:
                    return mpp_ch

    if not isinstance(obj, dict):
        return []
    if isinstance(obj.get("accepts"), list):
        return [
            c
            for c in (_normalize_single_requirement(it, obj, fallback_attestation_token=hdr_att) for it in obj["accepts"])
            if c is not None
        ]
    single = _normalize_single_requirement(obj, obj, fallback_attestation_token=hdr_att)
    return [single] if single is not None else []


@dataclass
class _OriginState:
    entries: list[tuple[int, int]] = field(default_factory=list)
    reserved_atomic: int = 0
    consecutive_failures: int = 0
    cooldown_until_ms: int = 0
    last_failure_reason: str | None = None


class MemorySpendLedger:
    """Reservation-safe atomic spend & per-origin circuit-breaker ledger."""

    def __init__(
        self,
        *,
        window_ms: int = DEFAULT_WINDOW_MS,
        max_tracked_origins: int = 1024,
        max_tracked_receipts: int = 4096,
    ) -> None:
        self.window_ms = max(1, int(window_ms))
        self._max_origins = max(1, int(max_tracked_origins))
        self._max_receipts = max(1, int(max_tracked_receipts))
        self._committed_session = 0
        self._reserved_session = 0
        self._seq = 0
        self._origins: dict[str, _OriginState] = {}
        self._reservations: dict[str, dict[str, Any]] = {}
        self._seen_receipts: dict[str, int] = {}

    def _now_ms(self, now_ms: int | None) -> int:
        return int(now_ms) if now_ms is not None else int(time.time() * 1000)

    def _origin_state(self, origin: str) -> _OriginState:
        key = origin.lower()
        st = self._origins.get(key)
        if st is None:
            if len(self._origins) >= self._max_origins:
                for old_k, old_st in list(self._origins.items()):
                    if old_st.reserved_atomic == 0:
                        del self._origins[old_k]
                        break
            st = _OriginState()
            self._origins[key] = st
        return st

    def _prune(self, st: _OriginState, now_ms: int) -> int:
        cutoff = now_ms - self.window_ms
        st.entries = [(ts, amt) for (ts, amt) in st.entries if ts > cutoff]
        return sum(amt for _, amt in st.entries)

    def is_circuit_open(self, origin: str, now_ms: int | None = None) -> dict[str, Any]:
        t = self._now_ms(now_ms)
        st = self._origins.get(origin.lower())
        if st is None:
            return {"open": False, "cooldownUntilMs": 0, "consecutiveFailures": 0, "lastFailureReason": None}
        is_open = st.cooldown_until_ms > t
        return {
            "open": is_open,
            "cooldownUntilMs": st.cooldown_until_ms if is_open else 0,
            "consecutiveFailures": st.consecutive_failures,
            "lastFailureReason": st.last_failure_reason,
        }

    def get_usage(self, origin: str, now_ms: int | None = None) -> dict[str, int]:
        t = self._now_ms(now_ms)
        st = self._origins.get(origin.lower())
        win = self._prune(st, t) if st else 0
        res = st.reserved_atomic if st else 0
        return {
            "committedSessionAtomic": self._committed_session,
            "reservedSessionAtomic": self._reserved_session,
            "activeSessionAtomic": self._committed_session + self._reserved_session,
            "originCommittedWindowAtomic": win,
            "originReservedAtomic": res,
            "activeOriginWindowAtomic": win + res,
        }

    def reserve(
        self,
        *,
        origin: str,
        amount_atomic: int | str,
        scheme: str = "exact",
        now_ms: int | None = None,
    ) -> str:
        t = self._now_ms(now_ms)
        amt = parse_atomic_int(amount_atomic, "amount_atomic")
        st = self._origin_state(origin)
        self._prune(st, t)
        self._seq += 1
        rid = f"rsv_{t}_{self._seq}"
        st.reserved_atomic += amt
        self._reserved_session += amt
        self._reservations[rid] = {
            "origin": origin.lower(),
            "amountAtomic": amt,
            "scheme": _canonical_scheme(scheme) or "exact",
        }
        return rid

    def commit(
        self,
        reservation_id: str,
        *,
        actual_amount_atomic: int | str | None = None,
        receipt_hash: str | None = None,
        now_ms: int | None = None,
    ) -> bool:
        t = self._now_ms(now_ms)
        rsv = self._reservations.pop(reservation_id, None)
        if rsv is None:
            return False
        st = self._origin_state(rsv["origin"])
        st.reserved_atomic -= rsv["amountAtomic"]
        self._reserved_session -= rsv["amountAtomic"]
        settled = (
            parse_atomic_int(actual_amount_atomic, "actual_amount_atomic")
            if actual_amount_atomic is not None
            else rsv["amountAtomic"]
        )
        if settled > 0:
            st.entries.append((t, settled))
            self._committed_session += settled
        st.consecutive_failures = 0
        st.cooldown_until_ms = 0
        st.last_failure_reason = None
        if receipt_hash:
            self.record_receipt(receipt_hash)
        return True

    def release(
        self,
        reservation_id: str,
        *,
        record_failure: bool = False,
        failure_reason: str | None = None,
        retain_outlay_in_budget: bool = False,
        max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
        cooldown_ms: int = DEFAULT_COOLDOWN_MS,
        now_ms: int | None = None,
    ) -> bool:
        t = self._now_ms(now_ms)
        rsv = self._reservations.pop(reservation_id, None)
        if rsv is None:
            return False
        st = self._origin_state(rsv["origin"])
        st.reserved_atomic -= rsv["amountAtomic"]
        self._reserved_session -= rsv["amountAtomic"]
        if retain_outlay_in_budget and rsv["amountAtomic"] > 0:
            st.entries.append((t, rsv["amountAtomic"]))
            self._committed_session += rsv["amountAtomic"]
        if record_failure:
            st.consecutive_failures += 1
            st.last_failure_reason = failure_reason or "delivery_rejected"
            if st.consecutive_failures >= max_consecutive_failures:
                st.cooldown_until_ms = t + cooldown_ms
        return True

    def record_origin_failure(
        self,
        origin: str,
        *,
        failure_reason: str = "delivery_rejected",
        max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
        cooldown_ms: int = DEFAULT_COOLDOWN_MS,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        t = self._now_ms(now_ms)
        st = self._origin_state(origin)
        st.consecutive_failures += 1
        st.last_failure_reason = failure_reason
        if st.consecutive_failures >= max_consecutive_failures:
            st.cooldown_until_ms = t + cooldown_ms
        return {
            "consecutiveFailures": st.consecutive_failures,
            "cooldownUntilMs": st.cooldown_until_ms,
            "circuitTripped": st.cooldown_until_ms > t,
        }

    def has_seen_receipt(self, receipt_hash: str) -> bool:
        return bool(receipt_hash) and receipt_hash.lower() in self._seen_receipts

    def record_receipt(self, receipt_hash: str, now_ms: int | None = None) -> None:
        t = self._now_ms(now_ms)
        if not receipt_hash:
            return
        norm = receipt_hash.lower()
        if norm in self._seen_receipts:
            return
        if len(self._seen_receipts) >= self._max_receipts:
            oldest = next(iter(self._seen_receipts))
            del self._seen_receipts[oldest]
        self._seen_receipts[norm] = t

    def snapshot(self, now_ms: int | None = None) -> dict[str, Any]:
        t = self._now_ms(now_ms)
        origins_snap = {}
        for k, st in self._origins.items():
            win = self._prune(st, t)
            origins_snap[k] = {
                "committedWindowAtomic": win,
                "reservedAtomic": st.reserved_atomic,
                "consecutiveFailures": st.consecutive_failures,
                "cooldownUntilMs": st.cooldown_until_ms,
                "circuitOpen": st.cooldown_until_ms > t,
                "lastFailureReason": st.last_failure_reason,
            }
        return {
            "committedSessionAtomic": self._committed_session,
            "reservedSessionAtomic": self._reserved_session,
            "activeSessionAtomic": self._committed_session + self._reserved_session,
            "activeReservations": len(self._reservations),
            "trackedReceiptHashes": len(self._seen_receipts),
            "origins": origins_snap,
        }


def _parse_policy_caps_and_padlock(policy: dict[str, Any]) -> tuple[dict[str, int | None], dict[str, Any]]:
    if not isinstance(policy, dict):
        raise TypeError("policy must be a dict")
    cap_pairs = (
        ("maxPerCallAtomic", "max_per_call_atomic"),
        ("maxPerOriginWindowAtomic", "max_per_origin_window_atomic"),
        ("maxSessionAtomic", "max_session_atomic"),
        ("maxUnescrowedExactAtomic", "max_unescrowed_exact_atomic"),
        ("maxAllowedFeeBps", "max_allowed_fee_bps"),
    )
    caps: dict[str, int | None] = {}
    for camel, snake in cap_pairs:
        raw_v = _get_policy_opt(policy, camel, snake, None)
        caps[camel] = parse_atomic_int(raw_v, camel) if raw_v is not None else None
    if caps["maxAllowedFeeBps"] is not None and caps["maxAllowedFeeBps"] > MAX_FEE_BPS_CEILING:
        raise ValueError("maxAllowedFeeBps cannot exceed 10000")

    raw_att_above = _get_policy_opt(
        policy, "requireTrustAttestationAboveAtomic", "require_trust_attestation_above_atomic", None
    )
    req_att_above = (
        parse_atomic_int(raw_att_above, "requireTrustAttestationAboveAtomic")
        if raw_att_above is not None
        else None
    )

    raw_bonded_above = _get_policy_opt(
        policy, "requireBondedTierAboveAtomic", "require_bonded_tier_above_atomic", None
    )
    req_bonded_above = (
        parse_atomic_int(raw_bonded_above, "requireBondedTierAboveAtomic")
        if raw_bonded_above is not None
        else None
    )

    min_organic = _get_policy_opt(policy, "minSellerOrganicScore", "min_seller_organic_score", None)
    if min_organic is not None:
        if isinstance(min_organic, bool) or not isinstance(min_organic, int) or min_organic < 0 or min_organic > 100:
            raise ValueError("minSellerOrganicScore must be an integer in [0, 100]")

    min_fulfillment = _get_policy_opt(policy, "minSellerFulfillmentBps", "min_seller_fulfillment_bps", None)
    if min_fulfillment is not None:
        if (
            isinstance(min_fulfillment, bool)
            or not isinstance(min_fulfillment, int)
            or min_fulfillment < 0
            or min_fulfillment > 10000
        ):
            raise ValueError("minSellerFulfillmentBps must be an integer in [0, 10000]")

    req_att_bool = bool(_get_policy_opt(policy, "requireTrustAttestation", "require_trust_attestation", False))
    req_bonded_bool = bool(_get_policy_opt(policy, "requireBondedTier", "require_bonded_tier", False))
    trusted_attester_keys = _get_policy_opt(
        policy, "trustedAttesterPublicKeys", "trusted_attester_public_keys", None
    )
    max_skew_ms = int(
        _get_policy_opt(policy, "maxAttestationClockSkewMs", "max_attestation_clock_skew_ms", 30_000)
    )
    allow_loopback = bool(_get_policy_opt(policy, "allowLoopbackHttp", "allow_loopback_http", False))

    padlock_cfg: dict[str, Any] = {
        "requireTrustAttestation": req_att_bool,
        "requireTrustAttestationAboveAtomic": req_att_above,
        "minSellerOrganicScore": min_organic,
        "minSellerFulfillmentBps": min_fulfillment,
        "requireBondedTier": req_bonded_bool,
        "requireBondedTierAboveAtomic": req_bonded_above,
        "trustedAttesterPublicKeys": trusted_attester_keys,
        "maxAttestationClockSkewMs": max_skew_ms,
        "allowLoopbackHttp": allow_loopback,
        "configured": bool(
            req_att_bool
            or req_att_above is not None
            or min_organic is not None
            or min_fulfillment is not None
            or req_bonded_bool
            or req_bonded_above is not None
            or trusted_attester_keys is not None
        ),
    }
    return caps, padlock_cfg


def _evaluate_candidate(
    cand: dict[str, Any],
    origin: str,
    policy: dict[str, Any],
    caps: dict[str, int | None],
    padlock_cfg: dict[str, Any],
    now_ms: int,
) -> tuple[bool, str, str, dict[str, Any] | None]:
    now_sec = now_ms // 1000
    if not cand.get("scheme") or not cand.get("network") or not cand.get("payTo") or cand.get("amountAtomic") is None:
        return False, "malformed_challenge", "402 challenge missing scheme, network, payTo, or integer amount.", None
    amt: int = cand["amountAtomic"]
    if amt == 0 and not bool(_get_policy_opt(policy, "allowZeroAmount", "allow_zero_amount", False)):
        return False, "malformed_challenge", "Zero-amount 402 payment challenge is disallowed.", None

    raw_schemes = _get_policy_opt(policy, "allowedSchemes", "allowed_schemes", None)
    allowed_schemes = (
        [_canonical_scheme(s) for s in raw_schemes if _canonical_scheme(s)]
        if isinstance(raw_schemes, list) and raw_schemes
        else list(DEFAULT_ALLOWED_SCHEMES)
    )
    if cand["scheme"] not in allowed_schemes:
        return False, "scheme_not_allowed", f'Scheme "{cand["scheme"]}" is not in allowedSchemes.', None

    raw_nets = _get_policy_opt(policy, "allowedNetworks", "allowed_networks", None)
    if isinstance(raw_nets, list) and raw_nets:
        norm_nets = {normalize_caip2_network_id(n) for n in raw_nets}
        if cand["network"] not in norm_nets:
            return False, "network_not_allowed", f'Network "{cand["network"]}" is not in allowedNetworks.', None

    raw_assets = _get_policy_opt(policy, "allowedAssets", "allowed_assets", None)
    if isinstance(raw_assets, list) and raw_assets:
        expanded_allowed: set[str] = set()
        for raw_a in raw_assets:
            a_str = str(raw_a or "").strip()
            if not a_str:
                continue
            expanded_allowed.add(_normalize_pay_to(a_str))
            expanded_allowed.add(a_str.upper())
            c19 = parse_caip19_erc20_asset(a_str)
            if c19 is not None and (not cand.get("network") or c19["network"] == cand.get("network")):
                expanded_allowed.add(c19["address"])
            if cand.get("network"):
                canon = find_canonical_evm_token(cand["network"], a_str)
                if canon is not None:
                    expanded_allowed.add(str(canon["address"]).lower())
                    expanded_allowed.add(str(canon["symbol"]).upper())
                    for al in canon.get("aliases") or ():
                        expanded_allowed.add(str(al).upper())
        cand_raw = str(cand.get("asset") or "").strip()
        cand_c19 = parse_caip19_erc20_asset(cand_raw)
        cand_norm = (
            ("__caip19_net_mismatch__" if (cand.get("network") and cand_c19["network"] != cand.get("network")) else cand_c19["address"])
            if cand_c19 is not None
            else _normalize_pay_to(cand_raw)
        )
        cand_matched = bool(
            cand_raw
            and (
                cand_norm in expanded_allowed
                or (not EVM_ADDRESS_RE.match(cand_raw) and cand_c19 is None and cand_raw.upper() in expanded_allowed)
            )
        )
        if not cand_matched:
            return False, "asset_not_allowed", f'Asset "{cand.get("asset")}" is not in allowedAssets.', None

    norm_cand_pay_to = _normalize_pay_to(cand["payTo"])
    pinned_map = _get_policy_opt(policy, "pinnedPayToByOrigin", "pinned_pay_to_by_origin", None)
    if isinstance(pinned_map, dict):
        for k, v in pinned_map.items():
            if str(k).lower() == origin:
                vals = v if isinstance(v, list) else [v]
                if norm_cand_pay_to not in {_normalize_pay_to(str(x)) for x in vals}:
                    return False, "untrusted_pay_to", f'payTo ({cand["payTo"]}) does not match pinnedPayToByOrigin.', None
                break

    allowed_pay_to = _get_policy_opt(policy, "allowedPayTo", "allowed_pay_to", None)
    if isinstance(allowed_pay_to, list) and allowed_pay_to:
        if norm_cand_pay_to not in {_normalize_pay_to(str(x)) for x in allowed_pay_to}:
            return False, "untrusted_pay_to", f'payTo ({cand["payTo"]}) is not in allowedPayTo.', None

    tok_decimals = 6
    raw_td = _get_policy_opt(policy, "tokenDecimals", "token_decimals", None)
    if isinstance(raw_td, int) and not isinstance(raw_td, bool) and 0 <= raw_td <= 36:
        tok_decimals = raw_td
    elif cand.get("asset"):
        if str(cand["asset"]).strip().upper() == "USD":
            tok_decimals = 2
        else:
            res_tok = resolve_expected_evm_token(
                network=cand.get("network"),
                receipt_asset=cand.get("asset"),
                trusted_token=_get_policy_opt(policy, "trustedToken", "trusted_token", None),
                trusted_tokens=_get_policy_opt(policy, "trustedTokens", "trusted_tokens", None),
            )
            if res_tok.get("ok") and isinstance(res_tok["token"].get("decimals"), int):
                tok_decimals = int(res_tok["token"]["decimals"])
    decimal_bomb_ceiling = 1_000_000 * (10 ** tok_decimals)

    allow_decimal_bomb = bool(_get_policy_opt(policy, "allowDecimalScaleBomb", "allow_decimal_scale_bomb", False))
    if not allow_decimal_bomb and amt >= decimal_bomb_ceiling:
        return (
            False,
            "decimal_scale_bomb",
            f"Amount ({amt}) meets/exceeds {tok_decimals}-decimal token safety ceiling ({decimal_bomb_ceiling}); likely decimal-mismatch quote bomb.",
            None,
        )

    if caps["maxPerCallAtomic"] is not None and amt > caps["maxPerCallAtomic"]:
        return False, "per_call_cap_exceeded", f"Amount ({amt}) exceeds maxPerCallAtomic ({caps['maxPerCallAtomic']}).", None

    if cand["scheme"] == "exact" and caps["maxUnescrowedExactAtomic"] is not None and amt > caps["maxUnescrowedExactAtomic"]:
        return (
            False,
            "escrow_required_above_microcap",
            f"Irreversible exact amount ({amt}) exceeds maxUnescrowedExactAtomic ({caps['maxUnescrowedExactAtomic']}).",
            None,
        )

    if cand["scheme"] == "auth-capture":
        ac = cand.get("authCapture") or {}
        op = ac.get("operator")
        if not op or not EVM_ADDRESS_RE.match(op):
            return False, "invalid_escrow_terms", "auth-capture challenge missing valid EVM operator.", None
        trusted_ops = _get_policy_opt(policy, "trustedOperators", "trusted_operators", None)
        if isinstance(trusted_ops, list) and trusted_ops:
            if _normalize_pay_to(op) not in {_normalize_pay_to(x) for x in trusted_ops}:
                return False, "untrusted_escrow_operator", f"Escrow operator ({op}) is not in trustedOperators.", None
        elif not bool(_get_policy_opt(policy, "allowUnpinnedEscrowOperator", "allow_unpinned_escrow_operator", False)):
            return False, "untrusted_escrow_operator", "auth-capture requires trustedOperators.", None

        min_fee = ac.get("minFeeBps")
        max_fee = ac.get("maxFeeBps")
        if min_fee is None or max_fee is None or min_fee > max_fee:
            return False, "invalid_escrow_terms", "auth-capture requires integer minFeeBps <= maxFeeBps.", None
        fee_cap = caps["maxAllowedFeeBps"] if caps["maxAllowedFeeBps"] is not None else MAX_FEE_BPS_CEILING
        if max_fee > fee_cap:
            return False, "escrow_fee_cap_exceeded", f"Escrow maxFeeBps ({max_fee}) exceeds maxAllowedFeeBps ({fee_cap}).", None

        min_win = int(_get_policy_opt(policy, "minAuthWindowSec", "min_auth_window_sec", DEFAULT_MIN_AUTH_WINDOW_SEC))
        max_win = int(_get_policy_opt(policy, "maxAuthWindowSec", "max_auth_window_sec", DEFAULT_MAX_AUTH_WINDOW_SEC))
        auth_exp = ac.get("authorizationExpiry")
        if auth_exp is None or auth_exp < now_sec + min_win or auth_exp > now_sec + max_win:
            return False, "escrow_expiry_out_of_bounds", f"Escrow authorizationExpiry ({auth_exp}) out of bounds.", None

    # Buyer Padlock Policy Enforcement (Paxiom Rolling Trust Attestation v0)
    req_att_bool: bool = padlock_cfg["requireTrustAttestation"]
    req_att_above: int | None = padlock_cfg["requireTrustAttestationAboveAtomic"]
    min_organic: int | None = padlock_cfg["minSellerOrganicScore"]
    min_fulfillment: int | None = padlock_cfg["minSellerFulfillmentBps"]
    req_bonded_bool: bool = padlock_cfg["requireBondedTier"]
    req_bonded_above: int | None = padlock_cfg["requireBondedTierAboveAtomic"]

    bonded_required = req_bonded_bool or (req_bonded_above is not None and amt > req_bonded_above)
    attestation_required = (
        req_att_bool
        or bonded_required
        or (req_att_above is not None and amt > req_att_above)
        or (req_att_above is None and (min_organic is not None or min_fulfillment is not None))
    )

    att_token = cand.get("attestationToken")
    if attestation_required and not att_token:
        return (
            False,
            "missing_trust_attestation",
            f"Seller 402 challenge for {origin} ({amt} atomic) is missing required Paxiom Trust Attestation.",
            None,
        )

    verified_att: dict[str, Any] | None = None
    if att_token:
        att_ver = verify_trust_attestation(
            att_token,
            expected_origin=origin,
            expected_pay_to=cand["payTo"],
            expected_network=cand["network"],
            trusted_attester_public_keys=padlock_cfg["trustedAttesterPublicKeys"],
            allow_loopback_http=padlock_cfg["allowLoopbackHttp"],
            max_clock_skew_ms=padlock_cfg["maxAttestationClockSkewMs"],
            now_ms=now_ms,
        )
        if attestation_required or padlock_cfg["configured"]:
            if not att_ver["valid"]:
                return False, att_ver["code"], att_ver["reason"], None
            verified_att = att_ver["attestation"]
            assert verified_att is not None
            att_payload = verified_att["payload"]
            if min_organic is not None and att_payload["organicScore"] < min_organic:
                return (
                    False,
                    "seller_organic_score_below_min",
                    f"Seller organicScore ({att_payload['organicScore']}) is below minSellerOrganicScore ({min_organic}).",
                    verified_att,
                )
            if min_fulfillment is not None and att_payload["fulfillmentBps"] < min_fulfillment:
                return (
                    False,
                    "seller_fulfillment_below_min",
                    f"Seller fulfillmentBps ({att_payload['fulfillmentBps']}) is below minSellerFulfillmentBps ({min_fulfillment}).",
                    verified_att,
                )
            if bonded_required:
                bonded_max = int(att_payload["bondedMaxPerCallAtomic"], 10)
                if att_payload["tier"] != "bonded" or bonded_max < amt:
                    return (
                        False,
                        "seller_not_bonded",
                        (
                            f"Challenge amount ({amt}) requires bonded tier covering >= {amt} atomic "
                            f"(got tier={att_payload['tier']}, bondedMaxPerCallAtomic={bonded_max})."
                        ),
                        verified_att,
                    )
        elif att_ver["valid"]:
            verified_att = att_ver["attestation"]

    return True, "allowed", "ok", verified_att


def evaluate_pre_sign_policy(
    input_data: dict[str, Any],
    policy: dict[str, Any],
    ledger: MemorySpendLedger | None = None,
) -> dict[str, Any]:
    """Gate 1: Evaluate a 402 payment challenge before invoking any wallet signer."""
    caps, padlock_cfg = _parse_policy_caps_and_padlock(policy)
    now_ms = int(input_data.get("nowMs", int(time.time() * 1000)))

    def deny(
        code: str,
        reason: str,
        origin: str | None = None,
        challenge: Any = None,
        attestation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "allow": False,
            "code": code,
            "reason": reason,
            "origin": origin,
            "challenge": challenge,
            "attestation": attestation,
            "reservationId": None,
            "reservedAtomic": 0,
        }

    orig_res = resolve_firewall_origin(
        str(input_data.get("url", "")),
        allow_loopback_http=padlock_cfg["allowLoopbackHttp"],
    )
    if not orig_res["ok"]:
        return deny(orig_res["code"], orig_res["reason"])
    origin: str = orig_res["origin"]

    denied = _get_policy_opt(policy, "deniedOrigins", "denied_origins", None)
    if isinstance(denied, list) and origin in {str(x).lower() for x in denied}:
        return deny("origin_denied", f"Origin {origin} is denied.", origin)
    allowed = _get_policy_opt(policy, "allowedOrigins", "allowed_origins", None)
    if isinstance(allowed, list) and allowed and origin not in {str(x).lower() for x in allowed}:
        return deny("origin_not_allowed", f"Origin {origin} is not in allowedOrigins.", origin)

    if ledger is not None:
        cb = ledger.is_circuit_open(origin, now_ms)
        if cb["open"]:
            return deny("circuit_breaker_open", f"Circuit breaker open for {origin}.", origin)

    candidates = extract_payment_challenges(input_data.get("challenge") or input_data.get("response"))
    if not candidates:
        return deny("malformed_challenge", "No decodable x402 payment challenge found.", origin)

    resp_fallback_att = _coerce_attestation_token(
        input_data.get("attestationToken")
        or input_data.get("attestation")
        or _extract_header(input_data.get("response"), ATTESTATION_HEADER_NAME)
        or _extract_header(input_data.get("response"), PAYMENT_ATTESTATION_HEADER_NAME)
    )
    if resp_fallback_att:
        for cand in candidates:
            if not cand.get("attestationToken"):
                cand["attestationToken"] = resp_fallback_att

    if caps["maxUnescrowedExactAtomic"] is not None:
        candidates = sorted(
            candidates,
            key=lambda c: 0
            if (c.get("amountAtomic") or 0) > caps["maxUnescrowedExactAtomic"] and c.get("scheme") == "auth-capture"
            else 1,
        )

    selected = None
    selected_att: dict[str, Any] | None = None
    first_err: tuple[str, str, dict[str, Any], dict[str, Any] | None] | None = None
    for cand in candidates:
        ok, code, reason, ver_att = _evaluate_candidate(cand, origin, policy, caps, padlock_cfg, now_ms)
        if ok:
            selected = cand
            selected_att = ver_att
            break
        if first_err is None:
            first_err = (code, reason, cand, ver_att)

    if selected is None:
        assert first_err is not None
        return deny(first_err[0], first_err[1], origin, first_err[2], first_err[3])

    amt = selected["amountAtomic"]
    if ledger is not None:
        usage = ledger.get_usage(origin, now_ms)
        if caps["maxPerOriginWindowAtomic"] is not None and usage["activeOriginWindowAtomic"] + amt > caps["maxPerOriginWindowAtomic"]:
            return deny("origin_window_cap_exceeded", "Origin rolling cap exceeded.", origin, selected, selected_att)
        if caps["maxSessionAtomic"] is not None and usage["activeSessionAtomic"] + amt > caps["maxSessionAtomic"]:
            return deny("session_budget_exceeded", "Session budget ceiling exceeded.", origin, selected, selected_att)
        rid = ledger.reserve(origin=origin, amount_atomic=amt, scheme=selected["scheme"], now_ms=now_ms)
    else:
        rid = None

    return {
        "allow": True,
        "code": "allowed",
        "reason": f'Authorized {selected["scheme"]} challenge for {amt} atomic units.',
        "origin": origin,
        "challenge": selected,
        "attestation": selected_att,
        "reservationId": rid,
        "reservedAtomic": amt,
    }


def evaluate_delivery_arbiter(
    input_data: dict[str, Any],
    *,
    ledger: MemorySpendLedger | None = None,
    expected_issuer_public_keys: list[str] | set[str] | None = None,
    expected_pay_to: str | None = None,
    expected_payer: str | None = None,
    trusted_verifier_public_keys: list[str] | None = None,
    trusted_root_public_keys: list[str] | set[str] | None = None,
    trusted_roots: Any = None,
    allowed_finality_tiers: list[str] | tuple[str, ...] | None = None,
    settlement_proof: Any = None,
    claim_proof: Any = None,
    root_attestation: Any = None,
    require_receipt: bool = True,
    allow_unchecked_settlement_claim: bool = True,
    validate_content: Callable[[Any, dict[str, Any]], Any] | None = None,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
    cooldown_ms: int = DEFAULT_COOLDOWN_MS,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Gate 2: Deterministic CAPTURE vs VOID arbiter over HTTP delivery + Payment-Receipt + predicate."""
    t_ms = int(now_ms) if now_ms is not None else int(time.time() * 1000)
    reservation_id = input_data.get("reservationId")
    challenge = input_data.get("challenge")
    scheme = _canonical_scheme((challenge or {}).get("scheme") or input_data.get("scheme") or "auth-capture") or "auth-capture"
    finality = "irreversible_exact" if scheme == "exact" else "escrow_hold"
    pay_info_hash = ((challenge or {}).get("authCapture") or {}).get("paymentInfoHash") or input_data.get("paymentInfoHash")

    origin = input_data.get("origin")
    req_spec = input_data.get("request")
    if not origin and isinstance(req_spec, dict) and req_spec.get("url"):
        orig_check = resolve_firewall_origin(str(req_spec["url"]), allow_loopback_http=True)
        if orig_check["ok"]:
            origin = orig_check["origin"]

    resp = input_data.get("response") or {}
    status = int(resp.get("status", 200)) if isinstance(resp, dict) else int(getattr(resp, "status_code", 200))
    raw_body = input_data.get("bodyBytes", input_data.get("body", b""))
    if isinstance(raw_body, (bytes, bytearray)):
        raw_bytes = bytes(raw_body)
    elif isinstance(raw_body, str):
        raw_bytes = raw_body.encode("utf-8")
    else:
        raw_bytes = json.dumps(raw_body).encode("utf-8")

    def settle_void(
        code: str,
        reason: str,
        *,
        receipt: dict[str, Any] | None = None,
        verification: dict[str, Any] | None = None,
        raw_header: str | None = None,
        parsed_out: Any = None,
    ) -> dict[str, Any]:
        if ledger is not None:
            if reservation_id:
                ledger.release(
                    reservation_id,
                    record_failure=True,
                    failure_reason=code,
                    retain_outlay_in_budget=(finality == "irreversible_exact"),
                    max_consecutive_failures=max_consecutive_failures,
                    cooldown_ms=cooldown_ms,
                    now_ms=t_ms,
                )
            elif origin:
                ledger.record_origin_failure(
                    origin,
                    failure_reason=code,
                    max_consecutive_failures=max_consecutive_failures,
                    cooldown_ms=cooldown_ms,
                    now_ms=t_ms,
                )
        checks = (verification or {}).get("checks") or {}
        non_repudiable = (
            checks.get("signature") == "pass"
            and checks.get("issuerAuthorization") != "fail"
            and (
                checks.get("outputHash") == "pass"
                or (verification or {}).get("trustState") == "output_hash_mismatch"
            )
        )
        sig_block = (receipt or {}).get("signature") or {}
        payload_block = (receipt or {}).get("payload") or {}
        fraud = {
            "recordedAt": datetime.fromtimestamp(t_ms / 1000, tz=timezone.utc).isoformat(),
            "reasonCode": code,
            "reason": reason,
            "nonRepudiable": non_repudiable,
            "origin": origin,
            "status": status,
            "paymentInfoHash": pay_info_hash,
            "settlementFinality": finality,
            "issuerKeyId": sig_block.get("keyId"),
            "issuerPublicKey": sig_block.get("publicKey"),
            "receiptId": payload_block.get("receiptId"),
            "receiptHash": (verification or {}).get("receiptHash"),
            "claimedOutputHash": (payload_block.get("delivery") or {}).get("outputHash"),
            "observedBodySha256": sha256_hex(raw_bytes),
            "rawReceiptHeader": raw_header,
        }
        return {
            "action": "VOID",
            "ok": False,
            "reasonCode": code,
            "reason": reason,
            "settlementFinality": finality,
            "paymentInfoHash": pay_info_hash,
            "captureAmountAtomic": 0,
            "receipt": receipt,
            "receiptHash": (verification or {}).get("receiptHash"),
            "verification": verification,
            "parsedOutput": parsed_out,
            "fraudEvidence": fraud,
        }

    if status < 200 or status >= 300:
        return settle_void("http_error_after_auth", f"Upstream returned HTTP {status}.")
    if len(raw_bytes) > max_response_bytes:
        return settle_void("response_too_large", "Response body exceeds max_response_bytes.")

    std_hdr = _extract_header(resp, STANDARD_RECEIPT_HEADER_NAME)
    pax_hdr = _extract_header(resp, RECEIPT_HEADER_NAME)
    raw_hdr = std_hdr or pax_hdr or input_data.get("receiptHeader")
    receipt = input_data.get("receipt")
    if receipt is None and raw_hdr:
        try:
            decoded_primary = decode_receipt_header(raw_hdr)
            if (
                isinstance(decoded_primary, dict)
                and not decoded_primary.get("receiptVersion")
                and pax_hdr
                and raw_hdr != pax_hdr
            ):
                raw_hdr = pax_hdr
                receipt = decode_receipt_header(pax_hdr)
            elif (
                isinstance(decoded_primary, dict)
                and not decoded_primary.get("receiptVersion")
                and not pax_hdr
                and isinstance(decoded_primary.get("status"), str)
                and (isinstance(decoded_primary.get("method"), str) or isinstance(decoded_primary.get("reference"), str))
            ):
                receipt = None
            else:
                receipt = decoded_primary
        except Exception as exc:
            if pax_hdr and raw_hdr != pax_hdr:
                try:
                    raw_hdr = pax_hdr
                    receipt = decode_receipt_header(pax_hdr)
                except Exception as exc2:
                    return settle_void("malformed_receipt_header", f"Malformed Payment-Receipt: {exc2}", raw_header=raw_hdr)
            else:
                return settle_void("malformed_receipt_header", f"Malformed Payment-Receipt: {exc}", raw_header=raw_hdr)

    if receipt is None and require_receipt:
        return settle_void("missing_delivery_receipt", "Seller omitted required Payment-Receipt header.")

    parsed_output: Any = raw_bytes
    verification: dict[str, Any] | None = None

    if receipt is not None:
        canon_mode = ((receipt.get("payload") or {}).get("delivery") or {}).get("canonicalization") or "jcs-sha256"
        if canon_mode == "jcs-sha256":
            try:
                parsed_output = json.loads(raw_bytes.decode("utf-8"))
            except Exception:
                return settle_void("invalid_json_output", "Invalid UTF-8 JSON for jcs-sha256 receipt.", receipt=receipt, raw_header=raw_hdr)

        eff_pay_to = expected_pay_to or (challenge or {}).get("payTo")
        raw_proof_hdr = (
            _extract_header(resp, "payment-settlement-proof")
            or _extract_header(resp, "x-paxiom-settlement-proof")
        )
        decoded_proof_hdr = _decode_flexible_b64_json(raw_proof_hdr) if raw_proof_hdr else None
        eff_sp = (
            input_data["settlementProof"]
            if "settlementProof" in input_data
            else (settlement_proof if settlement_proof is not None else decoded_proof_hdr)
        )
        eff_cp = input_data.get("claimProof", claim_proof)
        eff_att = input_data.get("rootAttestation", root_attestation)

        verification = verify_receipt(
            receipt,
            output=parsed_output if canon_mode == "jcs-sha256" else raw_bytes,
            expected_issuer_public_keys=list(expected_issuer_public_keys) if expected_issuer_public_keys is not None else None,
            expected_pay_to=eff_pay_to,
            expected_payer=expected_payer,
            trusted_verifier_public_keys=trusted_verifier_public_keys,
            trusted_root_public_keys=trusted_root_public_keys,
            trusted_roots=trusted_roots,
            allowed_finality_tiers=allowed_finality_tiers,
            settlement_proof=eff_sp,
            claim_proof=eff_cp,
            root_attestation=eff_att,
            now=t_ms / 1000.0,
        )
        ts = verification.get("trustState")
        checks = verification.get("checks") or {}
        accepted = ts == "verified" or (
            allow_unchecked_settlement_claim
            and ts == "settlement_claimed_not_checked"
            and checks.get("signature") == "pass"
            and checks.get("outputHash") == "pass"
            and checks.get("issuerAuthorization") != "fail"
        )
        if not accepted:
            return settle_void(
                f"receipt_{ts}",
                str(verification.get("summary") or ts),
                receipt=receipt,
                verification=verification,
                raw_header=raw_hdr,
                parsed_out=parsed_output,
            )

        r_hash = verification.get("receiptHash")
        if ledger is not None and r_hash and ledger.has_seen_receipt(r_hash):
            return settle_void(
                "replayed_receipt",
                f"Replay detected for receiptHash {r_hash}.",
                receipt=receipt,
                verification=verification,
                raw_header=raw_hdr,
                parsed_out=parsed_output,
            )

        if isinstance(req_spec, dict):
            svc = (receipt.get("payload") or {}).get("service") or {}
            req_blk = (receipt.get("payload") or {}).get("request") or {}
            if req_spec.get("method") and str(svc.get("method", "")).upper() != str(req_spec["method"]).upper():
                return settle_void("request_binding_mismatch", "HTTP method mismatch.", receipt=receipt, verification=verification)
            if req_spec.get("url"):
                p_url = urlsplit(str(req_spec["url"]))
                path_q = f"{p_url.path or '/'}{('?' + p_url.query) if p_url.query else ''}"
                got_res = str(svc.get("resource", ""))
                if got_res not in (str(req_spec["url"]), path_q):
                    return settle_void("request_binding_mismatch", "Request URL/resource mismatch.", receipt=receipt, verification=verification)
                if sha256_hex(got_res.encode("utf-8")) != req_blk.get("resourceHash"):
                    return settle_void("request_binding_mismatch", "resourceHash mismatch.", receipt=receipt, verification=verification)
            if "body" in req_spec or "bodyBytes" in req_spec:
                raw_req_in = req_spec.get("bodyBytes") if "bodyBytes" in req_spec else req_spec.get("body")
                if raw_req_in is None:
                    raw_req_b = b""
                elif isinstance(raw_req_in, (bytes, bytearray)):
                    raw_req_b = bytes(raw_req_in)
                elif isinstance(raw_req_in, str):
                    raw_req_b = raw_req_in.encode("utf-8")
                else:
                    raw_req_b = json.dumps(raw_req_in).encode("utf-8")
                body_ok = req_blk.get("bodyHash") == sha256_hex(raw_req_b)
                if not body_ok and raw_req_b:
                    try:
                        body_ok = req_blk.get("bodyHash") == hash_canonical(json.loads(raw_req_b.decode("utf-8")))
                    except Exception:
                        body_ok = False
                if not body_ok:
                    return settle_void("request_binding_mismatch", "bodyHash mismatch.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
            exp_req_hash = hash_canonical({
                "bodyHash": req_blk.get("bodyHash"),
                "method": str(svc.get("method", "")).upper(),
                "resource": str(svc.get("resource", "")),
            })
            if exp_req_hash != req_blk.get("requestHash"):
                return settle_void("request_binding_mismatch", "requestHash mismatch.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)

        if isinstance(challenge, dict):
            pay_blk = (receipt.get("payload") or {}).get("payment") or {}
            if challenge.get("network"):
                want_net = normalize_caip2_network_id(challenge["network"])
                got_net = normalize_caip2_network_id(pay_blk.get("network"))
                if want_net and got_net != want_net:
                    return settle_void("payment_binding_mismatch", "Receipt network mismatch.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
            if challenge.get("asset") and pay_blk.get("asset"):
                want_asset = str(challenge["asset"]).strip()
                got_asset = str(pay_blk["asset"]).strip()
                eff_net = normalize_caip2_network_id(challenge.get("network") or pay_blk.get("network"))
                want_c19 = parse_caip19_erc20_asset(want_asset)
                got_c19 = parse_caip19_erc20_asset(got_asset)
                want_canon = find_canonical_evm_token(eff_net, want_asset) if eff_net else None
                got_canon = find_canonical_evm_token(eff_net, got_asset) if eff_net else None
                want_addr = want_c19["address"] if want_c19 else (want_asset.lower() if _EVM_ADDR_RE.match(want_asset) else (str(want_canon["address"]).lower() if want_canon else None))
                got_addr = got_c19["address"] if got_c19 else (got_asset.lower() if _EVM_ADDR_RE.match(got_asset) else (str(got_canon["address"]).lower() if got_canon else None))
                if want_addr and got_addr:
                    if want_addr != got_addr:
                        return settle_void("payment_binding_mismatch", "Receipt asset mismatch.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
                elif (want_addr and not got_addr) or (not want_addr and got_addr):
                    return settle_void("payment_binding_mismatch", "Receipt asset mismatch.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
                elif want_asset.upper() != got_asset.upper():
                    return settle_void("payment_binding_mismatch", "Receipt asset mismatch.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
            if challenge.get("payTo"):
                got_pt = pay_blk.get("payTo") or ((receipt.get("payload") or {}).get("issuer") or {}).get("payTo")
                if not got_pt or _normalize_pay_to(str(got_pt)) != _normalize_pay_to(str(challenge["payTo"])):
                    return settle_void("payment_binding_mismatch", "Receipt payTo mismatch.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
            if challenge.get("amountAtomic") is not None:
                want_amt = parse_atomic_int(challenge["amountAtomic"], "challenge.amountAtomic")
                got_amt = _try_parse_atomic_int(pay_blk.get("amountAtomic"))
                if got_amt is None or got_amt > want_amt or (want_amt > 0 and got_amt == 0):
                    return settle_void("payment_binding_mismatch", "Receipt amountAtomic inconsistent with challenge.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)

    capture_amt = (
        int(challenge["amountAtomic"])
        if isinstance(challenge, dict) and challenge.get("amountAtomic") is not None
        else (_try_parse_atomic_int(((receipt or {}).get("payload") or {}).get("payment", {}).get("amountAtomic")) or 0)
    )

    if validate_content is not None:
        try:
            pred = validate_content(
                parsed_output,
                {"request": req_spec, "response": resp, "receipt": receipt, "verification": verification, "rawBodyBytes": raw_bytes},
            )
        except Exception as exc:
            return settle_void("content_rejected", f"Validator raised: {exc}", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
        if pred is False or (isinstance(pred, dict) and pred.get("ok") is False):
            reason = str(pred.get("reason") if isinstance(pred, dict) and pred.get("reason") else "Content rejected by predicate.")
            return settle_void("content_rejected", reason, receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
        if isinstance(pred, dict) and pred.get("captureAmountAtomic") is not None:
            override_amt = parse_atomic_int(pred["captureAmountAtomic"], "captureAmountAtomic")
            if isinstance(challenge, dict) and challenge.get("amountAtomic") is not None and override_amt > int(challenge["amountAtomic"]):
                return settle_void("capture_exceeds_authorized", "captureAmountAtomic exceeds authorized challenge amount.", receipt=receipt, verification=verification, raw_header=raw_hdr, parsed_out=parsed_output)
            capture_amt = override_amt

    if ledger is not None:
        r_hash = (verification or {}).get("receiptHash")
        if reservation_id:
            ledger.commit(reservation_id, actual_amount_atomic=capture_amt, receipt_hash=r_hash, now_ms=t_ms)
        elif r_hash:
            ledger.record_receipt(r_hash)

    return {
        "action": "CAPTURE",
        "ok": True,
        "reasonCode": "verified_delivery",
        "reason": "Delivery verified.",
        "settlementFinality": finality,
        "paymentInfoHash": pay_info_hash,
        "captureAmountAtomic": capture_amt,
        "receipt": receipt,
        "receiptHash": (verification or {}).get("receiptHash"),
        "verification": verification,
        "parsedOutput": parsed_output,
        "fraudEvidence": None,
    }


def _invoke_opener(
    url: str,
    *,
    method: str,
    headers: dict[str, str],
    body_bytes: bytes | None,
    timeout_seconds: float,
    max_bytes: int,
    opener: Any = None,
) -> tuple[int, dict[str, str], bytes, bool]:
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)

    def _extract_hdr_map(resp_obj: Any) -> dict[str, str]:
        raw_h = getattr(resp_obj, "headers", None)
        if isinstance(raw_h, dict):
            return {str(k).lower(): str(v) for k, v in raw_h.items() if v is not None}
        if raw_h is not None and hasattr(raw_h, "items"):
            return {str(k).lower(): str(v) for k, v in raw_h.items() if v is not None}
        return {}

    try:
        if opener is not None:
            if hasattr(opener, "open") and callable(opener.open):
                ctx = opener.open(req, timeout=timeout_seconds)
            else:
                ctx = opener(req, timeout=timeout_seconds)
        else:
            strict_opener = urllib.request.build_opener(_GuardNoRedirectHandler())
            ctx = strict_opener.open(req, timeout=timeout_seconds)

        with ctx as resp:
            status = int(getattr(resp, "status", getattr(resp, "code", 200)))
            if 300 <= status < 400:
                raise RuntimeError(f"Refusing HTTP {status} redirect on guarded request")
            resp_headers = _extract_hdr_map(resp)
            raw = resp.read(max_bytes + 1)
            within_limit = len(raw) <= max_bytes
            return status, resp_headers, raw, within_limit
    except urllib.error.HTTPError as http_err:
        status = int(http_err.code)
        if 300 <= status < 400:
            raise RuntimeError(f"Refusing HTTP {status} redirect on guarded request") from http_err
        resp_headers = _extract_hdr_map(http_err)
        raw = http_err.fp.read(max_bytes + 1) if http_err.fp is not None else b""
        within_limit = len(raw) <= max_bytes
        return status, resp_headers, raw, within_limit


def _resolve_witness_relay_endpoint(raw_relay_url: str) -> str:
    if not isinstance(raw_relay_url, str) or not raw_relay_url.strip():
        raise TypeError("witness_relay_url must be a non-empty https:// (or loopback http://) URL string")
    trimmed = raw_relay_url.strip()
    origin = resolve_safe_api_origin(trimmed)
    parsed = urlsplit(trimmed)
    clean_path = (parsed.path or "").rstrip("/")
    if clean_path.endswith("/v1/witness/relay"):
        return f"{origin}{clean_path}"
    return f"{origin}{clean_path}/v1/witness/relay"


def _resolve_matching_payer_recipient(raw_buyer_recipient: Any, receipt: Any) -> str | None:
    if raw_buyer_recipient is None or not str(raw_buyer_recipient).strip():
        return None
    candidate = str(raw_buyer_recipient).strip()
    if not isinstance(receipt, dict):
        return None
    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        return None
    payment = payload.get("payment")
    if not isinstance(payment, dict):
        return None
    payer_raw = payment.get("payer")
    if not isinstance(payer_raw, str) or not payer_raw.strip():
        return None
    payer = payer_raw.strip()
    norm_cand = candidate.lower() if EVM_ADDRESS_RE.match(candidate) else candidate
    norm_payer = payer.lower() if EVM_ADDRESS_RE.match(payer) else payer
    return candidate if norm_cand == norm_payer else None


def create_guarded_opener(
    *,
    policy: dict[str, Any],
    sign_payment: Callable[[dict[str, Any]], str | dict[str, Any]],
    ledger: MemorySpendLedger | None = None,
    opener: Any = None,
    witness_relay_url: str | None = None,
    witness_opener: Any = None,
    trusted_witness_public_keys: list[str] | tuple[str, ...] | set[str] | None = None,
    witness: dict[str, Any] | None = None,
    expected_issuer_public_keys: list[str] | set[str] | Callable[[str], list[str] | set[str]] | None = None,
    trusted_verifier_public_keys: list[str] | None = None,
    trusted_root_public_keys: list[str] | set[str] | None = None,
    trusted_roots: Any = None,
    allowed_finality_tiers: list[str] | tuple[str, ...] | None = None,
    allow_unchecked_settlement_claim: bool = True,
    require_receipt: bool = True,
    validate_content: Callable[[Any, dict[str, Any]], Any] | None = None,
    auto_report_fraud: bool | dict[str, Any] | None = None,
    on_capture: Callable[[dict[str, Any]], Any] | None = None,
    on_void: Callable[[dict[str, Any]], Any] | None = None,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    timeout_seconds: float = 15.0,
) -> Callable[..., dict[str, Any]]:
    """Wrap HTTP calls with Gate 1 (`evaluate_pre_sign_policy`), non-custodial wallet signer, and Gate 2 (`evaluate_delivery_arbiter`)."""
    _, padlock_cfg = _parse_policy_caps_and_padlock(policy)
    if not callable(sign_payment):
        raise TypeError("create_guarded_opener requires a callable sign_payment({challenge, preSign, request})")
    default_relay_url = witness_relay_url
    if default_relay_url is None and isinstance(witness, dict) and witness.get("enabled") is not False:
        default_relay_url = witness.get("relayUrl") or witness.get("relay_url")
    if default_relay_url is not None:
        _resolve_witness_relay_endpoint(default_relay_url)
    eff_ledger = ledger if ledger is not None else MemorySpendLedger()
    eff_max_failures = int(
        _get_policy_opt(policy, "maxConsecutiveFailures", "max_consecutive_failures", DEFAULT_MAX_CONSECUTIVE_FAILURES)
    )
    eff_cooldown_ms = int(_get_policy_opt(policy, "cooldownMs", "cooldown_ms", DEFAULT_COOLDOWN_MS))

    def guarded_open(
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | bytearray | str | dict[str, Any] | None = None,
        now_ms: int | None = None,
        **call_overrides: Any,
    ) -> dict[str, Any]:
        eff_now_ms = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        method_up = str(method or "GET").upper()
        req_body_bytes: bytes | None
        if body is None:
            req_body_bytes = None
        elif isinstance(body, (bytes, bytearray)):
            req_body_bytes = bytes(body)
        elif isinstance(body, str):
            req_body_bytes = body.encode("utf-8")
        else:
            req_body_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")

        orig_check = resolve_firewall_origin(url, allow_loopback_http=padlock_cfg["allowLoopbackHttp"])
        if not orig_check["ok"]:
            return {
                "ok": False,
                "stage": "pre_request",
                "preSign": {
                    "allow": False,
                    "code": orig_check["code"],
                    "reason": orig_check["reason"],
                    "origin": None,
                    "challenge": None,
                    "attestation": None,
                    "reservationId": None,
                    "reservedAtomic": 0,
                },
                "arbiter": None,
                "response": None,
                "bodyBytes": b"",
                "data": None,
                "witnessToken": None,
                "witness": None,
            }

        cb = eff_ledger.is_circuit_open(orig_check["origin"], eff_now_ms)
        if cb["open"]:
            return {
                "ok": False,
                "stage": "pre_request",
                "preSign": {
                    "allow": False,
                    "code": "circuit_breaker_open",
                    "reason": f"Circuit breaker open for {orig_check['origin']}.",
                    "origin": orig_check["origin"],
                    "challenge": None,
                    "attestation": None,
                    "reservationId": None,
                    "reservedAtomic": 0,
                },
                "arbiter": None,
                "response": None,
                "bodyBytes": b"",
                "data": None,
                "witnessToken": None,
                "witness": None,
            }

        base_headers = dict(headers or {})
        eff_timeout = float(timeout_seconds) if timeout_seconds and timeout_seconds > 0 else 15.0

        init_status, init_headers, init_raw, init_ok_len = _invoke_opener(
            url,
            method=method_up,
            headers=base_headers,
            body_bytes=req_body_bytes,
            timeout_seconds=eff_timeout,
            max_bytes=max(max_response_bytes, 64 * 1024),
            opener=opener,
        )
        if init_status != 402:
            within = len(init_raw) <= max_response_bytes and init_ok_len
            safe_bytes = init_raw if within else b""
            return {
                "ok": within and 200 <= init_status < 300,
                "stage": "unpaid_pass_through",
                "preSign": None,
                "arbiter": None,
                "response": {"status": init_status, "headers": init_headers},
                "bodyBytes": safe_bytes,
                "data": None,
                "witnessToken": None,
                "witness": None,
            }

        parsed_402_body = None
        if init_raw and len(init_raw) <= 64 * 1024:
            try:
                maybe_obj = json.loads(init_raw.decode("utf-8"))
                if isinstance(maybe_obj, dict):
                    parsed_402_body = maybe_obj
            except Exception:
                parsed_402_body = None

        pre_sign = evaluate_pre_sign_policy(
            {
                "url": url,
                "nowMs": eff_now_ms,
                "response": {"status": 402, "headers": init_headers, "body": parsed_402_body},
            },
            policy,
            eff_ledger,
        )
        if not pre_sign["allow"]:
            return {
                "ok": False,
                "stage": "pre_sign",
                "preSign": pre_sign,
                "arbiter": None,
                "response": {"status": 402, "headers": init_headers},
                "bodyBytes": b"",
                "data": parsed_402_body,
                "witnessToken": None,
                "witness": None,
            }

        signed_headers: dict[str, str] = {}
        try:
            sig_res = sign_payment(
                {
                    "challenge": pre_sign["challenge"],
                    "preSign": pre_sign,
                    "request": {"url": url, "method": method_up, "bodyBytes": req_body_bytes},
                }
            )
            if isinstance(sig_res, str) and sig_res.strip():
                signed_headers = {"PAYMENT-SIGNATURE": sig_res.strip()}
            elif isinstance(sig_res, dict):
                if isinstance(sig_res.get("paymentSignature"), str) and sig_res["paymentSignature"].strip():
                    signed_headers = {"PAYMENT-SIGNATURE": sig_res["paymentSignature"].strip()}
                    if isinstance(sig_res.get("headers"), dict):
                        signed_headers.update({str(k): str(v) for k, v in sig_res["headers"].items() if v is not None})
                elif isinstance(sig_res.get("headers"), dict):
                    signed_headers = {str(k): str(v) for k, v in sig_res["headers"].items() if v is not None}
            if not signed_headers:
                raise ValueError("sign_payment did not return payment headers")
        except Exception:
            if pre_sign["reservationId"]:
                eff_ledger.release(pre_sign["reservationId"], record_failure=False, now_ms=eff_now_ms)
            raise

        eff_witness_cfg = call_overrides.get("witness", witness)
        eff_relay_url = call_overrides.get("witness_relay_url", witness_relay_url)
        if eff_relay_url is None and isinstance(eff_witness_cfg, dict) and eff_witness_cfg.get("enabled") is not False:
            eff_relay_url = eff_witness_cfg.get("relayUrl") or eff_witness_cfg.get("relay_url")
        if eff_witness_cfg is False:
            eff_relay_url = None
        eff_witness_opener = call_overrides.get(
            "witness_opener",
            (eff_witness_cfg.get("opener") if isinstance(eff_witness_cfg, dict) and "opener" in eff_witness_cfg else witness_opener)
            or opener,
        )
        eff_trusted_witness_keys = call_overrides.get(
            "trusted_witness_public_keys",
            (
                eff_witness_cfg.get("trustedWitnessPublicKeys")
                if isinstance(eff_witness_cfg, dict) and "trustedWitnessPublicKeys" in eff_witness_cfg
                else (
                    eff_witness_cfg.get("trusted_witness_public_keys")
                    if isinstance(eff_witness_cfg, dict) and "trusted_witness_public_keys" in eff_witness_cfg
                    else trusted_witness_public_keys
                )
            ),
        )
        use_witness = bool(eff_relay_url)

        paid_req_headers = {**base_headers, **signed_headers}
        witness_token: str | None = None
        witness_obj: dict[str, Any] | None = None
        try:
            if use_witness:
                assert eff_relay_url is not None
                relay_endpoint = _resolve_witness_relay_endpoint(eff_relay_url)
                forward_hdrs = {str(k).lower(): str(v) for k, v in paid_req_headers.items() if v is not None}
                relay_payload = {
                    "url": url,
                    "method": method_up,
                    "headers": forward_hdrs,
                    "bodyBase64": (
                        base64.b64encode(req_body_bytes).decode("ascii") if req_body_bytes is not None else None
                    ),
                }
                max_relay_env_bytes = ((max_response_bytes * 4) // 3) + 131072
                rel_status, _rel_hdrs, rel_raw, rel_within = _invoke_opener(
                    relay_endpoint,
                    method="POST",
                    headers={"accept": "application/json", "content-type": "application/json"},
                    body_bytes=json.dumps(relay_payload).encode("utf-8"),
                    timeout_seconds=eff_timeout,
                    max_bytes=max_relay_env_bytes,
                    opener=eff_witness_opener,
                )
                if not rel_within:
                    raise RuntimeError("Witness relay response exceeded size limit")
                try:
                    rel_json = json.loads(rel_raw.decode("utf-8")) if rel_raw else None
                except Exception:
                    rel_json = None
                if (
                    rel_status < 200
                    or rel_status >= 300
                    or not isinstance(rel_json, dict)
                    or rel_json.get("ok") is not True
                    or not isinstance(rel_json.get("response"), dict)
                    or not isinstance(rel_json.get("witnessToken"), str)
                    or not rel_json["witnessToken"].strip()
                ):
                    err_code = (
                        rel_json["error"].get("code")
                        if isinstance(rel_json, dict) and isinstance(rel_json.get("error"), dict)
                        else f"http_{rel_status}"
                    )
                    raise RuntimeError(f"Witness relay failed ({err_code})")

                up_resp = rel_json["response"]
                raw_body_b64 = up_resp.get("bodyBase64")
                if raw_body_b64 is None or raw_body_b64 == "":
                    decoded_paid_raw = b""
                elif isinstance(raw_body_b64, str):
                    decoded_paid_raw = base64.b64decode(raw_body_b64.strip(), validate=True)
                else:
                    raise RuntimeError("Witness relay returned invalid response.bodyBase64")

                wit_check = verify_delivery_witness(
                    rel_json["witnessToken"].strip(),
                    trusted_witness_public_keys=eff_trusted_witness_keys,
                    expected_body_bytes=decoded_paid_raw,
                    expected_url=url,
                    expected_method=method_up,
                    now_ms=eff_now_ms,
                )
                if not wit_check["valid"]:
                    raise RuntimeError(f"Witness verification failed ({wit_check['code']}): {wit_check['reason']}")

                witness_token = rel_json["witnessToken"].strip()
                witness_obj = wit_check["witness"]
                paid_status = int(up_resp.get("status", 502))
                raw_up_hdrs = up_resp.get("headers")
                paid_headers = (
                    {str(k).lower(): str(v) for k, v in raw_up_hdrs.items() if v is not None}
                    if isinstance(raw_up_hdrs, dict)
                    else {}
                )
                paid_within = len(decoded_paid_raw) <= max_response_bytes
                paid_raw = decoded_paid_raw if paid_within else decoded_paid_raw[: max_response_bytes + 1]
            else:
                paid_status, paid_headers, paid_raw, paid_within = _invoke_opener(
                    url,
                    method=method_up,
                    headers=paid_req_headers,
                    body_bytes=req_body_bytes,
                    timeout_seconds=eff_timeout,
                    max_bytes=max_response_bytes,
                    opener=opener,
                )
        except Exception:
            if pre_sign["reservationId"]:
                is_exact = (pre_sign.get("challenge") or {}).get("scheme") == "exact"
                eff_ledger.release(
                    pre_sign["reservationId"],
                    record_failure=True,
                    failure_reason="witness_relay_error" if use_witness else "network_error_after_sign",
                    retain_outlay_in_budget=is_exact,
                    max_consecutive_failures=eff_max_failures,
                    cooldown_ms=eff_cooldown_ms,
                    now_ms=eff_now_ms,
                )
            raise

        resolved_keys = (
            call_overrides["expected_issuer_public_keys"]
            if "expected_issuer_public_keys" in call_overrides
            else (
                expected_issuer_public_keys(orig_check["origin"])
                if callable(expected_issuer_public_keys)
                else expected_issuer_public_keys
            )
        )

        req_record: dict[str, Any] = {"url": url, "method": method_up}
        if req_body_bytes is not None:
            req_record["bodyBytes"] = req_body_bytes

        arbiter = evaluate_delivery_arbiter(
            {
                "origin": orig_check["origin"],
                "reservationId": pre_sign["reservationId"],
                "challenge": pre_sign["challenge"],
                "request": req_record,
                "response": {"status": paid_status, "headers": paid_headers},
                "bodyBytes": paid_raw,
            },
            ledger=eff_ledger,
            expected_issuer_public_keys=resolved_keys,
            trusted_verifier_public_keys=trusted_verifier_public_keys,
            trusted_root_public_keys=call_overrides.get("trusted_root_public_keys", trusted_root_public_keys),
            trusted_roots=call_overrides.get("trusted_roots", trusted_roots),
            allowed_finality_tiers=call_overrides.get("allowed_finality_tiers", allowed_finality_tiers),
            allow_unchecked_settlement_claim=call_overrides.get(
                "allow_unchecked_settlement_claim", allow_unchecked_settlement_claim
            ),
            require_receipt=call_overrides.get("require_receipt", require_receipt),
            validate_content=call_overrides.get("validate_content", validate_content),
            max_response_bytes=max_response_bytes,
            max_consecutive_failures=eff_max_failures,
            cooldown_ms=eff_cooldown_ms,
            now_ms=eff_now_ms,
        )

        arbiter["witnessToken"] = witness_token
        arbiter["witness"] = witness_obj
        fraud_ev = arbiter.get("fraudEvidence")
        if isinstance(fraud_ev, dict) and witness_token is not None:
            fraud_ev["witnessToken"] = witness_token

        fraud_report: dict[str, Any] | None = None
        refund_voucher: dict[str, Any] | None = None
        eff_auto_report = call_overrides.get("auto_report_fraud", auto_report_fraud)
        if (
            arbiter["action"] == "VOID"
            and isinstance(arbiter.get("receipt"), dict)
            and isinstance(fraud_ev, dict)
            and fraud_ev.get("nonRepudiable") is True
            and eff_auto_report
            and not (isinstance(eff_auto_report, dict) and eff_auto_report.get("enabled") is False)
        ):
            cfg = eff_auto_report if isinstance(eff_auto_report, dict) else {}
            rep_api_url = _get_policy_opt(cfg, "apiUrl", "api_url", cfg.get("baseUrl") or cfg.get("base_url") or DEFAULT_PAXIOM_API_URL)
            rep_api_key = _get_policy_opt(cfg, "apiKey", "api_key", None)
            rep_buyer = _get_policy_opt(cfg, "buyerRecipient", "buyer_recipient", None)
            rep_timeout_ms = int(_get_policy_opt(cfg, "timeoutMs", "timeout_ms", int(eff_timeout * 1000)))
            rep_opener = cfg["opener"] if "opener" in cfg else opener
            on_voucher = _get_policy_opt(cfg, "onRefundVoucher", "on_refund_voucher", None)

            safe_buyer_recipient = _resolve_matching_payer_recipient(rep_buyer, arbiter.get("receipt"))
            obs_out = arbiter.get("parsedOutput")
            submit_kwargs: dict[str, Any] = {
                "origin": orig_check["origin"],
                "receipt": arbiter.get("receipt"),
                "observed_body_base64": (
                    base64.b64encode(paid_raw).decode("ascii") if paid_within else None
                ),
                "witness_token": witness_token,
                "buyer_recipient": safe_buyer_recipient,
                "fraud_evidence": fraud_ev,
                "api_url": str(rep_api_url),
                "api_key": str(rep_api_key) if rep_api_key is not None else None,
                "timeout_ms": rep_timeout_ms,
                "opener": rep_opener,
            }
            if not isinstance(obs_out, (bytes, bytearray, memoryview)) and obs_out is not None:
                submit_kwargs["observed_output"] = obs_out

            try:
                fraud_report = submit_fraud_proof(**submit_kwargs)
            except Exception as exc:
                fraud_report = {
                    "ok": False,
                    "status": 0,
                    "slashed": False,
                    "disputeRecorded": False,
                    "reasonCode": None,
                    "voucherSkippedReason": None,
                    "refundVoucher": None,
                    "reputation": None,
                    "result": None,
                    "error": {"code": "fraud_report_failed", "message": str(exc)},
                }

            if isinstance(fraud_report, dict) and isinstance(fraud_report.get("refundVoucher"), dict):
                refund_voucher = fraud_report["refundVoucher"]

            if refund_voucher is not None and callable(on_voucher):
                try:
                    on_voucher(refund_voucher, fraud_report)
                except Exception:
                    pass

        arbiter["fraudReport"] = fraud_report
        arbiter["refundVoucher"] = refund_voucher

        if arbiter["action"] == "CAPTURE" and callable(on_capture):
            on_capture(arbiter)
        elif arbiter["action"] == "VOID" and callable(on_void):
            on_void(arbiter)

        return {
            "ok": arbiter["action"] == "CAPTURE",
            "stage": "post_delivery",
            "preSign": pre_sign,
            "arbiter": arbiter,
            "response": {"status": paid_status, "headers": paid_headers},
            "bodyBytes": paid_raw if paid_within else b"",
            "data": arbiter["parsedOutput"],
            "witnessToken": witness_token,
            "witness": witness_obj,
            "fraudReport": fraud_report,
            "refundVoucher": refund_voucher,
        }

    return guarded_open
