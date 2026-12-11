"""Zero-dependency offline client verifier for Paxiom Rolling Trust Attestations (paxiom.attestation.v0).

NOTE: Certificate Authority signing & Sybil scoring are proprietary to Paxiom Authority and intentionally omitted.
"""
from __future__ import annotations

import base64
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
import json
import re
import time
from typing import Any
from urllib.parse import urlsplit

from .canonicalize import MAX_DEPTH, canonicalize
from .ed25519_pure import ed25519_verify

ATTESTATION_VERSION = "paxiom.attestation.v0"
PAXIOM_LIVE_ATTESTER_PUBLIC_KEY = "hsRfDKd2AWxv0KwTs3gsDLMY7nPtVGky1Tc6NWgSxIY="
PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS: tuple[str, ...] = (PAXIOM_LIVE_ATTESTER_PUBLIC_KEY,)
ALLOWED_ATTESTATION_TIERS: tuple[str, ...] = ("unverified", "verified", "bonded")
MAX_ATTESTATION_HEADER_CHARS = 16 * 1024
MAX_ATTESTATION_TTL_MS = 24 * 60 * 60 * 1000  # Hard 24h client ceiling (standard CA TTL is 1h)

ATTESTATION_HEADER_NAME = "x-paxiom-attestation"
PAYMENT_ATTESTATION_HEADER_NAME = "payment-attestation"

ATTESTATION_SCHEMA: dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "$id": "https://paxiom.org/standards/receipts/v0/paxiom.attestation.v0.schema.json",
    "title": "Paxiom Rolling Trust Attestation v0",
    "description": (
        "Short-lived Ed25519 seller delivery & reputation certificate signed by a trusted Paxiom "
        "Certificate Authority for HTTP 402 (x402 / MPP) challenges and MCP tool discovery."
    ),
    "type": "object",
    "additionalProperties": False,
    "required": ["attestationVersion", "payload", "signature"],
    "properties": {
        "attestationVersion": {"type": "string", "const": "paxiom.attestation.v0"},
        "payload": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "attestationId",
                "origin",
                "payTo",
                "networks",
                "tier",
                "verifiedDeliveries30d",
                "uniquePayers30d",
                "organicScore",
                "fulfillmentBps",
                "bondedMaxPerCallAtomic",
                "issuedAt",
                "expiresAt",
            ],
            "properties": {
                "attestationId": {"type": "string", "minLength": 1},
                "origin": {"type": "string", "minLength": 8},
                "payTo": {"type": "string", "minLength": 1},
                "networks": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 1},
                },
                "tier": {"type": "string", "enum": ["unverified", "verified", "bonded"]},
                "verifiedDeliveries30d": {"type": "integer", "minimum": 0},
                "uniquePayers30d": {"type": "integer", "minimum": 0},
                "organicScore": {"type": "integer", "minimum": 0, "maximum": 100},
                "fulfillmentBps": {"type": "integer", "minimum": 0, "maximum": 10000},
                "bondedMaxPerCallAtomic": {"type": "string", "pattern": "^[0-9]+$"},
                "issuedAt": {"type": "string", "format": "date-time"},
                "expiresAt": {"type": "string", "format": "date-time"},
                "attester": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["name", "keyId"],
                    "properties": {
                        "name": {"type": "string", "minLength": 1},
                        "uri": {"type": "string", "minLength": 1},
                        "keyId": {"type": "string", "minLength": 1},
                    },
                },
            },
        },
        "signature": {
            "type": "object",
            "additionalProperties": False,
            "required": ["algorithm", "keyId", "publicKey", "value"],
            "properties": {
                "algorithm": {"type": "string", "const": "ed25519"},
                "keyId": {"type": "string", "minLength": 1},
                "publicKey": {"type": "string", "minLength": 40},
                "value": {"type": "string", "minLength": 80},
            },
        },
    },
}

_DEC_UINT_RE = re.compile(r"\A[0-9]+\Z")
_RFC3339_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\Z"
)
_STRICT_BASE64_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z")
_STRICT_BASE64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+={0,2}\Z")
_EVM_ADDR_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
_WHITESPACE_RE = re.compile(r"\s")
_SAFE_HOSTNAME_RE = re.compile(r"\A(?:[A-Za-z0-9.-]+|[0-9a-fA-F:]+)\Z")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_pay_to_id(addr: Any) -> str:
    s = str(addr or "").strip()
    return s.lower() if _EVM_ADDR_RE.match(s) else s


def _strict_decode_base64_bytes(value: Any, expected_len: int) -> bytes | None:
    if (
        not isinstance(value, str)
        or len(value) == 0
        or len(value) % 4 != 0
        or not _STRICT_BASE64_RE.match(value)
    ):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return None
    if len(raw) != expected_len or base64.b64encode(raw).decode("ascii") != value:
        return None
    return raw


def _decode_flexible_base64_json_dict(trimmed: str) -> dict[str, Any] | None:
    if len(trimmed) % 4 == 0 and _STRICT_BASE64_RE.match(trimmed):
        try:
            raw = base64.b64decode(trimmed, validate=True)
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    if _STRICT_BASE64URL_RE.match(trimmed):
        unpadded = trimmed.rstrip("=")
        if len(unpadded) % 4 != 1:
            padded = unpadded + ("=" * ((4 - (len(unpadded) % 4)) % 4))
            try:
                raw = base64.urlsafe_b64decode(padded)
                parsed = json.loads(raw.decode("utf-8"))
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
    return None


def _parse_rfc3339_ms(value: Any) -> int | None:
    if not isinstance(value, str) or not _RFC3339_RE.match(value):
        return None
    norm = value[:-1] + "+00:00" if value.endswith("Z") else value
    frac_ms = 0
    if "." in norm:
        head, tail = norm.split(".", 1)
        tz_idx = max(tail.find("+"), tail.find("-"))
        if tz_idx == -1:
            return None
        frac, tz_part = tail[:tz_idx], tail[tz_idx:]
        frac_ms = int((frac + "000")[:3], 10)
        whole_iso = f"{head}{tz_part}"
    else:
        whole_iso = norm
    try:
        dt = datetime.fromisoformat(whole_iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        # Check leap-second or out-of-range fields cleanly and compute integer epoch ms
        epoch_sec = int(dt.astimezone(timezone.utc).timestamp())
        return epoch_sec * 1000 + frac_ms
    except (ValueError, OverflowError, OSError):
        return None


def _check_depth(root_val: Any) -> bool:
    stack: list[tuple[Any, int]] = [(root_val, 0)]
    while stack:
        val, depth = stack.pop()
        if depth > MAX_DEPTH:
            return False
        if isinstance(val, list):
            for item in val:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
                elif depth + 1 > MAX_DEPTH:
                    return False
        elif isinstance(val, dict):
            for v in val.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
                elif depth + 1 > MAX_DEPTH:
                    return False
    return True


def normalize_attestation_origin(
    raw_origin: str,
    *,
    allow_loopback_http: bool = False,
) -> str | None:
    """Normalize a seller origin to canonical lowercase `https://host[:port]` (or loopback `http://`)."""
    if not isinstance(raw_origin, str):
        return None
    trimmed = raw_origin.strip()
    if not trimmed or _WHITESPACE_RE.search(trimmed):
        return None
    if "?" in trimmed or "#" in trimmed:
        return None
    try:
        parsed = urlsplit(trimmed)
        port = parsed.port
    except ValueError:
        return None

    if not parsed.scheme or not parsed.netloc or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return None
    if parsed.netloc.endswith(":") and not parsed.netloc.endswith("]"):
        return None

    host_low = parsed.hostname.strip("[]").lower()
    if not host_low or not _SAFE_HOSTNAME_RE.match(host_low):
        return None
    if ":" in host_low and not (parsed.netloc.startswith("[") and "]" in parsed.netloc):
        return None
    if port is not None and (port < 1 or port > 65535):
        return None

    scheme_low = parsed.scheme.lower()
    is_loop = host_low in ("127.0.0.1", "localhost", "::1")
    if scheme_low != "https" and not (allow_loopback_http and scheme_low == "http" and is_loop):
        return None

    is_default_port = (scheme_low == "https" and port == 443) or (scheme_low == "http" and port == 80)
    port_suffix = f":{port}" if (port is not None and not is_default_port) else ""
    host_fmt = f"[{host_low}]" if ":" in host_low else host_low
    return f"{scheme_low}://{host_fmt}{port_suffix}"


def encode_attestation_header(attestation: dict[str, Any]) -> str:
    """Encode a `paxiom.attestation.v0` dict into an unpadded base64url UTF-8 JSON header token."""
    if not isinstance(attestation, dict):
        raise TypeError("attestation must be a dict")
    raw = json.dumps(attestation, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_attestation_header(raw_token: str) -> dict[str, Any] | None:
    """Decode a base64 or base64url attestation token (<= 16 KiB) into a JSON dict, or None if malformed."""
    if not isinstance(raw_token, str):
        return None
    trimmed = raw_token.strip()
    if not trimmed or len(trimmed) > MAX_ATTESTATION_HEADER_CHARS:
        return None
    return _decode_flexible_base64_json_dict(trimmed)


def validate_attestation_schema(
    att: Any,
    *,
    allow_loopback_http: bool = False,
) -> dict[str, Any]:
    """Validate structural conformance of a `paxiom.attestation.v0` dict matching src/attestation.mjs."""
    errors: list[str] = []
    if not isinstance(att, dict):
        return {"valid": False, "errors": ["Attestation must be a JSON object"]}
    if not _check_depth(att):
        return {"valid": False, "errors": ["Attestation exceeds maximum nesting depth"]}

    allowed_top = {"attestationVersion", "payload", "signature"}
    for k in att.keys():
        if k not in allowed_top:
            errors.append(f"Unexpected top-level field: {k}")

    if att.get("attestationVersion") != ATTESTATION_VERSION:
        return {
            "valid": False,
            "unsupportedFormat": True,
            "errors": [f"Unsupported attestationVersion: {att.get('attestationVersion')}"],
        }

    p = att.get("payload")
    if not isinstance(p, dict):
        errors.append("payload must be an object")
    else:
        allowed_payload = {
            "attestationId",
            "origin",
            "payTo",
            "networks",
            "tier",
            "verifiedDeliveries30d",
            "uniquePayers30d",
            "organicScore",
            "fulfillmentBps",
            "bondedMaxPerCallAtomic",
            "issuedAt",
            "expiresAt",
            "attester",
        }
        for k in p.keys():
            if k not in allowed_payload:
                errors.append(f"Unexpected payload field: {k}")

        att_id = p.get("attestationId")
        if not isinstance(att_id, str) or not att_id.strip():
            errors.append("payload.attestationId required")

        raw_orig = p.get("origin")
        if not isinstance(raw_orig, str) or len(raw_orig) < 8 or not normalize_attestation_origin(
            raw_orig, allow_loopback_http=True
        ):
            errors.append("payload.origin must be a canonical https:// origin")
        elif not allow_loopback_http and not normalize_attestation_origin(
            raw_orig, allow_loopback_http=False
        ):
            errors.append("payload.origin uses loopback http:// while allow_loopback_http is False")

        pay_to = p.get("payTo")
        if not isinstance(pay_to, str) or not pay_to.strip():
            errors.append("payload.payTo required")

        nets = p.get("networks")
        if (
            not isinstance(nets, list)
            or len(nets) == 0
            or not all(isinstance(n, str) and len(n.strip()) > 0 for n in nets)
        ):
            errors.append("payload.networks must be a non-empty string array")

        tier = p.get("tier")
        if not isinstance(tier, str) or tier not in ALLOWED_ATTESTATION_TIERS:
            errors.append(f"payload.tier must be one of {', '.join(ALLOWED_ATTESTATION_TIERS)}")

        vd = p.get("verifiedDeliveries30d")
        if not _is_int(vd) or vd < 0:
            errors.append("payload.verifiedDeliveries30d must be a non-negative integer")

        up = p.get("uniquePayers30d")
        if not _is_int(up) or up < 0:
            errors.append("payload.uniquePayers30d must be a non-negative integer")

        org_score = p.get("organicScore")
        if not _is_int(org_score) or org_score < 0 or org_score > 100:
            errors.append("payload.organicScore must be an integer in [0, 100]")

        fbps = p.get("fulfillmentBps")
        if not _is_int(fbps) or fbps < 0 or fbps > 10000:
            errors.append("payload.fulfillmentBps must be an integer in [0, 10000]")

        bonded_max = p.get("bondedMaxPerCallAtomic")
        if not isinstance(bonded_max, str) or not _DEC_UINT_RE.match(bonded_max):
            errors.append("payload.bondedMaxPerCallAtomic must be a decimal integer string")

        if _parse_rfc3339_ms(p.get("issuedAt")) is None:
            errors.append("payload.issuedAt must be RFC 3339 date-time")
        if _parse_rfc3339_ms(p.get("expiresAt")) is None:
            errors.append("payload.expiresAt must be RFC 3339 date-time")

        if "attester" in p:
            attester = p.get("attester")
            if not isinstance(attester, dict):
                errors.append("payload.attester must be an object")
            else:
                allowed_att = {"name", "uri", "keyId"}
                for k in attester.keys():
                    if k not in allowed_att:
                        errors.append(f"Unexpected payload.attester field: {k}")
                if not isinstance(attester.get("name"), str) or not attester["name"].strip():
                    errors.append("payload.attester.name required")
                if not isinstance(attester.get("keyId"), str) or not attester["keyId"].strip():
                    errors.append("payload.attester.keyId required")
                if "uri" in attester and (
                    not isinstance(attester.get("uri"), str) or not attester["uri"].strip()
                ):
                    errors.append("payload.attester.uri must be a non-empty string")

    sig = att.get("signature")
    if not isinstance(sig, dict):
        errors.append("signature must be an object")
    else:
        allowed_sig = {"algorithm", "keyId", "publicKey", "value"}
        for k in sig.keys():
            if k not in allowed_sig:
                errors.append(f"Unexpected signature field: {k}")
        if sig.get("algorithm") != "ed25519":
            errors.append("signature.algorithm must be ed25519")
        if not isinstance(sig.get("keyId"), str) or not sig["keyId"].strip():
            errors.append("signature.keyId required")
        pub_k = sig.get("publicKey")
        if not isinstance(pub_k, str) or len(pub_k) < 40:
            errors.append("signature.publicKey invalid")
        sig_v = sig.get("value")
        if not isinstance(sig_v, str) or len(sig_v) < 80:
            errors.append("signature.value invalid")
        if (
            isinstance(p, dict)
            and isinstance(p.get("attester"), dict)
            and isinstance(p["attester"].get("keyId"), str)
            and sig.get("keyId") != p["attester"]["keyId"]
        ):
            errors.append("signature.keyId must match payload.attester.keyId")

    return {"valid": len(errors) == 0, "errors": errors}


def _normalize_trusted_key_set(
    trusted_attester_public_keys: Iterable[str] | None,
) -> set[str]:
    src: Iterable[Any] = (
        trusted_attester_public_keys
        if trusted_attester_public_keys is not None
        else PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS
    )
    out: set[str] = set()
    for raw in src:
        if not isinstance(raw, str):
            continue
        dec = _strict_decode_base64_bytes(raw.strip(), 32)
        if dec is not None:
            out.add(base64.b64encode(dec).decode("ascii"))
    return out


def verify_trust_attestation(
    token_or_obj: str | dict[str, Any],
    *,
    expected_origin: str | None = None,
    expected_pay_to: str | None = None,
    expected_network: str | None = None,
    trusted_attester_public_keys: Sequence[str] | set[str] | None = None,
    allow_loopback_http: bool = False,
    max_clock_skew_ms: int = 30_000,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Offline deterministic verifier for `paxiom.attestation.v0` trust badges."""
    eff_now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)

    att: Any = token_or_obj
    if isinstance(token_or_obj, str):
        att = decode_attestation_header(token_or_obj)
        if att is None:
            return {
                "valid": False,
                "code": "malformed_attestation",
                "reason": "Attestation token could not be decoded as base64/base64url JSON.",
                "attestation": None,
            }

    sch = validate_attestation_schema(att, allow_loopback_http=allow_loopback_http)
    if not sch["valid"]:
        return {
            "valid": False,
            "code": (
                "unsupported_attestation_version"
                if sch.get("unsupportedFormat")
                else "attestation_schema_invalid"
            ),
            "reason": "; ".join(sch["errors"]),
            "attestation": None,
        }

    pub_bytes = _strict_decode_base64_bytes(att["signature"]["publicKey"], 32)
    sig_bytes = _strict_decode_base64_bytes(att["signature"]["value"], 64)
    if pub_bytes is None or sig_bytes is None:
        return {
            "valid": False,
            "code": "attestation_invalid_signature",
            "reason": "Signature or publicKey is not canonical 32/64-byte base64.",
            "attestation": att,
        }

    canonical_pub_b64 = base64.b64encode(pub_bytes).decode("ascii")
    trusted_set = _normalize_trusted_key_set(trusted_attester_public_keys)
    if canonical_pub_b64 not in trusted_set:
        return {
            "valid": False,
            "code": "untrusted_attester_key",
            "reason": "Attestation signer publicKey is not in trusted_attester_public_keys.",
            "attestation": att,
        }

    p = att["payload"]
    issued_ms = _parse_rfc3339_ms(p["issuedAt"])
    expires_ms = _parse_rfc3339_ms(p["expiresAt"])
    assert issued_ms is not None and expires_ms is not None

    if expires_ms <= issued_ms or (expires_ms - issued_ms) > MAX_ATTESTATION_TTL_MS:
        return {
            "valid": False,
            "code": "attestation_invalid_ttl",
            "reason": "Attestation TTL must be positive and at most 24 hours.",
            "attestation": att,
        }
    if issued_ms > eff_now_ms + int(max_clock_skew_ms):
        return {
            "valid": False,
            "code": "attestation_not_yet_valid",
            "reason": "Attestation issuedAt is in the future beyond allowed clock skew.",
            "attestation": att,
        }
    if eff_now_ms >= expires_ms:
        return {
            "valid": False,
            "code": "attestation_expired",
            "reason": f"Attestation expired at {p['expiresAt']}.",
            "attestation": att,
        }

    norm_origin = normalize_attestation_origin(p["origin"], allow_loopback_http=allow_loopback_http)
    if expected_origin is not None:
        want_origin = normalize_attestation_origin(
            str(expected_origin), allow_loopback_http=allow_loopback_http
        )
        if not want_origin or norm_origin != want_origin:
            return {
                "valid": False,
                "code": "attestation_origin_mismatch",
                "reason": (
                    f'Attestation origin "{p["origin"]}" does not match expected origin "{expected_origin}".'
                ),
                "attestation": att,
            }

    if expected_pay_to is not None:
        if _normalize_pay_to_id(p["payTo"]) != _normalize_pay_to_id(str(expected_pay_to)):
            return {
                "valid": False,
                "code": "attestation_payto_mismatch",
                "reason": (
                    f'Attestation payTo "{p["payTo"]}" does not match expected payTo "{expected_pay_to}".'
                ),
                "attestation": att,
            }

    if expected_network is not None:
        want_net = str(expected_network).strip().lower()
        has_net = any(n.strip().lower() == want_net for n in p["networks"])
        if not has_net:
            return {
                "valid": False,
                "code": "attestation_network_mismatch",
                "reason": (
                    f'Attestation networks [{", ".join(p["networks"])}] do not include "{expected_network}".'
                ),
                "attestation": att,
            }

    try:
        msg_bytes = canonicalize(
            {
                "attestationVersion": att["attestationVersion"],
                "payload": p,
            }
        ).encode("utf-8")
    except Exception as exc:
        return {
            "valid": False,
            "code": "attestation_schema_invalid",
            "reason": f"Failed to canonicalize attestation: {exc}",
            "attestation": None,
        }

    if not ed25519_verify(pub_bytes, msg_bytes, sig_bytes):
        return {
            "valid": False,
            "code": "attestation_invalid_signature",
            "reason": "Ed25519 signature verification failed.",
            "attestation": att,
        }

    return {
        "valid": True,
        "code": "verified",
        "reason": (
            f"Verified Paxiom {p['tier']} attestation for {p['origin']} "
            f"(organicScore={p['organicScore']}, fulfillmentBps={p['fulfillmentBps']})."
        ),
        "attestation": att,
    }
