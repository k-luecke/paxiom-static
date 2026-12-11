"""Zero-dependency offline client verifier for Paxiom Delivery Witness Tokens (paxiom.witness.v0)."""
from __future__ import annotations

import base64
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
import hashlib
import json
import re
import time
from typing import Any

from .canonicalize import MAX_DEPTH, canonicalize
from .ed25519_pure import ed25519_verify

WITNESS_VERSION = "paxiom.witness.v0"
ALLOWED_WITNESS_METHODS: tuple[str, ...] = ("GET", "POST")
MAX_WITNESS_TOKEN_CHARS = 32 * 1024
DEFAULT_MAX_WITNESS_AGE_MS = 24 * 60 * 60 * 1000  # 24 hours
DEFAULT_MAX_WITNESS_CLOCK_SKEW_MS = 30_000  # 30 seconds

WITNESS_SCHEMA: dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "$id": "https://paxiom.org/standards/receipts/v0/paxiom.witness.v0.schema.json",
    "title": "Paxiom Delivery Witness Token v0",
    "description": (
        "Ed25519-signed delivery witness attestation issued by a trusted Paxiom gateway relay "
        "binding HTTP request metadata, raw delivered response bytes digest, and seller receiptHash."
    ),
    "type": "object",
    "additionalProperties": False,
    "required": ["witnessVersion", "payload", "signature"],
    "properties": {
        "witnessVersion": {"type": "string", "const": "paxiom.witness.v0"},
        "payload": {
            "type": "object",
            "additionalProperties": False,
            "required": ["witnessId", "observedAt", "request", "response", "receiptHash", "witness"],
            "properties": {
                "witnessId": {"type": "string", "minLength": 1},
                "observedAt": {"type": "string", "format": "date-time"},
                "request": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["method", "url", "requestBodySha256"],
                    "properties": {
                        "method": {"type": "string", "enum": ["GET", "POST"]},
                        "url": {"type": "string", "minLength": 8},
                        "requestBodySha256": {
                            "oneOf": [
                                {"type": "string", "pattern": "^0x[0-9a-f]{64}$"},
                                {"type": "null"},
                            ]
                        },
                    },
                },
                "response": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["status", "contentType", "byteLength", "bodySha256"],
                    "properties": {
                        "status": {"type": "integer", "minimum": 100, "maximum": 599},
                        "contentType": {"oneOf": [{"type": "string"}, {"type": "null"}]},
                        "byteLength": {"type": "integer", "minimum": 0},
                        "bodySha256": {"type": "string", "pattern": "^0x[0-9a-f]{64}$"},
                    },
                },
                "receiptHash": {
                    "oneOf": [
                        {"type": "string", "pattern": "^0x[0-9a-f]{64}$"},
                        {"type": "null"},
                    ]
                },
                "witness": {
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

_SHA256_HEX_RE = re.compile(r"\A0x[0-9a-f]{64}\Z")
_RFC3339_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\Z"
)
_STRICT_BASE64_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z")
_STRICT_BASE64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+={0,2}\Z")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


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


def encode_witness_token(witness: dict[str, Any]) -> str:
    """Encode a `paxiom.witness.v0` dict into an unpadded base64url UTF-8 JSON token."""
    if not isinstance(witness, dict):
        raise TypeError("witness must be a dict")
    raw = json.dumps(witness, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_witness_token(raw_token: str) -> dict[str, Any] | None:
    """Decode a base64 or base64url witness token (<= 32 KiB) into a JSON dict, or None if malformed."""
    if not isinstance(raw_token, str):
        return None
    trimmed = raw_token.strip()
    if not trimmed or len(trimmed) > MAX_WITNESS_TOKEN_CHARS:
        return None
    return _decode_flexible_base64_json_dict(trimmed)


def validate_witness_schema(wit: Any) -> dict[str, Any]:
    """Validate structural conformance of a `paxiom.witness.v0` dict matching src/witness.mjs."""
    errors: list[str] = []
    if not isinstance(wit, dict):
        return {"valid": False, "errors": ["Witness must be a JSON object"]}
    if not _check_depth(wit):
        return {"valid": False, "errors": ["Witness exceeds maximum nesting depth"]}

    allowed_top = {"witnessVersion", "payload", "signature"}
    for k in wit.keys():
        if k not in allowed_top:
            errors.append(f"Unexpected top-level field: {k}")

    if wit.get("witnessVersion") != WITNESS_VERSION:
        return {
            "valid": False,
            "unsupportedFormat": True,
            "errors": [f"Unsupported witnessVersion: {wit.get('witnessVersion')}"],
        }

    p = wit.get("payload")
    if not isinstance(p, dict):
        errors.append("payload must be an object")
    else:
        allowed_payload = {
            "witnessId",
            "observedAt",
            "request",
            "response",
            "receiptHash",
            "witness",
        }
        for k in p.keys():
            if k not in allowed_payload:
                errors.append(f"Unexpected payload field: {k}")

        wid = p.get("witnessId")
        if not isinstance(wid, str) or not wid.strip():
            errors.append("payload.witnessId required")

        if _parse_rfc3339_ms(p.get("observedAt")) is None:
            errors.append("payload.observedAt must be RFC 3339 date-time")

        req = p.get("request")
        if not isinstance(req, dict):
            errors.append("payload.request must be an object")
        else:
            allowed_req = {"method", "url", "requestBodySha256"}
            for k in req.keys():
                if k not in allowed_req:
                    errors.append(f"Unexpected payload.request field: {k}")
            if req.get("method") not in ALLOWED_WITNESS_METHODS:
                errors.append(f"payload.request.method must be one of {', '.join(ALLOWED_WITNESS_METHODS)}")
            req_url = req.get("url")
            if not isinstance(req_url, str) or len(req_url.strip()) < 8:
                errors.append("payload.request.url must be a non-empty URL string")
            req_bhash = req.get("requestBodySha256")
            if req_bhash is not None and (
                not isinstance(req_bhash, str) or not _SHA256_HEX_RE.match(req_bhash)
            ):
                errors.append("payload.request.requestBodySha256 must be lowercase 0x sha256 hex or null")

        res = p.get("response")
        if not isinstance(res, dict):
            errors.append("payload.response must be an object")
        else:
            allowed_res = {"status", "contentType", "byteLength", "bodySha256"}
            for k in res.keys():
                if k not in allowed_res:
                    errors.append(f"Unexpected payload.response field: {k}")
            st = res.get("status")
            if not _is_int(st) or st < 100 or st > 599:
                errors.append("payload.response.status must be an integer in [100, 599]")
            ct = res.get("contentType")
            if ct is not None and not isinstance(ct, str):
                errors.append("payload.response.contentType must be a string or null")
            blen = res.get("byteLength")
            if not _is_int(blen) or blen < 0:
                errors.append("payload.response.byteLength must be a non-negative integer")
            bhash = res.get("bodySha256")
            if not isinstance(bhash, str) or not _SHA256_HEX_RE.match(bhash):
                errors.append("payload.response.bodySha256 must be lowercase 0x sha256 hex")

        rcpt_hash = p.get("receiptHash")
        if rcpt_hash is not None and (
            not isinstance(rcpt_hash, str) or not _SHA256_HEX_RE.match(rcpt_hash)
        ):
            errors.append("payload.receiptHash must be lowercase 0x sha256 hex or null")

        w_meta = p.get("witness")
        if not isinstance(w_meta, dict):
            errors.append("payload.witness must be an object")
        else:
            allowed_wit = {"name", "uri", "keyId"}
            for k in w_meta.keys():
                if k not in allowed_wit:
                    errors.append(f"Unexpected payload.witness field: {k}")
            if not isinstance(w_meta.get("name"), str) or not w_meta["name"].strip():
                errors.append("payload.witness.name required")
            if not isinstance(w_meta.get("keyId"), str) or not w_meta["keyId"].strip():
                errors.append("payload.witness.keyId required")
            if "uri" in w_meta and (
                not isinstance(w_meta.get("uri"), str) or not w_meta["uri"].strip()
            ):
                errors.append("payload.witness.uri must be a non-empty string")

    sig = wit.get("signature")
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
            and isinstance(p.get("witness"), dict)
            and isinstance(p["witness"].get("keyId"), str)
            and sig.get("keyId") != p["witness"]["keyId"]
        ):
            errors.append("signature.keyId must match payload.witness.keyId")

    return {"valid": len(errors) == 0, "errors": errors}


def _normalize_trusted_witness_key_set(
    trusted_witness_public_keys: Iterable[str] | None,
) -> set[str] | None:
    if trusted_witness_public_keys is None:
        return None
    out: set[str] = set()
    for raw in trusted_witness_public_keys:
        if not isinstance(raw, str):
            continue
        dec = _strict_decode_base64_bytes(raw.strip(), 32)
        if dec is not None:
            out.add(base64.b64encode(dec).decode("ascii"))
    return out


def verify_delivery_witness(
    token_or_obj: str | dict[str, Any],
    *,
    trusted_witness_public_keys: Sequence[str] | set[str] | None = None,
    expected_receipt_hash: str | None = None,
    expected_body_bytes: bytes | bytearray | memoryview | str | None = None,
    observed_body_base64: str | None = None,
    expected_body_sha256: str | None = None,
    expected_url: str | None = None,
    expected_method: str | None = None,
    max_age_ms: int = DEFAULT_MAX_WITNESS_AGE_MS,
    max_clock_skew_ms: int = DEFAULT_MAX_WITNESS_CLOCK_SKEW_MS,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Offline deterministic verifier for `paxiom.witness.v0` delivery witness tokens."""
    eff_now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)

    wit: Any = token_or_obj
    if isinstance(token_or_obj, str):
        wit = decode_witness_token(token_or_obj)
        if wit is None:
            return {
                "valid": False,
                "code": "malformed_witness",
                "reason": "Witness token could not be decoded as base64/base64url JSON.",
                "witness": None,
            }

    sch = validate_witness_schema(wit)
    if not sch["valid"]:
        return {
            "valid": False,
            "code": "malformed_witness",
            "reason": "; ".join(sch["errors"]),
            "witness": None,
        }

    pub_bytes = _strict_decode_base64_bytes(wit["signature"]["publicKey"], 32)
    sig_bytes = _strict_decode_base64_bytes(wit["signature"]["value"], 64)
    if pub_bytes is None or sig_bytes is None:
        return {
            "valid": False,
            "code": "invalid_witness_signature",
            "reason": "Signature or publicKey is not canonical 32/64-byte base64.",
            "witness": wit,
        }

    canonical_pub_b64 = base64.b64encode(pub_bytes).decode("ascii")
    trusted_set = _normalize_trusted_witness_key_set(trusted_witness_public_keys)
    if trusted_set is not None and canonical_pub_b64 not in trusted_set:
        return {
            "valid": False,
            "code": "untrusted_witness_key",
            "reason": "Witness signer publicKey is not in trusted_witness_public_keys.",
            "witness": wit,
        }

    p = wit["payload"]
    observed_ms = _parse_rfc3339_ms(p["observedAt"])
    assert observed_ms is not None
    if observed_ms > eff_now_ms + int(max_clock_skew_ms) or (eff_now_ms - observed_ms) > int(max_age_ms):
        return {
            "valid": False,
            "code": "witness_expired",
            "reason": f"Witness observedAt ({p['observedAt']}) is outside allowed freshness window.",
            "witness": wit,
        }

    if expected_receipt_hash is not None:
        want_rcpt = str(expected_receipt_hash).strip().lower()
        if p["receiptHash"] != want_rcpt:
            return {
                "valid": False,
                "code": "witness_receipt_mismatch",
                "reason": (
                    f"Witness receiptHash ({p['receiptHash']}) does not match expected receiptHash ({want_rcpt})."
                ),
                "witness": wit,
            }

    if expected_body_sha256 is not None:
        want_bsha = str(expected_body_sha256).strip().lower()
        if p["response"]["bodySha256"] != want_bsha:
            return {
                "valid": False,
                "code": "witness_body_mismatch",
                "reason": (
                    f"Witness response.bodySha256 ({p['response']['bodySha256']}) does not match expected digest ({want_bsha})."
                ),
                "witness": wit,
            }

    resolved_body: bytes | None = None
    has_body_expectation = False
    if expected_body_bytes is not None:
        has_body_expectation = True
        if isinstance(expected_body_bytes, str):
            resolved_body = expected_body_bytes.encode("utf-8")
        elif isinstance(expected_body_bytes, (bytes, bytearray, memoryview)):
            resolved_body = bytes(expected_body_bytes)
        else:
            return {
                "valid": False,
                "code": "witness_body_mismatch",
                "reason": "expected_body_bytes must be bytes or str.",
                "witness": wit,
            }
    elif observed_body_base64 is not None:
        has_body_expectation = True
        if not isinstance(observed_body_base64, str):
            return {
                "valid": False,
                "code": "witness_body_mismatch",
                "reason": "observed_body_base64 must be a base64 string.",
                "witness": wit,
            }
        trimmed_b64 = observed_body_base64.strip()
        if trimmed_b64 == "":
            resolved_body = b""
        elif len(trimmed_b64) % 4 == 0 and _STRICT_BASE64_RE.match(trimmed_b64):
            try:
                resolved_body = base64.b64decode(trimmed_b64, validate=True)
            except Exception:
                resolved_body = None
        if resolved_body is None:
            return {
                "valid": False,
                "code": "witness_body_mismatch",
                "reason": "observed_body_base64 is not valid RFC 4648 base64.",
                "witness": wit,
            }

    if has_body_expectation:
        assert resolved_body is not None
        actual_sha = "0x" + hashlib.sha256(resolved_body).hexdigest()
        if len(resolved_body) != p["response"]["byteLength"] or actual_sha != p["response"]["bodySha256"]:
            return {
                "valid": False,
                "code": "witness_body_mismatch",
                "reason": (
                    f"Supplied body digest ({actual_sha}, {len(resolved_body)}B) does not match witness "
                    f"({p['response']['bodySha256']}, {p['response']['byteLength']}B)."
                ),
                "witness": wit,
            }

    if expected_url is not None:
        if p["request"]["url"] != str(expected_url).strip():
            return {
                "valid": False,
                "code": "witness_request_mismatch",
                "reason": f"Witness request.url ({p['request']['url']}) does not match expected URL ({expected_url}).",
                "witness": wit,
            }

    if expected_method is not None:
        want_method = str(expected_method).strip().upper()
        if p["request"]["method"] != want_method:
            return {
                "valid": False,
                "code": "witness_request_mismatch",
                "reason": (
                    f"Witness request.method ({p['request']['method']}) does not match expected method ({want_method})."
                ),
                "witness": wit,
            }

    try:
        msg_bytes = canonicalize(
            {
                "witnessVersion": wit["witnessVersion"],
                "payload": p,
            }
        ).encode("utf-8")
    except Exception as exc:
        return {
            "valid": False,
            "code": "malformed_witness",
            "reason": f"Failed to canonicalize witness: {exc}",
            "witness": None,
        }

    if not ed25519_verify(pub_bytes, msg_bytes, sig_bytes):
        return {
            "valid": False,
            "code": "invalid_witness_signature",
            "reason": "Ed25519 signature verification failed.",
            "witness": wit,
        }

    return {
        "valid": True,
        "code": "verified",
        "reason": (
            f"Verified Paxiom delivery witness {p['witnessId']} for {p['request']['method']} "
            f"{p['request']['url']} (status={p['response']['status']}, bytes={p['response']['byteLength']})."
        ),
        "witness": wit,
    }
