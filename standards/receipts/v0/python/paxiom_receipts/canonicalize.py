"""Paxiom v0 / RFC 8785 JCS canonical JSON serializer matching src/canonicalize.mjs."""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

MAX_DEPTH = 256
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _format_jcs_float(val: float) -> str:
    if not math.isfinite(val):
        raise TypeError("canonicalize: non-finite numbers (NaN, Infinity) are not representable")
    if val == 0.0:
        return "0"
    # Match ECMAScript Number::toString (ECMA-262 §6.1.6.1.20) / RFC 8785 §3.2.2.3 across all finite IEEE-754 doubles
    sign = "-" if val < 0.0 else ""
    r = repr(abs(val)).lower()
    if "e" in r:
        mant, exp_part = r.split("e", 1)
        exp10 = int(exp_part)
    else:
        mant, exp10 = r, 0

    if "." in mant:
        int_part, frac_part = mant.split(".", 1)
        raw_digits = int_part + frac_part
        dec_exp = exp10 - len(frac_part)
    else:
        raw_digits = mant
        dec_exp = exp10

    raw_digits = raw_digits.lstrip("0")
    stripped = raw_digits.rstrip("0")
    dec_exp += len(raw_digits) - len(stripped)
    digits = stripped
    k = len(digits)
    n = dec_exp + k

    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n < k:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"
    exp = n - 1
    exp_sign = "+" if exp >= 0 else "-"
    if k == 1:
        return f"{sign}{digits}e{exp_sign}{abs(exp)}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(exp)}"


def canonicalize(value: Any, depth: int = 0) -> str:
    if depth > MAX_DEPTH:
        raise ValueError(f"canonicalize: nesting exceeds max depth {MAX_DEPTH}")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        return _format_jcs_float(value)
    if isinstance(value, str):
        if _SURROGATE_RE.search(value):
            raise ValueError("canonicalize: lone UTF-16 surrogates are not representable in RFC 8785 JCS")
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if hasattr(value, "isoformat") and callable(getattr(value, "isoformat")):
        return canonicalize(value.isoformat(), depth + 1)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        for k in value.keys():
            if not isinstance(k, str):
                raise TypeError("canonicalize: object keys must be strings")
            if _SURROGATE_RE.search(k):
                raise ValueError("canonicalize: lone UTF-16 surrogates are not representable in RFC 8785 JCS")
        # Sort by UTF-16BE code units to match JavaScript Array.prototype.sort() / RFC 8785 §3.2.3
        sorted_keys = sorted(value.keys(), key=lambda s: s.encode("utf-16-be"))
        parts = [
            json.dumps(k, ensure_ascii=False, separators=(",", ":")) + ":" + canonicalize(value[k], depth + 1)
            for k in sorted_keys
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"canonicalize: {type(value).__name__} is not representable in canonical JSON")


def signing_input(receipt: dict[str, Any]) -> bytes:
    return canonicalize(
        {"receiptVersion": receipt["receiptVersion"], "payload": receipt["payload"]}
    ).encode("utf-8")


def sha256_hex(data: bytes | bytearray | memoryview | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return "0x" + hashlib.sha256(raw).hexdigest()


def hash_canonical(value: Any) -> str:
    return sha256_hex(canonicalize(value).encode("utf-8"))
