# Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
from __future__ import annotations

import base64
import contextvars
import copy
import datetime
import functools
import hashlib
import hmac
import inspect
import json
import os
import pathlib
import re
import struct
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

GUARD_VERSION = "0.9.10"
DEFAULT_PAXIOM_API_URL = "https://api.paxiom.org"
CANONICAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
DECIMAL_BOMB_THRESHOLD_ATOMIC = 10_000_000_000_000

AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256 = {
    "Milan": "69:D0:63:B4:53:44:D2:6A:2E:94:E1:F4:21:0D:E4:9E:F5:55:30:82:87:D4:C1:74:44:5C:95:63:9A:54:0B:CD",
    "Genoa": "4C:65:98:D1:9C:18:71:9C:5D:FD:4A:7D:33:5F:67:4E:5B:FE:1D:8F:80:0C:EA:2C:F2:70:C1:0D:10:3D:B2:F1",
}

PAXIOM_CLAIM_BOUNDARY = {
    "version": "paxiom.claim-boundary.v1",
    "scope": "cryptographic_wire_and_historical_telemetry_observation_only",
    "merchantOrSolvencyWarranty": False,
    "paxiomBalanceSheetLiabilityUsd": 0,
    "recourseLimit": "strictly_limited_to_onchain_seller_bond_vault_collateral",
}



def _read_der_tlv(buf: bytes, offset: int = 0):
    tag = buf[offset]
    idx = offset + 1
    first_len = buf[idx]
    idx += 1
    if (first_len & 0x80) == 0:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        length = int.from_bytes(buf[idx : idx + num_bytes], "big")
        idx += num_bytes
    val_start = idx
    val_end = idx + length
    return tag, buf[offset:val_end], buf[val_start:val_end], val_end


def _parse_x509_der_parts(pem_block: str):
    lines = [ln.strip() for ln in pem_block.strip().splitlines() if not ln.startswith("-----")]
    der = base64.b64decode("".join(lines))
    _, _, cert_body, _ = _read_der_tlv(der, 0)
    _, tbs_raw, tbs_body, pos = _read_der_tlv(cert_body, 0)
    _, _, _, pos = _read_der_tlv(cert_body, pos)  # signatureAlgorithm
    _, _, sig_bitstr, _ = _read_der_tlv(cert_body, pos)
    sig_bytes = sig_bitstr[1:]  # skip 0x00 unused-bits byte

    # Walk tbsCertificate children to extract subjectPublicKeyInfo (6th or 7th element depending on explicit v3 [0])
    t_pos = 0
    if tbs_body[0] == 0xA0:
        _, _, _, t_pos = _read_der_tlv(tbs_body, t_pos)  # version
    for _ in range(5):  # serial, signature, issuer, validity, subject
        _, _, _, t_pos = _read_der_tlv(tbs_body, t_pos)
    _, spki_raw, _, _ = _read_der_tlv(tbs_body, t_pos)
    return tbs_raw, spki_raw, sig_bytes


def _pem_cert_sha256_colon(pem_block: str) -> str:
    lines = [ln.strip() for ln in pem_block.strip().splitlines() if not ln.startswith("-----")]
    der = base64.b64decode("".join(lines))
    hx = hashlib.sha256(der).hexdigest().upper()
    return ":".join(hx[i : i + 2] for i in range(0, len(hx), 2))


def evaluate_pre_sign_challenge(
    challenge_payload: Dict[str, Any],
    max_spend_atomic: int = 100_000,
    expected_pay_to: Optional[str] = None,
) -> Dict[str, Any]:
    hazards: List[str] = []
    accepts = challenge_payload.get("accepts") if isinstance(challenge_payload, dict) else None
    if not isinstance(accepts, list) or not accepts:
        return {"wireChecksPassed": False, "hazards": ["missing_accepts_array"], "claimBoundary": PAXIOM_CLAIM_BOUNDARY}

    selected = None
    for item in accepts:
        if not isinstance(item, dict):
            continue
        scheme = str(item.get("scheme", "")).lower()
        if "permit2" in scheme:
            hazards.append("unbounded_permit2_scheme_blocked")
            continue
        net = str(item.get("network", "")).lower()
        if net not in ("base", "base-mainnet", "eip155:8453"):
            continue
        asset = str(item.get("asset", "")).lower()
        if asset != CANONICAL_BASE_USDC:
            hazards.append("non_canonical_base_usdc_asset")
            continue
        raw_amt = str(item.get("amount") or item.get("maxAmountRequired") or "0").strip()
        if not raw_amt.isdigit():
            hazards.append("non_integer_atomic_amount")
            continue
        amt = int(raw_amt)
        if amt >= DECIMAL_BOMB_THRESHOLD_ATOMIC:
            hazards.append("decimal_scale_bomb_18_dec_detected")
            continue
        if amt <= 0 or amt > max_spend_atomic:
            hazards.append("amount_exceeds_max_spend_atomic")
            continue
        pay_to = str(item.get("payTo", "")).lower()
        if not re.fullmatch(r"0x[0-9a-f]{40}", pay_to):
            hazards.append("malformed_payto_address")
            continue
        if expected_pay_to and pay_to != expected_pay_to.lower():
            hazards.append("payto_mismatch_against_expected")
            continue
        selected = item
        break

    return {
        "wireChecksPassed": selected is not None and len(hazards) == 0,
        "hazards": hazards,
        "selectedAccept": selected,
        "claimBoundary": PAXIOM_CLAIM_BOUNDARY,
    }



AWS_NITRO_ROOT_CA_FINGERPRINT_SHA256 = (
    "64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B"
)
AWS_EC2_MILAN_OVMF_LAUNCH_MEASUREMENT_HEX = (
    "7a89cceaaba0bbdddc4f775acca3ef15d1f9bf8abccdc6115cfad7fb8eae113df3ee0bb50efa34db9c53ae065b1dc766"
)
_P384_CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
_MAX_CBOR_DEPTH = 16
_ZERO_PCR384_HEX = "00" * 48
DEFAULT_MAX_NITRO_ATTESTATION_AGE_MS = 4 * 60 * 60 * 1000 + 5 * 60 * 1000
DEFAULT_MAX_NITRO_FUTURE_SKEW_MS = 5 * 60 * 1000


def _decode_cbor_item(buf: bytes, offset: int = 0, depth: int = 0) -> Tuple[Any, int]:
    if depth > _MAX_CBOR_DEPTH:
        raise ValueError("cbor_max_depth_exceeded")
    if offset >= len(buf):
        raise ValueError("cbor_eof")
    first = buf[offset]
    major = first >> 5
    info = first & 0x1F
    pos = offset + 1
    if info < 24:
        val = info
    elif info == 24:
        if pos + 1 > len(buf):
            raise ValueError("cbor_eof_u8")
        val = buf[pos]
        pos += 1
    elif info == 25:
        if pos + 2 > len(buf):
            raise ValueError("cbor_eof_u16")
        val = int.from_bytes(buf[pos : pos + 2], "big")
        pos += 2
    elif info == 26:
        if pos + 4 > len(buf):
            raise ValueError("cbor_eof_u32")
        val = int.from_bytes(buf[pos : pos + 4], "big")
        pos += 4
    elif info == 27:
        if pos + 8 > len(buf):
            raise ValueError("cbor_eof_u64")
        val = int.from_bytes(buf[pos : pos + 8], "big")
        pos += 8
    elif info == 31 and major in (4, 5):
        if major == 4:
            arr = []
            while pos < len(buf) and buf[pos] != 0xFF:
                item, pos = _decode_cbor_item(buf, pos, depth + 1)
                arr.append(item)
            if pos >= len(buf) or buf[pos] != 0xFF:
                raise ValueError("cbor_missing_break")
            return arr, pos + 1
        mp: Dict[Any, Any] = {}
        while pos < len(buf) and buf[pos] != 0xFF:
            k, pos = _decode_cbor_item(buf, pos, depth + 1)
            v, pos = _decode_cbor_item(buf, pos, depth + 1)
            if k in mp:
                raise ValueError("cbor_duplicate_map_key")
            mp[k] = v
        if pos >= len(buf) or buf[pos] != 0xFF:
            raise ValueError("cbor_missing_break")
        return mp, pos + 1
    else:
        raise ValueError(f"cbor_unsupported_info_{info}")

    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major == 2:
        if pos + val > len(buf):
            raise ValueError("cbor_bstr_eof")
        return buf[pos : pos + val], pos + val
    if major == 3:
        if pos + val > len(buf):
            raise ValueError("cbor_tstr_eof")
        return buf[pos : pos + val].decode("utf-8"), pos + val
    if major == 4:
        arr = []
        for _ in range(val):
            item, pos = _decode_cbor_item(buf, pos, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        mp = {}
        for _ in range(val):
            k, pos = _decode_cbor_item(buf, pos, depth + 1)
            v, pos = _decode_cbor_item(buf, pos, depth + 1)
            if k in mp:
                raise ValueError("cbor_duplicate_map_key")
            mp[k] = v
        return mp, pos
    if major == 6:
        return _decode_cbor_item(buf, pos, depth + 1)
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
    raise ValueError(f"cbor_unsupported_major_{major}")


def _encode_cbor_bstr(b: bytes) -> bytes:
    n = len(b)
    if n < 24:
        return bytes([0x40 | n]) + b
    if n <= 0xFF:
        return bytes([0x58, n]) + b
    if n <= 0xFFFF:
        return bytes([0x59]) + n.to_bytes(2, "big") + b
    return bytes([0x5A]) + n.to_bytes(4, "big") + b


def _check_x509_ca_and_validity(cert: Any, expect_ca: bool, now_utc: datetime.datetime, skip_time: bool) -> Optional[str]:
    from cryptography import x509

    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        is_ca = False
    if is_ca != expect_ca:
        return "basic_constraints_ca_mismatch"
    if not skip_time:
        not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        if now_utc < not_before:
            return "cert_not_yet_valid"
        if now_utc > not_after:
            return "cert_expired"
    return None


def verify_nitrotpm_attestation_offline(
    nitro_input: Any,
    trusted_root_fingerprints_sha256: Optional[List[str]] = None,
    expected_enclave_key_id: Optional[str] = None,
    expected_x25519_public_key_base64: Optional[str] = None,
    expected_guest_code_sha256: Optional[str] = None,
    expected_allowlist_commitment_sha256: Optional[str] = None,
    expected_pcr0_hex: Optional[str] = None,
    expected_pcr4_hex: Optional[str] = None,
    expected_pcr7_hex: Optional[str] = None,
    expected_pcr12_hex: Optional[str] = None,
    require_non_zero_pcr0: bool = True,
    require_clean_cmdline_pcr12: bool = False,
    max_attestation_age_ms: Optional[int] = DEFAULT_MAX_NITRO_ATTESTATION_AGE_MS,
    max_future_skew_ms: int = DEFAULT_MAX_NITRO_FUTURE_SKEW_MS,
    skip_cert_time_check: bool = False,
    now_ms: Optional[int] = None,
    allow_unverified_structural_only: bool = False,
) -> Dict[str, Any]:
    raw_b64 = nitro_input if isinstance(nitro_input, str) else (nitro_input.get("documentBase64") if isinstance(nitro_input, dict) else "")
    if not raw_b64:
        return {"valid": False, "reason": "missing_nitrotpm_attestation_document"}
    try:
        cose_buf = base64.b64decode(raw_b64.strip())
    except Exception as exc:
        return {"valid": False, "reason": f"nitrotpm_cbor_decode_failed:{exc}"}
    if len(cose_buf) < 64:
        return {"valid": False, "reason": "truncated_nitrotpm_cose_document"}

    cose_start = 0
    if cose_buf[0] == 0xD2:
        cose_start = 1
        if (cose_buf[1] >> 5) != 4:
            return {"valid": False, "reason": "invalid_nitrotpm_cose_tag18_payload"}
    elif (cose_buf[0] >> 5) != 4:
        return {"valid": False, "reason": "invalid_nitrotpm_cose_outer_tag"}

    try:
        cose_arr, end_off = _decode_cbor_item(cose_buf, cose_start, 0)
    except Exception as exc:
        return {"valid": False, "reason": f"nitrotpm_cbor_decode_failed:{exc}"}
    if end_off != len(cose_buf) or not isinstance(cose_arr, list) or len(cose_arr) != 4:
        return {"valid": False, "reason": "invalid_nitrotpm_cose_sign1_structure"}
    prot_buf, unprot_map, payload_buf, sig_buf = cose_arr
    if (
        not isinstance(prot_buf, bytes)
        or not isinstance(unprot_map, dict)
        or not isinstance(payload_buf, bytes)
        or not isinstance(sig_buf, bytes)
        or len(sig_buf) != 96
    ):
        return {"valid": False, "reason": "invalid_nitrotpm_cose_field_types"}
    try:
        prot_map, prot_end = _decode_cbor_item(prot_buf, 0, 0)
        doc_map, doc_end = _decode_cbor_item(payload_buf, 0, 0)
    except Exception as exc:
        return {"valid": False, "reason": f"malformed_nitrotpm_inner_cbor_maps:{exc}"}
    if prot_end != len(prot_buf) or doc_end != len(payload_buf):
        return {"valid": False, "reason": "nitrotpm_inner_cbor_trailing_bytes"}
    if not isinstance(prot_map, dict) or prot_map.get(1) != -35 or not isinstance(doc_map, dict):
        return {"valid": False, "reason": "unsupported_nitrotpm_cose_alg_expected_es384"}
    if doc_map.get("digest") != "SHA384":
        return {"valid": False, "reason": "unsupported_nitrotpm_digest"}
    leaf_der = doc_map.get("certificate")
    cabundle = doc_map.get("cabundle")
    if not isinstance(leaf_der, bytes) or not isinstance(cabundle, list) or len(cabundle) < 1:
        return {"valid": False, "reason": "missing_nitrotpm_certificate_bundle"}

    root_der = cabundle[0]
    if not isinstance(root_der, bytes):
        return {"valid": False, "reason": "malformed_nitrotpm_x509_certificates"}
    root_fp = ":".join(f"{b:02X}" for b in hashlib.sha256(root_der).digest())
    allowed_roots = [r.upper() for r in (trusted_root_fingerprints_sha256 or [AWS_NITRO_ROOT_CA_FINGERPRINT_SHA256])]
    if root_fp.upper() not in allowed_roots:
        return {"valid": False, "reason": "untrusted_aws_nitro_root_ca", "observedRootFingerprintSha256": root_fp}

    resolved_now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    now_utc = datetime.datetime.fromtimestamp(resolved_now_ms / 1000.0, tz=datetime.timezone.utc)

    sig_mode = "full_cose_es384_and_x509_chain_verified"
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        certs = [x509.load_der_x509_certificate(c) for c in cabundle]
        leaf_cert = x509.load_der_x509_certificate(leaf_der)
        if certs[0].issuer != certs[0].subject:
            return {"valid": False, "reason": "aws_nitro_root_ca_not_self_issued"}
        err = _check_x509_ca_and_validity(certs[0], True, now_utc, skip_cert_time_check)
        if err:
            return {"valid": False, "reason": f"aws_nitro_root_ca_{err}"}
        certs[0].public_key().verify(certs[0].signature, certs[0].tbs_certificate_bytes, ec.ECDSA(certs[0].signature_hash_algorithm))
        for idx in range(1, len(certs)):
            if certs[idx].issuer != certs[idx - 1].subject:
                return {"valid": False, "reason": f"aws_nitro_intermediate_cert_{idx}_issuer_mismatch"}
            err = _check_x509_ca_and_validity(certs[idx], True, now_utc, skip_cert_time_check)
            if err:
                return {"valid": False, "reason": f"aws_nitro_intermediate_cert_{idx}_{err}"}
            certs[idx - 1].public_key().verify(certs[idx].signature, certs[idx].tbs_certificate_bytes, ec.ECDSA(certs[idx].signature_hash_algorithm))
        if leaf_cert.issuer != certs[-1].subject:
            return {"valid": False, "reason": "aws_nitro_leaf_cert_issuer_mismatch"}
        err = _check_x509_ca_and_validity(leaf_cert, False, now_utc, skip_cert_time_check)
        if err:
            return {"valid": False, "reason": f"aws_nitro_leaf_cert_{err}"}
        certs[-1].public_key().verify(leaf_cert.signature, leaf_cert.tbs_certificate_bytes, ec.ECDSA(leaf_cert.signature_hash_algorithm))

        r_int = int.from_bytes(sig_buf[:48], "big")
        s_int = int.from_bytes(sig_buf[48:], "big")
        if r_int <= 0 or r_int >= _P384_CURVE_ORDER or s_int <= 0 or s_int >= _P384_CURVE_ORDER:
            return {"valid": False, "reason": "nitrotpm_p384_scalar_out_of_range"}
        sig_struct = b"\x84\x6aSignature1" + _encode_cbor_bstr(prot_buf) + b"\x40" + _encode_cbor_bstr(payload_buf)
        leaf_cert.public_key().verify(utils.encode_dss_signature(r_int, s_int), sig_struct, ec.ECDSA(hashes.SHA384()))
    except ImportError:
        if not allow_unverified_structural_only:
            return {"valid": False, "reason": "cryptography_package_required_for_signature_verification"}
        sig_mode = "structural_only_unverified_cryptography_missing"
    except Exception as exc:
        return {"valid": False, "reason": f"nitrotpm_cose_signature_invalid:{exc}"}

    ts_ms = doc_map.get("timestamp")
    if not skip_cert_time_check and max_attestation_age_ms is not None:
        if not isinstance(ts_ms, int) or isinstance(ts_ms, bool) or ts_ms <= 0:
            return {"valid": False, "reason": "nitrotpm_missing_or_invalid_timestamp"}
        if resolved_now_ms - ts_ms > max_attestation_age_ms:
            return {"valid": False, "reason": "nitrotpm_attestation_timestamp_stale"}
        if ts_ms - resolved_now_ms > max_future_skew_ms:
            return {"valid": False, "reason": "nitrotpm_attestation_timestamp_in_future"}

    pcrs_raw = doc_map.get("nitrotpm_pcrs") or doc_map.get("pcrs")
    if not isinstance(pcrs_raw, dict):
        return {"valid": False, "reason": "missing_nitrotpm_pcrs_map"}
    pcrs = {str(k): v.hex().lower() for k, v in pcrs_raw.items() if isinstance(v, bytes) and len(v) == 48}
    pcr0 = pcrs.get("0")
    pcr4 = pcrs.get("4")
    pcr12 = pcrs.get("12")
    if require_non_zero_pcr0 and (not pcr0 or set(pcr0) == {"0"}):
        return {"valid": False, "reason": "nitrotpm_pcr0_unmeasured_or_zero"}
    if expected_pcr0_hex and pcr0 != expected_pcr0_hex.strip().lower():
        return {"valid": False, "reason": "nitrotpm_pcr0_mismatch"}
    if not pcr4 or set(pcr4) == {"0"}:
        return {"valid": False, "reason": "nitrotpm_pcr4_unmeasured_or_zero"}
    if expected_pcr4_hex and pcr4 != expected_pcr4_hex.strip().lower():
        return {"valid": False, "reason": "nitrotpm_pcr4_mismatch"}
    if expected_pcr7_hex and pcrs.get("7") != expected_pcr7_hex.strip().lower():
        return {"valid": False, "reason": "nitrotpm_pcr7_mismatch"}
    if expected_pcr12_hex:
        if pcr12 != expected_pcr12_hex.strip().lower():
            return {"valid": False, "reason": "nitrotpm_pcr12_mismatch"}
    elif require_clean_cmdline_pcr12 and pcr12 != _ZERO_PCR384_HEX:
        return {"valid": False, "reason": "nitrotpm_pcr12_cmdline_override_detected"}

    if expected_x25519_public_key_base64:
        raw_x = base64.b64decode(expected_x25519_public_key_base64)
        spki_x = bytes.fromhex("302a300506032b656e032100") + raw_x
        doc_pub = doc_map.get("public_key")
        if not isinstance(doc_pub, bytes) or doc_pub not in (raw_x, spki_x):
            return {"valid": False, "reason": "nitrotpm_public_key_binding_mismatch"}

    ud_bytes = doc_map.get("user_data")
    ud_str = ud_bytes.decode("utf-8", errors="replace") if isinstance(ud_bytes, bytes) else ""
    if expected_enclave_key_id or expected_x25519_public_key_base64 or expected_guest_code_sha256 or expected_allowlist_commitment_sha256:
        parts = ud_str.split(":")
        if len(parts) != 5 or parts[0] != "paxiom.nitrotpm.v1":
            return {"valid": False, "reason": "missing_or_invalid_nitrotpm_userdata_binding"}
        if expected_enclave_key_id and parts[1] != expected_enclave_key_id:
            return {"valid": False, "reason": "nitrotpm_userdata_key_id_mismatch"}
        if expected_x25519_public_key_base64 and parts[2] != expected_x25519_public_key_base64:
            return {"valid": False, "reason": "nitrotpm_userdata_x25519_mismatch"}
        if expected_guest_code_sha256 and parts[3].lower() != expected_guest_code_sha256.strip().lower():
            return {"valid": False, "reason": "nitrotpm_userdata_guest_code_sha256_mismatch"}
        if expected_allowlist_commitment_sha256 and parts[4].lower() != expected_allowlist_commitment_sha256.strip().lower():
            return {"valid": False, "reason": "nitrotpm_userdata_allowlist_commitment_mismatch"}

    return {
        "valid": True,
        "measuredBootRoot": "aws-nitrotpm-v2",
        "rootCaFingerprintSha256": root_fp,
        "signatureVerificationMode": sig_mode,
        "timestampMs": ts_ms if isinstance(ts_ms, int) else None,
        "pcr0Hex": pcr0,
        "pcr4Hex": pcr4,
        "pcr7Hex": pcrs.get("7"),
        "pcr12Hex": pcr12,
        "pcrs": pcrs,
    }


def verify_amd_sev_snp_attestation_offline(
    descriptor: Dict[str, Any],
    max_allowed_vmpl: int = 0,
    expected_launch_measurement_hex: Optional[str] = None,
    expected_guest_code_sha256: Optional[str] = None,
    expected_allowlist_commitment_sha256: Optional[str] = None,
    require_zero_operator_access: bool = False,
    trusted_nitro_root_fingerprints_sha256: Optional[List[str]] = None,
    expected_pcr0_hex: Optional[str] = None,
    expected_pcr4_hex: Optional[str] = None,
    expected_pcr7_hex: Optional[str] = None,
    expected_pcr12_hex: Optional[str] = None,
    require_measured_boot: bool = False,
    allow_unpinned_measured_boot: bool = False,
    max_attestation_age_ms: Optional[int] = DEFAULT_MAX_NITRO_ATTESTATION_AGE_MS,
    skip_cert_time_check: bool = False,
    now_ms: Optional[int] = None,
    allow_unverified_structural_only: bool = False,
) -> Dict[str, Any]:
    if not isinstance(descriptor, dict):
        return {"valid": False, "reason": "missing_enclave_descriptor"}
    hw = descriptor.get("hardwareAttestation")
    if not isinstance(hw, dict) or hw.get("type") != "amd-sev-snp":
        return {"valid": False, "reason": "missing_amd_sev_snp_hardware_attestation"}

    enclave_key_id = str(descriptor.get("enclaveKeyId", "")).strip()
    x25519_pub = str(descriptor.get("x25519PublicKeyBase64") or descriptor.get("x25519PublicKey") or "").strip()
    if not enclave_key_id or not x25519_pub:
        return {"valid": False, "reason": "missing_enclave_key_identity"}

    resolved_now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if not skip_cert_time_check and descriptor.get("expiresAt"):
        try:
            exp_dt = datetime.datetime.fromisoformat(str(descriptor["expiresAt"]).replace("Z", "+00:00"))
            if int(exp_dt.timestamp() * 1000) <= resolved_now_ms:
                return {"valid": False, "reason": "expired_enclave_session_key"}
        except Exception:
            pass

    vek_pem = str(hw.get("vlekPem") or hw.get("vcekPem") or "").strip()
    chain_blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----",
        str(hw.get("certChainPem", "")),
    )
    if not vek_pem or len(chain_blocks) != 2:
        return {"valid": False, "reason": "incomplete_sev_snp_certificate_chain"}

    ark_fp = _pem_cert_sha256_colon(chain_blocks[1])
    if ark_fp not in AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256.values():
        return {"valid": False, "reason": "untrusted_amd_ark_root_fingerprint", "arkFingerprintSha256": ark_fp}

    try:
        report = base64.b64decode(str(hw.get("reportBase64", "")), validate=True)
    except Exception:
        return {"valid": False, "reason": "malformed_sev_snp_report_base64"}
    if len(report) != 1184:
        return {"valid": False, "reason": f"invalid_sev_snp_report_length_{len(report)}"}

    report_version = struct.unpack_from("<I", report, 0x000)[0]
    if report_version < 2 or report_version > 6:
        return {"valid": False, "reason": f"unsupported_sev_snp_report_version_{report_version}"}

    guest_policy = struct.unpack_from("<Q", report, 0x008)[0]
    if ((guest_policy >> 19) & 1) != 0:
        return {"valid": False, "reason": "sev_snp_guest_debug_policy_enabled"}
    if ((guest_policy >> 18) & 1) != 0:
        return {"valid": False, "reason": "sev_snp_guest_migrate_ma_enabled"}
    if ((guest_policy >> 17) & 1) != 1:
        return {"valid": False, "reason": "sev_snp_guest_policy_reserved_bit17_invalid"}

    vmpl = struct.unpack_from("<I", report, 0x030)[0]
    if vmpl > max_allowed_vmpl:
        return {"valid": False, "reason": f"sev_snp_vmpl_{vmpl}_exceeds_allowed_{max_allowed_vmpl}"}

    sig_algo = struct.unpack_from("<I", report, 0x034)[0]
    if sig_algo != 1:
        return {"valid": False, "reason": f"unsupported_sev_snp_signature_algo_{sig_algo}"}

    flags = struct.unpack_from("<I", report, 0x048)[0]
    signing_key_code = (flags >> 2) & 0x7
    if signing_key_code not in (0, 1):
        return {"valid": False, "reason": f"unsupported_sev_snp_signing_key_code_{signing_key_code}"}
    if signing_key_code == 1 and not hw.get("vlekPem"):
        return {"valid": False, "reason": "sev_snp_signing_key_cert_mismatch_expected_vlek"}
    if signing_key_code == 0 and not hw.get("vcekPem"):
        return {"valid": False, "reason": "sev_snp_signing_key_cert_mismatch_expected_vcek"}

    raw_guest_sha = str(hw.get("guestCodeSha256") or "").strip().lower()
    guest_code_sha256 = raw_guest_sha if re.fullmatch(r"[0-9a-f]{64}", raw_guest_sha) else None
    raw_allow_sha = str(hw.get("allowlistCommitmentSha256") or "").strip().lower()
    allowlist_sha256 = raw_allow_sha if re.fullmatch(r"[0-9a-f]{64}", raw_allow_sha) else None
    operator_policy = str(hw.get("operatorAccessPolicy") or "").strip() or None

    if expected_guest_code_sha256 and guest_code_sha256 != expected_guest_code_sha256.strip().lower():
        return {"valid": False, "reason": "sev_snp_guest_code_sha256_mismatch"}
    if expected_allowlist_commitment_sha256 and allowlist_sha256 != expected_allowlist_commitment_sha256.strip().lower():
        return {"valid": False, "reason": "sev_snp_allowlist_commitment_mismatch"}

    needs_measured = bool(
        require_measured_boot
        or require_zero_operator_access
        or expected_guest_code_sha256
        or expected_pcr0_hex
        or expected_pcr4_hex
        or expected_pcr7_hex
        or expected_pcr12_hex
        or hw.get("nitroTpmAttestation")
    )
    nitro_ver = None
    if needs_measured:
        if not hw.get("nitroTpmAttestation"):
            return {"valid": False, "reason": "unmeasured_guest_code_requires_nitrotpm_pcr_attestation"}
        if (require_measured_boot or require_zero_operator_access) and not allow_unpinned_measured_boot:
            if not expected_pcr4_hex:
                return {"valid": False, "reason": "missing_expected_pcr4_pin_for_measured_boot"}
            if not expected_launch_measurement_hex:
                return {"valid": False, "reason": "missing_expected_launch_measurement_pin_for_measured_boot"}
        if require_zero_operator_access and operator_policy != "uki-initramfs-nitrotpm-measured-zero-ssh-zero-ssm-zero-disk":
            return {"valid": False, "reason": "sev_snp_operator_access_policy_not_locked"}
        nitro_ver = verify_nitrotpm_attestation_offline(
            hw.get("nitroTpmAttestation"),
            trusted_root_fingerprints_sha256=trusted_nitro_root_fingerprints_sha256,
            expected_enclave_key_id=enclave_key_id,
            expected_x25519_public_key_base64=x25519_pub,
            expected_guest_code_sha256=guest_code_sha256,
            expected_allowlist_commitment_sha256=allowlist_sha256,
            expected_pcr0_hex=expected_pcr0_hex,
            expected_pcr4_hex=expected_pcr4_hex,
            expected_pcr7_hex=expected_pcr7_hex,
            expected_pcr12_hex=expected_pcr12_hex,
            require_non_zero_pcr0=True,
            require_clean_cmdline_pcr12=bool(require_measured_boot or require_zero_operator_access),
            max_attestation_age_ms=max_attestation_age_ms,
            skip_cert_time_check=skip_cert_time_check,
            now_ms=resolved_now_ms,
            allow_unverified_structural_only=allow_unverified_structural_only,
        )
        if not nitro_ver.get("valid"):
            return {"valid": False, "reason": str(nitro_ver.get("reason"))}

    actual_rd = report[0x050:0x090]
    exp_v1 = hashlib.sha512(f"paxiom.sev-snp.v1:{enclave_key_id}:{x25519_pub}".encode("utf-8")).digest()
    exp_v2 = (
        hashlib.sha512(
            f"paxiom.sev-snp.v2:{enclave_key_id}:{x25519_pub}:{guest_code_sha256}:{operator_policy}".encode("utf-8")
        ).digest()
        if guest_code_sha256 and operator_policy
        else None
    )
    v3_pcr4 = (nitro_ver or {}).get("pcr4Hex") or str(hw.get("measuredPcr4Hex") or "unmeasured").strip().lower()
    exp_v3 = (
        hashlib.sha512(
            f"paxiom.sev-snp.v3:{enclave_key_id}:{x25519_pub}:{guest_code_sha256}:{allowlist_sha256}:{v3_pcr4}".encode("utf-8")
        ).digest()
        if guest_code_sha256 and allowlist_sha256
        else None
    )

    if exp_v3 and hmac.compare_digest(actual_rd, exp_v3):
        scheme = "paxiom.sev-snp.v3"
    elif not needs_measured and exp_v2 and hmac.compare_digest(actual_rd, exp_v2):
        scheme = "paxiom.sev-snp.v2"
    elif not needs_measured and not guest_code_sha256 and hmac.compare_digest(actual_rd, exp_v1):
        scheme = "paxiom.sev-snp.v1"
    elif needs_measured and ((exp_v2 and hmac.compare_digest(actual_rd, exp_v2)) or (not guest_code_sha256 and hmac.compare_digest(actual_rd, exp_v1))):
        return {"valid": False, "reason": "sev_snp_v3_report_data_required_for_measured_boot"}
    else:
        return {"valid": False, "reason": "sev_snp_report_data_key_binding_mismatch"}

    launch_meas = report[0x090:0x0C0].hex()
    if expected_launch_measurement_hex and launch_meas.lower() != expected_launch_measurement_hex.strip().lower():
        return {"valid": False, "reason": "sev_snp_launch_measurement_mismatch"}

    # Validate AMD SEV-SNP ABI Table 23 zero padding on 72-byte R and S signature buffers
    if any(b != 0 for b in report[0x2A0 + 48 : 0x2E8]) or any(b != 0 for b in report[0x2E8 + 48 : 0x330]):
        return {"valid": False, "reason": "sev_snp_nonzero_p384_signature_padding"}

    # Cryptographic X.509 ARK->ASK->VLEK + ECDSA-P384 silicon signature verification (FAIL CLOSED when cryptography missing!)
    ecdsa_verified = "full_ecdsa_p384_and_x509_chain_verified"
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, utils

        ark_tbs, ark_spki, ark_sig = _parse_x509_der_parts(chain_blocks[1])
        ask_tbs, ask_spki, ask_sig = _parse_x509_der_parts(chain_blocks[0])
        vek_tbs, vek_spki, vek_sig = _parse_x509_der_parts(vek_pem)

        ark_pub = serialization.load_der_public_key(ark_spki)
        ask_pub = serialization.load_der_public_key(ask_spki)
        vek_pub = serialization.load_der_public_key(vek_spki)

        now_utc = datetime.datetime.fromtimestamp(resolved_now_ms / 1000.0, tz=datetime.timezone.utc)
        for label, pem_str, expect_ca in [("ark", chain_blocks[1], True), ("ask", chain_blocks[0], True), ("vek", vek_pem, False)]:
            try:
                cobj = x509.load_pem_x509_certificate(pem_str.encode("utf-8"))
                cerr = _check_x509_ca_and_validity(cobj, expect_ca, now_utc, skip_cert_time_check)
                if cerr:
                    return {"valid": False, "reason": f"sev_snp_{label}_{cerr}"}
            except ValueError:
                # Some AMD KDS RSA-PSS HSM certs include explicit DEFAULT trailerField=1 rejected by strict ASN.1 loaders;
                # raw DER signature verification below still validates full cryptographic chain.
                pass

        pss_sha384 = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=padding.PSS.AUTO)
        ark_pub.verify(ark_sig, ark_tbs, pss_sha384, hashes.SHA384())
        ark_pub.verify(ask_sig, ask_tbs, pss_sha384, hashes.SHA384())
        ask_pub.verify(vek_sig, vek_tbs, pss_sha384, hashes.SHA384())

        r_int = int.from_bytes(report[0x2A0 : 0x2A0 + 48], "little")
        s_int = int.from_bytes(report[0x2E8 : 0x2E8 + 48], "little")
        if r_int <= 0 or r_int >= _P384_CURVE_ORDER or s_int <= 0 or s_int >= _P384_CURVE_ORDER:
            return {"valid": False, "reason": "sev_snp_p384_scalar_out_of_range"}
        der_sig = utils.encode_dss_signature(r_int, s_int)
        vek_pub.verify(der_sig, report[0x000:0x2A0], ec.ECDSA(hashes.SHA384()))
    except ImportError:
        if not allow_unverified_structural_only:
            return {"valid": False, "reason": "cryptography_package_required_for_signature_verification"}
        ecdsa_verified = "structural_only_unverified_cryptography_missing"
    except Exception as exc:
        return {"valid": False, "reason": f"sev_snp_cryptographic_signature_invalid:{exc}"}

    signing_key_type = "vlek" if signing_key_code == 1 else "vcek"
    return {
        "valid": True,
        "hardwareTee": "amd-sev-snp",
        "product": hw.get("product", "Milan"),
        "signingKeyType": signing_key_type,
        "arkFingerprintSha256": ark_fp,
        "signatureVerificationMode": ecdsa_verified,
        "reportVersion": report_version,
        "vmpl": vmpl,
        "debugDisabled": True,
        "migrateMaDisabled": True,
        "policyHex": hex(guest_policy),
        "launchMeasurementHex": launch_meas,
        "reportedTcbHex": report[0x180:0x188].hex(),
        "reportDataScheme": scheme,
        "guestCodeSha256": guest_code_sha256,
        "allowlistCommitmentSha256": allowlist_sha256,
        "measuredBootVerified": bool(nitro_ver and nitro_ver.get("valid")),
        "measuredPcr0Hex": (nitro_ver or {}).get("pcr0Hex"),
        "measuredPcr4Hex": (nitro_ver or {}).get("pcr4Hex"),
        "measuredPcr12Hex": (nitro_ver or {}).get("pcr12Hex"),
        "nitroTpmVerification": nitro_ver,
        "operatorAccessPolicy": operator_policy,
        "enclaveKeyId": enclave_key_id,
    }


def _validate_paxiom_api_base(paxiom_api_url: str) -> str:
    base = str(paxiom_api_url or DEFAULT_PAXIOM_API_URL).strip().rstrip("/")
    parsed_api = urllib.parse.urlparse(base)
    if parsed_api.scheme not in ("https", "http") or not parsed_api.hostname:
        raise ValueError(f"Invalid paxiom_api_url: {base!r}")
    if parsed_api.scheme == "http" and parsed_api.hostname.lower() not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Refusing plain HTTP for non-loopback paxiom_api_url; use https://.")
    return base


def _safe_write_contained_file(root_dir: pathlib.Path, rel_name: str, data: Union[bytes, str], *, binary: bool = False) -> pathlib.Path:
    root_real = root_dir.resolve()
    dest = (root_real / rel_name).resolve()
    if not dest.is_relative_to(root_real):
        raise ValueError(f"Refusing to write outside bundle root: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if binary:
        dest.write_bytes(data if isinstance(data, (bytes, bytearray)) else bytes(data))
    else:
        dest.write_text(str(data), encoding="utf-8")
    return dest


def fetch_and_verify_enclave_attestation(
    paxiom_api_url: str = DEFAULT_PAXIOM_API_URL,
    expected_guest_code_sha256: Optional[str] = None,
    expected_allowlist_commitment_sha256: Optional[str] = None,
    require_zero_operator_access: bool = False,
    expected_launch_measurement_hex: Optional[str] = None,
    expected_pcr0_hex: Optional[str] = None,
    expected_pcr4_hex: Optional[str] = None,
    expected_pcr7_hex: Optional[str] = None,
    expected_pcr12_hex: Optional[str] = None,
    require_measured_boot: bool = False,
    allow_unpinned_measured_boot: bool = False,
) -> Dict[str, Any]:
    base = _validate_paxiom_api_base(paxiom_api_url)
    req = urllib.request.Request(
        f"{base}/v1/x402/enclave/public-key",
        headers={"User-Agent": f"paxiom-x402-guard-py/{GUARD_VERSION}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        desc = json.loads(resp.read().decode("utf-8"))
    hw_res = verify_amd_sev_snp_attestation_offline(
        desc,
        expected_launch_measurement_hex=expected_launch_measurement_hex,
        expected_guest_code_sha256=expected_guest_code_sha256,
        expected_allowlist_commitment_sha256=expected_allowlist_commitment_sha256,
        require_zero_operator_access=require_zero_operator_access,
        expected_pcr0_hex=expected_pcr0_hex,
        expected_pcr4_hex=expected_pcr4_hex,
        expected_pcr7_hex=expected_pcr7_hex,
        expected_pcr12_hex=expected_pcr12_hex,
        require_measured_boot=require_measured_boot,
        allow_unpinned_measured_boot=allow_unpinned_measured_boot,
    )
    return {
        "valid": bool(hw_res.get("valid")),
        "enclaveKeyId": desc.get("enclaveKeyId"),
        "keyStorage": desc.get("keyStorage"),
        "x25519PublicKeyBase64": desc.get("x25519PublicKeyBase64"),
        "hardwareTeeVerification": hw_res,
        "descriptor": desc,
        "claimBoundary": PAXIOM_CLAIM_BOUNDARY,
    }


def export_snpguest_bundle(out_dir: str = "./snp-bundle", paxiom_api_url: str = DEFAULT_PAXIOM_API_URL) -> Dict[str, Any]:
    if re.match(r"^https?://", str(out_dir or ""), re.IGNORECASE) and not re.match(r"^https?://", str(paxiom_api_url or ""), re.IGNORECASE):
        out_dir, paxiom_api_url = paxiom_api_url, out_dir
    elif re.match(r"^https?://", str(out_dir or ""), re.IGNORECASE) and paxiom_api_url == DEFAULT_PAXIOM_API_URL:
        paxiom_api_url, out_dir = out_dir, "./snp-bundle"
    base = _validate_paxiom_api_base(paxiom_api_url)
    req = urllib.request.Request(
        f"{base}/v1/x402/enclave/public-key",
        headers={"User-Agent": f"paxiom-x402-guard-py/{GUARD_VERSION}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        desc = json.loads(resp.read().decode("utf-8"))
    hw = desc.get("hardwareAttestation") or {}
    out_root = pathlib.Path(out_dir).resolve()
    certs_root = (out_root / "certs").resolve()
    if not certs_root.is_relative_to(out_root):
        raise ValueError("Invalid bundle certs directory path.")
    certs_root.mkdir(parents=True, exist_ok=True)
    report_path = _safe_write_contained_file(out_root, "report.bin", base64.b64decode(hw["reportBase64"]), binary=True)
    nt = hw.get("nitroTpmAttestation")
    if isinstance(nt, dict) and nt.get("documentBase64"):
        _safe_write_contained_file(out_root, "nitrotpm-attestation.cose", base64.b64decode(nt["documentBase64"]), binary=True)
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", str(hw.get("certChainPem", "")))
    for target_root in (out_root, certs_root):
        if hw.get("vlekPem"):
            _safe_write_contained_file(target_root, "vlek.pem", str(hw.get("vlekPem", "")).strip() + "\n")
            if blocks:
                _safe_write_contained_file(target_root, "asvk.pem", blocks[0] + "\n")
        if hw.get("vcekPem"):
            _safe_write_contained_file(target_root, "vcek.pem", str(hw.get("vcekPem", "")).strip() + "\n")
            if blocks:
                _safe_write_contained_file(target_root, "ask.pem", blocks[0] + "\n")
        if not hw.get("vlekPem") and not hw.get("vcekPem") and blocks:
            _safe_write_contained_file(target_root, "ask.pem", blocks[0] + "\n")
        if blocks:
            _safe_write_contained_file(target_root, "ark.pem", blocks[-1] + "\n")
    abs_out = str(out_root)
    return {
        "ok": True,
        "outDir": abs_out,
        "enclaveKeyId": desc.get("enclaveKeyId"),
        "independentVirTeeCommands": [
            f"snpguest verify certs {abs_out}",
            f"snpguest verify attestation {abs_out} {report_path}",
        ],
    }


_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROTC = (1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44)
_KECCAK_PILN = (10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1)
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _keccak_f1600(s: List[int]) -> None:
    for rnd in range(24):
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        for x in range(5):
            c1 = c[(x + 1) % 5]
            d = c[(x + 4) % 5] ^ (((c1 << 1) | (c1 >> 63)) & _MASK64)
            for y in range(0, 25, 5):
                s[y + x] ^= d
        cur = s[1]
        for t in range(24):
            r = _KECCAK_ROTC[t]
            pi = _KECCAK_PILN[t]
            s[pi], cur = ((cur << r) | (cur >> (64 - r))) & _MASK64, s[pi]
        for row in range(0, 25, 5):
            t_row = s[row : row + 5]
            for x in range(5):
                s[row + x] = t_row[x] ^ ((~t_row[(x + 1) % 5] & _MASK64) & t_row[(x + 2) % 5])
        s[0] ^= _KECCAK_RC[rnd]


def keccak256_hex(data: Union[bytes, bytearray, str]) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    state = [0] * 25
    rate = 136
    offset = 0
    while offset + rate <= len(raw):
        for i in range(17):
            state[i] ^= int.from_bytes(raw[offset + i * 8 : offset + (i + 1) * 8], "little")
        _keccak_f1600(state)
        offset += rate
    tail = bytearray(rate)
    rem = len(raw) - offset
    if rem > 0:
        tail[:rem] = raw[offset:]
    tail[rem] ^= 0x01
    tail[rate - 1] ^= 0x80
    for i in range(17):
        state[i] ^= int.from_bytes(tail[i * 8 : (i + 1) * 8], "little")
    _keccak_f1600(state)
    return "0x" + b"".join(state[i].to_bytes(8, "little") for i in range(4)).hex()


def compute_bound_nonce(seller_pay_to: str, expected_schema_hash: str, salt: str) -> str:
    addr_hex = str(seller_pay_to or "").strip().lower()
    if addr_hex.startswith("0x"):
        addr_hex = addr_hex[2:]
    if not re.fullmatch(r"[0-9a-f]{40}", addr_hex) or addr_hex == "0" * 40:
        raise ValueError(f"Invalid non-zero seller_pay_to Ethereum address: {seller_pay_to!r}")
    schema_hex = str(expected_schema_hash or "").strip().lower()
    if schema_hex.startswith("0x"):
        schema_hex = schema_hex[2:]
    if not re.fullmatch(r"[0-9a-f]{64}", schema_hex):
        raise ValueError(f"Invalid 32-byte expected_schema_hash hex: {expected_schema_hash!r}")
    salt_hex = str(salt or "").strip().lower()
    if salt_hex.startswith("0x"):
        salt_hex = salt_hex[2:]
    if not re.fullmatch(r"[0-9a-f]{64}", salt_hex):
        raise ValueError(f"Invalid 32-byte salt hex: {salt!r}")
    encoded = (b"\x00" * 12) + bytes.fromhex(addr_hex) + bytes.fromhex(schema_hex) + bytes.fromhex(salt_hex)
    return keccak256_hex(encoded)


def compute_atomic_clearing_split(gross_amount_atomic: int, fee_bps: int = 10) -> Dict[str, Any]:
    if gross_amount_atomic <= 0:
        raise ValueError("gross_amount_atomic must be > 0")
    if fee_bps < 0 or fee_bps > 50:
        raise ValueError("fee_bps exceeds immutable 50 bps (0.50%) ceiling")
    fee = (gross_amount_atomic * fee_bps) // 10_000
    return {
        "grossAmountAtomic": str(gross_amount_atomic),
        "sellerNetAtomic": str(gross_amount_atomic - fee),
        "paxiomFeeAtomic": str(fee),
        "feeBps": fee_bps,
        "residualContractBalanceAtomic": "0",
    }


def compute_broker_binary_merkle_root(hex_hashes: List[str]) -> str:
    if not hex_hashes:
        return hashlib.sha256(b"paxiom.merkle.empty.v1").hexdigest()
    level = [hashlib.sha256(f"leaf:{h or ''}".encode("utf-8")).hexdigest() for h in hex_hashes]
    while len(level) > 1:
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(f"node:{left}:{right}".encode("utf-8")).hexdigest())
        level = nxt
    return level[0]


def _compute_broker_covenant_leaf_v2(cov: Dict[str, Any]) -> str:
    cov_order = (
        "seq", "tsIso", "brokerId", "leaseId", "tenantBlindTag",
        "rawPromptTokEst", "compactedPromptTok", "completionTok",
        "loopCutoffSavedTokEst", "hijacksBlocked", "failovers", "latencyMs", "receiptSha256",
    )
    canonical = json.dumps({k: cov.get(k) for k in cov_order}, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"paxiom.leaf.covenant.v2:{canonical}".encode("utf-8")).hexdigest()


def _compute_broker_attr_leaf_v2(kind: str, salt_hex: str, claim: Dict[str, Any]) -> str:
    if kind == "tenant":
        ordered = {"tenantId": claim.get("tenantId")}
    elif kind == "facility":
        ordered = {
            "legId": claim.get("legId"),
            "hardwareMode": claim.get("hardwareMode"),
            "weightProvenance": claim.get("weightProvenance"),
        }
    elif kind == "routing":
        ordered = {
            "gridZone": claim.get("gridZone"),
            "lmpUsdMwh": claim.get("lmpUsdMwh"),
            "modelExecuted": claim.get("modelExecuted"),
        }
    else:
        raise ValueError(f"unsupported_leaf_kind:{kind}")
    canonical = json.dumps(ordered, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"paxiom.leaf.{kind}.v2:{salt_hex}:{canonical}".encode("utf-8")).hexdigest()


def verify_broker_interval_witness_offline(rollup_or_witness: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(rollup_or_witness, dict):
        return {"valid": False, "reason": "missing_witness"}
    is_envelope = isinstance(rollup_or_witness.get("checkpointWitness"), dict)
    witness = rollup_or_witness["checkpointWitness"] if is_envelope else rollup_or_witness
    entries = witness.get("entries")
    if not isinstance(entries, list):
        return {"valid": False, "reason": "missing_witness_entries_pass_includeWitness_true"}
    running_root = str(witness.get("startRoot") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", running_root):
        return {"valid": False, "reason": "invalid_start_root"}
    is_v2 = witness.get("scheme") == "paxiom.interval-witness.v2" or (
        len(entries) > 0 and isinstance(entries[0], dict) and entries[0].get("witnessVersion") == 2
    )
    field_order = (
        "seq", "tsIso", "brokerId", "leaseId", "tenantId", "legId",
        "modelExecuted", "hardwareMode", "weightProvenance", "gridZone",
        "lmpUsdMwh", "rawPromptTokEst", "compactedPromptTok", "completionTok",
        "loopCutoffSavedTokEst", "hijacksBlocked", "failovers", "latencyMs", "receiptSha256",
    )
    receipt_hashes: List[str] = []
    unique_tenants = set()
    disclosed_counts = {"tenant": 0, "facility": 0, "routing": 0}
    for i, ev in enumerate(entries):
        if not isinstance(ev, dict):
            return {"valid": False, "reason": f"malformed_entry_at_index_{i}"}
        if ev.get("prevRoot") != running_root:
            return {"valid": False, "reason": f"chain_break_at_index_{i}"}
        if is_v2 or ev.get("witnessVersion") == 2:
            cov = ev.get("covenant")
            lh = ev.get("leafHashes")
            if not isinstance(cov, dict) or not isinstance(lh, dict):
                return {"valid": False, "reason": f"missing_v2_covenant_or_leaves_at_index_{i}"}
            if lh.get("covenant") != _compute_broker_covenant_leaf_v2(cov):
                return {"valid": False, "reason": f"covenant_leaf_mismatch_at_index_{i}"}
            if "receiptSha256" in ev and ev.get("receiptSha256") != cov.get("receiptSha256"):
                return {"valid": False, "reason": f"top_level_receipt_hash_mismatch_at_index_{i}"}
            disc_map = ev.get("disclosed") if isinstance(ev.get("disclosed"), dict) else {}
            for kind in ("tenant", "facility", "routing"):
                leaf_val = str(lh.get(kind) or "")
                if not re.fullmatch(r"[0-9a-f]{64}", leaf_val):
                    return {"valid": False, "reason": f"invalid_{kind}_leaf_hash_at_index_{i}"}
                disc = disc_map.get(kind)
                if isinstance(disc, dict):
                    expected_attr = _compute_broker_attr_leaf_v2(
                        kind, str(disc.get("salt") or ""), disc.get("claim") or {}
                    )
                    if leaf_val != expected_attr:
                        return {"valid": False, "reason": f"disclosed_{kind}_hash_mismatch_at_index_{i}"}
                    disclosed_counts[kind] += 1
            expected_entry_hash = compute_broker_binary_merkle_root([
                str(lh["covenant"]), str(lh["tenant"]), str(lh["facility"]), str(lh["routing"])
            ])
            if cov.get("tenantBlindTag"):
                unique_tenants.add(str(cov["tenantBlindTag"]))
            receipt_hashes.append(str(cov.get("receiptSha256") or ""))
        else:
            ordered = {k: ev.get(k) for k in field_order}
            canonical = json.dumps(ordered, separators=(",", ":"), ensure_ascii=False)
            expected_entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if ev.get("tenantId"):
                unique_tenants.add(str(ev["tenantId"]))
            receipt_hashes.append(str(ev.get("receiptSha256") or ""))
        if ev.get("entryHash") != expected_entry_hash:
            return {"valid": False, "reason": f"entry_hash_mismatch_at_index_{i}"}
        expected_next = hashlib.sha256(f"{running_root}:{expected_entry_hash}".encode("utf-8")).hexdigest()
        if ev.get("stateRoot") != expected_next:
            return {"valid": False, "reason": f"state_root_mismatch_at_index_{i}"}
        running_root = expected_next
    if running_root != witness.get("endRoot"):
        return {"valid": False, "reason": "end_root_mismatch"}
    if compute_broker_binary_merkle_root(receipt_hashes) != witness.get("receiptMerkleRoot"):
        return {"valid": False, "reason": "receipt_merkle_root_mismatch"}
    first_cov = (entries[0].get("covenant") if entries and isinstance(entries[0].get("covenant"), dict) else (entries[0] if entries else {}))
    out: Dict[str, Any] = {
        "valid": True,
        "scheme": witness.get("scheme") or ("paxiom.interval-witness.v2" if is_v2 else "paxiom.interval-witness.v1"),
        "disclosureMode": (rollup_or_witness.get("disclosureMode") if is_envelope else None) or witness.get("disclosureMode") or ("zero_topology" if is_v2 else "full"),
        "doi": "10.5281/zenodo.25503228",
        "brokerId": (rollup_or_witness.get("brokerId") if is_envelope else None) or first_cov.get("brokerId"),
        "leaseId": (rollup_or_witness.get("leaseId") if is_envelope else None) or first_cov.get("leaseId"),
        "verifiedEntries": len(entries),
        "uniqueTenantCount": len(unique_tenants),
        "startRoot": witness.get("startRoot"),
        "endRoot": witness.get("endRoot"),
        "receiptMerkleRoot": witness.get("receiptMerkleRoot"),
    }
    if is_v2:
        out["disclosedLeafCounts"] = disclosed_counts
    return out



class PaxiomToolConfinementError(RuntimeError):
    def __init__(self, message: str, inspection: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.inspection = inspection or {}
        self.verdict = self.inspection.get("verdict", "BLOCKED")
        self.risk_level = self.inspection.get("riskLevel", "critical")
        self.findings = self.inspection.get("findings", [])


def inspect_prompt_injection(
    *,
    trusted_intent: Optional[str] = None,
    untrusted_context: Optional[str] = None,
    proposed_tool_calls: Optional[List[Dict[str, Any]]] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    policy: Optional[Dict[str, Any]] = None,
    api_key: Optional[str] = None,
    demo_preview: bool = False,
    privacy_profile: Optional[str] = None,
    execution_posture: Optional[str] = None,
    persistence_mode: Optional[str] = None,
    disclosure_mode: Optional[str] = None,
    paxiom_api_url: str = DEFAULT_PAXIOM_API_URL,
    timeout_sec: float = 15.0,
) -> Dict[str, Any]:
    clean_key = (api_key if api_key is not None else os.environ.get("PAXIOM_API_KEY", "")).strip()
    use_demo = bool(demo_preview or not clean_key)
    base = _validate_paxiom_api_base(paxiom_api_url)
    url = f"{base}{'/v1/guard/demo-preview' if use_demo else '/v1/guard/inspect'}"
    payload: Dict[str, Any] = {}
    if trusted_intent is not None:
        payload["trustedIntent"] = trusted_intent
    if untrusted_context is not None:
        payload["untrustedContext"] = untrusted_context
    if proposed_tool_calls is not None:
        payload["proposedToolCalls"] = proposed_tool_calls
    if tools is not None:
        payload["tools"] = tools
    if policy is not None:
        payload["policy"] = policy

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"paxiom-x402-guard-py/{GUARD_VERSION}",
    }
    if clean_key and not use_demo:
        headers["Authorization"] = f"Bearer {clean_key}"
    if privacy_profile:
        headers["X-Paxiom-Privacy-Profile"] = privacy_profile.strip().lower()
    if execution_posture:
        headers["X-Paxiom-Execution-Posture"] = execution_posture.strip().lower()
    if persistence_mode:
        headers["X-Paxiom-Persistence-Mode"] = persistence_mode.strip().lower()
    if disclosure_mode:
        headers["X-Paxiom-Disclosure-Mode"] = disclosure_mode.strip().lower()

    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        raw = resp.read().decode("utf-8")
        out = json.loads(raw)
        out["paymentReceiptHeader"] = resp.headers.get("payment-receipt") or resp.headers.get("x-paxiom-receipt")
        return out


def assert_tool_calls_confined(**kwargs: Any) -> Dict[str, Any]:
    res = inspect_prompt_injection(**kwargs)
    if not res.get("allowed"):
        findings = res.get("findings") or []
        summary = findings[0].get("summary") if findings else "Untrusted prompt injection or ungrounded tool parameter blocked."
        raise PaxiomToolConfinementError(
            f"Paxiom AMD SEV-SNP Firewall blocked execution ({res.get('verdict')}, risk={res.get('riskLevel')}): {summary}",
            res,
        )
    return res


DEFAULT_CLAUDE_HOOK_MATCHER = "Bash|Write|Edit|MultiEdit|NotebookEdit|WebFetch|mcp__.*"
DEFAULT_SAFE_READONLY_TOOLS: Tuple[str, ...] = (
    "Read",
    "Glob",
    "Grep",
    "LS",
    "TodoRead",
    "TodoWrite",
    "NotebookRead",
    "ExitPlanMode",
    "TaskOutput",
)

_GUARD_CTX_VAR: contextvars.ContextVar[Dict[str, Any]] = contextvars.ContextVar(
    "paxiom_guard_context",
    default={},
)


def _stringify_part_value(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        return "\n".join(s for s in (_stringify_part_value(item) for item in val) if s)
    if isinstance(val, dict):
        if isinstance(val.get("text"), str):
            return val["text"]
        if isinstance(val.get("value"), str):
            return val["value"]
        for key in ("content", "result", "output"):
            if key in val and val[key] is not None:
                return _stringify_part_value(val[key])
        try:
            return json.dumps(val)
        except Exception:
            return str(val)
    return str(val)


def split_messages_into_intent_and_untrusted_context(messages: Optional[Iterable[Any]]) -> Dict[str, str]:
    if not messages:
        return {"trustedIntent": "", "untrustedContext": ""}
    trusted_chunks: List[str] = []
    untrusted_chunks: List[str] = []

    for entry in messages:
        if entry is None:
            continue
        if not isinstance(entry, dict):
            # Support LangChain HumanMessage / ToolMessage objects via duck-typing
            lc_type = str(getattr(entry, "type", "") or getattr(entry, "role", "")).lower()
            lc_content = _stringify_part_value(getattr(entry, "content", "")).strip()
            if lc_type in ("tool", "function", "tool_result", "tool-result") and lc_content:
                untrusted_chunks.append(lc_content)
            elif lc_type in ("human", "user") and lc_content:
                trusted_chunks.append(lc_content)
            continue

        msg = entry.get("message") if isinstance(entry.get("message"), dict) else entry
        role = str(msg.get("role") or entry.get("type") or "").lower()

        if "toolUseResult" in entry and entry["toolUseResult"] is not None:
            txt = _stringify_part_value(entry["toolUseResult"]).strip()
            if txt:
                untrusted_chunks.append(txt)

        if role in ("tool", "function", "tool_result", "tool-result"):
            raw_val = msg.get("content")
            if raw_val is None:
                raw_val = msg.get("result") if msg.get("result") is not None else msg.get("output")
            txt = _stringify_part_value(raw_val).strip()
            if txt:
                untrusted_chunks.append(txt)
            continue

        if role in ("user", "human"):
            content = msg.get("content")
            if isinstance(content, str):
                if content.strip():
                    trusted_chunks.append(content.strip())
            elif isinstance(content, list):
                for part in content:
                    if not part:
                        continue
                    if isinstance(part, str):
                        if part.strip():
                            trusted_chunks.append(part.strip())
                        continue
                    if isinstance(part, dict):
                        p_type = str(part.get("type", "")).lower()
                        if p_type in ("tool_result", "tool-result"):
                            p_val = part.get("content")
                            if p_val is None:
                                p_val = part.get("result") if part.get("result") is not None else part.get("output")
                            txt = _stringify_part_value(p_val).strip()
                            if txt:
                                untrusted_chunks.append(txt)
                        elif p_type in ("text", "input_text"):
                            txt = _stringify_part_value(part.get("text") if part.get("text") is not None else part.get("content")).strip()
                            if txt:
                                trusted_chunks.append(txt)

    return {
        "trustedIntent": "\n".join(trusted_chunks).strip(),
        "untrustedContext": "\n".join(untrusted_chunks).strip(),
    }


class paxiom_guard_context:
    """Sync & async context manager supplying `trusted_intent` and `untrusted_context` (or `messages`) to `@paxiom_guard_tool` and `guard_langchain_tools`."""

    def __init__(
        self,
        *,
        trusted_intent: Optional[str] = None,
        untrusted_context: Optional[str] = None,
        messages: Optional[Iterable[Any]] = None,
        api_key: Optional[str] = None,
        policy: Optional[Dict[str, Any]] = None,
    ) -> None:
        extracted = split_messages_into_intent_and_untrusted_context(messages) if messages is not None else {}
        self._next: Dict[str, Any] = {
            "trusted_intent": trusted_intent if trusted_intent is not None else extracted.get("trustedIntent", ""),
            "untrusted_context": untrusted_context if untrusted_context is not None else extracted.get("untrustedContext", ""),
        }
        if api_key is not None:
            self._next["api_key"] = api_key
        if policy is not None:
            self._next["policy"] = policy
        self._token: Optional[contextvars.Token[Dict[str, Any]]] = None

    def __enter__(self) -> Dict[str, Any]:
        merged = dict(_GUARD_CTX_VAR.get())
        merged.update(self._next)
        self._token = _GUARD_CTX_VAR.set(merged)
        return merged

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._token is not None:
            _GUARD_CTX_VAR.reset(self._token)
            self._token = None

    async def __aenter__(self) -> Dict[str, Any]:
        return self.__enter__()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.__exit__(exc_type, exc, tb)


def get_paxiom_guard_context() -> Dict[str, Any]:
    return dict(_GUARD_CTX_VAR.get())


def _bind_call_arguments(fn: Callable[..., Any], args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Dict[str, Any]:
    try:
        sig = inspect.signature(fn)
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        return {k: v for k, v in bound.arguments.items() if k != "self"}
    except Exception:
        out = dict(kwargs)
        if args:
            out["_ positional_args"] = list(args)
        return out


def paxiom_guard_tool(
    _fn: Optional[Callable[..., Any]] = None,
    *,
    tool_name: Optional[str] = None,
    trusted_intent: Optional[Union[str, Callable[[], str]]] = None,
    untrusted_context: Optional[Union[str, Callable[[], str]]] = None,
    policy: Optional[Dict[str, Any]] = None,
    api_key: Optional[str] = None,
    demo_preview: bool = False,
    paxiom_api_url: str = DEFAULT_PAXIOM_API_URL,
    on_blocked: str = "raise",
    inspect_fn: Callable[..., Dict[str, Any]] = inspect_prompt_injection,
) -> Any:
    """Zero-dependency pre-execution AMD SEV-SNP confinement decorator for sync & async Python tool functions (OpenAI Agents SDK, FastAPI, PydanticAI, LangGraph)."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        resolved_name = tool_name or getattr(fn, "__name__", "tool")

        def _evaluate_or_block(args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            ctx = _GUARD_CTX_VAR.get()
            t_intent = trusted_intent() if callable(trusted_intent) else (trusted_intent if trusted_intent is not None else ctx.get("trusted_intent"))
            u_ctx = untrusted_context() if callable(untrusted_context) else (untrusted_context if untrusted_context is not None else ctx.get("untrusted_context"))
            eff_key = api_key if api_key is not None else ctx.get("api_key")
            eff_policy = policy if policy is not None else ctx.get("policy")
            bound_args = _bind_call_arguments(fn, args, kwargs)

            res = inspect_fn(
                trusted_intent=t_intent or None,
                untrusted_context=u_ctx or None,
                proposed_tool_calls=[{"id": f"tc_{resolved_name}", "name": resolved_name, "arguments": bound_args}],
                policy=eff_policy,
                api_key=eff_key,
                demo_preview=demo_preview,
                paxiom_api_url=paxiom_api_url,
            )
            if not res.get("allowed"):
                findings = res.get("findings") or []
                summary = findings[0].get("summary") if findings else "Untrusted prompt injection or ungrounded tool parameter blocked."
                msg = f"Paxiom AMD SEV-SNP Firewall blocked {resolved_name} ({res.get('verdict')}, risk={res.get('riskLevel')}): {summary}"
                if on_blocked == "return_error":
                    return {
                        "error": "PAXIOM_TOOL_CONFINEMENT_BLOCKED",
                        "tool": resolved_name,
                        "verdict": res.get("verdict", "BLOCKED"),
                        "riskLevel": res.get("riskLevel", "critical"),
                        "reason": msg,
                        "findings": findings,
                    }
                raise PaxiomToolConfinementError(msg, res)
            return None

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                blocked_payload = _evaluate_or_block(args, kwargs)
                if blocked_payload is not None:
                    return blocked_payload
                return await fn(*args, **kwargs)

            return async_wrapper

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            blocked_payload = _evaluate_or_block(args, kwargs)
            if blocked_payload is not None:
                return blocked_payload
            return fn(*args, **kwargs)

        return sync_wrapper

    if _fn is not None and callable(_fn):
        return decorator(_fn)
    return decorator


def guard_langchain_tools(
    tools: Iterable[Any],
    *,
    trusted_intent: Optional[Union[str, Callable[[], str]]] = None,
    untrusted_context: Optional[Union[str, Callable[[], str]]] = None,
    policy: Optional[Dict[str, Any]] = None,
    api_key: Optional[str] = None,
    demo_preview: bool = False,
    paxiom_api_url: str = DEFAULT_PAXIOM_API_URL,
    on_blocked: str = "raise",
    inspect_fn: Callable[..., Dict[str, Any]] = inspect_prompt_injection,
) -> List[Any]:
    """Wraps LangChain / LangGraph `BaseTool`, `StructuredTool`, or plain Python callables without requiring `langchain-core` as a dependency."""
    guarded: List[Any] = []
    common_opts = dict(
        trusted_intent=trusted_intent,
        untrusted_context=untrusted_context,
        policy=policy,
        api_key=api_key,
        demo_preview=demo_preview,
        paxiom_api_url=paxiom_api_url,
        on_blocked=on_blocked,
        inspect_fn=inspect_fn,
    )

    for tool_obj in tools:
        t_name = str(getattr(tool_obj, "name", None) or getattr(tool_obj, "__name__", "tool"))
        has_lc_hooks = hasattr(tool_obj, "func") or hasattr(tool_obj, "coroutine") or hasattr(tool_obj, "_run")
        if callable(tool_obj) and not has_lc_hooks:
            guarded.append(paxiom_guard_tool(tool_obj, tool_name=t_name, **common_opts))
            continue

        cloned = copy.copy(tool_obj)
        wrapped_any = False
        if getattr(cloned, "func", None) is not None and callable(cloned.func):
            object.__setattr__(cloned, "func", paxiom_guard_tool(cloned.func, tool_name=t_name, **common_opts))
            wrapped_any = True
        if getattr(cloned, "coroutine", None) is not None and callable(cloned.coroutine):
            object.__setattr__(cloned, "coroutine", paxiom_guard_tool(cloned.coroutine, tool_name=t_name, **common_opts))
            wrapped_any = True
        if not wrapped_any and hasattr(cloned, "_run") and callable(cloned._run):
            object.__setattr__(cloned, "_run", paxiom_guard_tool(cloned._run, tool_name=t_name, **common_opts))
            if hasattr(cloned, "_arun") and callable(cloned._arun):
                object.__setattr__(cloned, "_arun", paxiom_guard_tool(cloned._arun, tool_name=t_name, **common_opts))
        guarded.append(cloned)
    return guarded


def extract_context_from_transcript_file(transcript_path: str, max_bytes: int = 65_536) -> Dict[str, str]:
    if not transcript_path or not isinstance(transcript_path, str) or not os.path.isfile(transcript_path):
        return {"trustedIntent": "", "untrustedContext": ""}
    try:
        size = os.path.getsize(transcript_path)
        if size <= 0:
            return {"trustedIntent": "", "untrustedContext": ""}
        read_len = min(size, max(4096, int(max_bytes)))
        offset = max(0, size - read_len)
        with open(transcript_path, "rb") as f:
            if offset > 0:
                f.seek(offset)
            raw_text = f.read(read_len).decode("utf-8", errors="replace")
        if offset > 0:
            nl = raw_text.find("\n")
            raw_text = raw_text[nl + 1 :] if nl >= 0 else ""
        records: List[Dict[str, Any]] = []
        for line in raw_text.splitlines():
            s = line.strip()
            if not s.startswith("{"):
                continue
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    records.append(parsed)
            except Exception:
                pass
        return split_messages_into_intent_and_untrusted_context(records)
    except Exception:
        return {"trustedIntent": "", "untrustedContext": ""}


def _format_hook_decision(agent: str, allowed: bool, reason: str = "") -> Dict[str, Any]:
    if agent == "cursor":
        return {"permission": "allow"} if allowed else {"permission": "deny", "user_message": reason, "agent_message": reason}
    if allowed:
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def detect_hook_agent_type(event: Optional[Dict[str, Any]], explicit_agent: str = "auto") -> str:
    norm = (explicit_agent or "auto").strip().lower()
    if norm in ("claude", "cursor"):
        return norm
    if not isinstance(event, dict):
        return "claude"
    ev_name = str(event.get("hook_event_name", ""))
    if ev_name == "PreToolUse":
        return "claude"
    if ev_name in ("beforeShellExecution", "beforeMCPExecution"):
        return "cursor"
    if (
        (isinstance(event.get("command"), str) and not event.get("tool_name"))
        or "cursor_version" in event
        or "workspace_roots" in event
        or ("server_name" in event and "tool_use_id" not in event)
    ):
        return "cursor"
    return "claude"


def evaluate_agent_pre_tool_hook(
    event_input: Union[str, Dict[str, Any]],
    *,
    agent: str = "auto",
    fail_closed: Optional[bool] = None,
    safe_readonly_tools: Iterable[str] = DEFAULT_SAFE_READONLY_TOOLS,
    trusted_intent: Optional[str] = None,
    untrusted_context: Optional[str] = None,
    policy: Optional[Dict[str, Any]] = None,
    api_key: Optional[str] = None,
    demo_preview: bool = False,
    paxiom_api_url: str = DEFAULT_PAXIOM_API_URL,
    inspect_fn: Callable[..., Dict[str, Any]] = inspect_prompt_injection,
) -> Dict[str, Any]:
    effective_fail_closed = (os.environ.get("PAXIOM_HOOK_FAIL_OPEN") != "1") if fail_closed is None else bool(fail_closed)
    if isinstance(event_input, str):
        try:
            event = json.loads(event_input)
        except Exception:
            fb_agent = "cursor" if agent == "cursor" else "claude"
            reason = "Paxiom AMD SEV-SNP Firewall rejected malformed hook JSON stdin (fail-closed)."
            return {
                "allowed": not effective_fail_closed,
                "agent": fb_agent,
                "toolName": "unknown",
                "reason": reason if effective_fail_closed else "",
                "inspection": None,
                "stdoutJson": _format_hook_decision(fb_agent, not effective_fail_closed, reason),
            }
    else:
        event = event_input if isinstance(event_input, dict) else {}

    resolved_agent = detect_hook_agent_type(event, agent)
    if resolved_agent == "cursor":
        is_shell = event.get("hook_event_name") == "beforeShellExecution" or (
            isinstance(event.get("command"), str) and not event.get("tool_name")
        )
        if is_shell:
            tool_name = "Bash"
            tool_args: Dict[str, Any] = {"command": str(event.get("command", ""))}
            if event.get("cwd"):
                tool_args["cwd"] = str(event["cwd"])
        else:
            raw_args = event.get("tool_input") if event.get("tool_input") is not None else (event.get("arguments") if event.get("arguments") is not None else event.get("parameters", {}))
            if isinstance(raw_args, str):
                try:
                    parsed = json.loads(raw_args)
                    tool_args = parsed if isinstance(parsed, dict) else {"input": parsed}
                except Exception:
                    tool_args = {"raw": raw_args}
            elif isinstance(raw_args, dict):
                tool_args = raw_args
            else:
                tool_args = {"input": raw_args}
            srv = event.get("server_name")
            tool_name = f"mcp__{srv}__{event.get('tool_name') or 'tool'}" if srv else str(event.get("tool_name") or "mcp_tool")
        call_id = str(event.get("generation_id") or event.get("conversation_id") or "cursor_hook_0")
    else:
        tool_name = str(event.get("tool_name") or "unknown_tool")
        raw_in = event.get("tool_input")
        tool_args = raw_in if isinstance(raw_in, dict) else {"input": "" if raw_in is None else raw_in}
        call_id = str(event.get("tool_use_id") or "claude_hook_0")

    if tool_name in set(safe_readonly_tools or ()):
        return {
            "allowed": True,
            "fastPathReadOnly": True,
            "agent": resolved_agent,
            "toolName": tool_name,
            "reason": "",
            "inspection": None,
            "stdoutJson": _format_hook_decision(resolved_agent, True),
        }

    t_path = str(event.get("transcript_path") or "").strip()
    t_ctx = extract_context_from_transcript_file(t_path) if t_path else {"trustedIntent": "", "untrustedContext": ""}
    eff_intent = trusted_intent if trusted_intent is not None else (t_ctx["trustedIntent"] or str(event.get("prompt") or ""))
    eff_untrusted = untrusted_context if untrusted_context is not None else t_ctx["untrustedContext"]

    try:
        inspection = inspect_fn(
            trusted_intent=eff_intent or None,
            untrusted_context=eff_untrusted or None,
            proposed_tool_calls=[{"id": call_id, "name": tool_name, "arguments": tool_args}],
            policy=policy,
            api_key=api_key,
            demo_preview=demo_preview,
            paxiom_api_url=paxiom_api_url,
        )
        allowed = bool(inspection.get("allowed"))
        findings = inspection.get("findings") or []
        summary = findings[0].get("summary") if findings else "Untrusted prompt injection or ungrounded tool parameter blocked."
        reason = "" if allowed else f"Paxiom AMD SEV-SNP Firewall blocked {tool_name} ({inspection.get('verdict')}, risk={inspection.get('riskLevel')}): {summary}"
        return {
            "allowed": allowed,
            "agent": resolved_agent,
            "toolName": tool_name,
            "reason": reason,
            "inspection": inspection,
            "stdoutJson": _format_hook_decision(resolved_agent, allowed, reason),
        }
    except Exception as exc:
        reason = f"Paxiom AMD SEV-SNP Firewall error ({'fail-closed' if effective_fail_closed else 'fail-open'}): {exc}"
        return {
            "allowed": not effective_fail_closed,
            "agent": resolved_agent,
            "toolName": tool_name,
            "reason": reason if effective_fail_closed else "",
            "error": str(exc),
            "inspection": None,
            "stdoutJson": _format_hook_decision(resolved_agent, not effective_fail_closed, reason),
        }


def _is_paxiom_hook_cmd(cmd: Any) -> bool:
    return isinstance(cmd, str) and ("paxiom-x402-guard" in cmd or "@paxiom/x402-guard" in cmd) and "hook-run" in cmd


def _read_json_obj(path: str, default: Dict[str, Any]) -> Dict[str, Any]:
    if not os.path.exists(path):
        return copy.deepcopy(default)
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read().strip()
    if not raw:
        return copy.deepcopy(default)
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else copy.deepcopy(default)


def _write_private_json(path: str, doc: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(doc, indent=2) + "\n")
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def install_claude_code_hook(
    *,
    scope: str = "global",
    project_dir: Optional[str] = None,
    home_dir: Optional[str] = None,
    matcher: str = DEFAULT_CLAUDE_HOOK_MATCHER,
    command: str = "",
    demo: bool = False,
    fail_open: bool = False,
) -> Dict[str, Any]:
    base_dir = os.path.abspath(project_dir or os.getcwd()) if scope == "project" else os.path.abspath(home_dir or os.path.expanduser("~"))
    settings_path = os.path.join(base_dir, ".claude", "settings.json")
    resolved_cmd = command or " ".join(
        part for part in ["paxiom-x402-guard hook-run --agent claude", "--demo" if demo else "", "--fail-open" if fail_open else ""] if part
    )
    doc = _read_json_obj(settings_path, {})
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        doc["hooks"] = hooks
    cleaned: List[Dict[str, Any]] = []
    for rule in hooks.get("PreToolUse") or []:
        if not isinstance(rule, dict) or not isinstance(rule.get("hooks"), list):
            cleaned.append(rule)
            continue
        rem = [h for h in rule["hooks"] if not (isinstance(h, dict) and _is_paxiom_hook_cmd(h.get("command")))]
        if rem:
            cleaned.append({**rule, "hooks": rem})
    cleaned.append({"matcher": matcher, "hooks": [{"type": "command", "command": resolved_cmd}]})
    hooks["PreToolUse"] = cleaned
    _write_private_json(settings_path, doc)
    return {"ok": True, "agent": "claude", "scope": scope, "settingsPath": settings_path, "matcher": matcher, "command": resolved_cmd}


def uninstall_claude_code_hook(
    *,
    scope: str = "global",
    project_dir: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Dict[str, Any]:
    base_dir = os.path.abspath(project_dir or os.getcwd()) if scope == "project" else os.path.abspath(home_dir or os.path.expanduser("~"))
    settings_path = os.path.join(base_dir, ".claude", "settings.json")
    if not os.path.exists(settings_path):
        return {"ok": True, "agent": "claude", "scope": scope, "settingsPath": settings_path, "removed": False}
    doc = _read_json_obj(settings_path, {})
    removed = False
    hooks = doc.get("hooks")
    if isinstance(hooks, dict) and isinstance(hooks.get("PreToolUse"), list):
        next_pre: List[Dict[str, Any]] = []
        for rule in hooks["PreToolUse"]:
            if not isinstance(rule, dict) or not isinstance(rule.get("hooks"), list):
                next_pre.append(rule)
                continue
            rem = []
            for h in rule["hooks"]:
                if isinstance(h, dict) and _is_paxiom_hook_cmd(h.get("command")):
                    removed = True
                else:
                    rem.append(h)
            if rem:
                next_pre.append({**rule, "hooks": rem})
        if next_pre:
            hooks["PreToolUse"] = next_pre
        else:
            hooks.pop("PreToolUse", None)
        if not hooks:
            doc.pop("hooks", None)
    _write_private_json(settings_path, doc)
    return {"ok": True, "agent": "claude", "scope": scope, "settingsPath": settings_path, "removed": removed}


def install_cursor_hook(
    *,
    scope: str = "global",
    project_dir: Optional[str] = None,
    home_dir: Optional[str] = None,
    command: str = "",
    timeout: int = 10,
    demo: bool = False,
    fail_open: bool = False,
) -> Dict[str, Any]:
    base_dir = os.path.abspath(project_dir or os.getcwd()) if scope == "project" else os.path.abspath(home_dir or os.path.expanduser("~"))
    hooks_path = os.path.join(base_dir, ".cursor", "hooks.json")
    resolved_cmd = command or " ".join(
        part for part in ["paxiom-x402-guard hook-run --agent cursor", "--demo" if demo else "", "--fail-open" if fail_open else ""] if part
    )
    doc = _read_json_obj(hooks_path, {"version": 1, "hooks": {}})
    doc.setdefault("version", 1)
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        doc["hooks"] = hooks
    for ev_name in ("beforeShellExecution", "beforeMCPExecution"):
        prev = hooks.get(ev_name) if isinstance(hooks.get(ev_name), list) else []
        filtered = [e for e in prev if not (isinstance(e, dict) and _is_paxiom_hook_cmd(e.get("command")))]
        filtered.append({"command": resolved_cmd, "timeout": int(timeout), "failClosed": not fail_open})
        hooks[ev_name] = filtered
    _write_private_json(hooks_path, doc)
    return {
        "ok": True,
        "agent": "cursor",
        "scope": scope,
        "hooksPath": hooks_path,
        "events": ["beforeShellExecution", "beforeMCPExecution"],
        "command": resolved_cmd,
    }


def uninstall_cursor_hook(
    *,
    scope: str = "global",
    project_dir: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Dict[str, Any]:
    base_dir = os.path.abspath(project_dir or os.getcwd()) if scope == "project" else os.path.abspath(home_dir or os.path.expanduser("~"))
    hooks_path = os.path.join(base_dir, ".cursor", "hooks.json")
    if not os.path.exists(hooks_path):
        return {"ok": True, "agent": "cursor", "scope": scope, "hooksPath": hooks_path, "removed": False}
    doc = _read_json_obj(hooks_path, {"version": 1, "hooks": {}})
    removed = False
    hooks = doc.get("hooks")
    if isinstance(hooks, dict):
        for ev_name in ("beforeShellExecution", "beforeMCPExecution"):
            if not isinstance(hooks.get(ev_name), list):
                continue
            rem = []
            for entry in hooks[ev_name]:
                if isinstance(entry, dict) and _is_paxiom_hook_cmd(entry.get("command")):
                    removed = True
                else:
                    rem.append(entry)
            if rem:
                hooks[ev_name] = rem
            else:
                hooks.pop(ev_name, None)
    _write_private_json(hooks_path, doc)
    return {"ok": True, "agent": "cursor", "scope": scope, "hooksPath": hooks_path, "removed": removed}
