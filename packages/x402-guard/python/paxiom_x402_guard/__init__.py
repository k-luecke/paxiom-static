# Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import urllib.request
from typing import Any, Dict, List, Optional

GUARD_VERSION = "0.6.0"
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


def verify_amd_sev_snp_attestation_offline(
    descriptor: Dict[str, Any],
    max_allowed_vmpl: int = 0,
    expected_launch_measurement_hex: Optional[str] = None,
    expected_guest_code_sha256: Optional[str] = None,
    require_zero_operator_access: bool = False,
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

    vek_pem = str(hw.get("vlekPem") or hw.get("vcekPem") or "").strip()
    chain_blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----",
        str(hw.get("certChainPem", "")),
    )
    if not vek_pem or len(chain_blocks) < 2:
        return {"valid": False, "reason": "incomplete_sev_snp_certificate_chain"}

    ark_fp = _pem_cert_sha256_colon(chain_blocks[-1])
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

    vmpl = struct.unpack_from("<I", report, 0x030)[0]
    if vmpl > max_allowed_vmpl:
        return {"valid": False, "reason": f"sev_snp_vmpl_{vmpl}_exceeds_allowed_{max_allowed_vmpl}"}

    sig_algo = struct.unpack_from("<I", report, 0x034)[0]
    if sig_algo != 1:
        return {"valid": False, "reason": f"unsupported_sev_snp_signature_algo_{sig_algo}"}

    raw_guest_sha = str(hw.get("guestCodeSha256") or "").strip().lower()
    guest_code_sha256 = raw_guest_sha if re.fullmatch(r"[0-9a-f]{64}", raw_guest_sha) else None
    operator_policy = str(hw.get("operatorAccessPolicy") or "").strip() or None

    if expected_guest_code_sha256 and guest_code_sha256 != expected_guest_code_sha256.strip().lower():
        return {"valid": False, "reason": "sev_snp_guest_code_sha256_mismatch"}
    if require_zero_operator_access and operator_policy != "zero-ssh-zero-ssm-imds-v2":
        return {"valid": False, "reason": "sev_snp_operator_access_policy_not_locked"}

    actual_rd = report[0x050:0x090]
    exp_v1 = hashlib.sha512(f"paxiom.sev-snp.v1:{enclave_key_id}:{x25519_pub}".encode("utf-8")).digest()
    exp_v2 = (
        hashlib.sha512(
            f"paxiom.sev-snp.v2:{enclave_key_id}:{x25519_pub}:{guest_code_sha256}:{operator_policy}".encode("utf-8")
        ).digest()
        if guest_code_sha256 and operator_policy
        else None
    )

    if exp_v2 and hmac.compare_digest(actual_rd, exp_v2):
        scheme = "paxiom.sev-snp.v2"
    elif not guest_code_sha256 and hmac.compare_digest(actual_rd, exp_v1):
        scheme = "paxiom.sev-snp.v1"
    else:
        return {"valid": False, "reason": "sev_snp_report_data_key_binding_mismatch"}

    launch_meas = report[0x090:0x0C0].hex()
    if expected_launch_measurement_hex and launch_meas.lower() != expected_launch_measurement_hex.strip().lower():
        return {"valid": False, "reason": "sev_snp_launch_measurement_mismatch"}

    # If `cryptography` is installed, verify full X.509 ARK->ASK->VLEK (RSA-4096-PSS-SHA384) + ECDSA-P384 silicon signature
    # Note: AMD KDS HSM certificates explicitly encode ASN.1 DEFAULT trailerField=1 in RSASSA-PSS params,
    # so we extract tbsCertificate, SPKI, and signatureValue directly from DER before calling OpenSSL primitives.
    ecdsa_verified = "structural_and_ark_pinned_stdlib"
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, utils

        ark_tbs, ark_spki, ark_sig = _parse_x509_der_parts(chain_blocks[-1])
        ask_tbs, ask_spki, ask_sig = _parse_x509_der_parts(chain_blocks[0])
        vek_tbs, vek_spki, vek_sig = _parse_x509_der_parts(vek_pem)

        ark_pub = serialization.load_der_public_key(ark_spki)
        ask_pub = serialization.load_der_public_key(ask_spki)
        vek_pub = serialization.load_der_public_key(vek_spki)

        pss_sha384 = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=padding.PSS.AUTO)
        ark_pub.verify(ark_sig, ark_tbs, pss_sha384, hashes.SHA384())
        ark_pub.verify(ask_sig, ask_tbs, pss_sha384, hashes.SHA384())
        ask_pub.verify(vek_sig, vek_tbs, pss_sha384, hashes.SHA384())

        r_int = int.from_bytes(report[0x2A0 : 0x2A0 + 48], "little")
        s_int = int.from_bytes(report[0x2E8 : 0x2E8 + 48], "little")
        der_sig = utils.encode_dss_signature(r_int, s_int)
        vek_pub.verify(der_sig, report[0x000:0x2A0], ec.ECDSA(hashes.SHA384()))
        ecdsa_verified = "full_ecdsa_p384_and_x509_chain_verified"
    except ImportError:
        pass
    except Exception as exc:
        return {"valid": False, "reason": f"sev_snp_cryptographic_signature_invalid:{exc}"}

    flags = struct.unpack_from("<I", report, 0x048)[0]
    signing_key_type = "vlek" if ((flags >> 2) & 0x7) == 1 else "vcek"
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
        "policyHex": hex(guest_policy),
        "launchMeasurementHex": launch_meas,
        "reportedTcbHex": report[0x180:0x188].hex(),
        "reportDataScheme": scheme,
        "guestCodeSha256": guest_code_sha256,
        "operatorAccessPolicy": operator_policy,
        "enclaveKeyId": enclave_key_id,
    }


def fetch_and_verify_enclave_attestation(
    paxiom_api_url: str = DEFAULT_PAXIOM_API_URL,
    expected_guest_code_sha256: Optional[str] = None,
    require_zero_operator_access: bool = False,
) -> Dict[str, Any]:
    base = paxiom_api_url.rstrip("/")
    req = urllib.request.Request(
        f"{base}/v1/x402/enclave/public-key",
        headers={"User-Agent": f"paxiom-x402-guard-py/{GUARD_VERSION}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        desc = json.loads(resp.read().decode("utf-8"))
    hw_res = verify_amd_sev_snp_attestation_offline(
        desc,
        expected_guest_code_sha256=expected_guest_code_sha256,
        require_zero_operator_access=require_zero_operator_access,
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
    base = paxiom_api_url.rstrip("/")
    req = urllib.request.Request(
        f"{base}/v1/x402/enclave/public-key",
        headers={"User-Agent": f"paxiom-x402-guard-py/{GUARD_VERSION}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        desc = json.loads(resp.read().decode("utf-8"))
    hw = desc.get("hardwareAttestation") or {}
    certs_dir = os.path.join(out_dir, "certs")
    os.makedirs(certs_dir, exist_ok=True)
    report_path = os.path.join(out_dir, "report.bin")
    with open(report_path, "wb") as f:
        f.write(base64.b64decode(hw["reportBase64"]))
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", str(hw.get("certChainPem", "")))
    for target_dir in (out_dir, certs_dir):
        if hw.get("vlekPem"):
            with open(os.path.join(target_dir, "vlek.pem"), "w", encoding="utf-8") as f:
                f.write(str(hw.get("vlekPem", "")).strip() + "\n")
            if blocks:
                with open(os.path.join(target_dir, "asvk.pem"), "w", encoding="utf-8") as f:
                    f.write(blocks[0] + "\n")
        if hw.get("vcekPem"):
            with open(os.path.join(target_dir, "vcek.pem"), "w", encoding="utf-8") as f:
                f.write(str(hw.get("vcekPem", "")).strip() + "\n")
            if blocks:
                with open(os.path.join(target_dir, "ask.pem"), "w", encoding="utf-8") as f:
                    f.write(blocks[0] + "\n")
        if not hw.get("vlekPem") and not hw.get("vcekPem") and blocks:
            with open(os.path.join(target_dir, "ask.pem"), "w", encoding="utf-8") as f:
                f.write(blocks[0] + "\n")
        if blocks:
            with open(os.path.join(target_dir, "ark.pem"), "w", encoding="utf-8") as f:
                f.write(blocks[-1] + "\n")
    abs_out = os.path.abspath(out_dir)
    return {
        "ok": True,
        "outDir": abs_out,
        "enclaveKeyId": desc.get("enclaveKeyId"),
        "independentVirTeeCommands": [
            f"snpguest verify certs {abs_out}",
            f"snpguest verify attestation {abs_out} {os.path.abspath(report_path)}",
        ],
    }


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
    paxiom_api_url: str = DEFAULT_PAXIOM_API_URL,
    timeout_sec: float = 15.0,
) -> Dict[str, Any]:
    clean_key = (api_key if api_key is not None else os.environ.get("PAXIOM_API_KEY", "")).strip()
    use_demo = bool(demo_preview or not clean_key)
    base = paxiom_api_url.rstrip("/")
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
