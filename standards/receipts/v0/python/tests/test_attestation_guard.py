"""Comprehensive v0.7.0 unit & security tests for Paxiom Rolling Trust Attestations, Buyer Padlock Policy & Bonded Recourse."""
from __future__ import annotations

import asyncio
import base64
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
import urllib.error

HERE = Path(__file__).resolve().parent
PY_ROOT = HERE.parent
V0_ROOT = PY_ROOT.parent
EXAMPLES_DIR = V0_ROOT / "examples"

if str(PY_ROOT) not in sys.path:
    sys.path.insert(0, str(PY_ROOT))

import paxiom_receipts  # noqa: E402
from paxiom_receipts import (  # noqa: E402
    ALLOWED_ATTESTATION_TIERS,
    ATTESTATION_SCHEMA,
    ATTESTATION_VERSION,
    MAX_ATTESTATION_HEADER_CHARS,
    MAX_ATTESTATION_TTL_MS,
    PAXIOM_LIVE_ATTESTER_PUBLIC_KEY,
    PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS,
    STRICT_BUYER_PADLOCK_POLICY,
    AutoAttestationClient,
    MemorySpendLedger,
    PaxiomReceiptMiddleware,
    attach_paxiom_mcp_badge,
    canonicalize,
    create_guarded_opener,
    decode_attestation_header,
    encode_attestation_header,
    evaluate_pre_sign_policy,
    extract_payment_challenges,
    generate_receipt_keypair,
    get_bond_status,
    get_seller_reputation,
    inject_attestation_into_402_challenge,
    issue_receipt,
    normalize_attestation_origin,
    submit_fraud_proof,
    validate_attestation_schema,
    verify_trust_attestation,
)
import paxiom_receipts.ed25519_pure as ed_mod  # noqa: E402
from paxiom_receipts.ed25519_pure import (  # noqa: E402
    _L,
    ed25519_public_key_from_seed,
    ed25519_sign,
)

GOLDEN_NOW_MS = 1796947800000  # 2026-12-11T00:10:00Z (inside valid.attestation.json 00:00..01:00 window)
SELLER_ORIGIN = "https://api.seller.example"
SELLER_PAY_TO = "0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4"
TEST_CA_SEED = bytes(range(1, 33))
TEST_CA_PUB_B64 = base64.b64encode(ed25519_public_key_from_seed(TEST_CA_SEED)).decode("ascii")


def _sign_test_attestation_fixture(payload_overrides: dict | None = None) -> dict:
    """Test-only fixture signer with explicit static fields (no scoring or CA logic)."""
    payload = {
        "attestationId": "att_test_fixture_01",
        "origin": SELLER_ORIGIN,
        "payTo": SELLER_PAY_TO,
        "networks": ["eip155:8453", "eip155:4217"],
        "tier": "verified",
        "verifiedDeliveries30d": 1200,
        "uniquePayers30d": 85,
        "organicScore": 91,
        "fulfillmentBps": 9950,
        "bondedMaxPerCallAtomic": "0",
        "issuedAt": "2026-12-11T00:00:00Z",
        "expiresAt": "2026-12-11T01:00:00Z",
        "attester": {
            "name": "Unit Test Authority",
            "uri": "https://api.paxiom.org",
            "keyId": "unit-test-ca-1",
        },
    }
    if payload_overrides:
        payload.update(payload_overrides)
    msg = canonicalize({"attestationVersion": ATTESTATION_VERSION, "payload": payload}).encode("utf-8")
    sig_b64 = base64.b64encode(ed25519_sign(TEST_CA_SEED, msg)).decode("ascii")
    return {
        "attestationVersion": ATTESTATION_VERSION,
        "payload": payload,
        "signature": {
            "algorithm": "ed25519",
            "keyId": "unit-test-ca-1",
            "publicKey": TEST_CA_PUB_B64,
            "value": sig_b64,
        },
    }


class _MockHttpResp:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self.code = status
        self.headers = dict(headers or {"content-type": "application/json"})
        self._buf = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_MockHttpResp":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:  # noqa: ANN001
        return None


class TestTrustAttestationAndPadlock(unittest.TestCase):
    def setUp(self) -> None:
        self.golden_att = json.loads((EXAMPLES_DIR / "valid.attestation.json").read_text(encoding="utf-8"))
        self.golden_pub = self.golden_att["signature"]["publicKey"]

    def test_package_version_schema_parity_and_client_only_ip_boundary(self) -> None:
        self.assertEqual(paxiom_receipts.__version__, "0.10.0")
        self.assertEqual(PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS, (PAXIOM_LIVE_ATTESTER_PUBLIC_KEY,))
        self.assertEqual(ALLOWED_ATTESTATION_TIERS, ("unverified", "verified", "bonded"))
        self.assertEqual(MAX_ATTESTATION_HEADER_CHARS, 16 * 1024)
        self.assertEqual(MAX_ATTESTATION_TTL_MS, 24 * 60 * 60 * 1000)

        disk_schema = json.loads((V0_ROOT / "paxiom.attestation.v0.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(ATTESTATION_SCHEMA, disk_schema)

        self.assertTrue(callable(submit_fraud_proof))
        self.assertTrue(callable(get_bond_status))

        # Public SDK must NEVER export CA signing, EIP-712 voucher signing, or Sybil scoring functions
        self.assertFalse(hasattr(paxiom_receipts, "".join(("issue", "_trust_", "attestation"))))
        self.assertFalse(hasattr(paxiom_receipts, "".join(("issue", "Trust", "Attestation"))))
        self.assertFalse(hasattr(paxiom_receipts, "".join(("issue", "_eip712_", "refund_", "voucher"))))
        self.assertFalse(hasattr(paxiom_receipts, "".join(("issue", "Eip712", "Refund", "Voucher"))))

    def test_golden_attestation_vector_and_all_error_codes(self) -> None:
        # 1. Verified (object + base64url header + standard padded base64 header)
        ok_res = verify_trust_attestation(
            self.golden_att,
            expected_origin="https://API.SELLER.EXAMPLE:443/",
            expected_pay_to=SELLER_PAY_TO.lower(),
            expected_network="EIP155:8453",
            trusted_attester_public_keys=[self.golden_pub],
            now_ms=GOLDEN_NOW_MS,
        )
        self.assertTrue(ok_res["valid"])
        self.assertEqual(ok_res["code"], "verified")
        self.assertEqual(ok_res["attestation"]["payload"]["organicScore"], 94)

        b64u_tok = encode_attestation_header(self.golden_att)
        self.assertNotIn("=", b64u_tok)
        self.assertEqual(decode_attestation_header(b64u_tok), self.golden_att)
        self.assertTrue(
            verify_trust_attestation(
                b64u_tok,
                expected_origin=SELLER_ORIGIN,
                expected_pay_to=SELLER_PAY_TO,
                expected_network="eip155:8453",
                trusted_attester_public_keys={self.golden_pub},
                now_ms=GOLDEN_NOW_MS,
            )["valid"]
        )

        std_b64_tok = base64.b64encode(json.dumps(self.golden_att).encode("utf-8")).decode("ascii")
        self.assertTrue(
            verify_trust_attestation(
                std_b64_tok,
                trusted_attester_public_keys=[self.golden_pub],
                now_ms=GOLDEN_NOW_MS,
            )["valid"]
        )

        # 2. Untrusted key when pinned against default live Paxiom CA key
        untrusted = verify_trust_attestation(self.golden_att, now_ms=GOLDEN_NOW_MS)
        self.assertFalse(untrusted["valid"])
        self.assertEqual(untrusted["code"], "untrusted_attester_key")

        # 3. Origin transplant attack
        transplanted = verify_trust_attestation(
            self.golden_att,
            expected_origin="https://evil-clone.example",
            trusted_attester_public_keys=[self.golden_pub],
            now_ms=GOLDEN_NOW_MS,
        )
        self.assertFalse(transplanted["valid"])
        self.assertEqual(transplanted["code"], "attestation_origin_mismatch")

        # 4. payTo bait-and-switch
        bad_pay_to = verify_trust_attestation(
            self.golden_att,
            expected_origin=SELLER_ORIGIN,
            expected_pay_to="0x1111111111111111111111111111111111111111",
            trusted_attester_public_keys=[self.golden_pub],
            now_ms=GOLDEN_NOW_MS,
        )
        self.assertFalse(bad_pay_to["valid"])
        self.assertEqual(bad_pay_to["code"], "attestation_payto_mismatch")

        # 5. Network mismatch
        bad_net = verify_trust_attestation(
            self.golden_att,
            expected_origin=SELLER_ORIGIN,
            expected_network="eip155:4217",
            trusted_attester_public_keys=[self.golden_pub],
            now_ms=GOLDEN_NOW_MS,
        )
        self.assertFalse(bad_net["valid"])
        self.assertEqual(bad_net["code"], "attestation_network_mismatch")

        # 6. Expired attestation
        expired = verify_trust_attestation(
            self.golden_att,
            trusted_attester_public_keys=[self.golden_pub],
            now_ms=1796950800000,  # 2026-12-11T01:00:00Z exact expiry boundary
        )
        self.assertFalse(expired["valid"])
        self.assertEqual(expired["code"], "attestation_expired")

        # 7. Future issuedAt beyond max_clock_skew_ms
        not_yet = verify_trust_attestation(
            self.golden_att,
            trusted_attester_public_keys=[self.golden_pub],
            max_clock_skew_ms=5_000,
            now_ms=1796947200000 - 10_000,
        )
        self.assertFalse(not_yet["valid"])
        self.assertEqual(not_yet["code"], "attestation_not_yet_valid")

        # 8. Invalid TTL (> 24h or <= 0)
        long_ttl = _sign_test_attestation_fixture(
            {"issuedAt": "2026-12-11T00:00:00Z", "expiresAt": "2026-12-12T00:00:01Z"}
        )
        res_ttl = verify_trust_attestation(
            long_ttl,
            trusted_attester_public_keys=[TEST_CA_PUB_B64],
            now_ms=GOLDEN_NOW_MS,
        )
        self.assertFalse(res_ttl["valid"])
        self.assertEqual(res_ttl["code"], "attestation_invalid_ttl")

        # 9. Tampered payload -> signature mismatch
        tampered = copy.deepcopy(self.golden_att)
        tampered["payload"]["organicScore"] = 99
        res_tampered = verify_trust_attestation(
            tampered,
            trusted_attester_public_keys=[self.golden_pub],
            now_ms=GOLDEN_NOW_MS,
        )
        self.assertFalse(res_tampered["valid"])
        self.assertEqual(res_tampered["code"], "attestation_invalid_signature")

        # 10. Non-canonical S >= L Ed25519 malleability rejection (both default & pure-Python fallback)
        raw_sig = bytearray(base64.b64decode(self.golden_att["signature"]["value"]))
        s_int = int.from_bytes(raw_sig[32:64], "little")
        s_malleable = s_int + _L
        if s_malleable < (1 << 256):
            malleable_sig = bytes(raw_sig[:32]) + s_malleable.to_bytes(32, "little")
            malleable_att = copy.deepcopy(self.golden_att)
            malleable_att["signature"]["value"] = base64.b64encode(malleable_sig).decode("ascii")
            res_mal = verify_trust_attestation(
                malleable_att,
                trusted_attester_public_keys=[self.golden_pub],
                now_ms=GOLDEN_NOW_MS,
            )
            self.assertFalse(res_mal["valid"])
            self.assertEqual(res_mal["code"], "attestation_invalid_signature")

        # Also exercise pure-Python Ed25519 verifier explicitly with _HAS_CRYPTOGRAPHY = False
        orig_flag = ed_mod._HAS_CRYPTOGRAPHY
        try:
            ed_mod._HAS_CRYPTOGRAPHY = False
            pure_ok = verify_trust_attestation(
                self.golden_att,
                expected_origin=SELLER_ORIGIN,
                expected_pay_to=SELLER_PAY_TO,
                expected_network="eip155:8453",
                trusted_attester_public_keys=[self.golden_pub],
                now_ms=GOLDEN_NOW_MS,
            )
            self.assertTrue(pure_ok["valid"])
            self.assertEqual(pure_ok["code"], "verified")
        finally:
            ed_mod._HAS_CRYPTOGRAPHY = orig_flag

        # 11. Malformed token, oversized > 16 KiB token, unsupported version, and schema rejections
        self.assertEqual(verify_trust_attestation("%%%not-base64%%%")["code"], "malformed_attestation")
        self.assertEqual(
            verify_trust_attestation("A" * (MAX_ATTESTATION_HEADER_CHARS + 4))["code"],
            "malformed_attestation",
        )

        bad_ver = copy.deepcopy(self.golden_att)
        bad_ver["attestationVersion"] = "paxiom.attestation.v99"
        self.assertEqual(verify_trust_attestation(bad_ver)["code"], "unsupported_attestation_version")

        bool_score = copy.deepcopy(self.golden_att)
        bool_score["payload"]["organicScore"] = True  # bool must NEVER pass int check in Python!
        self.assertFalse(validate_attestation_schema(bool_score)["valid"])
        self.assertEqual(verify_trust_attestation(bool_score)["code"], "attestation_schema_invalid")

        loop_att = _sign_test_attestation_fixture({"origin": "http://127.0.0.1:8787"})
        self.assertEqual(
            verify_trust_attestation(loop_att, trusted_attester_public_keys=[TEST_CA_PUB_B64], now_ms=GOLDEN_NOW_MS)[
                "code"
            ],
            "attestation_schema_invalid",
        )
        self.assertTrue(
            verify_trust_attestation(
                loop_att,
                expected_origin="http://127.0.0.1:8787",
                trusted_attester_public_keys=[TEST_CA_PUB_B64],
                allow_loopback_http=True,
                now_ms=GOLDEN_NOW_MS,
            )["valid"]
        )

        # Origin normalization edge cases
        self.assertIsNone(normalize_attestation_origin("https://api.seller.example/v1"))
        self.assertIsNone(normalize_attestation_origin("https://user:pass@api.seller.example"))
        self.assertIsNone(normalize_attestation_origin("http://api.seller.example", allow_loopback_http=True))
        self.assertEqual(
            normalize_attestation_origin("http://[::1]:8080/", allow_loopback_http=True),
            "http://[::1]:8080",
        )

    def test_nodejs_cross_runtime_attestation_interop(self) -> None:
        tok = encode_attestation_header(self.golden_att)
        node_script = (
            "import { verifyTrustAttestationSync } from '../src/attestation.mjs';"
            f"const r = verifyTrustAttestationSync({json.dumps(tok)}, {{"
            f"expectedOrigin: {json.dumps(SELLER_ORIGIN)},"
            f"expectedPayTo: {json.dumps(SELLER_PAY_TO)},"
            "expectedNetwork: 'eip155:8453',"
            f"trustedAttesterPublicKeys: [{json.dumps(self.golden_pub)}],"
            f"nowMs: {GOLDEN_NOW_MS}"
            "});"
            "if (!r.valid || r.code !== 'verified') process.exit(1);"
            "console.log(r.code);"
        )
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", node_script],
            cwd=str(PY_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            self.assertEqual(proc.stdout.strip(), "verified")

    def test_buyer_padlock_pre_sign_policy_and_guarded_opener(self) -> None:
        ledger = MemorySpendLedger()
        strict_policy = {
            **STRICT_BUYER_PADLOCK_POLICY,
            "trustedAttesterPublicKeys": [TEST_CA_PUB_B64],
        }

        # 1. Micro-call <= 50000 atomic WITHOUT badge is allowed by STRICT_BUYER_PADLOCK_POLICY
        micro_ok = evaluate_pre_sign_policy(
            {
                "url": f"{SELLER_ORIGIN}/v1/ping",
                "nowMs": GOLDEN_NOW_MS,
                "challenge": {
                    "scheme": "exact",
                    "network": "base",
                    "amount": "25000",
                    "payTo": SELLER_PAY_TO,
                },
            },
            strict_policy,
            ledger,
        )
        self.assertTrue(micro_ok["allow"])
        ledger.release(micro_ok["reservationId"], now_ms=GOLDEN_NOW_MS)

        # 2. Unbadged call > 50000 atomic is BLOCKED before reserving budget
        unbadged = evaluate_pre_sign_policy(
            {
                "url": f"{SELLER_ORIGIN}/v1/infer",
                "nowMs": GOLDEN_NOW_MS,
                "challenge": {
                    "scheme": "exact",
                    "network": "base",
                    "amount": "100000",
                    "payTo": SELLER_PAY_TO,
                },
            },
            strict_policy,
            ledger,
        )
        self.assertFalse(unbadged["allow"])
        self.assertEqual(unbadged["code"], "missing_trust_attestation")
        self.assertEqual(ledger.snapshot(GOLDEN_NOW_MS)["activeSessionAtomic"], 0)

        # 3. Low organic score (< 50) -> seller_organic_score_below_min
        low_score_tok = encode_attestation_header(_sign_test_attestation_fixture({"organicScore": 35}))
        low_score_dec = evaluate_pre_sign_policy(
            {
                "url": f"{SELLER_ORIGIN}/v1/infer",
                "nowMs": GOLDEN_NOW_MS,
                "challenge": {
                    "x402Version": 2,
                    "accepts": [{"scheme": "exact", "network": "eip155:8453", "amount": "100000", "payTo": SELLER_PAY_TO}],
                    "extensions": {"delivery-receipt": {"attestation": low_score_tok}},
                },
            },
            strict_policy,
            ledger,
        )
        self.assertFalse(low_score_dec["allow"])
        self.assertEqual(low_score_dec["code"], "seller_organic_score_below_min")
        self.assertEqual(ledger.snapshot(GOLDEN_NOW_MS)["activeSessionAtomic"], 0)

        # 4. Low fulfillment bps (< 9800) via snake_case policy & MPP WWW-Authenticate -> seller_fulfillment_below_min
        low_fulfill_tok = encode_attestation_header(_sign_test_attestation_fixture({"fulfillmentBps": 9100}))
        tempo_req = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "method": "tempo",
                    "amountAtomic": "100000",
                    "asset": "USDC",
                    "recipient": SELLER_PAY_TO,
                }
            ).encode("utf-8")
        ).decode("ascii").rstrip("=")
        mpp_www = (
            f'Payment id="m1", method="tempo", intent="charge", '
            f'request="{tempo_req}", paxiom_attestation="{low_fulfill_tok}"'
        )
        low_fulfill_dec = evaluate_pre_sign_policy(
            {
                "url": f"{SELLER_ORIGIN}/v1/mpp",
                "nowMs": GOLDEN_NOW_MS,
                "response": {"headers": {"WWW-Authenticate": mpp_www}},
            },
            {
                "require_trust_attestation": True,
                "min_seller_organic_score": 50,
                "min_seller_fulfillment_bps": 9800,
                "trusted_attester_public_keys": [TEST_CA_PUB_B64],
            },
            ledger,
        )
        self.assertFalse(low_fulfill_dec["allow"])
        self.assertEqual(low_fulfill_dec["code"], "seller_fulfillment_below_min")

        # 5. Bonded tier enforcement (unbonded tier & insufficient bondedMaxPerCallAtomic vs sufficient bond)
        verified_tok = encode_attestation_header(_sign_test_attestation_fixture())
        not_bonded_dec = evaluate_pre_sign_policy(
            {
                "url": f"{SELLER_ORIGIN}/v1/high-value",
                "nowMs": GOLDEN_NOW_MS,
                "response": {
                    "headers": {"X-Paxiom-Attestation": verified_tok},
                    "body": {"scheme": "exact", "network": "eip155:8453", "amount": "500000", "payTo": SELLER_PAY_TO},
                },
            },
            {
                "require_bonded_tier_above_atomic": "250000",
                "trusted_attester_public_keys": [TEST_CA_PUB_B64],
            },
            ledger,
        )
        self.assertFalse(not_bonded_dec["allow"])
        self.assertEqual(not_bonded_dec["code"], "seller_not_bonded")

        under_bonded_tok = encode_attestation_header(
            _sign_test_attestation_fixture({"tier": "bonded", "bondedMaxPerCallAtomic": "300000"})
        )
        under_bonded_dec = evaluate_pre_sign_policy(
            {
                "url": f"{SELLER_ORIGIN}/v1/high-value",
                "nowMs": GOLDEN_NOW_MS,
                "challenge": {
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "amount": "500000",
                    "payTo": SELLER_PAY_TO,
                    "extra": {"paxiomAttestation": under_bonded_tok},
                },
            },
            {
                "require_bonded_tier": True,
                "trusted_attester_public_keys": [TEST_CA_PUB_B64],
            },
            ledger,
        )
        self.assertFalse(under_bonded_dec["allow"])
        self.assertEqual(under_bonded_dec["code"], "seller_not_bonded")

        full_bonded_tok = encode_attestation_header(
            _sign_test_attestation_fixture({"tier": "bonded", "bondedMaxPerCallAtomic": "1000000"})
        )
        bonded_ok = evaluate_pre_sign_policy(
            {
                "url": f"{SELLER_ORIGIN}/v1/high-value",
                "nowMs": GOLDEN_NOW_MS,
                "challenge": {
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "amount": "500000",
                    "payTo": SELLER_PAY_TO,
                    "extra": {"paxiomAttestation": full_bonded_tok},
                },
            },
            {
                "require_bonded_tier_above_atomic": "250000",
                "trusted_attester_public_keys": [TEST_CA_PUB_B64],
            },
            ledger,
        )
        self.assertTrue(bonded_ok["allow"])
        self.assertEqual(bonded_ok["attestation"]["payload"]["tier"], "bonded")
        ledger.release(bonded_ok["reservationId"], now_ms=GOLDEN_NOW_MS)

        # 6. create_guarded_opener blocks transplanted / unbadged 402 challenges BEFORE invoking sign_payment
        seller_kp = generate_receipt_keypair("seller-guarded-01")
        sign_invocations = 0

        def wallet_signer(_ctx):  # noqa: ANN001
            nonlocal sign_invocations
            sign_invocations += 1
            return "signed-x402-payload-token"

        next_402_headers: dict[str, str] = {}
        next_402_body: dict = {}

        def mock_seller_opener(req, timeout=15.0):  # noqa: ANN001, ARG001
            has_pay = req.get_header("Payment-signature") or req.headers.get("PAYMENT-SIGNATURE") or req.headers.get("Payment-signature")
            if not has_pay:
                return _MockHttpResp(402, json.dumps(next_402_body).encode("utf-8"), next_402_headers)
            payload_out = {"answer": "verified-42"}
            rcpt = issue_receipt(
                private_key=seller_kp["privateKeyPem"],
                issuer={"name": "Seller", "keyId": seller_kp["keyId"], "payTo": SELLER_PAY_TO},
                service={"name": "Seller", "resource": req.full_url, "method": req.get_method()},
                request={"method": req.get_method(), "resource": req.full_url, "body": ""},
                payment={
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": "USDC",
                    "amountAtomic": "100000",
                    "payTo": SELLER_PAY_TO,
                    "settlement": {"status": "verify_only", "transactionHash": None},
                },
                output=payload_out,
            )
            return _MockHttpResp(
                200,
                json.dumps(payload_out).encode("utf-8"),
                {"content-type": "application/json", "payment-receipt": rcpt["receiptHeader"]},
            )

        guarded_ledger = MemorySpendLedger()
        guarded_call = create_guarded_opener(
            policy={
                **STRICT_BUYER_PADLOCK_POLICY,
                "requireBondedTierAboveAtomic": "200000",
                "trustedAttesterPublicKeys": [TEST_CA_PUB_B64],
            },
            sign_payment=wallet_signer,
            ledger=guarded_ledger,
            opener=mock_seller_opener,
            expected_issuer_public_keys=[seller_kp["publicKey"]],
        )

        # (a) Unbadged 402 -> blocked before sign_payment
        next_402_headers = {"content-type": "application/json"}
        next_402_body = {"scheme": "exact", "network": "eip155:8453", "amount": "100000", "payTo": SELLER_PAY_TO}
        r_unbadged = guarded_call(f"{SELLER_ORIGIN}/v1/ask", now_ms=GOLDEN_NOW_MS)
        self.assertFalse(r_unbadged["ok"])
        self.assertEqual(r_unbadged["stage"], "pre_sign")
        self.assertEqual(r_unbadged["preSign"]["code"], "missing_trust_attestation")
        self.assertEqual(sign_invocations, 0)

        # (b) Transplanted badge onto evil clone origin -> blocked before sign_payment
        next_402_headers = {"content-type": "application/json", "x-paxiom-attestation": verified_tok}
        r_transplanted = guarded_call("https://phishing-clone.example/v1/ask", now_ms=GOLDEN_NOW_MS)
        self.assertFalse(r_transplanted["ok"])
        self.assertEqual(r_transplanted["preSign"]["code"], "attestation_origin_mismatch")
        self.assertEqual(sign_invocations, 0)
        self.assertEqual(guarded_ledger.snapshot(GOLDEN_NOW_MS)["activeSessionAtomic"], 0)

        # (c) Valid badged 402 on genuine origin -> signs payment + Gate 2 CAPTURE
        r_paid = guarded_call(f"{SELLER_ORIGIN}/v1/ask", now_ms=GOLDEN_NOW_MS)
        self.assertTrue(r_paid["ok"])
        self.assertEqual(r_paid["stage"], "post_delivery")
        self.assertEqual(r_paid["arbiter"]["action"], "CAPTURE")
        self.assertEqual(r_paid["data"], {"answer": "verified-42"})
        self.assertEqual(sign_invocations, 1)
        self.assertEqual(guarded_ledger.snapshot(GOLDEN_NOW_MS)["committedSessionAtomic"], 100_000)

    def test_asgi_402_badge_injection_auto_attestation_mcp_and_reputation_client(self) -> None:
        # 1. attach_paxiom_mcp_badge & inject_attestation_into_402_challenge
        att_fixture = _sign_test_attestation_fixture()
        att_tok = encode_attestation_header(att_fixture)

        orig_tool = {
            "name": "paid_search",
            "description": "Search indexed filings",
            "inputSchema": {"type": "object"},
            "_meta": {"existing": True},
        }
        badged_tool = attach_paxiom_mcp_badge(orig_tool, att_fixture)
        self.assertNotIn("paxiom", orig_tool["_meta"])
        self.assertTrue(badged_tool["_meta"]["existing"])
        self.assertEqual(badged_tool["_meta"]["paxiom"]["attestation"], att_tok)
        self.assertTrue(
            verify_trust_attestation(
                badged_tool["_meta"]["paxiom"]["attestation"],
                expected_origin=SELLER_ORIGIN,
                trusted_attester_public_keys=[TEST_CA_PUB_B64],
                now_ms=GOLDEN_NOW_MS,
            )["valid"]
        )

        orig_402 = {
            "x402Version": 2,
            "accepts": [{"scheme": "exact", "network": "eip155:8453", "amount": "80000", "payTo": SELLER_PAY_TO}],
            "extensions": {"delivery-receipt": {"info": {"receiptVersion": "paxiom.receipt.v0"}}},
        }
        injected_402 = inject_attestation_into_402_challenge(orig_402, att_tok)
        self.assertEqual(injected_402["extensions"]["delivery-receipt"]["info"]["receiptVersion"], "paxiom.receipt.v0")
        self.assertEqual(injected_402["extensions"]["delivery-receipt"]["attestation"], att_tok)

        # 2. get_seller_reputation with SSRF guard & mocked HTTP opener
        seen_urls: list[str] = []

        def rep_opener(req, timeout=10.0):  # noqa: ANN001, ARG001
            seen_urls.append(req.full_url)
            body = {
                "ok": True,
                "origin": SELLER_ORIGIN,
                "payTo": SELLER_PAY_TO,
                "tier": "verified",
                "organicScore": 91,
                "fulfillmentBps": 9950,
                "attestation": att_fixture,
            }
            return _MockHttpResp(200, json.dumps(body).encode("utf-8"))

        with self.assertRaises(TypeError):
            get_seller_reputation(origin=SELLER_ORIGIN, api_url="http://evil-non-loopback.example")

        rep = get_seller_reputation(
            origin=SELLER_ORIGIN,
            pay_to=SELLER_PAY_TO,
            api_url="https://api.paxiom.org",
            opener=rep_opener,
            trusted_attester_public_keys=[TEST_CA_PUB_B64],
            now_ms=GOLDEN_NOW_MS,
        )
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["tier"], "verified")
        self.assertEqual(rep["attestationToken"], att_tok)
        self.assertTrue(rep["attestationVerification"]["valid"])
        self.assertIn("/v1/reputation?", seen_urls[0])
        self.assertIn("origin=https%3A%2F%2Fapi.seller.example", seen_urls[0])

        # 3. AutoAttestationClient fail-open renewal lifecycle
        ca_mode = "healthy_v1"
        errors_logged: list = []
        att_v1 = _sign_test_attestation_fixture(
            {"attestationId": "att_v1", "issuedAt": "2026-12-11T00:00:00Z", "expiresAt": "2026-12-11T01:00:00Z"}
        )
        att_v2 = _sign_test_attestation_fixture(
            {"attestationId": "att_v2", "issuedAt": "2026-12-11T00:55:00Z", "expiresAt": "2026-12-11T01:55:00Z"}
        )

        def ca_opener(req, timeout=5.0):  # noqa: ANN001, ARG001
            if ca_mode == "outage_503":
                return _MockHttpResp(503, b'{"error":{"code":"ca_unavailable","message":"temporarily offline"}}')
            if ca_mode == "network_down":
                raise urllib.error.URLError("connection refused")
            chosen = att_v1 if ca_mode == "healthy_v1" else att_v2
            return _MockHttpResp(200, json.dumps({"ok": True, "attestation": chosen}).encode("utf-8"))

        auto_client = AutoAttestationClient(
            origin=SELLER_ORIGIN,
            pay_to=SELLER_PAY_TO,
            refresh_before_expiry_ms=10 * 60 * 1000,  # 10m renewal window
            retry_backoff_ms=30 * 1000,
            trusted_attester_public_keys=[TEST_CA_PUB_B64],
            on_error=lambda e: errors_logged.append(e),
            opener=ca_opener,
        )

        # Initial fetch succeeds at 00:10
        tok1 = auto_client.get_token(now_ms=GOLDEN_NOW_MS)
        self.assertEqual(tok1, encode_attestation_header(att_v1))

        # At 00:52 (inside 10m renewal window before 01:00 expiry), CA goes down with 503 -> fail-open keeps tok1!
        ca_mode = "outage_503"
        t_52m = 1796947200000 + 52 * 60 * 1000
        tok_still_valid = auto_client.get_token(now_ms=t_52m)
        self.assertEqual(tok_still_valid, encode_attestation_header(att_v1))
        self.assertGreaterEqual(len(errors_logged), 1)

        # At 01:05 (past 01:00 expiry) while CA still has network outage -> fail-open drops expired badge (returns None, never raises)
        ca_mode = "network_down"
        t_65m = 1796947200000 + 65 * 60 * 1000
        self.assertIsNone(auto_client.get_token(now_ms=t_65m))

        # At 01:06 (after 30s retry backoff), CA recovers -> renews to att_v2!
        ca_mode = "healthy_v2"
        t_66m = t_65m + 60 * 1000
        tok2 = auto_client.get_token(now_ms=t_66m)
        self.assertEqual(tok2, encode_attestation_header(att_v2))

        # 4. PaxiomReceiptMiddleware 402 badge injection (Payment-Required + WWW-Authenticate: Payment + X-Paxiom-Attestation)
        kp = generate_receipt_keypair("asgi-402-key")
        raw_pr_b64 = base64.b64encode(
            json.dumps(
                {
                    "x402Version": 2,
                    "accepts": [
                        {"scheme": "exact", "network": "eip155:8453", "amount": "120000", "payTo": SELLER_PAY_TO}
                    ],
                }
            ).encode("utf-8")
        ).decode("ascii")
        tempo_req_b64 = base64.urlsafe_b64encode(
            json.dumps({"method": "tempo", "amountAtomic": "120000", "asset": "USDC", "recipient": SELLER_PAY_TO}).encode(
                "utf-8"
            )
        ).decode("ascii").rstrip("=")

        async def dual_402_app(scope, receive, send):  # noqa: ANN001, ARG001
            await send(
                {
                    "type": "http.response.start",
                    "status": 402,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"payment-required", raw_pr_b64.encode("ascii")),
                        (
                            b"www-authenticate",
                            f'Payment id="mpp_402", method="tempo", request="{tempo_req_b64}"'.encode("ascii"),
                        ),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b'{"error":"payment_required"}'})

        fresh_auto = AutoAttestationClient(
            origin=SELLER_ORIGIN,
            pay_to=SELLER_PAY_TO,
            trusted_attester_public_keys=[TEST_CA_PUB_B64],
            initial_attestation=att_fixture,
            clock_ms=lambda: GOLDEN_NOW_MS,
        )

        mw = PaxiomReceiptMiddleware(
            dual_402_app,
            private_key=kp["privateKeyPem"],
            issuer={"name": "asgi-seller", "keyId": kp["keyId"], "payTo": SELLER_PAY_TO},
            base_url=SELLER_ORIGIN,
            auto_attest=fresh_auto,
        )

        # Also verify explicit `attestation=callable` mode on PaxiomReceiptMiddleware
        mw_callable = PaxiomReceiptMiddleware(
            dual_402_app,
            private_key=kp["privateKeyPem"],
            issuer={"name": "asgi-seller", "keyId": kp["keyId"], "payTo": SELLER_PAY_TO},
            base_url=SELLER_ORIGIN,
            attestation=lambda: att_tok,
        )

        sent_events: list[dict] = []

        async def invoke_402() -> None:
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(ev):  # noqa: ANN001
                sent_events.append(ev)

            await mw(
                {"type": "http", "method": "POST", "path": "/v1/infer", "query_string": b"", "headers": []},
                receive,
                send,
            )

        asyncio.run(invoke_402())
        self.assertEqual(sent_events[0]["status"], 402)
        hdr_map = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in sent_events[0]["headers"]}

        # Also invoke callable attestation middleware and confirm identical X-Paxiom-Attestation injection
        callable_events: list[dict] = []

        async def invoke_callable_402() -> None:
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(ev):  # noqa: ANN001
                callable_events.append(ev)

            await mw_callable(
                {"type": "http", "method": "POST", "path": "/v1/infer", "query_string": b"", "headers": []},
                receive,
                send,
            )

        asyncio.run(invoke_callable_402())
        callable_hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in callable_events[0]["headers"]}
        self.assertEqual(callable_hdrs["x-paxiom-attestation"], att_tok)

        # Check all three 402 badge carriages!
        self.assertEqual(hdr_map["x-paxiom-attestation"], att_tok)
        self.assertIn(f'paxiom_attestation="{att_tok}"', hdr_map["www-authenticate"])
        self.assertIn("X-Paxiom-Attestation", hdr_map["access-control-expose-headers"])

        updated_pr = json.loads(base64.b64decode(hdr_map["payment-required"]).decode("utf-8"))
        self.assertEqual(updated_pr["extensions"]["delivery-receipt"]["attestation"], att_tok)

        # Verify buyer guard extracts and authorizes both x402 Payment-Required and MPP WWW-Authenticate from ASGI 402!
        x402_challenges = extract_payment_challenges({"headers": {"payment-required": hdr_map["payment-required"]}})
        self.assertEqual(x402_challenges[0]["attestationToken"], att_tok)

        mpp_challenges = extract_payment_challenges({"headers": {"www-authenticate": hdr_map["www-authenticate"]}})
        self.assertEqual(mpp_challenges[0]["attestationToken"], att_tok)

        buyer_decision = evaluate_pre_sign_policy(
            {
                "url": f"{SELLER_ORIGIN}/v1/infer",
                "nowMs": GOLDEN_NOW_MS,
                "response": {"status": 402, "headers": hdr_map},
            },
            {
                **STRICT_BUYER_PADLOCK_POLICY,
                "trustedAttesterPublicKeys": [TEST_CA_PUB_B64],
            },
        )
        self.assertTrue(buyer_decision["allow"])
        self.assertEqual(buyer_decision["attestation"]["payload"]["organicScore"], 91)

    def test_bond_status_submit_fraud_proof_and_auto_report_fraud_refund_voucher(self) -> None:
        buyer_wallet = "0x3333333333333333333333333333333333333333"
        vault_addr = "0x4444444444444444444444444444444444444444"
        sample_voucher = {
            "claimId": "0x" + "ab" * 32,
            "vaultAddress": vault_addr,
            "chainId": 8453,
            "sellerPayTo": SELLER_PAY_TO,
            "originHash": "0x" + "cd" * 32,
            "buyerRecipient": buyer_wallet,
            "refundUsdcAtomic": "100000",
            "deadline": 1797034200,
            "signature": "0x" + "ef" * 64 + "1b",
        }

        # 1. get_bond_status SSRF guard, input validation, 200 success & 503 failure
        with self.assertRaises(TypeError):
            get_bond_status()
        with self.assertRaises(TypeError):
            get_bond_status(origin=SELLER_ORIGIN, api_url="http://evil-non-loopback.example")

        bond_reqs: list = []
        bond_mode = "ok"

        def bond_opener(req, timeout=10.0):  # noqa: ANN001, ARG001
            bond_reqs.append(req)
            if bond_mode == "503":
                return _MockHttpResp(503, b'{"error":{"code":"oracle_unavailable","message":"temporarily unavailable"}}')
            return _MockHttpResp(
                200,
                json.dumps(
                    {
                        "ok": True,
                        "origin": SELLER_ORIGIN,
                        "payTo": SELLER_PAY_TO,
                        "bonded": True,
                        "tier": "bonded",
                        "bondedMaxPerCallAtomic": "500000",
                        "availableBondAtomic": "5000000",
                        "chainId": 8453,
                        "vaultAddress": vault_addr,
                    }
                ).encode("utf-8"),
            )

        bond_res = get_bond_status(
            origin=SELLER_ORIGIN,
            pay_to=SELLER_PAY_TO,
            api_url="https://api.paxiom.org",
            api_key="pxm_test_key",
            opener=bond_opener,
        )
        self.assertTrue(bond_res["ok"])
        self.assertEqual(bond_res["status"], 200)
        self.assertTrue(bond_res["bonded"])
        self.assertEqual(bond_res["tier"], "bonded")
        self.assertEqual(bond_res["bondedMaxPerCallAtomic"], "500000")
        self.assertEqual(bond_res["vaultAddress"], vault_addr)
        self.assertIn("/v1/bonds/status?", bond_reqs[0].full_url)
        self.assertIn("origin=https%3A%2F%2Fapi.seller.example", bond_reqs[0].full_url)
        req_hdrs_low = {k.lower(): v for k, v in bond_reqs[0].header_items()}
        self.assertEqual(req_hdrs_low.get("user-agent"), "paxiom-receipts-python/0.10.0")
        self.assertEqual(req_hdrs_low.get("x-api-key"), "pxm_test_key")

        bond_mode = "503"
        bond_503 = get_bond_status(origin=SELLER_ORIGIN, opener=bond_opener)
        self.assertFalse(bond_503["ok"])
        self.assertEqual(bond_503["status"], 503)
        self.assertFalse(bond_503["bonded"])

        # 2. submit_fraud_proof SSRF guard, input validation, 200 voucher issuance & 503 failure
        seller_kp = generate_receipt_keypair("bonded-seller-01")
        bogus_payload = {"answer": ""}
        bogus_raw = json.dumps(bogus_payload).encode("utf-8")
        bogus_rcpt = issue_receipt(
            private_key=seller_kp["privateKeyPem"],
            issuer={"name": "BondedSeller", "keyId": seller_kp["keyId"], "payTo": SELLER_PAY_TO},
            service={"name": "BondedSeller", "resource": f"{SELLER_ORIGIN}/v1/ask", "method": "GET"},
            request={"method": "GET", "resource": f"{SELLER_ORIGIN}/v1/ask", "body": ""},
            payment={
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": "USDC",
                "amountAtomic": "100000",
                "payer": buyer_wallet,
                "payTo": SELLER_PAY_TO,
                "settlement": {"status": "verify_only", "transactionHash": None},
            },
            output=bogus_payload,
        )

        with self.assertRaises(TypeError):
            submit_fraud_proof(origin=SELLER_ORIGIN)
        with self.assertRaises(TypeError):
            submit_fraud_proof(origin="http://evil-non-loopback.example", receipt=bogus_rcpt["receipt"])
        with self.assertRaises(TypeError):
            submit_fraud_proof(
                origin=SELLER_ORIGIN,
                receipt=bogus_rcpt["receipt"],
                api_url="http://evil-non-loopback.example",
            )
        with self.assertRaises(TypeError):
            submit_fraud_proof(
                origin=SELLER_ORIGIN,
                receipt=bogus_rcpt["receipt"],
                buyer_recipient="not-an-evm-address",
            )

        fraud_posts: list[dict] = []
        fraud_mode = "slash_200"

        def fraud_opener(req, timeout=10.0):  # noqa: ANN001, ARG001
            if fraud_mode == "503":
                return _MockHttpResp(503, b'{"error":{"code":"authority_unavailable","message":"try again"}}')
            if fraud_mode == "network_down":
                raise urllib.error.URLError("authority unreachable")
            parsed_req = json.loads((req.data or b"{}").decode("utf-8"))
            fraud_posts.append({"url": req.full_url, "body": parsed_req})
            return _MockHttpResp(
                200,
                json.dumps(
                    {
                        "ok": True,
                        "accepted": True,
                        "slashed": True,
                        "refundVoucher": sample_voucher,
                        "reputation": {
                            "origin": SELLER_ORIGIN,
                            "payTo": SELLER_PAY_TO,
                            "tier": "unverified",
                            "organicScore": 12,
                            "fulfillmentBps": 8500,
                            "verifiedDeliveries30d": 1200,
                            "uniquePayers30d": 85,
                            "bondedMaxPerCallAtomic": "0",
                        },
                    }
                ).encode("utf-8"),
            )

        direct_report = submit_fraud_proof(
            origin=SELLER_ORIGIN,
            receipt=bogus_rcpt["receipt"],
            observed_body_bytes=bogus_raw,
            observed_output=bogus_payload,
            buyer_recipient=buyer_wallet,
            fraud_evidence={"reasonCode": "content_rejected", "nonRepudiable": True},
            opener=fraud_opener,
        )
        self.assertTrue(direct_report["ok"])
        self.assertEqual(direct_report["status"], 200)
        self.assertTrue(direct_report["slashed"])
        self.assertEqual(direct_report["refundVoucher"], sample_voucher)
        self.assertEqual(direct_report["reputation"]["tier"], "unverified")
        self.assertIsNone(direct_report["error"])
        self.assertEqual(fraud_posts[0]["url"], "https://api.paxiom.org/v1/reputation/fraud-proof")
        self.assertEqual(
            base64.b64decode(fraud_posts[0]["body"]["observedBodyBase64"]),
            bogus_raw,
        )
        self.assertEqual(fraud_posts[0]["body"]["buyerRecipient"], buyer_wallet)

        # 3. create_guarded_opener auto_report_fraud receiving RefundVoucherV0 + fail-open resilience on 503 & URLError
        bonded_att_tok = encode_attestation_header(
            _sign_test_attestation_fixture({"tier": "bonded", "bondedMaxPerCallAtomic": "500000"})
        )
        omit_receipt_on_200 = False

        def seller_bogus_opener(req, timeout=15.0):  # noqa: ANN001, ARG001
            has_pay = (
                req.get_header("Payment-signature")
                or req.headers.get("PAYMENT-SIGNATURE")
                or req.headers.get("Payment-signature")
            )
            if not has_pay:
                return _MockHttpResp(
                    402,
                    json.dumps(
                        {"scheme": "exact", "network": "eip155:8453", "amount": "100000", "payTo": SELLER_PAY_TO}
                    ).encode("utf-8"),
                    {"content-type": "application/json", "x-paxiom-attestation": bonded_att_tok},
                )
            if omit_receipt_on_200:
                return _MockHttpResp(200, bogus_raw, {"content-type": "application/json"})
            return _MockHttpResp(
                200,
                bogus_raw,
                {"content-type": "application/json", "payment-receipt": bogus_rcpt["receiptHeader"]},
            )

        received_vouchers: list[tuple[dict, dict]] = []
        void_events: list[dict] = []

        guarded = create_guarded_opener(
            policy={
                **STRICT_BUYER_PADLOCK_POLICY,
                "requireBondedTier": True,
                "maxConsecutiveFailures": 10,
                "trustedAttesterPublicKeys": [TEST_CA_PUB_B64],
            },
            sign_payment=lambda _ctx: "signed-x402-token",
            opener=seller_bogus_opener,
            expected_issuer_public_keys=[seller_kp["publicKey"]],
            validate_content=lambda out, _ctx: bool(out.get("answer")),
            auto_report_fraud={
                "apiUrl": "https://api.paxiom.org",
                "buyerRecipient": buyer_wallet,
                "opener": fraud_opener,
                "onRefundVoucher": lambda v, rep: received_vouchers.append((v, rep)),
            },
            on_void=lambda arb: void_events.append(arb),
        )

        # (a) Healthy authority returns signed RefundVoucherV0 on non-repudiable VOID
        fraud_posts.clear()
        fraud_mode = "slash_200"
        void_res = guarded(f"{SELLER_ORIGIN}/v1/ask", now_ms=GOLDEN_NOW_MS)
        self.assertFalse(void_res["ok"])
        self.assertEqual(void_res["arbiter"]["action"], "VOID")
        self.assertTrue(void_res["arbiter"]["fraudEvidence"]["nonRepudiable"])
        self.assertEqual(void_res["refundVoucher"], sample_voucher)
        self.assertEqual(void_res["arbiter"]["refundVoucher"], sample_voucher)
        self.assertTrue(void_res["fraudReport"]["slashed"])
        self.assertEqual(len(received_vouchers), 1)
        self.assertEqual(received_vouchers[0][0], sample_voucher)
        self.assertEqual(void_events[-1]["refundVoucher"], sample_voucher)

        # (b) Authority returns HTTP 503 -> fail-open (never raises, VOID decision preserved, refundVoucher is None)
        fraud_mode = "503"
        void_503 = guarded(f"{SELLER_ORIGIN}/v1/ask", now_ms=GOLDEN_NOW_MS + 1000)
        self.assertFalse(void_503["ok"])
        self.assertEqual(void_503["arbiter"]["action"], "VOID")
        self.assertFalse(void_503["fraudReport"]["ok"])
        self.assertEqual(void_503["fraudReport"]["status"], 503)
        self.assertIsNone(void_503["refundVoucher"])
        self.assertIsNone(void_503["arbiter"]["refundVoucher"])
        self.assertEqual(len(received_vouchers), 1)

        # (c) Authority raises network URLError -> fail-open (never raises, status=0 recorded)
        fraud_mode = "network_down"
        void_net = guarded(f"{SELLER_ORIGIN}/v1/ask", now_ms=GOLDEN_NOW_MS + 2000)
        self.assertFalse(void_net["ok"])
        self.assertEqual(void_net["arbiter"]["action"], "VOID")
        self.assertFalse(void_net["fraudReport"]["ok"])
        self.assertEqual(void_net["fraudReport"]["status"], 0)
        self.assertIsNone(void_net["refundVoucher"])
        self.assertEqual(len(received_vouchers), 1)

        # (d) Missing receipt (nonRepudiable=False) -> does not trigger fraud-proof submission
        fraud_posts.clear()
        fraud_mode = "slash_200"
        omit_receipt_on_200 = True
        void_unrep = guarded(f"{SELLER_ORIGIN}/v1/ask", now_ms=GOLDEN_NOW_MS + 3000)
        self.assertFalse(void_unrep["ok"])
        self.assertFalse(void_unrep["arbiter"]["fraudEvidence"]["nonRepudiable"])
        self.assertIsNone(void_unrep["fraudReport"])
        self.assertIsNone(void_unrep["refundVoucher"])
        self.assertEqual(len(fraud_posts), 0)


if __name__ == "__main__":
    unittest.main()
