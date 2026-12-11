"""Unit tests for v0.7.1 Delivery Witness Tokens (paxiom.witness.v0) & Guarded Witness Relay in Python."""
from __future__ import annotations

import base64
import hashlib
import json
import unittest

import paxiom_receipts as pr
from paxiom_receipts.ed25519_pure import ed25519_sign, extract_ed25519_seed

SELLER_ORIGIN = "https://witness-py-seller.example"
SELLER_PAY_TO = "0x1111111111111111111111111111111111111111"
BUYER_PAYER = "0x2222222222222222222222222222222222222222"
OTHER_WALLET = "0x8888888888888888888888888888888888888888"
RELAY_ORIGIN = "https://api.paxiom.org"
FIXED_NOW_MS = 1796990700000  # 2026-12-11T12:05:00Z


class _MockResp:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self.code = status
        self._body = body
        self.headers = headers or {"content-type": "application/json"}

    def read(self, n: int = -1) -> bytes:
        return self._body if n < 0 else self._body[:n]

    def __enter__(self) -> _MockResp:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:  # noqa: ANN001
        return None


def _sign_witness_fixture(
    witness_kp: dict[str, str],
    *,
    url: str,
    method: str = "GET",
    req_body: bytes | None = None,
    status: int = 200,
    content_type: str | None = "application/json",
    res_body: bytes = b"{}",
    receipt_hash: str | None = None,
    observed_at: str = "2026-12-11T12:04:50Z",
    witness_id: str = "wit_" + ("cd" * 16),
) -> tuple[dict, str]:
    seed = extract_ed25519_seed(witness_kp["privateKeyPem"])
    payload = {
        "witnessId": witness_id,
        "observedAt": observed_at,
        "request": {
            "method": method,
            "url": url,
            "requestBodySha256": (
                "0x" + hashlib.sha256(req_body).hexdigest() if req_body is not None else None
            ),
        },
        "response": {
            "status": status,
            "contentType": content_type,
            "byteLength": len(res_body),
            "bodySha256": "0x" + hashlib.sha256(res_body).hexdigest(),
        },
        "receiptHash": receipt_hash,
        "witness": {
            "name": "Paxiom Delivery Witness",
            "keyId": witness_kp["keyId"],
        },
    }
    msg = pr.canonicalize({"witnessVersion": pr.WITNESS_VERSION, "payload": payload}).encode("utf-8")
    sig_bytes = ed25519_sign(seed, msg)
    witness = {
        "witnessVersion": pr.WITNESS_VERSION,
        "payload": payload,
        "signature": {
            "algorithm": "ed25519",
            "keyId": witness_kp["keyId"],
            "publicKey": witness_kp["publicKey"],
            "value": base64.b64encode(sig_bytes).decode("ascii"),
        },
    }
    return witness, pr.encode_witness_token(witness)


class TestWitnessV071(unittest.TestCase):
    def test_verify_delivery_witness_positive_and_negative_vectors(self) -> None:
        witness_kp = pr.generate_receipt_keypair("paxiom-witness-key-1")
        other_kp = pr.generate_receipt_keypair("other-key")
        seller_kp = pr.generate_receipt_keypair("seller-key")

        out_obj = {"value": 42}
        raw_body = json.dumps(out_obj).encode("utf-8")
        issued = pr.issue_receipt(
            private_key=seller_kp["privateKeyPem"],
            issuer={"name": "Seller", "keyId": seller_kp["keyId"], "payTo": SELLER_PAY_TO},
            service={"name": "Val", "resource": f"{SELLER_ORIGIN}/v1/val", "method": "GET"},
            output=out_obj,
        )
        rcpt_hash = pr.verify_receipt(issued["receipt"], output=out_obj)["receiptHash"]
        witness, tok = _sign_witness_fixture(
            witness_kp,
            url=f"{SELLER_ORIGIN}/v1/val",
            method="GET",
            res_body=raw_body,
            receipt_hash=rcpt_hash,
        )

        ok = pr.verify_delivery_witness(
            tok,
            trusted_witness_public_keys=[witness_kp["publicKey"]],
            expected_receipt_hash=rcpt_hash,
            expected_body_bytes=raw_body,
            expected_url=f"{SELLER_ORIGIN}/v1/val",
            expected_method="GET",
            now_ms=FIXED_NOW_MS,
        )
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["code"], "verified")

        self.assertEqual(
            pr.verify_delivery_witness(
                tok,
                trusted_witness_public_keys=[other_kp["publicKey"]],
                now_ms=FIXED_NOW_MS,
            )["code"],
            "untrusted_witness_key",
        )
        self.assertEqual(
            pr.verify_delivery_witness(
                tok,
                trusted_witness_public_keys=[witness_kp["publicKey"]],
                now_ms=FIXED_NOW_MS + 25 * 3600 * 1000,
            )["code"],
            "witness_expired",
        )
        self.assertEqual(
            pr.verify_delivery_witness(
                tok,
                trusted_witness_public_keys=[witness_kp["publicKey"]],
                expected_receipt_hash="0x" + ("00" * 32),
                now_ms=FIXED_NOW_MS,
            )["code"],
            "witness_receipt_mismatch",
        )
        self.assertEqual(
            pr.verify_delivery_witness(
                tok,
                trusted_witness_public_keys=[witness_kp["publicKey"]],
                observed_body_base64=base64.b64encode(b'{"tampered":1}').decode("ascii"),
                now_ms=FIXED_NOW_MS,
            )["code"],
            "witness_body_mismatch",
        )

        tampered = json.loads(json.dumps(witness))
        tampered["payload"]["response"]["status"] = 500
        self.assertEqual(
            pr.verify_delivery_witness(
                tampered,
                trusted_witness_public_keys=[witness_kp["publicKey"]],
                now_ms=FIXED_NOW_MS,
            )["code"],
            "invalid_witness_signature",
        )
        self.assertEqual(pr.verify_delivery_witness("%%%bad%%%")["code"], "malformed_witness")

    def test_guarded_opener_witness_relay_and_fraud_proof_c02_remediation(self) -> None:
        seller_kp = pr.generate_receipt_keypair("seller-py-1")
        witness_kp = pr.generate_receipt_keypair("paxiom-witness-key-1")

        good_out = {"result": "verified_payload"}
        bad_raw = b'{"result":"switched_garbage"}'
        issued = pr.issue_receipt(
            private_key=seller_kp["privateKeyPem"],
            issuer={"name": "Seller", "uri": SELLER_ORIGIN, "keyId": seller_kp["keyId"], "payTo": SELLER_PAY_TO},
            service={"name": "Query", "resource": f"{SELLER_ORIGIN}/v1/query", "method": "POST"},
            request={"method": "POST", "resource": f"{SELLER_ORIGIN}/v1/query", "body": '{"k":1}'},
            payment={
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": "USDC",
                "amountAtomic": "20000",
                "payer": BUYER_PAYER,
                "payTo": SELLER_PAY_TO,
                "settlement": {"status": "claimed_not_checked", "transactionHash": "0x" + ("55" * 32)},
            },
            output=good_out,
        )
        rcpt_hash = pr.verify_receipt(issued["receipt"])["receiptHash"]

        seller_mode = "honest"
        authority_mode = "slash_200"
        relay_calls: list[dict] = []
        fraud_calls: list[dict] = []
        vouchers: list[dict] = []
        sample_voucher = {"claimId": "0x" + ("77" * 32), "buyerRecipient": BUYER_PAYER, "refundUsdcAtomic": "20000"}

        def mock_opener(req, timeout=15.0):  # noqa: ANN001, ARG001
            if req.full_url == f"{RELAY_ORIGIN}/v1/witness/relay":
                payload = json.loads((req.data or b"{}").decode("utf-8"))
                relay_calls.append(payload)
                delivered = json.dumps(good_out).encode("utf-8") if seller_mode == "honest" else bad_raw
                req_b = base64.b64decode(payload["bodyBase64"]) if payload.get("bodyBase64") else None
                wit_obj, wit_tok = _sign_witness_fixture(
                    witness_kp,
                    url=payload["url"],
                    method=payload["method"],
                    req_body=req_b,
                    res_body=delivered,
                    receipt_hash=rcpt_hash,
                )
                return _MockResp(
                    200,
                    json.dumps(
                        {
                            "ok": True,
                            "response": {
                                "status": 200,
                                "headers": {
                                    "content-type": "application/json",
                                    "payment-receipt": issued["receiptHeader"],
                                },
                                "bodyBase64": base64.b64encode(delivered).decode("ascii"),
                            },
                            "witnessToken": wit_tok,
                            "witness": wit_obj,
                        }
                    ).encode("utf-8"),
                )

            if req.full_url == f"{RELAY_ORIGIN}/v1/reputation/fraud-proof":
                f_body = json.loads((req.data or b"{}").decode("utf-8"))
                fraud_calls.append(f_body)
                if authority_mode == "dispute_202":
                    return _MockResp(
                        202,
                        json.dumps(
                            {
                                "ok": True,
                                "slashed": False,
                                "disputeRecorded": True,
                                "reasonCode": "unwitnessed_output_mismatch",
                                "refundVoucher": None,
                            }
                        ).encode("utf-8"),
                    )
                return _MockResp(
                    200,
                    json.dumps(
                        {
                            "ok": True,
                            "slashed": True,
                            "reasonCode": "witnessed_output_hash_mismatch",
                            "refundVoucher": sample_voucher,
                        }
                    ).encode("utf-8"),
                )

            # Unpaid 402 challenge directly from seller
            hdrs_low = {k.lower(): v for k, v in req.header_items()}
            self.assertNotIn("payment-signature", hdrs_low)
            return _MockResp(
                402,
                json.dumps(
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "asset": "USDC",
                        "amount": "20000",
                        "payTo": SELLER_PAY_TO,
                    }
                ).encode("utf-8"),
            )

        guarded = pr.create_guarded_opener(
            policy={"maxPerCallAtomic": 100000, "maxConsecutiveFailures": 10},
            sign_payment=lambda _ctx: "py_signed_x402",
            opener=mock_opener,
            witness_relay_url=RELAY_ORIGIN,
            trusted_witness_public_keys=[witness_kp["publicKey"]],
            expected_issuer_public_keys=[seller_kp["publicKey"]],
            auto_report_fraud={
                "apiUrl": RELAY_ORIGIN,
                "buyerRecipient": OTHER_WALLET,  # mismatched from payer -> must be omitted!
                "onRefundVoucher": lambda v, _r: vouchers.append(v),
            },
        )

        # 1. Honest witnessed call -> CAPTURE
        res_ok = guarded(f"{SELLER_ORIGIN}/v1/query", method="POST", body='{"k":1}', now_ms=FIXED_NOW_MS)
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["arbiter"]["action"], "CAPTURE")
        self.assertIsInstance(res_ok["witnessToken"], str)
        self.assertEqual(res_ok["witness"]["payload"]["receiptHash"], rcpt_hash)
        self.assertEqual(len(relay_calls), 1)
        self.assertEqual(relay_calls[0]["headers"]["payment-signature"], "py_signed_x402")

        # 2. Witnessed bait-and-switch -> VOID + witnessToken forwarded + mismatched buyerRecipient omitted
        seller_mode = "bait_and_switch"
        res_fraud = guarded(f"{SELLER_ORIGIN}/v1/query", method="POST", body='{"k":1}', now_ms=FIXED_NOW_MS)
        self.assertFalse(res_fraud["ok"])
        self.assertEqual(res_fraud["arbiter"]["action"], "VOID")
        self.assertEqual(res_fraud["arbiter"]["fraudEvidence"]["witnessToken"], res_fraud["witnessToken"])
        self.assertEqual(len(fraud_calls), 1)
        self.assertEqual(fraud_calls[0]["witnessToken"], res_fraud["witnessToken"])
        self.assertEqual(base64.b64decode(fraud_calls[0]["observedBodyBase64"]), bad_raw)
        self.assertNotIn("buyerRecipient", fraud_calls[0])
        self.assertEqual(res_fraud["refundVoucher"], sample_voucher)
        self.assertEqual(len(vouchers), 1)

        # 3. Direct submit_fraud_proof with witness_token + observed_body_base64 and 202 disputeRecorded
        authority_mode = "dispute_202"
        dispute_res = pr.submit_fraud_proof(
            origin=SELLER_ORIGIN,
            receipt=issued["receipt"],
            observed_body_base64=base64.b64encode(bad_raw).decode("ascii"),
            witness_token=res_fraud["witnessToken"],
            opener=mock_opener,
        )
        self.assertTrue(dispute_res["ok"])
        self.assertEqual(dispute_res["status"], 202)
        self.assertFalse(dispute_res["slashed"])
        self.assertTrue(dispute_res["disputeRecorded"])
        self.assertIsNone(dispute_res["refundVoucher"])


if __name__ == "__main__":
    unittest.main()
