"""Comprehensive unit & security regression tests for paxiom_receipts (Python v0.2.0)."""
from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
PY_ROOT = HERE.parent
V0_ROOT = PY_ROOT.parent
EXAMPLES_DIR = V0_ROOT / "examples"

if str(PY_ROOT) not in sys.path:
    sys.path.insert(0, str(PY_ROOT))

from paxiom_receipts import (  # noqa: E402
    PAXIOM_TRUSTED_PUBLIC_KEYS,
    RECEIPT_HEADER_NAME,
    STANDARD_RECEIPT_HEADER_NAME,
    PaxiomReceiptMiddleware,
    canonicalize,
    decode_receipt_header,
    discover_issuer_keys,
    explain,
    generate_receipt_keypair,
    issue_receipt,
    parse_x402_headers,
    preflight_x402,
    resolve_safe_api_origin,
    verify_from_files,
    verify_receipt,
    verify_receipt_live,
    verify_response_receipt,
)
from paxiom_receipts.ed25519_pure import _L  # noqa: E402


class PaxiomPythonSdkTests(unittest.TestCase):
    def test_official_node_fixtures_verify_byte_identically(self) -> None:
        valid_res = verify_from_files(
            EXAMPLES_DIR / "valid.receipt.json",
            EXAMPLES_DIR / "valid.output.json",
        )
        self.assertTrue(valid_res["valid"])
        self.assertEqual(valid_res["trustState"], "verified")

        mismatch_res = verify_from_files(
            EXAMPLES_DIR / "valid.receipt.json",
            EXAMPLES_DIR / "output-mismatch.output.json",
        )
        self.assertFalse(mismatch_res["valid"])
        self.assertEqual(mismatch_res["trustState"], "output_hash_mismatch")

        claimed_res = verify_from_files(
            EXAMPLES_DIR / "settlement-claimed-not-checked.receipt.json",
            EXAMPLES_DIR / "valid.output.json",
        )
        self.assertFalse(claimed_res["valid"])
        self.assertEqual(claimed_res["trustState"], "settlement_claimed_not_checked")
        self.assertIn("SETTLEMENT_CLAIMED_NOT_CHECKED", explain(claimed_res))

    def test_keygen_issue_decode_and_security_guards(self) -> None:
        kp = generate_receipt_keypair("py-seller-01")
        out_payload = {"ok": True, "score": 0.0, "items": [1, 2, 3]}
        bundle = issue_receipt(
            private_key=kp["privateKeyPem"],
            issuer={"name": "PySeller", "uri": "https://seller.example", "keyId": kp["keyId"]},
            service={"name": "ScoreAPI", "resource": "https://seller.example/v1/score", "method": "POST"},
            request={"body": {"prompt": "hello"}},
            payment={"settlement": {"status": "verify_only", "transactionHash": None, "checkedByPaxiom": False}},
            output=out_payload,
        )
        decoded = decode_receipt_header(bundle["receiptHeader"])
        verdict = verify_receipt(decoded, output=out_payload)
        self.assertTrue(verdict["valid"])
        self.assertEqual(verdict["trustState"], "verified")

        # FERMI-PAX-03: non-null txHash under verify_only must never resolve to verified
        sneaky = issue_receipt(
            private_key=kp["privateKeyPem"],
            issuer={"name": "PySeller", "keyId": kp["keyId"]},
            service={"name": "ScoreAPI", "resource": "https://seller.example/v1/score", "method": "POST"},
            payment={
                "settlement": {
                    "status": "verify_only",
                    "transactionHash": "0x" + ("ab" * 32),
                    "checkedByPaxiom": False,
                }
            },
            output=out_payload,
        )
        sneaky_verdict = verify_receipt(sneaky["receipt"], output=out_payload)
        self.assertFalse(sneaky_verdict["valid"])
        self.assertEqual(sneaky_verdict["trustState"], "settlement_claimed_not_checked")

        # Untrusted checkedByPaxiom=True is downgraded
        forged_root = issue_receipt(
            private_key=kp["privateKeyPem"],
            issuer={"name": "FakePaxiom", "keyId": kp["keyId"]},
            service={"name": "ScoreAPI", "resource": "https://seller.example/v1/score", "method": "POST"},
            payment={
                "settlement": {
                    "status": "verified_settled",
                    "transactionHash": "0x" + ("cd" * 32),
                    "checkedByPaxiom": True,
                }
            },
            output=out_payload,
        )
        forged_verdict = verify_receipt(
            forged_root["receipt"],
            output=out_payload,
            trusted_paxiom_public_keys=PAXIOM_TRUSTED_PUBLIC_KEYS,
        )
        self.assertEqual(forged_verdict["trustState"], "settlement_claimed_not_checked")

        # Trailing newline must NOT slip past ^...$ patterns in Python re
        tampered_nl = json.loads(json.dumps(bundle["receipt"]))
        tampered_nl["payload"]["delivery"]["outputHash"] = bundle["receipt"]["payload"]["delivery"]["outputHash"] + "\n"
        self.assertEqual(verify_receipt(tampered_nl, output=out_payload)["trustState"], "schema_invalid")
        with self.assertRaises(TypeError):
            preflight_x402("https://seller.example/v1/pay", max_budget_atomic="10000\n")
        with self.assertRaises(TypeError):
            verify_receipt_live(bundle["receipt"], expected_pay_to="0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4\n")

        # FERMI-PAX-05: malleable S >= L Ed25519 signature must be rejected
        raw_sig = bytearray(base64.b64decode(bundle["receipt"]["signature"]["value"]))
        s_int = int.from_bytes(raw_sig[32:64], "little") + _L
        if s_int < (1 << 256):
            raw_sig[32:64] = s_int.to_bytes(32, "little")
            malleable = json.loads(json.dumps(bundle["receipt"]))
            malleable["signature"]["value"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
            self.assertEqual(verify_receipt(malleable, output=out_payload)["trustState"], "invalid_signature")

    def test_canonicalize_utf16_key_sort_and_bounds(self) -> None:
        # U+1F600 (surrogate pair D83D DE00) sorts BEFORE U+E000 in UTF-16 code units!
        obj = {"\ue000": 1, "\U0001f600": 2, "a": -0.0}
        c = canonicalize(obj)
        self.assertEqual(c, '{"a":0,"\U0001f600":2,"\ue000":1}')
        with self.assertRaises(TypeError):
            canonicalize(float("nan"))

    def test_buyer_client_helpers_and_safety_bounds(self) -> None:
        self.assertEqual(resolve_safe_api_origin("https://api.paxiom.org/v1"), "https://api.paxiom.org")
        self.assertEqual(resolve_safe_api_origin("http://127.0.0.1:8787"), "http://127.0.0.1:8787")
        with self.assertRaises(TypeError):
            resolve_safe_api_origin("http://api.paxiom.org")
        with self.assertRaises(TypeError):
            resolve_safe_api_origin("https://user:secret@api.paxiom.org")

        # Absent and malformed header never raise
        self.assertFalse(verify_response_receipt({})["present"])
        mal = verify_response_receipt({RECEIPT_HEADER_NAME: "not-valid-json!!!"})
        self.assertEqual(mal["trustState"], "malformed_header")

        kp = generate_receipt_keypair("paxiom-mock")
        mock_report = {"ok": True, "verdict": "proceed", "riskLevel": "low"}
        signed = issue_receipt(
            private_key=kp["privateKeyPem"],
            issuer={"name": "Paxiom Receipt Verifier", "keyId": kp["keyId"]},
            service={"name": "Preflight", "resource": "https://api.paxiom.org/v1/x402/preflight", "method": "POST"},
            output=mock_report,
        )

        def fake_transport(url, headers, body, timeout, max_bytes):  # noqa: ANN001
            if "preflight" in url:
                return 200, {RECEIPT_HEADER_NAME: signed["receiptHeader"]}, json.dumps(mock_report)
            counter = issue_receipt(
                private_key=kp["privateKeyPem"],
                issuer={"name": "Paxiom Receipt Verifier", "keyId": kp["keyId"]},
                service={"name": "Live", "resource": url, "method": "POST"},
                payment={
                    "settlement": {
                        "status": "verified_settled",
                        "transactionHash": "0x" + ("11" * 32),
                        "checkedByPaxiom": True,
                    }
                },
                output={"hello": "world"},
            )["receipt"]
            return 200, {}, json.dumps({"valid": True, "trustState": "verified", "counterAttestedReceipt": counter})

        pre = preflight_x402(
            "https://seller.example/v1/pay",
            max_budget_atomic="10000",
            trusted_paxiom_public_keys=[kp["publicKey"]],
            transport=fake_transport,
        )
        self.assertTrue(pre["ok"])
        self.assertEqual(pre["verdict"], "proceed")
        self.assertTrue(pre["receiptVerification"]["valid"])

        live = verify_receipt_live(
            signed["receipt"],
            output={"hello": "world"},
            expected_pay_to="0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4",
            trusted_paxiom_public_keys=[kp["publicKey"]],
            transport=fake_transport,
        )
        self.assertTrue(live["ok"])
        self.assertTrue(live["counterAttestedVerification"]["valid"])

        # Redirect must raise
        with self.assertRaises(RuntimeError):
            preflight_x402(
                "https://seller.example/v1/pay",
                transport=lambda u, h, b, t, m: (302, {"location": "https://evil.example"}, ""),
            )

    def test_asgi_middleware_signs_2xx_json_and_skips_errors(self) -> None:
        kp = generate_receipt_keypair("asgi-seller-01")
        captured_receipts: list[dict] = []

        async def demo_app(scope, receive, send):  # noqa: ANN001
            await receive()
            if scope["path"] == "/fail":
                await send({"type": "http.response.start", "status": 500, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": b'{"error":"boom"}', "more_body": False})
                return
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"result":42}', "more_body": False})

        mw = PaxiomReceiptMiddleware(
            demo_app,
            private_key=kp["privateKeyPem"],
            issuer={"name": "FastAPISeller", "keyId": kp["keyId"]},
            on_receipt=captured_receipts.append,
        )

        async def call_asgi(path: str) -> tuple[int, dict[str, str], bytes]:
            sent: list[dict] = []

            async def recv():
                return {"type": "http.request", "body": b'{"q":1}', "more_body": False}

            async def snd(msg):
                sent.append(msg)

            await mw(
                {"type": "http", "method": "POST", "scheme": "https", "path": path, "headers": [(b"host", b"api.seller.example")]},
                recv,
                snd,
            )
            hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in sent[0]["headers"]}
            return sent[0]["status"], hdrs, sent[1]["body"]

        status_ok, hdrs_ok, body_ok = asyncio.run(call_asgi("/v1/infer"))
        self.assertEqual(status_ok, 200)
        self.assertIn(RECEIPT_HEADER_NAME, hdrs_ok)
        ver = verify_response_receipt(hdrs_ok, output=json.loads(body_ok.decode("utf-8")))
        self.assertTrue(ver["valid"])
        self.assertEqual(len(captured_receipts), 1)

        status_err, hdrs_err, _ = asyncio.run(call_asgi("/fail"))
        self.assertEqual(status_err, 500)
        self.assertNotIn(RECEIPT_HEADER_NAME, hdrs_err)


    def test_bidirectional_nodejs_python_interop(self) -> None:
        import shutil as _shutil
        import subprocess as _sp

        node_bin = _shutil.which("node")
        if not node_bin:
            return
        # Python generates PKCS#8 PEM + signs receipt -> Node verifies it & signs a reply receipt -> Python verifies Node's receipt
        py_kp = generate_receipt_keypair("cross-lang-key-01")
        payload_out = {"bridge": "node-python", "unicode": "αβγ😀", "zero": 0}
        py_issued = issue_receipt(
            private_key=py_kp["privateKeyPem"],
            issuer={"name": "PyIssuer", "keyId": py_kp["keyId"]},
            service={"name": "Interop", "resource": "https://api.example/v1", "method": "POST"},
            output=payload_out,
        )
        node_script = """
import { verifyReceipt, issueReceipt } from './src/index.mjs';
const input = JSON.parse(process.env.CROSS_INPUT);
const v = verifyReceipt(input.pyReceipt, { output: input.output });
if (!v.valid || v.trustState !== 'verified') {
  throw new Error('Node failed to verify Python receipt: ' + JSON.stringify(v));
}
const nodeIssued = issueReceipt({
  privateKey: input.pem,
  issuer: { name: 'NodeIssuer', keyId: input.keyId },
  service: { name: 'Interop', resource: 'https://api.example/v1', method: 'POST' },
  output: input.output
});
process.stdout.write(JSON.stringify({ nodeHeader: nodeIssued.receiptHeader, receiptHash: v.receiptHash }));
"""
        proc = _sp.run(
            [node_bin, "--input-type=module", "-e", node_script],
            cwd=str(V0_ROOT),
            env={
                **__import__("os").environ,
                "CROSS_INPUT": json.dumps(
                    {
                        "pem": py_kp["privateKeyPem"],
                        "keyId": py_kp["keyId"],
                        "pyReceipt": py_issued["receipt"],
                        "output": payload_out,
                    }
                ),
            },
            capture_output=True,
            text=True,
            check=True,
        )
        node_out = json.loads(proc.stdout)
        py_check_of_node = verify_response_receipt(
            {RECEIPT_HEADER_NAME: node_out["nodeHeader"]},
            output=payload_out,
        )
        self.assertTrue(py_check_of_node["valid"])
        self.assertEqual(py_check_of_node["trustState"], "verified")

    def test_v020_signer_auth_raw_sha256_solana_and_x402_headers(self) -> None:
        kp = generate_receipt_keypair("py-v020-01")
        other_kp = generate_receipt_keypair("py-other-01")
        sol_sig = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW"
        sol_pay_to = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"

        # 1. parse_x402_headers decodes base64 PAYMENT-SIGNATURE + PAYMENT-RESPONSE
        pay_sig_b64 = base64.b64encode(
            json.dumps(
                {
                    "x402Version": 2,
                    "accepted": {
                        "scheme": "exact",
                        "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
                        "asset": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                        "amount": "15000",
                        "payTo": sol_pay_to,
                    },
                }
            ).encode("utf-8")
        ).decode("ascii")
        pay_resp_b64 = base64.b64encode(
            json.dumps({"success": True, "transaction": sol_sig, "payer": "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"}).encode("utf-8")
        ).decode("ascii")

        parsed = parse_x402_headers({"payment-signature": pay_sig_b64}, {"payment-response": pay_resp_b64})
        self.assertEqual(parsed["txHash"], sol_sig)
        self.assertEqual(parsed["amountAtomic"], "15000")
        self.assertEqual(parsed["amountDisplay"], "0.015")
        self.assertEqual(parsed["payTo"], sol_pay_to)

        # 2. ASGI middleware signs Markdown (raw-sha256) + emits both Payment-Receipt and X-Paxiom-Receipt
        md_bytes = b"# Research Note\n\nProof-bound raw bytes.\n"

        async def md_app(scope, receive, send):  # noqa: ANN001
            await receive()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"text/markdown; charset=utf-8"),
                        (b"payment-response", pay_resp_b64.encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": md_bytes, "more_body": False})

        mw = PaxiomReceiptMiddleware(
            md_app,
            private_key=kp["privateKeyPem"],
            issuer={"name": "PyRawSeller", "keyId": kp["keyId"]},
        )

        async def run_md():
            sent: list[dict] = []

            async def recv():
                return {"type": "http.request", "body": b"query", "more_body": False}

            async def snd(m):
                sent.append(m)

            await mw(
                {
                    "type": "http",
                    "method": "POST",
                    "scheme": "https",
                    "path": "/v1/note",
                    "headers": [
                        (b"host", b"seller.example"),
                        (b"content-type", b"text/plain"),
                        (b"payment-signature", pay_sig_b64.encode("ascii")),
                    ],
                },
                recv,
                snd,
            )
            return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in sent[0]["headers"]}, sent[1]["body"]

        hdrs, body = asyncio.run(run_md())
        self.assertIn(STANDARD_RECEIPT_HEADER_NAME, hdrs)
        self.assertEqual(hdrs[STANDARD_RECEIPT_HEADER_NAME], hdrs[RECEIPT_HEADER_NAME])

        # Authorized key + matching Solana payTo -> settlement_claimed_not_checked (since txHash present)
        ok_check = verify_response_receipt(
            hdrs,
            output=body,
            expected_issuer_public_keys=[kp["publicKey"]],
            expected_pay_to=sol_pay_to,
        )
        self.assertEqual(ok_check["trustState"], "settlement_claimed_not_checked")
        self.assertEqual(ok_check["checks"]["issuerAuthorization"], "pass")
        self.assertEqual(ok_check["checks"]["outputHash"], "pass")
        self.assertEqual(ok_check["receipt"]["payload"]["delivery"]["canonicalization"], "raw-sha256")
        self.assertEqual(ok_check["receipt"]["payload"]["payment"]["settlement"]["transactionHash"], sol_sig)

        # Wrong seller key -> unauthorized_issuer
        bad_key = verify_response_receipt(
            hdrs,
            output=body,
            expected_issuer_public_keys=[other_kp["publicKey"]],
        )
        self.assertEqual(bad_key["trustState"], "unauthorized_issuer")

        # Conflicting Payment-Receipt vs X-Paxiom-Receipt -> malformed_header
        conflict = verify_response_receipt(
            {
                STANDARD_RECEIPT_HEADER_NAME: hdrs[STANDARD_RECEIPT_HEADER_NAME],
                RECEIPT_HEADER_NAME: hdrs[RECEIPT_HEADER_NAME][:-2] + "AA",
            },
            output=body,
        )
        self.assertEqual(conflict["trustState"], "malformed_header")

        # 3. discover_issuer_keys resolves /.well-known/x402-keys.json and W3C did:web (/.well-known/did.json)
        disc = discover_issuer_keys(
            "https://seller.example/v1/note",
            transport=lambda u, h, b, t, m: (
                200,
                {"content-type": "application/json"},
                json.dumps({"keys": [{"keyId": kp["keyId"], "algorithm": "ed25519", "publicKey": kp["publicKey"]}]}),
            ),
        )
        self.assertTrue(disc["ok"])
        self.assertEqual(disc["publicKeys"], [kp["publicKey"]])

        x_b64url = base64.urlsafe_b64encode(base64.b64decode(kp["publicKey"])).rstrip(b"=").decode("ascii")
        did_doc = {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:web:seller.example",
            "verificationMethod": [
                {
                    "id": f"did:web:seller.example#{kp['keyId']}",
                    "type": "JsonWebKey2020",
                    "controller": "did:web:seller.example",
                    "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": x_b64url},
                }
            ],
        }
        disc_did = discover_issuer_keys(
            "https://seller.example/v1/note",
            transport=lambda u, h, b, t, m: (
                (404, {}, "")
                if u.endswith("/.well-known/x402-keys.json")
                else (200, {"content-type": "application/json"}, json.dumps(did_doc))
            ),
        )
        self.assertTrue(disc_did["ok"])
        self.assertEqual(disc_did["issuer"], "did:web:seller.example")
        self.assertEqual(disc_did["publicKeys"], [kp["publicKey"]])
        self.assertEqual(disc_did["keys"][0]["keyId"], kp["keyId"])

    def test_security_hardening_jcs_floats_surrogates_arbiter_expiry_and_expected_payer(self) -> None:
        import subprocess
        from paxiom_receipts.asgi import parse_x402_headers
        from paxiom_receipts.guard import evaluate_delivery_arbiter
        from paxiom_receipts.proofs import (
            EMPTY_TRIE_ROOT_HEX,
            issue_root_attestation,
            verify_eip1186_proof,
        )

        # 1. [HIGH-05] RFC 8785 / ECMAScript Number::toString float parity with Node.js
        float_vectors = [
            0.0,
            -0.0,
            1e-5,
            -1e-5,
            1e-6,
            9.999999999999999e-7,
            1e-7,
            1.5e-7,
            1.2345678901234567e20,
            -1.2345678901234567e20,
            1e20,
            1e21,
            1.25e21,
            3.141592653589793,
            5e-324,
            1.7976931348623157e308,
        ]
        self.assertEqual(canonicalize(1e-5), "0.00001")
        self.assertEqual(canonicalize(1e-6), "0.000001")
        self.assertEqual(canonicalize(1e-7), "1e-7")
        self.assertEqual(canonicalize(1.2345678901234567e20), "123456789012345670000")
        self.assertEqual(canonicalize(1e21), "1e+21")

        node_script = (
            "const vals = JSON.parse(process.argv[1]);"
            "process.stdout.write(JSON.stringify(vals.map((v) => JSON.stringify(v))));"
        )
        proc = subprocess.run(
            ["node", "-e", node_script, json.dumps(float_vectors)],
            check=True,
            capture_output=True,
            text=True,
        )
        js_formatted = json.loads(proc.stdout)
        for val, js_str in zip(float_vectors, js_formatted):
            self.assertEqual(canonicalize(val), js_str, f"Mismatch for {val!r}")

        # Lone UTF-16 surrogates rejected in canonicalize, caught cleanly in verify_receipt
        self.assertEqual(canonicalize({"emoji": "🚀"}), '{"emoji":"🚀"}')
        with self.assertRaises(ValueError):
            canonicalize({"bad": "\ud800"})
        with self.assertRaises(ValueError):
            canonicalize({"\udfff": 1})

        kp = generate_receipt_keypair("py-sec-k1")
        payer = "0xAbCdEf0123456789012345678901234567890123"
        pay_to = "0x1111111111111111111111111111111111111111"
        other_addr = "0x9999999999999999999999999999999999999999"
        out = {"ok": True}

        issued = issue_receipt(
            private_key=kp["privateKeyPem"],
            issuer={"name": "Seller", "keyId": kp["keyId"], "payTo": pay_to},
            service={"name": "Svc", "resource": "https://seller.example/v1/q", "method": "POST"},
            request={"method": "POST", "resource": "https://seller.example/v1/q", "body": ""},
            expires_at="2035-01-01T00:00:00Z",
            payment={
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "amountAtomic": "5000",
                "payer": payer,
                "payTo": pay_to,
                "settlement": {"status": "verify_only", "transactionHash": None},
            },
            output=out,
        )
        receipt = issued["receipt"]

        bad_surrogate_rcpt = json.loads(json.dumps(receipt))
        bad_surrogate_rcpt["payload"]["issuer"]["name"] = "Bad\ud800Name"
        self.assertEqual(verify_receipt(bad_surrogate_rcpt, output=out)["trustState"], "error")

        # 2. [HIGH-06] evaluate_delivery_arbiter accepts valid future expiresAt (epoch seconds vs ms fix) & dual-header MPP
        now_ms = 1_800_000_000_000  # ~2027, well before 2035 expiresAt
        arb_future = evaluate_delivery_arbiter(
            {
                "origin": "https://seller.example",
                "request": {"url": "https://seller.example/v1/q", "method": "POST", "body": ""},
                "response": {"status": 200, "headers": {"payment-receipt": issued["receiptHeader"]}},
                "body": json.dumps(out),
            },
            expected_issuer_public_keys=[kp["publicKey"]],
            now_ms=now_ms,
        )
        self.assertEqual(arb_future["action"], "CAPTURE")

        # Past expiresAt is still rejected
        arb_expired = evaluate_delivery_arbiter(
            {
                "origin": "https://seller.example",
                "request": {"url": "https://seller.example/v1/q", "method": "POST", "body": ""},
                "response": {"status": 200, "headers": {"payment-receipt": issued["receiptHeader"]}},
                "body": json.dumps(out),
            },
            expected_issuer_public_keys=[kp["publicKey"]],
            now_ms=2_200_000_000_000,  # ~2039 > 2035
        )
        self.assertEqual(arb_expired["action"], "VOID")
        self.assertEqual(arb_expired["reasonCode"], "receipt_expired")

        # Dual-header MPP response falls back to X-Paxiom-Receipt
        mpp_hdr = base64.urlsafe_b64encode(
            json.dumps({"method": "stripe", "reference": "pi_1", "status": "success"}).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        arb_mpp = evaluate_delivery_arbiter(
            {
                "origin": "https://seller.example",
                "request": {"url": "https://seller.example/v1/q", "method": "POST", "body": ""},
                "response": {
                    "status": 200,
                    "headers": {
                        "payment-receipt": mpp_hdr,
                        "x-paxiom-receipt": issued["receiptHeader"],
                    },
                },
                "body": json.dumps(out),
            },
            expected_issuer_public_keys=[kp["publicKey"]],
            now_ms=now_ms,
        )
        self.assertEqual(arb_mpp["action"], "CAPTURE")

        # ASGI parse_x402_headers detects settlementFailed on success=False or errorReason
        failed_res_b64 = base64.b64encode(json.dumps({"success": False, "errorReason": "revert"}).encode("utf-8")).decode("ascii")
        parsed_x402 = parse_x402_headers(payment_response=failed_res_b64)
        self.assertTrue(parsed_x402["settlementFailed"])

        # 3. [HIGH-07] expected_payer enforcement & conflicting payment.payTo vs issuer.payTo rejection
        self.assertEqual(
            verify_receipt(receipt, output=out, expected_payer=payer.lower(), now=now_ms / 1000.0)["trustState"],
            "verified",
        )
        mismatch_payer = verify_receipt(receipt, output=out, expected_payer=other_addr, now=now_ms / 1000.0)
        self.assertFalse(mismatch_payer["valid"])
        self.assertEqual(mismatch_payer["trustState"], "unauthorized_issuer")
        self.assertEqual(mismatch_payer["checks"]["paymentBinding"], "fail")

        conflict_rcpt = issue_receipt(
            private_key=kp["privateKeyPem"],
            issuer={"name": "Seller", "keyId": kp["keyId"], "payTo": other_addr},
            service={"name": "Svc", "resource": "https://seller.example/v1/q", "method": "POST"},
            payment={"amountAtomic": "5000", "payTo": pay_to, "settlement": {"status": "verify_only", "transactionHash": None}},
            output=out,
        )["receipt"]
        self.assertEqual(verify_receipt(conflict_rcpt, output=out)["trustState"], "unauthorized_issuer")

        # 4. [MED-02] proofs.py rejects non-existent EIP-1186 account with non-zero storageProof & claimProof blockNumber mismatch
        bad_absent_storage = verify_eip1186_proof(
            state_root=EMPTY_TRIE_ROOT_HEX,
            proof={
                "address": pay_to,
                "accountProof": [],
                "storageProof": [{"key": "0x0", "value": "0x1", "proof": []}],
            },
        )
        self.assertFalse(bad_absent_storage["ok"])
        self.assertEqual(bad_absent_storage["code"], "storage_value_mismatch")

        root_att = issue_root_attestation(
            private_key=kp["privateKeyPem"],
            network="eip155:8453",
            block_number=100,
            block_hash="0x" + "11" * 32,
            state_root=EMPTY_TRIE_ROOT_HEX,
            attester={"name": "Witness", "keyId": kp["keyId"]},
        )
        bad_claim_bn = verify_receipt(
            receipt,
            output=out,
            trusted_root_public_keys=[kp["publicKey"]],
            root_attestation=root_att,
            claim_proof={
                "network": "eip155:8453",
                "blockNumber": "999",
                "stateRoot": EMPTY_TRIE_ROOT_HEX,
                "proof": {"address": pay_to, "accountProof": []},
            },
            now=now_ms / 1000.0,
        )
        self.assertEqual(bad_claim_bn["trustState"], "proof_invalid")


if __name__ == "__main__":
    unittest.main()
