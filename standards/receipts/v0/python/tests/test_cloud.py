from __future__ import annotations

import asyncio
import base64
import io
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from paxiom_receipts import (
    MemorySpendLedger,
    PaxiomReceiptMiddleware,
    evaluate_pre_sign_policy,
    extract_payment_challenges,
    generate_receipt_keypair,
    paxiom_cloud,
    resolve_cloud_vault_origin,
    verify_response_receipt,
)


class _MockResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._buf = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_MockResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:  # noqa: ANN001
        return None


class TestCloudAndMppPython(unittest.TestCase):
    def test_origin_validation(self) -> None:
        self.assertEqual(resolve_cloud_vault_origin(), "https://api.paxiom.org")
        self.assertEqual(resolve_cloud_vault_origin("http://127.0.0.1:8787"), "http://127.0.0.1:8787")
        with self.assertRaises(TypeError):
            resolve_cloud_vault_origin("http://api.paxiom.org")
        with self.assertRaises(TypeError):
            paxiom_cloud(api_key="")

    def test_asgi_middleware_on_receipt_and_guard_export(self) -> None:
        captured: list[tuple[str, str, bytes | None]] = []

        def fake_opener(req, timeout=8.0):  # noqa: ANN001, ARG001
            captured.append((req.get_method(), req.full_url, req.data))
            if "/v1/vault/ingest" in req.full_url:
                return _MockResponse(201, json.dumps({"ok": True, "chainHeadHash": "deadbeef"}).encode("utf-8"))
            if "format=csv" in req.full_url:
                return _MockResponse(200, b"seq,trustState\r\n1,verified\r\n")
            return _MockResponse(200, json.dumps({"ok": True, "entries": [{"seq": 1}]}).encode("utf-8"))

        sink = paxiom_cloud(
            api_key="pxm_live_py_test",
            base_url="http://127.0.0.1:8787",
            project="py-gateway",
            environment="production",
            opener=fake_opener,
        )

        kp = generate_receipt_keypair("py-seller-01")

        async def sample_app(scope, receive, send):  # noqa: ANN001, ARG001
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": b'{"ok":true,"v":7}'})

        mw = PaxiomReceiptMiddleware(
            sample_app,
            private_key=kp["privateKeyPem"],
            issuer={"name": "py-seller", "keyId": kp["keyId"]},
            base_url="https://api.acme.example",
            on_receipt=sink,
        )

        sent_events = []

        async def run_call() -> None:
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(ev):  # noqa: ANN001
                sent_events.append(ev)

            await mw(
                {"type": "http", "method": "GET", "path": "/v1/data", "query_string": b"", "headers": []},
                receive,
                send,
            )

        asyncio.run(run_call())
        self.assertEqual(len(captured), 1)
        method, url, raw = captured[0]
        self.assertEqual(method, "POST")
        self.assertTrue(url.endswith("/v1/vault/ingest"))
        parsed = json.loads((raw or b"").decode("utf-8"))
        self.assertEqual(parsed["kind"], "receipt")
        self.assertEqual(parsed["project"], "py-gateway")
        self.assertEqual(parsed["receipt"]["receiptVersion"], "paxiom.receipt.v0")

        guard_res = sink({"action": "VOID", "reasonCode": "output_hash_mismatch"})
        self.assertTrue(guard_res["ok"])
        parsed_guard = json.loads((captured[1][2] or b"").decode("utf-8"))
        self.assertEqual(parsed_guard["kind"], "guard_event")

        listed = sink.list_entries(kind="receipt", limit=5)
        self.assertTrue(listed["ok"])

        exported = sink.export_audit(format="csv")
        self.assertTrue(exported["ok"])
        self.assertIn("seq,trustState", exported["csv"])

    def test_mpp_collision_free_asgi_and_guard_tempo_support(self) -> None:
        kp = generate_receipt_keypair("py-mpp-seller")
        mpp_ack = {"method": "stripe", "reference": "pi_py_98765", "status": "success"}
        mpp_b64 = base64.urlsafe_b64encode(json.dumps(mpp_ack).encode("utf-8")).decode("ascii").rstrip("=")

        async def mppx_app(scope, receive, send):  # noqa: ANN001, ARG001
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"payment-receipt", mpp_b64.encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b'{"ok":true,"item":"mpp"}'})

        mw = PaxiomReceiptMiddleware(
            mppx_app,
            private_key=kp["privateKeyPem"],
            issuer={"name": "py-mpp-seller", "keyId": kp["keyId"]},
            base_url="https://api.mpp-py.example",
        )

        sent: list[dict] = []

        async def run_mpp() -> None:
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(ev):  # noqa: ANN001
                sent.append(ev)

            await mw(
                {
                    "type": "http",
                    "method": "GET",
                    "path": "/v1/mpp",
                    "query_string": b"",
                    "headers": [(b"authorization", b"Payment eyJzcHQiOiJzcHRfMTIzIn0")],
                },
                receive,
                send,
            )

        asyncio.run(run_mpp())
        out_hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in sent[0]["headers"]}
        # MPP Payment-Receipt preserved untouched!
        self.assertEqual(out_hdrs["payment-receipt"], mpp_b64)
        self.assertIn("x-paxiom-receipt", out_hdrs)
        self.assertNotEqual(out_hdrs["payment-receipt"], out_hdrs["x-paxiom-receipt"])

        verdict = verify_response_receipt(
            {"headers": out_hdrs},
            output={"ok": True, "item": "mpp"},
            expected_issuer_public_keys=[kp["publicKey"]],
        )
        self.assertTrue(verdict["valid"])
        self.assertEqual(verdict["trustState"], "verified")
        self.assertEqual(verdict["mppReceipt"]["reference"], "pi_py_98765")

        # MPP WWW-Authenticate: Payment challenge on Tempo (eip155:4217)
        tempo_req = base64.urlsafe_b64encode(
            json.dumps({"method": "tempo", "amountAtomic": "15000", "asset": "USDC", "recipient": "0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4"}).encode("utf-8")
        ).decode("ascii").rstrip("=")
        www_hdr = f'Payment id="c1", realm="api.tempo.example", method="tempo", intent="charge", request="{tempo_req}"'
        ch = extract_payment_challenges({"headers": {"WWW-Authenticate": www_hdr}})
        self.assertEqual(len(ch), 1)
        self.assertEqual(ch[0]["network"], "eip155:4217")

        ledger = MemorySpendLedger()
        pol = evaluate_pre_sign_policy(
            {"url": "https://api.tempo.example/v1", "challenge": {"headers": {"WWW-Authenticate": www_hdr}}},
            {
                "maxPerCallAtomic": "50000",
                "maxSessionAtomic": "100000",
                "allowedNetworks": ["eip155:4217"],
                "allowedAssets": ["USDC"],
            },
            ledger,
        )
        self.assertTrue(pol["allow"])

    def test_non_json_proxy_502_graceful_handling(self) -> None:
        class Html502Resp:
            status = 502

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n: int = -1) -> bytes:
                return b"<html><body>502 Bad Gateway</body></html>"

        sink = paxiom_cloud(
            api_key="pxm_live_test_502",
            base_url="https://api.paxiom.org",
            opener=lambda req, timeout=8.0: Html502Resp(),  # noqa: ARG005
        )
        res_list = sink.list_entries()
        self.assertFalse(res_list["ok"])
        self.assertEqual(res_list["status"], 502)

        res_exp = sink.export_audit(format="json")
        self.assertFalse(res_exp["ok"])
        self.assertEqual(res_exp["status"], 502)


if __name__ == "__main__":
    unittest.main()
