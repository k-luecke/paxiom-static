import json
import unittest

from paxiom_receipts import (
    CANONICAL_USDC_BY_NETWORK,
    ERC20_TRANSFER_TOPIC0,
    generate_receipt_keypair,
    issue_receipt,
    verify_receipt,
    verify_receipt_live,
    verify_wallet_tx_receipt,
)

PAYER = "0x5f9C874edd2182AAE20A718738661a7aE05C4353"
PAY_TO = "0xc2afB91833f4dE19542A025872C6085cC29185eB"
TX_HASH = "0xa26bf3188c653e669f64affdc982e63b2357d9d52f8a574f2b8e8e9c068cae57"


def _topic_addr(addr: str) -> str:
    return "0x" + ("0" * 24) + addr[2:].lower()


def _hex_u256(val: int) -> str:
    return "0x" + format(val, "064x")


def _mock_tx_receipt(
    *,
    tx_hash: str = TX_HASH,
    status: str = "0x1",
    token: str = CANONICAL_USDC_BY_NETWORK["eip155:1"],
    sender: str = PAYER,
    recipient: str = PAY_TO,
    amount: int = 50000,
    block_number: str = "0x1499700",
    removed: bool = False,
) -> dict:
    return {
        "transactionHash": tx_hash,
        "status": status,
        "blockNumber": block_number,
        "logs": [
            {
                "address": token,
                "topics": [ERC20_TRANSFER_TOPIC0, _topic_addr(sender), _topic_addr(recipient)],
                "data": _hex_u256(amount),
                "removed": removed,
            }
        ],
    }


class WalletTxSettlementTests(unittest.TestCase):
    def test_ethereum_and_multichain_trusted_tx_receipt_upgrades_to_verified(self) -> None:
        kp = generate_receipt_keypair(key_id="py-eth-k1")
        out = {"result": "delivered"}
        for net_in, caip2 in [
            ("eip155:1", "eip155:1"),
            ("ethereum", "eip155:1"),
            ("eip155:11155111", "eip155:11155111"),
            ("eip155:42161", "eip155:42161"),
            ("eip155:10", "eip155:10"),
            ("eip155:137", "eip155:137"),
        ]:
            bundle = issue_receipt(
                private_key=kp["privateKeyPem"],
                issuer={"name": "Eth Seller", "keyId": kp["keyId"], "payTo": PAY_TO},
                service={"name": "eth-api", "resource": "https://api.seller.example/v1/run", "method": "POST"},
                payment={
                    "scheme": "exact",
                    "network": net_in,
                    "asset": "USDC",
                    "amountAtomic": "50000",
                    "amountDisplay": "0.05 USDC",
                    "payer": PAYER,
                    "payTo": PAY_TO,
                    "settlement": {"status": "claimed_not_checked", "transactionHash": TX_HASH},
                },
                output=out,
            )
            rcpt = bundle["receipt"]
            base_res = verify_receipt(rcpt, output=out, expected_pay_to=PAY_TO, expected_payer=PAYER)
            self.assertEqual(base_res["trustState"], "settlement_claimed_not_checked")

            txr = _mock_tx_receipt(token=CANONICAL_USDC_BY_NETWORK[caip2])
            ver = verify_receipt(
                rcpt,
                output=out,
                expected_issuer_public_keys=[kp["publicKey"]],
                expected_pay_to=PAY_TO,
                expected_payer=PAYER,
                trusted_tx_receipt=txr,
            )
            self.assertTrue(ver["valid"], ver["summary"])
            self.assertEqual(ver["trustState"], "verified")
            self.assertEqual(ver["checks"]["settlement"], "verified_settled")
            self.assertIn("caller txReceipt", ver["summary"])

    def test_negative_security_checks_and_confirmations(self) -> None:
        kp = generate_receipt_keypair(key_id="py-neg-k1")
        out = {"ok": True}
        rcpt = issue_receipt(
            private_key=kp["privateKeyPem"],
            issuer={"name": "Eth Seller", "keyId": kp["keyId"], "payTo": PAY_TO},
            service={"name": "eth-api", "resource": "https://api.seller.example/v1/run", "method": "POST"},
            payment={
                "scheme": "exact",
                "network": "eip155:1",
                "asset": "USDC",
                "amountAtomic": "50000",
                "amountDisplay": "0.05 USDC",
                "payer": PAYER,
                "payTo": PAY_TO,
                "settlement": {"status": "claimed_not_checked", "transactionHash": TX_HASH},
            },
            output=out,
        )["receipt"]

        self.assertEqual(verify_receipt(rcpt, output=out, trusted_tx_receipt=_mock_tx_receipt(status="0x0"))["trustState"], "settlement_failed")
        self.assertEqual(verify_receipt(rcpt, output=out, trusted_tx_receipt=_mock_tx_receipt(tx_hash="0x" + "2" * 64))["trustState"], "settlement_failed")
        self.assertEqual(verify_receipt(rcpt, output=out, trusted_tx_receipt=_mock_tx_receipt(token="0x" + "1" * 40))["trustState"], "settlement_failed")
        self.assertEqual(verify_receipt(rcpt, output=out, trusted_tx_receipt=_mock_tx_receipt(amount=49999))["trustState"], "settlement_failed")
        self.assertEqual(verify_receipt(rcpt, output=out, trusted_tx_receipt=_mock_tx_receipt(recipient="0x" + "3" * 40))["trustState"], "settlement_failed")
        self.assertEqual(verify_receipt(rcpt, output=out, expected_payer=PAYER, trusted_tx_receipt=_mock_tx_receipt(sender="0x" + "4" * 40))["trustState"], "settlement_failed")
        self.assertEqual(verify_receipt(rcpt, output=out, trusted_tx_receipt=_mock_tx_receipt(removed=True))["trustState"], "settlement_failed")

        shallow = verify_wallet_tx_receipt(rcpt, _mock_tx_receipt(block_number="0x10"), min_confirmations=3, latest_block_number="0x11")
        self.assertFalse(shallow["verified"])
        self.assertEqual(shallow["trustState"], "settlement_claimed_not_checked")

        deep = verify_wallet_tx_receipt(rcpt, _mock_tx_receipt(block_number="0x10"), min_confirmations=3, latest_block_number="0x12")
        self.assertTrue(deep["verified"])

    def test_verify_receipt_live_forwards_expected_payer_and_proof_flag(self) -> None:
        kp = generate_receipt_keypair(key_id="py-live-k1")
        rcpt = issue_receipt(
            private_key=kp["privateKeyPem"],
            issuer={"name": "Eth Seller", "keyId": kp["keyId"], "payTo": PAY_TO},
            service={"name": "eth-api", "resource": "https://api.seller.example/v1/run", "method": "GET"},
            payment={
                "scheme": "exact",
                "network": "eip155:1",
                "asset": "USDC",
                "amountAtomic": "1000",
                "amountDisplay": "0.001 USDC",
                "payer": PAYER,
                "payTo": PAY_TO,
                "settlement": {"status": "claimed_not_checked", "transactionHash": TX_HASH},
            },
            output={"ok": True},
        )["receipt"]

        captured = {}

        def fake_transport(url, headers, body_bytes, timeout, max_bytes):
            captured["url"] = url
            captured["body"] = json.loads(body_bytes.decode("utf-8"))
            return 200, {"content-type": "application/json"}, json.dumps({"valid": True, "trustState": "verified"})

        res = verify_receipt_live(
            rcpt,
            expected_pay_to=PAY_TO,
            expected_payer=PAYER,
            include_settlement_proof=True,
            transport=fake_transport,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(captured["body"]["expectedPayTo"], PAY_TO)
        self.assertEqual(captured["body"]["expectedPayer"], PAYER)
        self.assertIs(captured["body"]["includeSettlementProof"], True)


if __name__ == "__main__":
    unittest.main()
