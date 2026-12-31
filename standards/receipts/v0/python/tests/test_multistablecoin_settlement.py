from __future__ import annotations

import base64
import json
import unittest

import paxiom_receipts as pr

PAYER = "0x5f9c874edd2182aae20a718738661a7ae05c4353"
PAY_TO = "0xc2afb91833f4de19542a025872c6085cc29185eb"
ROUTER_1 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
ROUTER_2 = "0x111111125421ca6dc452d289314280a0f8842a65"
FEE_VAULT = "0x9999999999999999999999999999999999999999"
BYSTANDER_PAYER = "0x7777777777777777777777777777777777777777"
BYSTANDER_SELLER = "0x8888888888888888888888888888888888888888"
TX_HASH = "0x" + ("ab" * 32)


def _pad_topic(addr: str) -> str:
    return "0x" + ("0" * 24) + addr.lower().removeprefix("0x")


def _pad_u256(val: int) -> str:
    return "0x" + f"{val:064x}"


def _mk_log(token: str, frm: str, to: str, amt: int, idx: int = 0) -> dict:
    return {
        "logIndex": hex(idx),
        "address": token,
        "topics": [pr.ERC20_TRANSFER_TOPIC0, _pad_topic(frm), _pad_topic(to)],
        "data": _pad_u256(amt),
        "removed": False,
    }


def _mk_tx_rcpt(logs: list[dict]) -> dict:
    return {
        "transactionHash": TX_HASH,
        "status": "0x1",
        "type": "0x2",
        "cumulativeGasUsed": "0x5208",
        "logsBloom": "0x" + ("00" * 256),
        "blockNumber": "0x14a0000",
        "blockHash": "0x" + ("cd" * 32),
        "transactionIndex": "0x0",
        "logs": logs,
    }


class MultiStablecoinSettlementTests(unittest.TestCase):
    def test_all_9_ethereum_mainnet_and_sepolia_stablecoins_and_wire_formats(self) -> None:
        seller = pr.generate_receipt_keypair(key_id="py-eth-multi-1")
        out = {"ok": True, "items": [1, 2, 3]}
        eth_tokens = pr.CANONICAL_STABLECOINS_BY_NETWORK["eip155:1"]
        self.assertEqual(len(eth_tokens), 9)

        for tok in eth_tokens:
            amt = (25 * (10 ** 16)) if tok["decimals"] == 18 else 250_000
            for asset_fmt in (tok["symbol"], tok["address"], f"eip155:1/erc20:{tok['address']}"):
                issued = pr.issue_receipt(
                    private_key=seller["privateKeyPem"],
                    issuer={"name": "Seller", "keyId": seller["keyId"], "payTo": PAY_TO},
                    service={"name": "svc", "resource": "https://api.seller.example/v1", "method": "POST"},
                    payment={
                        "scheme": "exact",
                        "network": "eip155:1",
                        "asset": asset_fmt,
                        "amountAtomic": str(amt),
                        "amountDisplay": f"0.25 {tok['symbol']}",
                        "payer": PAYER,
                        "payTo": PAY_TO,
                        "settlement": {"status": "claimed_not_checked", "transactionHash": TX_HASH},
                    },
                    output=out,
                )
                tx_rcpt = _mk_tx_rcpt([_mk_log(tok["address"], PAYER, PAY_TO, amt)])
                verdict = pr.verify_receipt(
                    issued["receipt"],
                    output=out,
                    expected_pay_to=PAY_TO,
                    expected_payer=PAYER,
                    trusted_tx_receipt=tx_rcpt,
                )
                self.assertTrue(verdict["valid"], verdict["summary"])
                self.assertEqual(verdict["trustState"], "verified")

    def test_custom_chain_trusted_token_and_unpinned_spoof_rejection(self) -> None:
        seller = pr.generate_receipt_keypair(key_id="py-custom-1")
        out = {"ok": True}
        fake_tok = "0xdead00000000000000000000000000000000beef"

        unpinned = pr.issue_receipt(
            private_key=seller["privateKeyPem"],
            issuer={"name": "Seller", "keyId": seller["keyId"], "payTo": PAY_TO},
            service={"name": "svc", "resource": "https://api.seller.example/v1", "method": "POST"},
            payment={
                "scheme": "exact",
                "network": "eip155:1",
                "asset": fake_tok,
                "amountAtomic": "1000",
                "amountDisplay": "0.001",
                "payer": PAYER,
                "payTo": PAY_TO,
                "settlement": {"status": "claimed_not_checked", "transactionHash": TX_HASH},
            },
            output=out,
        )["receipt"]
        tx_rcpt = _mk_tx_rcpt([_mk_log(fake_tok, PAYER, PAY_TO, 1000)])
        res = pr.verify_receipt(unpinned, output=out, trusted_tx_receipt=tx_rcpt)
        self.assertFalse(res["valid"])
        self.assertEqual(res["trustState"], "settlement_claimed_not_checked")

        pinned_res = pr.verify_receipt(
            unpinned,
            output=out,
            trusted_tx_receipt=tx_rcpt,
            trusted_token={"address": fake_tok, "symbol": "CUST", "decimals": 6},
        )
        self.assertTrue(pinned_res["valid"])
        self.assertEqual(pinned_res["trustState"], "verified")

    def test_routed_permit2_conservation_and_multicall3_bystander_rejection(self) -> None:
        seller = pr.generate_receipt_keypair(key_id="py-router-1")
        out = {"ok": True}
        usdt = pr.find_canonical_evm_token("eip155:1", "USDT")["address"]
        rcpt = pr.issue_receipt(
            private_key=seller["privateKeyPem"],
            issuer={"name": "Seller", "keyId": seller["keyId"], "payTo": PAY_TO},
            service={"name": "svc", "resource": "https://api.seller.example/v1", "method": "POST"},
            payment={
                "scheme": "exact",
                "network": "eip155:1",
                "asset": "USDT",
                "amountAtomic": "1000000",
                "amountDisplay": "1",
                "payer": PAYER,
                "payTo": PAY_TO,
                "settlement": {"status": "claimed_not_checked", "transactionHash": TX_HASH},
            },
            output=out,
        )["receipt"]

        routed_tx = _mk_tx_rcpt([
            _mk_log(usdt, PAYER, ROUTER_1, 1_050_000, 0),
            _mk_log(usdt, ROUTER_1, ROUTER_2, 1_050_000, 1),
            _mk_log(usdt, ROUTER_2, FEE_VAULT, 50_000, 2),
            _mk_log(usdt, ROUTER_2, PAY_TO, 1_000_000, 3),
        ])
        ok_verdict = pr.verify_receipt(rcpt, output=out, trusted_tx_receipt=routed_tx)
        self.assertTrue(ok_verdict["valid"], ok_verdict["summary"])

        bystander_tx = _mk_tx_rcpt([
            _mk_log(usdt, PAYER, ROUTER_1, 1_000_000, 0),
            _mk_log(usdt, BYSTANDER_PAYER, ROUTER_1, 1_000_000, 1),
            _mk_log(usdt, ROUTER_1, BYSTANDER_SELLER, 1_000_000, 2),
            _mk_log(usdt, ROUTER_1, PAY_TO, 1_000_000, 3),
        ])
        bad_verdict = pr.verify_receipt(rcpt, output=out, trusted_tx_receipt=bystander_tx)
        self.assertFalse(bad_verdict["valid"])
        self.assertEqual(bad_verdict["trustState"], "settlement_failed")

    def test_18_decimal_guard_and_asgi_amount_display(self) -> None:
        dai = pr.find_canonical_evm_token("eip155:1", "DAI")["address"]
        usdt = pr.find_canonical_evm_token("eip155:1", "USDT")["address"]

        allow_dai = pr.evaluate_pre_sign_policy(
            {
                "url": "https://api.seller.example/v1/dai",
                "challenge": {
                    "x402Version": 2,
                    "accepts": [{
                        "scheme": "exact",
                        "network": "eip155:1",
                        "asset": dai,
                        "payTo": PAY_TO,
                        "amount": str(5 * (10 ** 18)),
                    }],
                },
            },
            {"allowedNetworks": ["eip155:1"], "allowedAssets": ["DAI"], "maxPerCallAtomic": str(10 * (10 ** 18))},
        )
        self.assertTrue(allow_dai["allow"], allow_dai["reason"])

        block_usdt = pr.evaluate_pre_sign_policy(
            {
                "url": "https://api.seller.example/v1/usdt",
                "challenge": {
                    "x402Version": 2,
                    "accepts": [{
                        "scheme": "exact",
                        "network": "eip155:1",
                        "asset": usdt,
                        "payTo": PAY_TO,
                        "amount": str(5 * (10 ** 16)),
                    }],
                },
            },
            {"allowedNetworks": ["eip155:1"], "allowedAssets": ["USDT"]},
        )
        self.assertFalse(block_usdt["allow"])
        self.assertEqual(block_usdt["code"], "decimal_scale_bomb")

        req_b64 = base64.b64encode(json.dumps({
            "x402Version": 2,
            "accepts": [{"scheme": "exact", "network": "eip155:1", "asset": dai, "amount": "5250000000000000000", "payTo": PAY_TO}],
        }).encode("utf-8")).decode("ascii")
        parsed = pr.parse_x402_headers(payment_required=req_b64)
        self.assertEqual(parsed["amountDisplay"], "5.25")


if __name__ == "__main__":
    unittest.main()
