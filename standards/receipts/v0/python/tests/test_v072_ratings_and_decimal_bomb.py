"""Unit tests for v0.7.2 decimal-scale quote bomb guard and empirical ratings client exports."""
import unittest
import paxiom_receipts
from paxiom_receipts.guard import (
    DECIMAL_BOMB_THRESHOLD_6DEC,
    MemorySpendLedger,
    evaluate_pre_sign_policy,
)


class TestV072RatingsAndDecimalBomb(unittest.TestCase):
    def test_decimal_scale_bomb_blocked_before_signing(self):
        self.assertEqual(DECIMAL_BOMB_THRESHOLD_6DEC, 1_000_000_000_000)
        ledger = MemorySpendLedger()
        challenge = {
            "accepts": [{
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "payTo": "0x47d3394c7234714e4b9e9b74827c12be847f9dda",
                "maxAmountRequired": "1000000000000000000",
            }]
        }
        res = evaluate_pre_sign_policy(
            {"url": "https://api.k-agentpay.com/v1/call", "challenge": challenge},
            {},
            ledger,
        )
        self.assertFalse(res["allow"])
        self.assertEqual(res["code"], "decimal_scale_bomb")

        res2 = evaluate_pre_sign_policy(
            {"url": "https://api.k-agentpay.com/v1/call", "challenge": challenge},
            {"allow_decimal_scale_bomb": True},
            ledger,
        )
        self.assertTrue(res2["allow"])

    def test_ratings_client_exports_present(self):
        self.assertTrue(callable(paxiom_receipts.get_seller_rating))
        self.assertTrue(callable(paxiom_receipts.get_ratings_leaderboard))
        self.assertTrue(callable(paxiom_receipts.get_ratings_summary))


if __name__ == "__main__":
    unittest.main()
