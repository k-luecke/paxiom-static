import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import unittest

from paxiom_x402_guard import (
    AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256,
    CANONICAL_BASE_USDC,
    compute_atomic_clearing_split,
    evaluate_pre_sign_challenge,
    verify_amd_sev_snp_attestation_offline,
)


class TestPaxiomX402Guard(unittest.TestCase):
    def test_blocks_decimal_scale_bomb_and_permit2(self) -> None:
        bomb = {
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": CANONICAL_BASE_USDC,
                    "amount": "10000000000000000",
                    "payTo": "0x9786f5532ab7d7556cda53e3f6c2d937c9b87bc4",
                }
            ]
        }
        res = evaluate_pre_sign_challenge(bomb)
        self.assertFalse(res["wireChecksPassed"])
        self.assertIn("decimal_scale_bomb_18_dec_detected", res["hazards"])

        permit2 = {
            "accepts": [
                {
                    "scheme": "permit2",
                    "network": "eip155:8453",
                    "asset": CANONICAL_BASE_USDC,
                    "amount": "800",
                    "payTo": "0x9786f5532ab7d7556cda53e3f6c2d937c9b87bc4",
                }
            ]
        }
        res2 = evaluate_pre_sign_challenge(permit2)
        self.assertFalse(res2["wireChecksPassed"])
        self.assertIn("unbounded_permit2_scheme_blocked", res2["hazards"])

    def test_allows_valid_sub_mill_exact_quote(self) -> None:
        ok_ch = {
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": CANONICAL_BASE_USDC,
                    "amount": "800",
                    "payTo": "0x9786f5532ab7d7556cda53e3f6c2d937c9b87bc4",
                }
            ]
        }
        res = evaluate_pre_sign_challenge(ok_ch, max_spend_atomic=2000)
        self.assertTrue(res["wireChecksPassed"])
        self.assertEqual(res["hazards"], [])

    def test_pins_amd_ark_fingerprints_and_rejects_missing_tee(self) -> None:
        self.assertEqual(
            AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256["Milan"],
            "69:D0:63:B4:53:44:D2:6A:2E:94:E1:F4:21:0D:E4:9E:F5:55:30:82:87:D4:C1:74:44:5C:95:63:9A:54:0B:CD",
        )
        missing = verify_amd_sev_snp_attestation_offline({"enclaveKeyId": "k1", "x25519PublicKeyBase64": "AAAA"})
        self.assertFalse(missing["valid"])
        self.assertEqual(missing["reason"], "missing_amd_sev_snp_hardware_attestation")

    def test_atomic_split_cap(self) -> None:
        s = compute_atomic_clearing_split(1_000_000, 10)
        self.assertEqual(s["sellerNetAtomic"], "999000")
        self.assertEqual(s["paxiomFeeAtomic"], "1000")
        with self.assertRaises(ValueError):
            compute_atomic_clearing_split(1_000_000, 51)


if __name__ == "__main__":
    unittest.main()
