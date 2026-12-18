# Author: Victor Ibhafidon in collaboration with Muse
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import engine  # noqa: E402


class TestRisk(unittest.TestCase):
    def test_rsa_scores_high_mlkem_low(self):
        rsa = engine.score_asset({"algorithm": "RSA-2048", "criticality": "critical",
                                  "exposure": "internet", "shelf_life_years": 20,
                                  "migration_years": 2, "status": "not-started",
                                  "harvest_now_decrypt_later": 1})
        kem = engine.score_asset({"algorithm": "ML-KEM-768", "criticality": "critical",
                                  "exposure": "internet", "shelf_life_years": 20,
                                  "migration_years": 2, "status": "hybrid-deployed",
                                  "harvest_now_decrypt_later": 1})
        self.assertGreater(rsa["score"], 70)
        self.assertLess(kem["score"], 10)
        self.assertEqual(rsa["quantum_status"], "vulnerable")
        self.assertIn("ML-KEM", rsa["replacement"])

    def test_cnsa2_registry(self):
        self.assertTrue(engine.ALGORITHMS["ML-KEM-1024"].cnsa2_approved)
        self.assertTrue(engine.ALGORITHMS["ML-DSA-87"].cnsa2_approved)
        self.assertFalse(engine.ALGORITHMS["ML-KEM-768"].cnsa2_approved)
        self.assertTrue(engine.ALGORITHMS["ML-KEM-768"].ncsc_recommended)
        self.assertTrue(engine.ALGORITHMS["ML-DSA-65"].ncsc_recommended)

    def test_mosca(self):
        breach = engine.mosca(20, 3, crqc_year=2035, today=date(2026, 12, 18))
        self.assertTrue(breach["already_too_late"])
        safe = engine.mosca(3, 1, crqc_year=2035, today=date(2026, 12, 18))
        self.assertFalse(safe["already_too_late"])

    def test_unknown_algorithm_flagged(self):
        r = engine.score_asset({"algorithm": "MysteryCipher", "status": "discovered"})
        self.assertEqual(r["quantum_status"], "unknown")
        self.assertGreater(r["score"], 0)


class TestScanner(unittest.TestCase):
    def test_scan_finds_classical_and_pqc(self):
        text = ("generateKeyPair('rsa', {modulusLength: 2048});\n"
                "createHash('sha1');\n"
                "// X25519MLKEM768 enabled, ML-DSA-65 signing\n")
        findings = engine.scan_text(text, "sample.js")
        algorithms = {f["algorithm"] for f in findings}
        self.assertIn("RSA-2048", algorithms)
        self.assertIn("SHA-1", algorithms)
        self.assertIn("ML-KEM-768", algorithms)
        self.assertIn("ML-DSA-65", algorithms)

    def test_scan_directory(self):
        result = engine.scan_directory(os.path.join(os.path.dirname(__file__), "..", "app"))
        self.assertGreater(result["files_scanned"], 0)


class TestCbomAndLab(unittest.TestCase):
    def test_cbom_shape(self):
        doc = engine.cbom([{"id": 1, "name": "TLS", "algorithm": "X25519",
                            "system": "Web", "vendor": "CDN", "protocol": "TLS",
                            "protocol_version": "1.3", "status": "planned",
                            "owner": "Platform", "criticality": "high"}])
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["components"][0]["type"], "cryptographic-asset")

    def test_x25519_rfc7748_vector(self):
        # RFC 7748 section 6.1: Alice's private key to public key
        alice_priv = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        self.assertEqual(
            engine._x25519(alice_priv).hex(),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

    def test_hybrid_lab(self):
        lab = engine.hybrid_lab()
        self.assertTrue(lab["x25519_agreement_matches"])
        self.assertTrue(lab["combiner_property"]["key_changes_if_pq_half_broken"])
        self.assertTrue(lab["combiner_property"]["key_changes_if_classical_half_broken"])
        self.assertTrue(lab["mlkem"]["shared_secret_agreement_matches"])
        self.assertEqual(lab["mlkem"]["ciphertext_bytes"], 1088)


if __name__ == "__main__":
    unittest.main()
