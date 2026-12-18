# Author: Victor Ibhafidon in collaboration with Muse
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
from pqc import MLKEM, MLDSA  # noqa: E402


class TestMLKEM(unittest.TestCase):
    def test_all_parameter_sets_roundtrip_and_sizes(self):
        expected = {512: (800, 1632, 768), 768: (1184, 2400, 1088),
                    1024: (1568, 3168, 1568)}
        for level, sizes in expected.items():
            kem = MLKEM(level)
            ek, dk = kem.keygen()
            self.assertEqual((len(ek), len(dk)), sizes[:2])
            shared, ct = kem.encaps(ek)
            self.assertEqual(len(ct), sizes[2])
            self.assertEqual(kem.decaps(dk, ct), shared)
            tampered = bytes([ct[0] ^ 1]) + ct[1:]
            self.assertNotEqual(kem.decaps(dk, tampered), shared)

    def test_deterministic_keygen(self):
        kem = MLKEM(768)
        self.assertEqual(kem.keygen(bytes(range(64))),
                         kem.keygen(bytes(range(64))))


class TestMLDSA(unittest.TestCase):
    def test_all_parameter_sets_sign_verify(self):
        expected = {44: (1312, 2560, 2420), 65: (1952, 4032, 3309),
                    87: (2592, 4896, 4627)}
        for level, sizes in expected.items():
            dsa = MLDSA(level)
            pk, sk = dsa.keygen()
            self.assertEqual((len(pk), len(sk)), sizes[:2])
            sig = dsa.sign(sk, b"migration approved")
            self.assertEqual(len(sig), sizes[2])
            self.assertTrue(dsa.verify(pk, b"migration approved", sig))
            self.assertFalse(dsa.verify(pk, b"migration denied", sig))
            bad = sig[:-1] + bytes([sig[-1] ^ 1])
            self.assertFalse(dsa.verify(pk, b"migration approved", bad))


if __name__ == "__main__":
    unittest.main()
