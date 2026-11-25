"""Replays RFC 9474 Appendix A.1 (RSABSSA-SHA384-PSS-Randomized) step by step.

Each check compares one intermediate value with the published vector, so a
failure shows exactly which RFC operation diverges.
"""
import json
import math
import pathlib
import unittest

from evote_proto import blindrsa as b

V = json.loads((pathlib.Path(__file__).parent / "vectors" / "rfc9474_A1.json").read_text())
h = bytes.fromhex
n, e, d = int(V["n"], 16), int(V["e"], 16), int(V["d"], 16)
PK = b.PublicKey(n, e)
SK = b.PrivateKey(n, e, d)


class TestRFC9474AppendixA1(unittest.TestCase):

    def test_00_key_material_consistent(self):
        p, q = int(V["p"], 16), int(V["q"], 16)
        self.assertEqual(p * q, n, "n = p*q")
        self.assertEqual(pow(pow(12345, e, n), d, n), 12345, "d inverts e")

    def test_01_prepare_randomize(self):
        self.assertEqual(b.prepare(h(V["msg"]), prefix=h(V["msg_prefix"])), h(V["input_msg"]))

    def test_02_emsa_pss_encode_matches_rfc_encoded_msg(self):
        em = b.emsa_pss_encode(h(V["input_msg"]), n.bit_length() - 1, h(V["salt"]))
        self.assertEqual(em.hex()[:24], V["encoded_msg_first24"])
        self.assertEqual(em.hex()[-24:], V["encoded_msg_last24"])

    def test_03_blind(self):
        r = pow(int(V["inv"], 16), -1, n)          # vector gives inv = r^-1 mod n
        blinded, inv = b.blind(PK, h(V["input_msg"]), salt=h(V["salt"]), r=r)
        self.assertEqual(blinded.hex(), V["blinded_msg"])
        self.assertEqual(inv, int(V["inv"], 16))

    def test_04_blind_sign(self):
        self.assertEqual(b.blind_sign(SK, h(V["blinded_msg"])).hex(), V["blind_sig"])

    def test_05_finalize(self):
        sig = b.finalize(PK, h(V["input_msg"]), h(V["blind_sig"]), int(V["inv"], 16))
        self.assertEqual(sig.hex(), V["sig"])

    def test_06_independent_pss_verifier_accepts_vector_signature(self):
        self.assertTrue(b.verify(PK, h(V["input_msg"]), h(V["sig"])))

    def test_07_signature_does_not_verify_over_unprepared_msg(self):
        self.assertFalse(b.verify(PK, h(V["msg"]), h(V["sig"])))

    def test_08_blind_sign_is_deterministic(self):
        self.assertEqual(b.blind_sign(SK, h(V["blinded_msg"])), b.blind_sign(SK, h(V["blinded_msg"])))


if __name__ == "__main__":
    unittest.main()
