"""Tests for the pure-Python Ed25519 implementation.

Vectors: RFC 8032, section 7.1 (TEST 1: empty message, TEST 2: 0x72).
"""

import unittest

from agent_identity import ed25519

# RFC 8032 test 1 — empty message
SK1 = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PK1 = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
SIG1 = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

# RFC 8032 test 2 — message 0x72
SK2 = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
PK2 = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
SIG2 = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69d"
    "a085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")


class TestEd25519Vectors(unittest.TestCase):
    def test_vector_1_public_key(self):
        self.assertEqual(ed25519.publickey(SK1), PK1)

    def test_vector_1_signature(self):
        self.assertEqual(ed25519.signature(b"", SK1, PK1), SIG1)

    def test_vector_1_verify(self):
        self.assertTrue(ed25519.checkvalid(SIG1, b"", PK1))

    def test_vector_2_public_key(self):
        self.assertEqual(ed25519.publickey(SK2), PK2)

    def test_vector_2_signature(self):
        self.assertEqual(ed25519.signature(b"\x72", SK2, PK2), SIG2)

    def test_vector_2_verify(self):
        self.assertTrue(ed25519.checkvalid(SIG2, b"\x72", PK2))

    def test_wrong_message_fails(self):
        self.assertFalse(ed25519.checkvalid(SIG2, b"\x73", PK2))

    def test_tampered_signature_fails(self):
        bad = bytearray(SIG1)
        bad[10] ^= 1
        self.assertFalse(ed25519.checkvalid(bytes(bad), b"", PK1))

    def test_roundtrip(self):
        import os
        sk = os.urandom(32)
        pk = ed25519.publickey(sk)
        msg = b"hello, agent"
        sig = ed25519.signature(msg, sk, pk)
        self.assertTrue(ed25519.checkvalid(sig, msg, pk))


if __name__ == "__main__":
    unittest.main()
