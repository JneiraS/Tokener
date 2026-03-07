import unittest

from tokener_utils import generate_base32_key, normalize_secret


class TestTokenerUtils(unittest.TestCase):
    def test_normalize_secret_base32(self):
        # Already base32
        s = "JBSWY3DPEHPK3PXP"
        self.assertEqual(normalize_secret(s), "JBSWY3DPEHPK3PXP")

    def test_normalize_secret_hex(self):
        # Hex string
        s = "48656c6c6f21deadbeef"
        expected = generate_base32_key(s)
        self.assertEqual(normalize_secret(s), expected)

    def test_normalize_secret_ascii(self):
        # ASCII string
        s = "HelloTotp"
        expected = generate_base32_key(s)
        self.assertEqual(normalize_secret(s), expected)

    def test_normalize_secret_base64(self):
        # Base64 string
        import base64

        raw = b"HelloTotp"
        s = base64.b64encode(raw).decode()
        expected = generate_base32_key(s)
        self.assertEqual(normalize_secret(s), expected)

    def test_invalid_secret(self):
        with self.assertRaises(ValueError):
            normalize_secret("!!!notavalidkey!!!")


if __name__ == "__main__":
    unittest.main()
