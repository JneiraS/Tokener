import unittest

from tokener_utils import TotpApiHandler


class TestTokenerUtils(unittest.TestCase):
    def setUp(self):
        self.controller = TotpApiHandler()

    def test__generate_base32_key_base32(self):
        # Already base32
        s = "JBSWY3DPEHPK3PXP"
        self.controller.secret = s
        self.assertEqual(self.controller._generate_base32_key(), "JBSWY3DPEHPK3PXP")

    def test__generate_base32_key_hex(self):
        # Hex string
        s = "48656c6c6f21deadbeef"
        self.controller.secret = s
        expected = self.controller._generate_base32_key()
        self.assertEqual(self.controller._generate_base32_key(), expected)

    def test__generate_base32_key_ascii(self):
        # ASCII string
        s = "HelloTotp"
        self.controller.secret = s
        expected = self.controller._generate_base32_key()
        self.assertEqual(self.controller._generate_base32_key(), expected)

    def test__generate_base32_key_base64(self):
        # Base64 string
        import base64

        raw = b"HelloTotp"
        s = base64.b64encode(raw).decode()
        self.controller.secret = s
        expected = self.controller._generate_base32_key()
        self.assertEqual(self.controller._generate_base32_key(), expected)

    def test_invalid_secret(self):
        self.controller.secret = "!!!notavalidkey!!!"
        with self.assertRaises(ValueError):
            self.controller._generate_base32_key()


if __name__ == "__main__":
    unittest.main()
