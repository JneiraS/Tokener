import base64
import unittest
from unittest.mock import Mock, patch

import requests

from main import main
from totp_assignment_service import AssignmentService, TOTPAuthenticationHandler


class TestTOTPAuthenticationHandler(unittest.TestCase):
    def setUp(self):
        self.controller = TOTPAuthenticationHandler()

    def test_generate_base32_key_base32(self):
        self.controller.secret = "JBSWY3DPEHPK3PXP"
        self.assertEqual(self.controller._generate_base32_key(), "JBSWY3DPEHPK3PXP")

    def test_generate_base32_key_hex(self):
        self.controller.secret = "48656c6c6f21deadbeef"
        result = self.controller._generate_base32_key()
        self.assertTrue(isinstance(result, str))

    def test_generate_base32_key_ascii(self):
        self.controller.secret = "HelloTotp"
        result = self.controller._generate_base32_key()
        self.assertTrue(isinstance(result, str))

    def test_generate_base32_key_base64(self):
        raw = b"HelloTotp"
        self.controller.secret = base64.b64encode(raw).decode()
        result = self.controller._generate_base32_key()
        self.assertTrue(isinstance(result, str))

    def test_missing_secret_raises(self):
        self.controller.secret = None
        with self.assertRaises(ValueError):
            self.controller._generate_base32_key()

    def test_invalid_secret_raises(self):
        self.controller.secret = "!!!notavalidkey!!!"
        with self.assertRaises(ValueError):
            self.controller._generate_base32_key()


class TestAssignmentService(unittest.TestCase):
    def setUp(self):
        self.service = AssignmentService("https://api.example.com")
        self.service.secret = "JBSWY3DPEHPK3PXP"

    def test_fetch_assignments_returns_data(self):
        payload = [{"agent": "A", "scope": "S", "keywords": "K"}]
        with patch.object(
            self.service, "_request_assignments_with_totp", return_value=payload
        ) as request_mock:
            result = self.service.fetch_assignments()

        request_mock.assert_called_once()
        self.assertEqual(result, payload)

    def test_fetch_assignments_returns_empty_list_when_none(self):
        with patch.object(
            self.service, "_request_assignments_with_totp", return_value=None
        ):
            result = self.service.fetch_assignments()

        self.assertEqual(result, [])

    @patch("totp_assignment_service.requests.post")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_submit_assignments_success(self, totp_cls_mock, post_mock):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock

        response_mock = Mock()
        response_mock.raise_for_status.return_value = None
        post_mock.return_value = response_mock

        assignments = [
            {"agent": "John", "scope": "PO", "keywords": "abc"},
            {"agent": "Jane", "scope": "ACCES", "keywords": "def"},
        ]
        self.service.submit_assignments(assignments)

        self.assertEqual(post_mock.call_count, 2)
        self.assertIn("/12345678/add", post_mock.call_args_list[0].args[0])

    @patch("totp_assignment_service.requests.post")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_submit_assignments_updates_scope_and_deduplicates(
        self, totp_cls_mock, post_mock
    ):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock

        response_mock = Mock()
        response_mock.raise_for_status.return_value = None
        post_mock.return_value = response_mock

        assignments = [
            {
                "agent": "Lionel AMAUDRU",
                "scope": "ACCES",
                "keywords": "acces/access/accès/collaboration/no action possible/Concession",
            },
            {
                "agent": "Matthis LOZANO",
                "scope": "PO",
                "keywords": "PO/quantity/forecasts/VMI/material/DA/ASN/shipped/ZMLC",
            },
            {
                "agent": "old_agent",
                "scope": "PO",
                "keywords": "PO/quantity/forecasts/VMI/material/DA/ASN/shipped/ZMLC",
            },
        ]

        self.service.submit_assignments(assignments, scope="PO", new_agent="new_agent")

        self.assertEqual(post_mock.call_count, 2)
        posted_payloads = [call.kwargs["data"] for call in post_mock.call_args_list]
        self.assertIn(
            {
                "agent": "new_agent",
                "scope": "PO",
                "keywords": "PO/quantity/forecasts/VMI/material/DA/ASN/shipped/ZMLC",
            },
            posted_payloads,
        )

    @patch("totp_assignment_service.requests.post")
    def test_submit_assignments_empty_list_logs_warning(self, post_mock):
        with self.assertLogs(level="WARNING") as logs:
            self.service.submit_assignments([])

        post_mock.assert_not_called()
        self.assertTrue(
            any("Aucune affectation à soumettre." in m for m in logs.output)
        )

    def test_submit_assignments_without_url_raises(self):
        service = AssignmentService(None)
        service.secret = "JBSWY3DPEHPK3PXP"
        with self.assertRaises(ValueError):
            service.submit_assignments([{"agent": "John", "scope": "PO"}])

    @patch("totp_assignment_service.requests.post")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_submit_assignments_request_exception_logged(
        self, totp_cls_mock, post_mock
    ):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock
        post_mock.side_effect = requests.RequestException("boom")

        with self.assertLogs(level="ERROR") as logs:
            self.service.submit_assignments([{"agent": "John", "scope": "PO"}])

        self.assertTrue(any("Erreur lors de la requête HTTP" in m for m in logs.output))

    @patch("totp_assignment_service.requests.get")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_request_assignments_success(self, totp_cls_mock, get_mock):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock

        payload = [{"agent": "John", "scope": "PO", "keywords": "abc"}]
        response_mock = Mock()
        response_mock.raise_for_status.return_value = None
        response_mock.text = "non-empty"
        response_mock.json.return_value = payload
        get_mock.return_value = response_mock

        result = self.service._request_assignments_with_totp("JBSWY3DPEHPK3PXP")
        self.assertEqual(result, payload)

    @patch("totp_assignment_service.requests.get")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_request_assignments_empty_response(self, totp_cls_mock, get_mock):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock

        response_mock = Mock()
        response_mock.raise_for_status.return_value = None
        response_mock.text = ""
        get_mock.return_value = response_mock

        with self.assertLogs(level="WARNING") as logs:
            result = self.service._request_assignments_with_totp("JBSWY3DPEHPK3PXP")

        self.assertIsNone(result)
        self.assertTrue(any("Réponse vide" in m for m in logs.output))

    @patch("totp_assignment_service.requests.get")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_request_assignments_invalid_json(self, totp_cls_mock, get_mock):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock

        response_mock = Mock()
        response_mock.raise_for_status.return_value = None
        response_mock.text = "non-empty"
        response_mock.json.side_effect = ValueError("json decode")
        get_mock.return_value = response_mock

        with self.assertLogs(level="ERROR") as logs:
            result = self.service._request_assignments_with_totp("JBSWY3DPEHPK3PXP")

        self.assertIsNone(result)
        self.assertTrue(any("Erreur lors du décodage JSON" in m for m in logs.output))

    @patch("totp_assignment_service.requests.get")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_request_assignments_request_exception(self, totp_cls_mock, get_mock):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock
        get_mock.side_effect = requests.RequestException("down")

        with self.assertLogs(level="ERROR") as logs:
            result = self.service._request_assignments_with_totp("JBSWY3DPEHPK3PXP")

        self.assertIsNone(result)
        self.assertTrue(any("Erreur lors de la requête HTTP" in m for m in logs.output))

    def test_deduplicate_assignments_keeps_last_by_scope_keywords(self):
        assignments = [
            {"agent": "Matthis LOZANO", "scope": "PO", "keywords": "k1"},
            {"agent": "new_agent", "scope": "PO", "keywords": "k1"},
        ]
        dedup = AssignmentService._deduplicate_assignments(assignments)
        self.assertEqual(len(dedup), 1)
        self.assertEqual(dedup[0]["agent"], "new_agent")

    def test_update_agent_scope_valid(self):
        assignments = [
            {
                "agent": "Lionel AMAUDRU",
                "keywords": "acces/access/accès/collaboration/no action possible/Concession",
                "scope": "ACCES",
            },
            {
                "agent": "Matthis LOZANO",
                "keywords": "PO/quantity/forecasts/VMI/material/DA/ASN/shipped/ZMLC",
                "scope": "PO",
            },
        ]
        expected = [
            {
                "agent": "Lionel AMAUDRU",
                "keywords": "acces/access/accès/collaboration/no action possible/Concession",
                "scope": "ACCES",
            },
            {
                "agent": "Alice",
                "keywords": "PO/quantity/forecasts/VMI/material/DA/ASN/shipped/ZMLC",
                "scope": "PO",
            },
        ]
        self.assertEqual(
            AssignmentService._update_agent_scope(assignments, "PO", "Alice"), expected
        )



if __name__ == "__main__":
    unittest.main()
