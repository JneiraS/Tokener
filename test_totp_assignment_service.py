import base64
import csv
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

import requests

from main import csv_to_dict_list
from totp_assignment_service import AssignmentService, TOTPAuthenticationHandler


class TestTokenerUtils(unittest.TestCase):
    def setUp(self):
        self.controller = TOTPAuthenticationHandler()

    def test__generate_base32_key_base32(self):
        # Déjà en base32
        s = "JBSWY3DPEHPK3PXP"
        self.controller.secret = s
        self.assertEqual(self.controller._generate_base32_key(), "JBSWY3DPEHPK3PXP")

    def test__generate_base32_key_hex(self):
        # Chaîne hexadécimale
        s = "48656c6c6f21deadbeef"
        self.controller.secret = s
        expected = self.controller._generate_base32_key()
        self.assertEqual(self.controller._generate_base32_key(), expected)

    def test__generate_base32_key_ascii(self):
        # Chaîne ASCII
        s = "HelloTotp"
        self.controller.secret = s
        expected = self.controller._generate_base32_key()
        self.assertEqual(self.controller._generate_base32_key(), expected)

    def test__generate_base32_key_base64(self):
        raw = b"HelloTotp"
        s = base64.b64encode(raw).decode()
        self.controller.secret = s
        expected = self.controller._generate_base32_key()
        self.assertEqual(self.controller._generate_base32_key(), expected)

    def test_missing_secret(self):
        self.controller.secret = None
        with self.assertRaises(ValueError):
            self.controller._generate_base32_key()

    def test_invalid_secret(self):
        self.controller.secret = "!!!notavalidkey!!!"
        with self.assertRaises(ValueError):
            self.controller._generate_base32_key()

    def test_secret_too_short(self):
        self.controller.secret = "FAFE"  # 4 caractères
        fixed_secret = self.controller._generate_base32_key()
        self.assertEqual(fixed_secret, "7L7A====")  # Clé base32 normalisée


class TestAssignmentService(unittest.TestCase):
    def setUp(self):
        self.controller = AssignmentService("https://api.example.com")
        self.controller.secret = "JBSWY3DPEHPK3PXP"

    def test_fetch_and_store_assignments_saves_when_data_present(self):
        assignments = [{"agent": "A", "scope": "S", "keywords": "K"}]
        with (
            patch.object(
                self.controller,
                "_request_assignments_with_totp",
                return_value=assignments,
            ) as request_mock,
            patch.object(self.controller, "_save_assignments_to_csv") as save_mock,
        ):
            self.controller.fetch_and_store_assignments()

        request_mock.assert_called_once()
        save_mock.assert_called_once_with(assignments)

    def test_fetch_and_store_assignments_does_not_save_when_empty(self):
        with (
            patch.object(
                self.controller, "_request_assignments_with_totp", return_value=[]
            ) as request_mock,
            patch.object(self.controller, "_save_assignments_to_csv") as save_mock,
        ):
            self.controller.fetch_and_store_assignments()

        request_mock.assert_called_once()
        save_mock.assert_not_called()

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
            {"Agent": "Jane", "Scope": "ACCES", "keywords": "def"},
        ]

        self.controller.submit_assignments(assignments)

        self.assertEqual(post_mock.call_count, 2)
        first_call = post_mock.call_args_list[0]
        second_call = post_mock.call_args_list[1]
        self.assertIn(
            "/12345678/add",
            first_call.kwargs["data"] is not None and first_call.args[0],
        )
        self.assertEqual(
            first_call.kwargs["data"],
            {"agent": "John", "scope": "PO", "keywords": "abc"},
        )
        self.assertEqual(
            second_call.kwargs["data"],
            {"agent": "Jane", "scope": "ACCES", "keywords": "def"},
        )
        self.assertEqual(
            first_call.kwargs["timeout"], AssignmentService.REQUEST_TIMEOUT_SECONDS
        )
        self.assertEqual(
            second_call.kwargs["timeout"], AssignmentService.REQUEST_TIMEOUT_SECONDS
        )

    @patch("totp_assignment_service.requests.post")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_submit_assignments_request_exception(self, totp_cls_mock, post_mock):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock
        post_mock.side_effect = requests.RequestException("boom")

        with self.assertLogs(level="ERROR") as logs:
            self.controller.submit_assignments([{"agent": "John", "scope": "PO"}])

        self.assertTrue(
            any("Erreur lors de la requête HTTP" in message for message in logs.output)
        )

    def test_submit_assignments_without_url_raises(self):
        controller = AssignmentService(None)
        controller.secret = "JBSWY3DPEHPK3PXP"
        with self.assertRaises(ValueError):
            controller.submit_assignments([{"agent": "John", "scope": "PO"}])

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

        result = self.controller._request_assignments_with_totp("JBSWY3DPEHPK3PXP")
        self.assertEqual(result, payload)
        get_mock.assert_called_once()
        self.assertEqual(
            get_mock.call_args.kwargs["timeout"],
            AssignmentService.REQUEST_TIMEOUT_SECONDS,
        )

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
            result = self.controller._request_assignments_with_totp("JBSWY3DPEHPK3PXP")

        self.assertIsNone(result)
        self.assertTrue(any("Réponse vide" in message for message in logs.output))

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
            result = self.controller._request_assignments_with_totp("JBSWY3DPEHPK3PXP")

        self.assertIsNone(result)
        self.assertTrue(
            any("Erreur lors du décodage JSON" in message for message in logs.output)
        )

    @patch("totp_assignment_service.requests.get")
    @patch("totp_assignment_service.pyotp.TOTP")
    def test_request_assignments_request_exception(self, totp_cls_mock, get_mock):
        totp_mock = Mock()
        totp_mock.now.return_value = "12345678"
        totp_cls_mock.return_value = totp_mock
        get_mock.side_effect = requests.RequestException("down")

        with self.assertLogs(level="ERROR") as logs:
            result = self.controller._request_assignments_with_totp("JBSWY3DPEHPK3PXP")

        self.assertIsNone(result)
        self.assertTrue(
            any("Erreur lors de la requête HTTP" in message for message in logs.output)
        )

    def test_request_assignments_without_url_raises(self):
        controller = AssignmentService(None)
        with self.assertRaises(ValueError):
            controller._request_assignments_with_totp("JBSWY3DPEHPK3PXP")

    def test_save_assignments_to_csv(self):
        assignments = [{"agent": "John", "scope": "PO", "keywords": "abc"}]

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            filename = tmp.name
        try:
            self.controller._save_assignments_to_csv(assignments, filename=filename)

            with open(filename, newline="") as csvfile:
                rows = list(csv.reader(csvfile, delimiter=";"))

            self.assertEqual(rows[0], ["agent", "scope", "keywords"])
            self.assertEqual(rows[1], ["John", "PO", "abc"])
        finally:
            if os.path.exists(filename):
                os.remove(filename)

    def test_save_assignments_to_csv_no_assignments(self):
        with self.assertLogs(level="WARNING") as logs:
            self.controller._save_assignments_to_csv([])
        self.assertTrue(
            any(
                "Aucune affectation à enregistrer." in message
                for message in logs.output
            )
        )

    def test_save_assignments_to_csv_io_error(self):
        assignments = [{"agent": "John", "scope": "PO", "keywords": "abc"}]
        with patch("builtins.open", side_effect=OSError("cannot write")):
            with self.assertLogs(level="ERROR") as logs:
                self.controller._save_assignments_to_csv(
                    assignments, filename="out.csv"
                )
        self.assertTrue(
            any(
                "Erreur lors de l'écriture du fichier CSV" in message
                for message in logs.output
            )
        )


class TestHandleAssignments(unittest.TestCase):
    """Tests pour la méthode AssignmentService.handle_assignments."""

    def setUp(self):
        """Prépare les données de test."""
        self.api_url = "https://api.example.com"
        self.service = AssignmentService(self.api_url)

    @patch.dict("os.environ", {"TOKEN_SECRET": "JBSWY3DPEBLW64TMMQ======="})
    @patch.object(AssignmentService, "_save_assignments_to_csv")
    @patch.object(AssignmentService, "_request_assignments_with_totp")
    @patch.object(AssignmentService, "submit_assignments")
    def test_handle_assignments_calls_submit_and_fetch(
        self, mock_submit, mock_fetch, mock_save
    ):
        """Vérifie que handle_assignments appelle submit puis fetch."""
        mock_fetch.return_value = [{"agent": "test", "scope": "test_scope"}]
        assignments = [{"agent": "test", "scope": "test_scope"}]

        self.service.handle_assignments(assignments)

        mock_submit.assert_called_once_with(assignments)
        mock_fetch.assert_called_once()

    @patch.dict("os.environ", {"TOKEN_SECRET": "JBSWY3DPEBLW64TMMQ======="})
    @patch.object(AssignmentService, "_save_assignments_to_csv")
    @patch.object(AssignmentService, "_request_assignments_with_totp")
    @patch.object(AssignmentService, "submit_assignments")
    def test_handle_assignments_order_of_execution(
        self, mock_submit, mock_fetch, mock_save
    ):
        """Vérifie que submit est appelé avant fetch."""
        call_order = []
        mock_submit.side_effect = lambda x: call_order.append("submit")
        mock_fetch.side_effect = lambda x: (call_order.append("fetch"), None)[1]

        self.service.handle_assignments([])

        self.assertEqual(call_order, ["submit", "fetch"])

    @patch.dict("os.environ", {"TOKEN_SECRET": "JBSWY3DPEBLW64TMMQ======="})
    @patch.object(AssignmentService, "_save_assignments_to_csv")
    @patch.object(AssignmentService, "_request_assignments_with_totp")
    @patch.object(AssignmentService, "submit_assignments")
    def test_handle_assignments_with_empty_list(
        self, mock_submit, mock_fetch, mock_save
    ):
        """Vérifie handle_assignments avec une liste d'affectations vide."""
        self.service.handle_assignments([])

        mock_submit.assert_called_once_with([])
        mock_fetch.assert_called_once()


class TestCsvToDictList(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        for file in os.listdir(self.temp_dir):
            os.remove(os.path.join(self.temp_dir, file))
        os.rmdir(self.temp_dir)

    def test_valid_csv_file(self):
        csv_file = os.path.join(self.temp_dir, "test.csv")
        with open(csv_file, "w") as f:
            f.write("name;age\nJohn;30\nJane;25")

        result = csv_to_dict_list(csv_file)

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["name"], "John")
        self.assertEqual(result[0]["age"], "30")

    def test_empty_csv_file(self):
        csv_file = os.path.join(self.temp_dir, "empty.csv")
        with open(csv_file, "w") as f:
            f.write("name;age")

        result = csv_to_dict_list(csv_file)

        self.assertEqual(result, [])

    def test_nonexistent_file(self):
        result = csv_to_dict_list("nonexistent.csv")

        self.assertEqual(result, [])

    def test_csv_with_special_characters(self):
        csv_file = os.path.join(self.temp_dir, "special.csv")
        with open(csv_file, "w", encoding="utf-8") as f:
            f.write("name;description\nProjet;Données spéciales à tester")

        result = csv_to_dict_list(csv_file)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["name"], "Projet")
        self.assertEqual(result[0]["description"], "Données spéciales à tester")


class TestUpdateAgentScope(unittest.TestCase):
    def test_update_agent_scope_valid(self):
        assignment = [{'agent': 'Lionel AMAUDRU', 'keywords': 'acces/access/accès/collaboration/no action possible/Concession', 'scope': 'ACCES'}, {'agent': 'Matthis LOZANO', 'keywords': 'PO/quantity/forecasts/VMI/material/DA/ASN/shipped/ZMLC', 'scope': 'PO'}]
        expected = [{'agent': 'Lionel AMAUDRU', 'keywords': 'acces/access/accès/collaboration/no action possible/Concession', 'scope': 'ACCES'}, {'agent': 'Alice', 'keywords': 'PO/quantity/forecasts/VMI/material/DA/ASN/shipped/ZMLC', 'scope': 'PO'}]
        self.assertEqual(
            AssignmentService._update_agent_scope(assignment, "PO","Alice"), expected
        )


if __name__ == "__main__":
    unittest.main()
