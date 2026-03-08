import base64
import binascii
import csv
import logging
import os
import re

import pyotp
import requests


class TOTPAuthenticationHandler:
    """Classe pour gérer les interactions API avec authentification TOTP."""

    def __init__(self):
        self.secret = os.environ.get("TOKEN_SECRET")

    def _generate_base32_key(self) -> str:
        """Normalise la clé secrète au format base32."""

        if self.secret is not None:
            s = self.secret.strip().replace(" ", "")
        else:
            raise ValueError("Clé secrète non définie.")

        try:
            base64.b32decode(s, casefold=True)
            missing_padding = len(s) % 8
            if missing_padding:
                s += "=" * (8 - missing_padding)
            return s
        except binascii.Error:
            pass
        try:
            raw = bytes.fromhex(s)
            return base64.b32encode(raw).decode("utf-8")
        except ValueError:
            pass
        try:
            raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
            return base64.b32encode(raw).decode("utf-8")
        except (binascii.Error, ValueError):
            pass
        try:
            if not re.fullmatch(r"[A-Za-z0-9]+", s):
                raise ValueError
            raw = s.encode("utf-8")
            return base64.b32encode(raw).decode("utf-8")
        except ValueError:
            pass
        raise ValueError(
            "Clé secrète invalide : doit être en base32, hex, base64 ou ASCII."
        )


class AssignmentService(TOTPAuthenticationHandler):
    """Classe pour gérer les affectations API avec authentification TOTP."""

    REQUEST_TIMEOUT_SECONDS = 10

    def __init__(self, api_url: str | None):
        super().__init__()
        self.api_url = api_url

    def fetch_and_store_assignments(self):
        """Récupère les affectations depuis l’API et les enregistre dans un fichier CSV."""
        key = self._generate_base32_key()
        if assignments := self._request_assignments_with_totp(key):
            self._save_assignments_to_csv(assignments)

    def submit_assignments(self, assignments: list[dict]):
        """Soumet les affectations à l'API avec authentification TOTP."""
        key = self._generate_base32_key()
        totp = pyotp.TOTP(key, digits=8, digest="sha256", interval=60)

        if self.api_url is not None:
            url = f"{self.api_url.rstrip('/')}/{totp.now()}/add"
        else:
            raise ValueError("URL de l'API non définie.")

        try:
            for assignment in assignments:
                payload = {
                    "agent": assignment.get("agent") or assignment.get("Agent", ""),
                    "scope": assignment.get("scope") or assignment.get("Scope", ""),
                    "keywords": assignment.get("keywords", ""),
                }
                response = requests.post(
                    url, data=payload, timeout=self.REQUEST_TIMEOUT_SECONDS
                )
                response.raise_for_status()
            logging.info("Affectations soumises avec succès.")

        except requests.RequestException as e:
            logging.error(f"Erreur lors de la requête HTTP : {e}")

    def handle_assignments(self, assignments: list[dict]):
        """Processus complet : soumission et récupération des affectations."""
        self.submit_assignments(assignments)
        self.fetch_and_store_assignments()

    def _request_assignments_with_totp(self, key: str) -> list[dict] | None:
        """Génère un TOTP et demande les affectations à l'API."""
        totp = pyotp.TOTP(key, digits=8, digest="sha256", interval=60)

        if self.api_url is not None:
            url = f"{self.api_url.rstrip('/')}/{totp.now()}/assignments"
        else:
            raise ValueError("URL de l'API non définie.")

        try:
            response = requests.get(url, timeout=self.REQUEST_TIMEOUT_SECONDS)
            response.raise_for_status()
            if response.text:
                return response.json()
            else:
                logging.warning("Réponse vide")
        except requests.RequestException as e:
            logging.error(f"Erreur lors de la requête HTTP : {e}")
        except ValueError as e:
            logging.error(f"Erreur lors du décodage JSON : {e}")

    def _save_assignments_to_csv(
        self, assignments: list[dict], filename: str = "assignments.csv"
    ):
        """Enregistre les affectations dans un fichier CSV."""
        if not assignments:
            logging.warning("Aucune affectation à enregistrer.")
            return
        try:
            with open(filename, mode="w", newline="") as csvfile:
                writer = csv.writer(csvfile, delimiter=";")
                writer.writerow(assignments[0].keys())
                for assignment in assignments:
                    writer.writerow(assignment.values())
            logging.info(f"Affectations enregistrées dans {filename}")
        except (IOError, OSError) as e:
            logging.error(f"Erreur lors de l'écriture du fichier CSV : {e}")
