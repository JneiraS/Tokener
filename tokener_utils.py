import base64
import binascii
import csv
import logging
import os
import re

import pyotp
import requests


class TotpApiHandler:
    """Class to manage API interactions using TOTP authentication."""

    def __init__(self):
        self.secret = os.environ.get("TOKEN_SECRET")

    def _generate_base32_key(self) -> str:
        """Normalize the secret key to base32 format."""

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
        except Exception:
            pass
        raise ValueError(
            "Clé secrète invalide : doit être en base32, hex, base64 ou ASCII."
        )


class AssignmentsApiController(TotpApiHandler):
    """Class to manage API assignments using TOTP authentication."""

    def __init__(self, api_url: str):
        super().__init__()
        self.api_url = api_url

    def fetch_and_store_assignments(self):
        key = self._generate_base32_key()
        if assignments := self._request_assignments_with_totp(key):
            self._save_assignments_to_csv(assignments)

    def submit_assignments(self, assignments: list[dict]):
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
                response = requests.post(url, data=payload)
                response.raise_for_status()
            logging.info("Assignments submitted successfully.")
            
        except requests.RequestException as e:
            logging.error(f"Erreur lors de la requête HTTP : {e}")

    def _request_assignments_with_totp(self, key: str) -> list[dict] | None:
        """Generate TOTP and request assignments from the API."""
        totp = pyotp.TOTP(key, digits=8, digest="sha256", interval=60)

        if self.api_url is not None:
            url = f"{self.api_url.rstrip('/')}/{totp.now()}/assignments"
        else:
            raise ValueError("URL de l'API non définie.")

        try:
            response = requests.get(url)
            response.raise_for_status()
            if response.text:
                return response.json()
            else:
                logging.warning("Empty response")
        except requests.RequestException as e:
            logging.error(f"Erreur lors de la requête HTTP : {e}")
        except ValueError as e:
            logging.error(f"Erreur lors du décodage JSON : {e}")

    def _save_assignments_to_csv(
        self, assignments: list[dict], filename: str = "assignments.csv"
    ):
        """Save assignments to a CSV file."""
        if not assignments:
            logging.warning("No assignments to save.")
            return
        try:
            with open(filename, mode="w", newline="") as csvfile:
                writer = csv.writer(csvfile, delimiter=";")
                writer.writerow(assignments[0].keys())
                for assignment in assignments:
                    writer.writerow(assignment.values())
            logging.info(f"Assignments saved to {filename}")
        except (IOError, OSError) as e:
            logging.error(f"Erreur lors de l'écriture du fichier CSV : {e}")
