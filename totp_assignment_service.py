import base64
import binascii
import hashlib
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


class AssignmentService:
    """Classe pour gérer les affectations API avec authentification TOTP."""

    REQUEST_TIMEOUT_SECONDS = 10

    def __init__(self, api_url: str | None):
        self.api_url = api_url
        self.auth_handler = TOTPAuthenticationHandler()

    def fetch_assignments(self) -> list[dict]:
        """Récupère les affectations depuis l’API."""
        key = self.auth_handler._generate_base32_key()
        return self._request_assignments_with_totp(key) or []

    def fetch_and_store_assignments(self) -> list[dict]:
        """Compatibilité: alias de récupération des affectations."""
        return self.fetch_assignments()

    def submit_assignments(
        self,
        assignments: list[dict],
        scope: str | None = None,
        new_agent: str | None = None,
    ) -> None:
        """Soumet les affectations à l'API avec authentification TOTP."""
        if not assignments:
            logging.warning("Aucune affectation à soumettre.")
            return

        if scope is not None and new_agent is not None:
            assignments = self._update_agent_scope(assignments, scope, new_agent)

        assignments = self._deduplicate_assignments(assignments)
        if not assignments:
            logging.warning("Aucune affectation à soumettre après déduplication.")
            return

        key = self.auth_handler._generate_base32_key()

        if self.api_url:
            url = f"{self.api_url.rstrip('/')}/add"
        else:
            raise ValueError("URL de l'API non définie.")

        logging.info(
            "Payload final envoyé (%s éléments): %s", len(assignments), assignments
        )

        try:
            for assignment in assignments:
                payload = {
                    "agent": assignment.get("agent") or assignment.get("Agent", ""),
                    "scope": assignment.get("scope") or assignment.get("Scope", ""),
                    "keywords": assignment.get("keywords", ""),
                }

                response = requests.post(
                    url,
                    json=payload,
                    headers=self._build_totp_headers(key),
                    timeout=self.REQUEST_TIMEOUT_SECONDS,
                )
                response.raise_for_status()

            logging.info("Affectations soumises avec succès.")
        except requests.RequestException as e:
            logging.error(f"Erreur lors de la requête HTTP : {e}")

    def _request_assignments_with_totp(self, key: str) -> list[dict] | None:
        """Génère un TOTP et demande les affectations à l'API."""
        if self.api_url is not None:
            url = f"{self.api_url.rstrip('/')}/assignments"
        else:
            raise ValueError("URL de l'API non définie.")

        try:
            response = requests.get(
                url,
                headers=self._build_totp_headers(key),
                timeout=self.REQUEST_TIMEOUT_SECONDS,
            )
            response.raise_for_status()

            if response.text:
                return response.json()

            logging.warning("Réponse vide")
        except requests.RequestException as e:
            logging.error(f"Erreur lors de la requête HTTP : {e}")
        except ValueError as e:
            logging.error(f"Erreur lors du décodage JSON : {e}")

        return None

    @staticmethod
    def _deduplicate_assignments(assignments: list[dict]) -> list[dict]:
        """Supprime les doublons par (scope, keywords) en gardant la dernière occurrence."""
        dedup: dict[tuple[str, str], dict] = {}

        for assignment in assignments:
            normalized = {
                "agent": assignment.get("agent") or assignment.get("Agent", ""),
                "scope": assignment.get("scope") or assignment.get("Scope", ""),
                "keywords": assignment.get("keywords", ""),
            }
            key = (
                normalized["scope"].strip().casefold(),
                normalized["keywords"].strip().casefold(),
            )
            dedup[key] = normalized

        return list(dedup.values())

    @staticmethod
    def _update_agent_scope(
        assignments: list[dict], scope: str, new_agent: str
    ) -> list[dict]:
        """Met à jour l'agent pour un scope donné puis supprime les doublons."""
        target_scope = scope.strip().casefold()
        updated: list[dict] = []

        for assignment in assignments:
            normalized = {
                "agent": assignment.get("agent") or assignment.get("Agent", ""),
                "scope": assignment.get("scope") or assignment.get("Scope", ""),
                "keywords": assignment.get("keywords", ""),
            }
            if normalized["scope"].strip().casefold() == target_scope:
                normalized["agent"] = new_agent
            updated.append(normalized)

        return AssignmentService._deduplicate_assignments(updated)

    @staticmethod
    def _build_totp_headers(key: str) -> dict[str, str]:
        totp = pyotp.TOTP(key, digits=8, digest=hashlib.sha256, interval=60)
        return {
            "X-TOTP-Code": totp.now(),
        }
