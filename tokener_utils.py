import base64
import binascii
import csv
import logging
import re

import pyotp
import requests


def process_api_assignments(secret, api_url):
    key = generate_base32_key(secret)
    assignments = request_assignments_with_totp(key, api_url)
    if assignments:
        save_assignments_to_csv(assignments)


def normalize_secret(secret):
    """Normalize the secret key to base32 format."""
    s = secret.strip().replace(" ", "")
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


def generate_base32_key(secret: str) -> str:
    """Normalize the secret and return a base32-encoded key."""
    key = normalize_secret(secret)
    return key


def request_assignments_with_totp(key, api_url) -> list:
    """Generate TOTP and request assignments from the API."""
    totp = pyotp.TOTP(key, digits=8, digest="sha256", interval=60)
    url = f"{api_url.rstrip('/')}/{totp.now()}/assignments"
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


def save_assignments_to_csv(assignments, filename="assignments.csv"):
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
