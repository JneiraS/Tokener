import base64
import binascii
import csv

import pyotp
import requests


def normalize_secret(secret):
    """Normalise la clé secrète en base32, quelle que soit sa forme d'entrée."""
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
        raw = base64.b64decode(s + "=" * (-len(s) % 4))
        return base64.b32encode(raw).decode("utf-8")
    except binascii.Error:
        pass
    try:
        raw = s.encode("utf-8")
        return base64.b32encode(raw).decode("utf-8")
    except Exception:
        pass
    raise ValueError(
        "Clé secrète invalide : doit être en base32, hex, base64 ou ASCII."
    )


def request_assignments_with_totp(key) -> list:
    """Génère un TOTP et effectue une requête à l'API."""
    totp = pyotp.TOTP(key, digits=8, digest="sha256", interval=60)

    # effectuer une requete
    response = requests.get(f"http://127.0.0.1:8091/{totp.now()}/assignments")

    if response.status_code == 200:
        if response.text:
            return response.json()
        else:
            print("Empty response")
    else:
        print(f"Error: {response.status_code}")


# creat csv file from json response
def save_assignments_to_csv(assignments, filename="assignments.csv"):
    """Enregistre les assignments dans un fichier CSV."""

    if not assignments:
        print("No assignments to save.")
        return

    with open(filename, mode="w", newline="") as csvfile:
        writer = csv.writer(csvfile, delimiter=";")
        # Write header
        writer.writerow(assignments[0].keys())
        # Write data rows
        for assignment in assignments:
            writer.writerow(assignment.values())
    print(f"Assignments saved to {filename}")


def main() -> None:
    key = generate_base32_key()
    assignments = request_assignments_with_totp(key)
    if assignments:
        save_assignments_to_csv(assignments)


def generate_base32_key() -> str:
    secret = "JHTSW6W3"

    # Détection automatique : si la clé n'est pas déjà base32, on la convertit
    cleaned_secret = secret.strip().replace(" ", "").upper()
    try:
        base64.b32decode(cleaned_secret, casefold=True)
        key = cleaned_secret
        missing_padding = len(key) % 8
        if missing_padding:
            key += "=" * (8 - missing_padding)
    except ValueError:
        key = normalize_secret(secret)
        print("Clé en base32 à utiliser :", key)
        return key
    return key


if __name__ == "__main__":
    main()
