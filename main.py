import argparse
import logging
import os

from dotenv import load_dotenv

from tokener_utils import (
    generate_base32_key,
    request_assignments_with_totp,
    save_assignments_to_csv,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

load_dotenv()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Tokener - Générateur de TOTP et export CSV"
    )
    parser.add_argument(
        "--secret",
        type=str,
        default=None,
        help="Clé secrète (ou utiliser la variable d'environnement TOKEN_SECRET)",
    )
    parser.add_argument(
        "--api-url",
        type=str,
        default=None,
        help="URL de l'API (ou utiliser la variable d'environnement TOKEN_API_URL)",
    )
    args = parser.parse_args()

    secret = args.secret or os.environ.get("TOKEN_SECRET")
    api_url = args.api_url or os.environ.get("TOKEN_API_URL")

    if not secret:
        logging.error(
            "Erreur : clé secrète non fournie (argument --secret ou variable d'environnement TOKEN_SECRET)"
        )
        return

    if not api_url:
        logging.error(
            "Erreur : URL de l'API non fournie (argument --api-url ou variable d'environnement TOKEN_API_URL)"
        )
        return

    key = generate_base32_key(secret)
    assignments = request_assignments_with_totp(key, api_url)
    if assignments:
        save_assignments_to_csv(assignments)


if __name__ == "__main__":
    main()
