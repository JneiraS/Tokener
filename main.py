import argparse
import logging
import os

from dotenv import load_dotenv

from tokener_utils import (
    process_api_assignments,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

load_dotenv()


def main() -> None:
    args = parse_command_line_args()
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

    process_api_assignments(secret, api_url)


def parse_command_line_args() -> argparse.Namespace:
    """Parse command-line arguments."""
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

    return parser.parse_args()


if __name__ == "__main__":
    main()
