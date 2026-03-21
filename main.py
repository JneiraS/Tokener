import logging
import os

from dotenv import load_dotenv

from totp_assignment_service import (
    AssignmentService,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

load_dotenv()


def main() -> None:
    url = os.environ.get("API_URL") or os.environ.get("TOKEN_API_URL")
    try:
        assignment_manager = AssignmentService(url)
        assignments = assignment_manager.fetch_assignments()
        assignment_manager.submit_assignments(
            assignments,
            scope="PO",
            new_agent="Matthis LAZANO",
        )

    except Exception as e:
        logging.error(f"Une erreur est survenue : {e}")


if __name__ == "__main__":
    main()
