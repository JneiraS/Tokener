import csv
import logging
import os

from dotenv import load_dotenv

from totp_assignment_service import (
    AssignmentService,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

load_dotenv()

ASSIGNMENTS_CSV_PATH = "assignments.csv"


def csv_to_dict_list(filename: str) -> list[dict]:
    """Convertit un fichier CSV en une liste de dictionnaires."""
    try:
        with open(filename, mode="r", newline="") as csvfile:
            reader = csv.DictReader(csvfile, delimiter=";")
            return [row for row in reader]
    except (IOError, OSError) as e:
        logging.error(f"Erreur lors de la lecture du fichier CSV : {e}")
        return []


def main() -> None:
    url = os.environ.get("API_URL", "")
    try:
        assignment_manager = AssignmentService(url)
        assignments = assignment_manager.fetch_and_store_assignments()
        assignment_manager.update_assignments(assignments, "PO", "new_agent")

    except Exception as e:
        logging.error(f"Une erreur est survenue : {e}")


if __name__ == "__main__":
    main()
