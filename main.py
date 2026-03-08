import logging

from dotenv import load_dotenv

from tokener_utils import (
    ApiAssignmentManager,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

load_dotenv()


def main() -> None:
    try:
        assignment_processor = ApiAssignmentManager()
        assignment_processor.process_api_assignments()
    except Exception as e:
        logging.error(f"An error occurred: {e}")


if __name__ == "__main__":
    main()
