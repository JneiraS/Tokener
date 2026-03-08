import logging
import os


from dotenv import load_dotenv

from tokener_utils import (
    ApiAssignmentManager,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

load_dotenv()


def main() -> None:
    url = os.environ.get("TOKEN_API_URL", "")
    try:
        assignment_processor = ApiAssignmentManager(url)
        assignment_processor.process_api_assignments()
    except Exception as e:
        logging.error(f"An error occurred: {e}")


if __name__ == "__main__":
    main()
