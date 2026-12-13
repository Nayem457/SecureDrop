import json
from pathlib import Path

from src.registration import register_user
from src.login import login_user, start_shell


def main():
    """Start SecureDrop registration or login."""

    print("Welcome to SecureDrop!")

    users_file = Path("users.json")
    has_users = False

    # Check whether any users are registered
    if users_file.exists():
        try:
            with users_file.open("r") as file:
                users = json.load(file)

            has_users = len(users) > 0

        except (OSError, json.JSONDecodeError) as error:
            print("Unable to read user accounts:", error)
            return

    # First-time registration
    if not has_users:
        print("No users are registered with this client.")

        choice = input(
            "Do you want to register a new user? (y/n): "
        ).strip().lower()

        if choice == "y":
            register_user()

        print("Exiting SecureDrop.")
        return

    # Allow the user to retry unsuccessful login attempts
    while True:
        session = login_user()

        if session:
            start_shell(session)
            break

        print("Login unsuccessful. Please try again.\n")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nExiting SecureDrop.")