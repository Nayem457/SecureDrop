import socket
import ssl


from src.login import login_user
from src.session import close_session
from src.online_contacts import verify_online_contact


def main():
    session = login_user()

    if not session:
        return

    try:
        contact = verify_online_contact(session)

        if contact:
            print("Online contact:", contact["name"])
        else:
            print("No authorized online contact found.")

    finally:
        close_session(session)


if __name__ == "__main__":
    main()