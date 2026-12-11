from src.login import login_user
from src.contacts import is_contact
from src.session import close_session


def main():
    session = login_user()

    if session is None:
        return

    try:
        peer_email = input("Enter peer email: ")

        if is_contact(session, peer_email):
            print("Contact verified successfully!")
        else:
            print("Peer is not in your contacts.")
    finally:
        close_session(session)


if __name__ == "__main__":
    main()