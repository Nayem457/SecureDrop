from src.login import login_user
from src.contacts import get_contact
from src.session import close_session


def main():
    session = login_user()

    if not session:
        return

    try:
        email = input("Enter contact email: ")
        contact = get_contact(session, email)

        if contact:
            print("Name:", contact["name"])
            print("Email:", contact["email"])
        else:
            print("Contact not found.")

    finally:
        close_session(session)


if __name__ == "__main__":
    main()