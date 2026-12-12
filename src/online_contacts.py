import socket
import ssl

from src.authentication import get_peer_email
from src.contacts import get_contact

# function to display online contacts
def display_online_contacts(contacts):
    if not contacts:
        print("No contacts are currently online.")
        return

    print("\nOnline contacts:")

    for email, contact in sorted(contacts.items()):
        print(f"  - {contact['name']} ({email})")

    print()

#function to collect online contacts from discovery results
def collect_online_contacts(verified_contacts):
    online_contacts = {}

    for contact in verified_contacts:
        if contact is not None:
            email = contact["email"].strip().lower()
            online_contacts[email] = contact

        

    return online_contacts
# function to verify if a contact is online and authorized
def verify_online_contact(session):
    if not session.authenticated:
        return None

    if session.client_context is None:
        return None

    try:
        with socket.create_connection(
            ("127.0.0.1", 5050), timeout=5
        ) as client:

            with session.client_context.wrap_socket(
                client, server_hostname="localhost"
            ) as connection:

                peer_email = get_peer_email(connection)
                contact = get_contact(session, peer_email)

                if not contact:
                    return None

                with connection.makefile("rb") as reader:
                    if reader.readline(64) != b"AUTHORIZED\n":
                        return None

                    connection.sendall(b"LIST_REQUEST\n")

                    if reader.readline(64) == b"ONLINE\n":
                        return contact

    except (OSError, ValueError):
        return None

    return None