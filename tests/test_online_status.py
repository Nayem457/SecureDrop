import socket

from src.login import login_user
from src.session import close_session
from src.authentication import get_peer_email
from src.contacts import get_contact


def main():
    session = login_user()

    if not session:
        return

    try:
        with socket.create_connection(
            ("127.0.0.1", 5050), timeout=5
        ) as client:

            with session.client_context.wrap_socket(
                client, server_hostname="localhost"
            ) as connection:

                contact = get_contact(
                    session, get_peer_email(connection)
                )

                if not contact:
                    print("Unknown contact.")
                    return

                with connection.makefile("rb") as reader:
                    if reader.readline(64) != b"AUTHORIZED\n":
                        print("Not mutually authorized.")
                        return

                    connection.sendall(b"LIST_REQUEST\n")

                    if reader.readline(64) == b"ONLINE\n":
                        print("Online contact:", contact["name"])
                    else:
                        print("Online status not confirmed.")

    except (OSError, ValueError) as error:
        print("Connection failed:", error)

    finally:
        close_session(session)


if __name__ == "__main__":
    main()