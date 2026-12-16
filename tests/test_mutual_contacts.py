from src.login import login_user
from src.session import close_session
from src.network import (
    start_secure_server,
    connect_to_secure_peer
)


def main():
    session = login_user()

    if not session:
        return

    try:
        mode = input("Server or client (s/c): ").strip().lower()

        if mode == "s":
            start_secure_server(session)

        elif mode == "c":
            connect_to_secure_peer(
                "127.0.0.1",
                session
            )

        else:
            print("Invalid mode.")

    finally:
        close_session(session)


if __name__ == "__main__":
    main()