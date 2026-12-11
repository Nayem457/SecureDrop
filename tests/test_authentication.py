from getpass import getpass
from src.authentication import (
    create_server_context,
    create_client_context
)


def main():
    email = input("Enter your registered email: ").strip().lower()
    password = getpass("Enter your password: ")

    try:
        server_context = create_server_context(email, password)
        print("Server TLS context created successfully!")

        client_context = create_client_context(email, password)
        print("Client TLS context created successfully!")

        print("Minimum TLS version:", server_context.minimum_version.name)
        print("Server verification:", server_context.verify_mode.name)
        print("Client verification:", client_context.verify_mode.name)

    except Exception as error:
        print(f"Authentication setup failed: {error}")


if __name__ == "__main__":
    main()