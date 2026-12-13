import json
import hmac  #allows comparison of hashes
import ssl
from getpass import getpass #to hide password input
from Crypto.Protocol.KDF import scrypt
from src.session import create_session, close_session
from src.contacts import add_contact
from src.network_config import select_network
from src.online_contacts import send_file_to_contact
from src.session import cancel_pending_requests

from src.file_transfer import (
    show_requests,
    decide_request
)

from src.online_contacts import (
    list_online_contacts,
    retrieve_online_contacts
)

from src.authentication import (
    create_server_context,
    create_client_context
)

from src.network import (
    start_background_server,
    stop_background_server
)

from src.discovery import (
    start_discovery_listener,
    stop_discovery_listener,
    discover_peers
)



def login_user():
    email = input("Enter your email: ").strip().lower()
    password = getpass("Enter your password: ")  #use getpass later

    with open ("users.json", "r") as file:
        users = json.load(file)

    for user in users:
        if user["email"].lower() == email:

            salt = bytes.fromhex(user["salt"]) #take the salt from the user data and convert it to bytes
            stored_hash = bytes.fromhex(user["password_hash"]) #convert the stored hash to bytes

            calculated_hash = scrypt(  #hash the entered password with the same salt and parameters
                password,
                salt,
                len(stored_hash),
                N=user.get("scrypt_n", 2**14),
                r=user.get("scrypt_r", 8),
                p=user.get("scrypt_p", 1)
            )

            if hmac.compare_digest(calculated_hash, stored_hash): #compare the calculated hash with the stored hash
                import hashlib #use a seprate stable salt for the contact encryption

                contact_salt = hashlib.sha256(
                    b"SecureDrop-contacts-v1" + salt
                ).digest()[:16]  #take the first 16 bytes of the hash as the contact salt

                contact_key = scrypt( #derive a seprate key for encrypting contacts
                    password,
                    contact_salt,
                    32,
                    N=user.get("scrypt_n", 2**14),
                    r=user.get("scrypt_r", 8),
                    p=user.get("scrypt_p", 1)
                )

                #create a session for the authenticated user
                session = create_session(email, contact_key)

                try:
                    session.server_context = create_server_context(
                        email, password
                    )

                    session.client_context = create_client_context(
                        email, password
                    )

                except (OSError, ssl.SSLError, ValueError) as error:
                    close_session(session)
                    print(f"TLS initialization failed: {error}")
                    return False


                print("Login successful!")
                return session

            else:
                print("Invalid email or password!")
                return False

    print("Invalid email or password!")
    return False

def start_shell(session):
    print("\nWelcome to SecureDrop!")
    print("Type 'help' to see available commands.\n")

    server_stop = None # event to signal the server thread to stop
    server_thread = None

    discovery_stop = None
    discovery_thread = None

    try: #handle user input in a loop until they logout or exit

        network_config = select_network()

        print(f"Local IP: {network_config['host']}")
        print(f"Local network: {network_config['network']}")

        server_stop, server_thread = start_background_server(
            session,
            network_config["host"]
        )

        discovery_stop, discovery_thread = (start_discovery_listener(
            network_config)
        )

        while session.authenticated:
            raw_command = input(("secure_drop> ")).strip()

            if not raw_command:
                continue

            parts = raw_command.split(maxsplit=2)
            command = parts[0].lower()

            if command == "help":
                print("\nAvailable commands:")
                print("  add     - Add or update a contact")
                print("  list    - Show online contacts")
                print("  send    <email> <file_path>")
                print("  requests - Show incoming requests")
                print("  accept  <request_id> - Accept an incoming request")
                print("  decline <request_id> - Decline an incoming request")
                print("  whoami  - Show logged-in user")
                print("  help    - Show available commands")
                print("  exit    - Exit SecureDrop\n")


            elif command == "add":
                add_contact(session)

            elif command == "list":
                print("Checking for online contacts...")

                discovered_peers = discover_peers(network_config)

                verified_contacts = retrieve_online_contacts(
                    session,
                    discovered_peers
                )
                list_online_contacts(verified_contacts)

            elif command == "send":
                if len(parts) != 3:
                    print("Usage: send <email> <file_path>")
                    continue

                email = parts[1].strip().lower()
                file_path = parts[2].strip()

                if(
                    len(file_path) >= 2
                    and file_path[0] == file_path[-1]
                    and file_path[0] in ('"', "'")
                ):
                    file_path = file_path[1:-1]

                print("Searching for recipient....")

                discovered_peers = discover_peers(network_config)

                send_file_to_contact(
                    session,
                    email,
                    file_path,
                    discovered_peers
                )

            elif command == "requests":
                show_requests(session)

            elif command in ("accept", "decline"):
                if len(parts) != 2:
                    print(f"Usage: {command} <request_id>")
                    continue

                decide_request(
                    session,
                    parts[1],
                    command == "accept"
                )


            elif command == "whoami":
                print("Logged in as:", session.email)

            elif command in("logout", "exit", "quit"):
                print("Logging out.....")
                break

            else:
                print("Unknown command. Type 'help'.")

    except RuntimeError as error:
        print(f"\nUnable to start SecureDrop: {error}")

    except (KeyboardInterrupt, EOFError): #handle Ctrl+C or Ctrl+D
        print("\nLogging out.....")

    finally: #cleanup resources and stop background threads
        session.authenticated = False
        cancel_pending_requests(session)

        if server_stop is not None:
            server_stop.set()

        if discovery_stop is not None:
            discovery_stop.set()

        if discovery_thread is not None:
            stop_discovery_listener(
                discovery_stop,
                discovery_thread
            )
        if server_thread is not None:
            stop_background_server(
                server_stop,
                server_thread
            )
        close_session(session)
        print("Logged out successfully!")
