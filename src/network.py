# localhost on socket server and client for SecureDrop

import threading
import time
import socket
import ssl
from src.contacts import is_contact
from src.file_transfer import receive_file


from src.authentication import get_peer_email

HOST = "127.0.0.1"
PORT = 5050


def start_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server: #socket.AF_INET for IPv4, socket.SOCK_STREAM for TCP
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) #set socket options to allow reuse of the address
        server.bind((HOST, PORT)) #for binding the socket to the host and port
        server.listen(5)

        print(f"SecureDrop server listening on port {PORT}...")

        connection, address = server.accept()

        with connection:
            print(f"Client connected: {address}")

            message = connection.recv(4096).decode("utf-8")
            print(f"Received: {message}")

            connection.sendall(b"SecureDrop connection successful!")


def connect_to_peer(host):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect((host, PORT))

        client.sendall(b"Hello from SecureDrop!")

        response = client.recv(4096).decode("utf-8")
        print(response)

def start_secure_server(session): # function to start a secure server using TLS encryption and mutual authentication
    context = session.server_context

    if not session.authenticated or context is None:
        print("Invalid server session.")
        return

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(5)

        print(f"Secure server listening on port {PORT}...")

        connection, address = server.accept()

        with connection:
            connection.settimeout(5)

            with context.wrap_socket(
                connection,
                server_side=True
            ) as secure_connection:

                print("TLS connection established!")
                print("TLS version:", secure_connection.version())
                print("Cipher:", secure_connection.cipher())
                peer_email = get_peer_email(secure_connection)
                print("Authenticated peer:", peer_email)

                if not is_contact(session, peer_email):
                    print("Connection rejected: Unknown contact.")
                    secure_connection.sendall(b"DENIED\n")
                    return

                print("Contact authorized. Connection accepted.")
                secure_connection.sendall(b"AUTHORIZED\n") # send an authorization message to the client

                message = secure_connection.recv(4096)
                print("Received:", message.decode("utf-8"))

                secure_connection.sendall(
                    b"Secure connection successful!"
                )

def connect_to_secure_peer(host, session):
    context = session.client_context

    if not session.authenticated or context is None:
        print("Invalid client session.")
        return


    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect((host, PORT)) #Establishes a TCP connection

        with context.wrap_socket( # wraps the TCP connection with TLS encryption
            client, server_hostname=host #
        ) as secure_connection:

            print("TLS connection established!")
            print("TLS version:", secure_connection.version())
            print("Cipher:", secure_connection.cipher())
            peer_email = get_peer_email(secure_connection)
            print("Authenticated peer:", peer_email)

            if not is_contact(session, peer_email):
                print("Connection rejected: Unknown contact.")
                return
            print("Contact authorized. Connection accepted.")

            with secure_connection.makefile("rb") as reader:
                authorization = reader.readline(32)

            if authorization != b"AUTHORIZED\n":
                print("Connection rejected by peer.")
                return

            print("Mutual contact verified!")

            secure_connection.sendall(b"Hello from SecureDrop!") #sends an encrypted test message through TLS
            response = secure_connection.recv(4096)
            print("Received:", response.decode("utf-8"))


# this fuction runs a background server that listens for incoming connections and handles them securely using TLS encryption and mutual authentication
def run_background_server(session, stop_event, ready_event, host):
    context = session.server_context

    if not session.authenticated or context is None:
        return

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server: # define a TCP socket for the server
        server.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        try:
            server.bind((host, PORT)) #bind the server to the specified host and port
            server.listen(5) #listen for incoming connections with a backlog of 5
            server.settimeout(1)
            ready_event.set() # set the ready_event to signal that the server is ready to accept connections
        except OSError as error:
            print(f"\nUnable to start TCP server: {error}")
            stop_event.set() # set the stop_event to stop the server
            ready_event.set() # set the ready_event to signal that the server is not ready
            return

        while not stop_event.is_set(): # run the server until the stop_event is set
            try:
                connection, address = server.accept()

            except socket.timeout:
                continue

            with connection:
                connection.settimeout(5)

                try:
                    handle_secure_connection(
                        connection, session, context
                    )

                except (OSError, ssl.SSLError, ValueError):
                    continue

# this function handles a secure connection from a peer, verifies the peer's identity, and processes messages securely
def handle_secure_connection(connection, session, context):

    if not session.authenticated:
        return

    with context.wrap_socket(
        connection,
        server_side=True
    ) as secure_connection:

        peer_email = get_peer_email(secure_connection)

        if not is_contact(session, peer_email):
            secure_connection.sendall(b"DENIED\n")
            return

        secure_connection.sendall(b"AUTHORIZED\n")

        with secure_connection.makefile("rb") as reader:

            message = reader.readline(64)

            if message == b"LIST_REQUEST\n":
                secure_connection.sendall(b"ONLINE\n")

            elif message == b"FILE_REQUEST\n":
                receive_file(
                    secure_connection,
                    reader,
                    session,
                    peer_email
                )

            else:
                secure_connection.sendall(b"INVALID\n")

# this function starts a background server in a separate thread, allowing it to run concurrently with the main program
def start_background_server(session, host):
    if not session.authenticated or session.server_context is None:
        raise RuntimeError("Invalid server session.")

    stop_event = threading.Event()
    ready_event = threading.Event()


    server_thread = threading.Thread( # creates a new thread to run the background server
        target=run_background_server,
        args=(session, stop_event, ready_event, host),
        daemon=True
    )

    server_thread.start()

    if not ready_event.wait(timeout=5) or stop_event.is_set(): # waits for the server to be ready or for a stop event to be set
        stop_event.set()
        server_thread.join()
        raise RuntimeError("TCP server failed to start.")

    return stop_event, server_thread

#
def stop_background_server(stop_event, server_thread):
    stop_event.set()
    server_thread.join()
