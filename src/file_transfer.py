# need to create a file transfer module that will handle the sending and receiving of files between users
# it should support chunked transfer, file integrity verification, and user approval for incoming transfers
# files up to 1GB transfered in 64kn chunks, with a 60 second approval timeout for incoming transfers
# The module should also handle temporary file storage and cleanup in case of transfer failure or rejection

import hashlib
import hmac
import json
import secrets
import struct
import threading
import tempfile
import os

from pathlib import Path
from dataclasses import dataclass, field

# constants for file transfer and
CHUNK_SIZE = 65536
TRANSFER_PORT = 5050
MAX_FILE_SIZE = 1024 * 1024 * 1024
APPROVAL_TIMEOUT = 60
MAX_HEADER_SIZE = 8192

# class to represent a file transfer request
@dataclass
class TransferRequest:
    sender: str
    filename: str
    size: int
    request_id: str = field(
        default_factory=lambda: secrets.token_hex(8)
    )
    approved: bool = False
    decision: threading.Event = field(
        default_factory=threading.Event
    )


def validate_file(file_path):
    path = Path(file_path).expanduser()

    if not path.is_file():
        raise ValueError("Invalid file path.")

    if not os.access(path, os.R_OK):
        raise PermissionError("File is not readable.")

    if path.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("File exceeds the 1 GB limit.")

    return path


def read_exact(reader, size):
    data = bytearray()

    while len(data) < size:
        chunk = reader.read(size - len(data))

        if not chunk:
            raise ConnectionError(
                "Connection closed unexpectedly."
            )

        data.extend(chunk)

    return bytes(data)


def send_header(connection, header):
    data = json.dumps(header).encode("utf-8")

    if len(data) > MAX_HEADER_SIZE:
        raise ValueError("Header is too large.")

    connection.sendall(
        struct.pack("!I", len(data)) + data
    )


def read_header(reader):
    size = struct.unpack(
        "!I", read_exact(reader, 4)
    )[0]

    if not 0 < size <= MAX_HEADER_SIZE:
        raise ValueError("Invalid header size.")

    header = json.loads(
        read_exact(reader, size).decode("utf-8")
    )

    if not isinstance(header, dict):
        raise ValueError("Invalid header.")

    return header

# function to validate the filename for security and compatibility
def validate_filename(filename):
    if (
        not isinstance(filename, str)
        or not filename
        or filename in (".", "..")
        or "/" in filename
        or "\\" in filename
        or any(ord(char) < 32 for char in filename)
        or ":" in filename
        or filename.endswith((" ", "."))
        or len(filename.encode("utf-8")) > 180
    ):
        raise ValueError("Invalid filename.")

    return filename


def show_requests(session):
    with session.request_lock:
        requests = list(
            session.pending_requests.values()
        )

    if not requests:
        print("No pending transfer requests.")
        return

    print("\nPending transfer requests:")

    for request in requests:
        print(
            f"ID: {request.request_id}\n"
            f"Sender: {request.sender}\n"
            f"File: {request.filename}\n"
            f"Size: {request.size:,} bytes\n"
        )


def decide_request(session, request_id, approved):
    with session.request_lock:
        request = session.pending_requests.get(
            request_id
        )

        if request is None or request.decision.is_set():
            print("Transfer request is no longer available.")
            return

        request.approved = approved
        request.decision.set()

    if approved:
        print("Transfer approved.")
    else:
        print("Transfer rejected.")


def send_file(connection, reader, file_path):
    path = validate_file(file_path)

    with path.open("rb") as file:
        file_size = os.fstat(file.fileno()).st_size

        if file_size > MAX_FILE_SIZE:
            raise ValueError("File is too large.")

        initial_sequence = secrets.randbits(63)

        connection.sendall(b"FILE_REQUEST\n")

        send_header(connection, {
            "filename": validate_filename(path.name),
            "size": file_size,
            "sequence": initial_sequence
        })

        connection.settimeout(APPROVAL_TIMEOUT + 10)

        response = read_header(reader)

        if response.get("status") != "ACCEPTED":
            print("File transfer rejected or expired.")
            return False

        challenge = response.get("challenge")

        if not isinstance(challenge, str):
            raise ValueError("Invalid transfer challenge.")

        connection.settimeout(30)

        send_header(connection, {
            "challenge": challenge
        })

        digest = hashlib.sha256()
        sequence = initial_sequence
        remaining = file_size

        print(f"Sending {path.name}...")

        while remaining:
            chunk = file.read(
                min(CHUNK_SIZE, remaining)
            )

            if not chunk:
                raise IOError(
                    "File changed during transfer."
                )

            digest.update(chunk)

            connection.sendall(
                struct.pack(
                    "!QI", sequence, len(chunk)
                )
            )

            connection.sendall(chunk)

            remaining -= len(chunk)
            sequence += 1

        send_header(connection, {
            "sha256": digest.hexdigest(),
            "sequence": sequence,
            "challenge": challenge
        })

        result = read_header(reader)

        if (
            result.get("status") == "SUCCESS"
            and result.get("challenge") == challenge
            and result.get("sha256") == digest.hexdigest()
        ):
            print("File transferred successfully!")
            return True

        print("Receiver could not verify the file.")
        return False


def receive_file(connection, reader, session, peer_email):
    temporary_path = None
    request = None

    try:
        header = read_header(reader)

        filename = validate_filename(
            header.get("filename")
        )

        size = header.get("size")
        sequence = header.get("sequence")

        if type(size) is not int:
            raise ValueError("Invalid file size.")

        if not 0 <= size <= MAX_FILE_SIZE:
            raise ValueError("Invalid file size.")

        if (
            type(sequence) is not int
            or not 0 <= sequence < 2**63
        ):
            raise ValueError("Invalid sequence number.")

        request = TransferRequest(
            sender=peer_email,
            filename=filename,
            size=size
        )

        with session.request_lock:
            session.pending_requests[
                request.request_id
            ] = request

        print(
            f"\nIncoming file request from {peer_email}\n"
            f"File: {filename}\n"
            f"Size: {size:,} bytes\n"
            f"Type 'accept {request.request_id}' "
            f"or 'decline {request.request_id}'\n",
            flush=True
        )

        decided = request.decision.wait(
            timeout=APPROVAL_TIMEOUT
        )

        if (
            not decided
            or not request.approved
            or not session.authenticated
        ):
            send_header(connection, {
                "status": "REJECTED"
            })
            return False

        challenge = secrets.token_hex(32)

        send_header(connection, {
            "status": "ACCEPTED",
            "challenge": challenge
        })

        connection.settimeout(30)

        confirmation = read_header(reader)

        if confirmation.get("challenge") != challenge:
            raise ValueError("Invalid transfer challenge.")

        download_dir = (
            Path.home() / "SecureDropDownloads"
        )

        download_dir.mkdir(
            mode=0o700,
            parents=True,
            exist_ok=True
        )

        destination = download_dir / filename

        digest = hashlib.sha256()
        remaining = size

        # use a temporary file to store the incoming data safely before finalizing the transfer
        with tempfile.NamedTemporaryFile(
            dir=download_dir,
            prefix=".transfer-",
            delete=False
        ) as output:

            temporary_path = Path(output.name)

            while remaining:
                if not session.authenticated:
                    raise ConnectionError(
                        "Session closed."
                    )

                chunk_header = read_exact(reader, 12)

                received_sequence, chunk_size = (
                    struct.unpack("!QI", chunk_header)
                )

                if received_sequence != sequence:
                    raise ValueError(
                        "Invalid or repeated sequence."
                    )

                if not 0 < chunk_size <= min(
                    CHUNK_SIZE, remaining
                ):
                    raise ValueError("Invalid chunk size.")

                chunk = read_exact(reader, chunk_size)

                output.write(chunk)
                digest.update(chunk)

                remaining -= chunk_size
                sequence += 1

        footer = read_header(reader)

        expected_hash = footer.get("sha256")

        if (
            not isinstance(expected_hash, str)
            or footer.get("sequence") != sequence
            or footer.get("challenge") != challenge
            or not hmac.compare_digest(
                digest.hexdigest(), expected_hash
            )
        ):
            raise ValueError(
                "File integrity verification failed."
            )

        # Publish the verified file without overwriting
        # an existing file.
        os.link(temporary_path, destination)

        temporary_path.unlink()
        temporary_path = None

        send_header(connection, {
            "status": "SUCCESS",
            "sha256": digest.hexdigest(),
            "challenge": challenge
        })

        print(
            f"\nFile received successfully!\n"
            f"Saved to: {destination}\n"
            f"SHA-256: {digest.hexdigest()}",
            flush=True
        )

        return True

    except (OSError, ValueError, TypeError) as error:
        print(f"\nFile transfer failed: {error}")

        try:
            send_header(connection, {
                "status": "FAILED"
            })
        except OSError:
            pass

        return False

    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

        if request is not None:
            with session.request_lock:
                session.pending_requests.pop(
                    request.request_id, None
                )
