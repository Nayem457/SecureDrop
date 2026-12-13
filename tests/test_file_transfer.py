import io
import json
import struct
import hashlib

import pytest

from src import file_transfer
from src.session import create_session


class MockConnection:
    def __init__(self):
        self.sent = bytearray()

    def sendall(self, data):
        self.sent.extend(data)

    def settimeout(self, timeout):
        pass


def encode_header(header):
    data = json.dumps(header).encode("utf-8")
    return struct.pack("!I", len(data)) + data


@pytest.mark.parametrize(
    "scenario",
    [
        "valid_transfer",
        "repeated_sequence",
        "invalid_sequence",
        "invalid_challenge",
        "invalid_hash"
    ]
)
def test_transfer_security(tmp_path, monkeypatch, scenario):

    session = create_session(
        "receiver@example.com",
        b"\x00" * 32
    )

    connection = MockConnection()
    challenge = "test-challenge"
    sequence = 1000

    first_chunk = b"Hello "
    second_chunk = b"SecureDrop!"
    content = first_chunk + second_chunk

    original_request = file_transfer.TransferRequest

    # Automatically approve synthetic test requests only.
    def approved_request(*args, **kwargs):
        request = original_request(*args, **kwargs)
        request.approved = True
        request.decision.set()
        return request

    monkeypatch.setattr(
        file_transfer,
        "TransferRequest",
        approved_request
    )

    monkeypatch.setattr(
        file_transfer.secrets,
        "token_hex",
        lambda size: challenge
    )

    monkeypatch.setattr(
        file_transfer.Path,
        "home",
        lambda: tmp_path
    )

    second_sequence = sequence + 1
    received_challenge = challenge
    digest = hashlib.sha256(content).hexdigest()

    if scenario == "repeated_sequence":
        second_sequence = sequence

    elif scenario == "invalid_sequence":
        second_sequence = sequence + 5

    elif scenario == "invalid_challenge":
        received_challenge = "incorrect-challenge"

    elif scenario == "invalid_hash":
        digest = "0" * 64

    data = encode_header({
        "filename": "test.txt",
        "size": len(content),
        "sequence": sequence
    })

    data += encode_header({
        "challenge": received_challenge
    })

    data += struct.pack(
        "!QI", sequence, len(first_chunk)
    )
    data += first_chunk

    data += struct.pack(
        "!QI", second_sequence, len(second_chunk)
    )
    data += second_chunk

    data += encode_header({
        "sha256": digest,
        "sequence": sequence + 2,
        "challenge": challenge
    })

    reader = io.BytesIO(data)

    result = file_transfer.receive_file(
        connection,
        reader,
        session,
        "sender@example.com"
    )

    download_dir = tmp_path / "SecureDropDownloads"
    destination = download_dir / "test.txt"

    if scenario == "valid_transfer":
        assert result is True
        assert destination.read_bytes() == content

    else:
        assert result is False
        assert not destination.exists()

    assert not list(download_dir.glob(".transfer-*"))
    assert not session.pending_requests