import json
import os

import pytest
from cryptography.exceptions import InvalidTag

from src.file_utils import atomic_write_json
from src import contacts
from src.session import create_session


def test_atomic_json_write(tmp_path):
    path = tmp_path / "test.json"
    data = {"name": "Test User"}

    atomic_write_json(path, data)

    assert json.loads(path.read_text()) == data


def test_atomic_json_update(tmp_path):
    path = tmp_path / "test.json"

    atomic_write_json(path, {"version": 1})
    atomic_write_json(path, {"version": 2})

    assert json.loads(path.read_text()) == {"version": 2}
    assert not list(tmp_path.glob(".securedrop-*"))


def test_failed_write_preserves_original(tmp_path):
    path = tmp_path / "test.json"
    original = {"version": 1}

    atomic_write_json(path, original)

    with pytest.raises(TypeError):
        atomic_write_json(path, {"invalid": object()})

    assert json.loads(path.read_text()) == original
    assert not list(tmp_path.glob(".securedrop-*"))


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX file permissions"
)
def test_restrictive_permissions(tmp_path):
    path = tmp_path / "test.json"

    atomic_write_json(path, {"test": True})

    assert path.stat().st_mode & 0o777 == 0o600


def test_corrupted_contacts_rejected(monkeypatch):
    session = create_session(
        "receiver@example.com",
        b"\x00" * 32
    )

    def corrupted_contacts(*args):
        raise InvalidTag()

    monkeypatch.setattr(
        contacts,
        "load_encrypted_contacts",
        corrupted_contacts
    )

    assert contacts.get_contact(
        session, "sender@example.com"
    ) is None

    assert contacts.is_contact(
        session, "sender@example.com"
    ) is False