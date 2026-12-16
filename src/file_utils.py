import json
import os
import tempfile
from pathlib import Path


def atomic_write_json(path, data):
    """Safely write JSON without leaving partially written files."""
    path = Path(path)
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".securedrop-",
            delete=False
        ) as file:
            temporary_path = Path(file.name)

            json.dump(data, file, indent=4)
            file.flush()
            os.fsync(file.fileno())

        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, path)

    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)