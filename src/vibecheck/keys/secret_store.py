# SPDX-License-Identifier: Apache-2.0
"""The secrets of Z3 (docs/08 section 5.3): a JSON file on its host that maps the references of a ROE (`vault://...`) to
their values. No message of this module carries a value."""

from __future__ import annotations

import os
import re
import stat
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from . import jsonstrict

STORE_ENV = "VIBECHECK_Z3_SECRET_STORE"
MAX_BYTES = 1024 * 1024
_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,512}")


@contextmanager
def open_private(path: Path, what: str) -> Iterator[BinaryIO]:
    """A plain file that only we can read, or ValueError. `what` names it in a message. Windows has no such permission bits:
    there its folder has to keep others out."""
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                               | getattr(os, "O_BINARY", 0)), "rb") as f:
            seen = os.fstat(f.fileno())
            if not stat.S_ISREG(seen.st_mode):
                raise ValueError(f"{path}: {what} is not a file")
            if sys.platform != "win32" and (seen.st_uid != os.geteuid() or stat.S_IMODE(seen.st_mode) & 0o077):
                raise ValueError(f"{path}: {what} must belong to the user that runs this, and only that user may read "
                                 "it (chmod 600)")
            yield f
    except OSError as error:
        raise ValueError(f"{path}: cannot read {what}: {error.strerror}") from error


def read_private(path: Path, what: str, max_bytes: int) -> bytes:
    """The bytes of such a file (open_private), or ValueError."""
    with open_private(path, what) as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{path}: {what} is larger than {max_bytes} bytes")
    return data


class SecretStore:
    def __init__(self, path: Path) -> None:
        """ValueError unless the file is private to us (read_private), and holds references and their values."""
        data = read_private(path, "the secret store", MAX_BYTES)
        try:
            values = jsonstrict.loads(data.decode("utf-8"))
        except ValueError:
            raise ValueError(f"{path}: the secret store is not strict JSON") from None      # the error may quote a value
        if not isinstance(values, dict) or not all(isinstance(v, str) and v for v in values.values()):
            raise ValueError(f"{path}: the secret store must map references to texts")
        self._values: Mapping[str, str] = values

    def get(self, reference: str) -> str:
        if reference not in self._values:
            raise ValueError(f"the secret store does not have {reference}")
        return self._values[reference]


def ownership_token(secrets: SecretStore, reference: str) -> str:
    """The token that shows whose a target is, or ValueError when it is easy to guess or none a file or comment can hold."""
    token = secrets.get(reference)
    if not _TOKEN.fullmatch(token):
        raise ValueError("the ownership token must be 32 to 512 letters, digits, '-' and '_'")
    return token
