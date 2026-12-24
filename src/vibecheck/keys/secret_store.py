# SPDX-License-Identifier: Apache-2.0
"""The secrets of Z3 (docs/08 section 5.3): a JSON file on its host that maps the references of a ROE (`vault://...`) to
their values. No message of this module carries a value."""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Mapping
from pathlib import Path

from . import jsonstrict

STORE_ENV = "VIBECHECK_Z3_SECRET_STORE"
MAX_BYTES = 1024 * 1024


class SecretStore:
    def __init__(self, path: Path) -> None:
        """ValueError unless the file is a plain one that only we can read, and holds references and their values. Windows
        has no such permission bits: there its folder has to keep others out."""
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)), "rb") as f:
                seen = os.fstat(f.fileno())
                if not stat.S_ISREG(seen.st_mode):
                    raise ValueError(f"{path}: the secret store is not a file")
                if sys.platform != "win32" and (seen.st_uid != os.geteuid() or stat.S_IMODE(seen.st_mode) & 0o077):
                    raise ValueError(f"{path}: the secret store must belong to the user that runs this, and only that user may read "
                                     "it (chmod 600)")
                data = f.read(MAX_BYTES + 1)
        except OSError as error:
            raise ValueError(f"{path}: cannot read the secret store: {error.strerror}") from error
        if len(data) > MAX_BYTES:
            raise ValueError(f"{path}: the secret store is larger than {MAX_BYTES} bytes")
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
