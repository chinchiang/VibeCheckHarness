# SPDX-License-Identifier: Apache-2.0
"""Atomic file replacement for the records the runtime writes (run records, signed-off invariants).

Path.write_text truncates the file and then writes, so a crash in between leaves an empty or half-written record. Here
the text goes to a temporary file in the same directory, is flushed to disk and takes the record's place in one rename:
a reader sees the old content or the new, never a part of either.
"""

from __future__ import annotations

import os
import sys
import tempfile
from contextlib import suppress
from pathlib import Path


def write_text_atomic(path: Path, text: str) -> None:
    """Replace `path` with `text` (UTF-8, \\n line ends); on any failure `path` keeps its previous content."""
    write_bytes_atomic(path, text.encode("utf-8"))


def write_bytes_atomic(path: Path, data: bytes) -> None:
    """Replace `path` with `data` as it is (no line end is translated); on any failure `path` keeps its previous content."""
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        with suppress(OSError):
            os.unlink(temporary)
        raise
    if sys.platform != "win32":      # make the rename itself durable; Windows cannot open a directory for this
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
