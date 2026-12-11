# SPDX-License-Identifier: Apache-2.0
"""Engagement-isolated Content-Addressed Storage (CAS) with per-run lifecycle references (docs/08 §7.3; BL-29)."""

from .cas import (
    ArtifactRef,
    CasError,
    ContentStore,
    FileKekProvider,
    FilesystemContentStore,
    GcReport,
    IntegrityError,
    KekProvider,
    LocalKekProvider,
    NotFound,
    ReferenceExpired,
    StoreBusy,
)

__all__ = [
    "ArtifactRef",
    "CasError",
    "ContentStore",
    "FileKekProvider",
    "FilesystemContentStore",
    "GcReport",
    "IntegrityError",
    "KekProvider",
    "LocalKekProvider",
    "NotFound",
    "ReferenceExpired",
    "StoreBusy",
]
