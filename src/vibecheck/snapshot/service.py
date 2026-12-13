# SPDX-License-Identifier: Apache-2.0
"""L3 Z3 SnapshotService: 7-day restore drill freshness, snapshot/restore lifecycle, and failure escalation (M4-X2; #177)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from ..errors import PolicyDenied, RestoreFailed
from ..keys.registry import parse_dt

RESTORE_DRILL_MAX_DAYS: int = 7


@dataclass(frozen=True)
class SnapshotRecord:
    """One pre-S2 snapshot lifecycle record."""

    snapshot_id: str
    target_id: str
    created_at: str
    status: str  # "CREATED" | "RESTORED" | "RESTORE_FAILED"
    restored_at: str | None = None
    notified_contacts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SnapshotService:
    """Z3 snapshot and restore lifecycle manager enforcing M4-X2 invariants."""

    def __init__(self) -> None:
        self._records: dict[str, SnapshotRecord] = {}
        self._counter: int = 0

    @staticmethod
    def assert_restore_drill_fresh(
        last_drill_at: str | None,
        *,
        now: str,
        max_days: int = RESTORE_DRILL_MAX_DAYS,
    ) -> float:
        """Verify restore drill occurred within `max_days` (default 7 days; M4-X2); return age in days or raise PolicyDenied."""
        if not last_drill_at:
            raise PolicyDenied("S2 blocked: no restore drill timestamp recorded (must be <= 7 days)")
        drill_dt = parse_dt(last_drill_at)
        now_dt = parse_dt(now)
        if drill_dt is None or now_dt is None:
            raise PolicyDenied(f"S2 blocked: invalid RFC 3339 timestamp (drill={last_drill_at!r}, now={now!r})")
        age_days = (now_dt - drill_dt).total_seconds() / 86400.0
        if age_days < 0:
            raise PolicyDenied(f"S2 blocked: restore drill timestamp {last_drill_at!r} is in the future")
        if age_days > float(max_days):
            raise PolicyDenied(
                f"S2 blocked: restore drill age {age_days:.2f} days exceeds maximum {max_days} days (M4-X2)"
            )
        return round(age_days, 4)

    def create_snapshot(self, target_id: str, *, at: str | None = None) -> SnapshotRecord:
        self._counter += 1
        ts = at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        sid = f"snap-{target_id}-{self._counter:04d}"
        rec = SnapshotRecord(snapshot_id=sid, target_id=target_id, created_at=ts, status="CREATED")
        self._records[sid] = rec
        return rec

    def restore_snapshot(
        self,
        snapshot_id: str,
        *,
        restore_fn: Callable[[str], None],
        notify_contacts: Callable[[str, str], list[str]],
        at: str | None = None,
    ) -> SnapshotRecord:
        """Restore snapshot; on failure, notify contacts, record RESTORE_FAILED, and raise RestoreFailed (M4-X2)."""
        existing = self._records.get(snapshot_id)
        if existing is None:
            raise RestoreFailed(f"unknown snapshot_id: {snapshot_id!r}")
        ts = at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        try:
            restore_fn(snapshot_id)
        except Exception as exc:
            contacts = tuple(notify_contacts(snapshot_id, str(exc)))
            failed = SnapshotRecord(
                snapshot_id=existing.snapshot_id,
                target_id=existing.target_id,
                created_at=existing.created_at,
                status="RESTORE_FAILED",
                restored_at=None,
                notified_contacts=contacts,
            )
            self._records[snapshot_id] = failed
            raise RestoreFailed(f"snapshot {snapshot_id!r} restore failed (contacts notified: {list(contacts)}): {exc}") from exc

        restored = SnapshotRecord(
            snapshot_id=existing.snapshot_id,
            target_id=existing.target_id,
            created_at=existing.created_at,
            status="RESTORED",
            restored_at=ts,
            notified_contacts=(),
        )
        self._records[snapshot_id] = restored
        return restored

    def get(self, snapshot_id: str) -> SnapshotRecord | None:
        return self._records.get(snapshot_id)
