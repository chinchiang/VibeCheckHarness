# SPDX-License-Identifier: Apache-2.0
"""L3 Z3 SnapshotService: 7-day restore drill freshness, snapshot/restore lifecycle, and failure escalation (M4-X2; #177).

#212: the service runs and records the restore drill itself (docs/03 section 7.6: snapshot, change one seed row, restore,
compare checksums); S2 freshness is judged from that record, never from a timestamp the caller supplies. restore()
answers True/False as docs/03 section 15 defines it; restore_snapshot() retries it twice and only then raises
RestoreFailed (docs/08 error table). Not here: oracle_capture / oracle_diff / oracle_count / reset_seeds, persistence
of the records; the restore_drill audit event is written by runs.target_checks (#302).
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from contextlib import suppress
from dataclasses import asdict, dataclass
from typing import Any

from ..errors import PolicyDenied, RestoreFailed
from ..keys.registry import parse_dt

RESTORE_DRILL_MAX_DAYS: int = 7
RESTORE_RETRIES: int = 2             # docs/03 section 5.5, docs/08 error table: RestoreFailed is retried twice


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


@dataclass(frozen=True)
class RestoreDrillRecord:
    """One restore drill of a target, as this service ran it (docs/03 section 7.6)."""

    drill_id: str
    target_id: str
    at: str
    ok: bool
    detail: str = ""
    restored: bool = False      # the target is as it was before the drill, whether or not the drill worked (#316)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SNAPSHOT_TRIES = 3


class DrillNotStarted(Exception):
    """Raised by a drill's `checksum_fn` or `snapshot_fn`, before the change: the drill may not begin. Nothing was changed, and nothing is recorded; its cause
    says why."""


class CannotSnapshot(ValueError):
    """No snapshot of this database could be put back as it is now. Nothing was changed."""


def steady_snapshot(checksum: Callable[[], str], snapshot: Callable[[], str], discard: Callable[[str], object]) -> tuple[str, str]:
    """A snapshot and the checksum of the same state: the checksum before it is also the one after it. The application may
    write in between, and a restore would never have the checksum then. CannotSnapshot after SNAPSHOT_TRIES. A snapshot that
    is not returned is discarded."""
    def state() -> str:
        return snapshot_text(checksum(), "checksum")

    before = state()
    for _ in range(SNAPSHOT_TRIES):
        ref = snapshot_text(snapshot(), "reference")
        after = ""
        try:
            after = state()
        finally:
            if after != before:
                discard(ref)
        if after == before:
            return ref, before
        before = after
    raise CannotSnapshot(f"the database changed during each of {SNAPSHOT_TRIES} snapshots: something writes to it all the time")


def snapshot_text(value: Any, what: str) -> str:
    """A snapshot's reference or a checksum as a driver returned it, or ValueError: without it nothing can be put back."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"the snapshot has no {what} (the driver said {value!r})")
    return value


class SnapshotService:
    """Z3 snapshot and restore lifecycle manager enforcing M4-X2 invariants."""

    def __init__(self) -> None:
        self._records: dict[str, SnapshotRecord] = {}
        self._counter: int = 0
        self._drills: dict[str, list[RestoreDrillRecord]] = {}
        self._restore_errors: dict[str, str] = {}

    def restore_drill(
        self,
        target_id: str,
        *,
        snapshot_fn: Callable[[], str],
        mutate_fn: Callable[[], None],
        restore_fn: Callable[[str], None],
        checksum_fn: Callable[[], str],
        at: str,
    ) -> RestoreDrillRecord:
        """Run "snapshot -> change one seed row -> restore -> compare checksums" and record the outcome. A step that
        raises, a change the checksum does not see, or a checksum that differs after the restore is a failed drill
        (recorded, not raised): the drill then proves nothing about restoring this target. Once the change was tried, a
        step that fails is followed by one more restore, so that the drill's own change is not left in the target.

        `restored`: no change was tried, or the checksum was seen to differ after it and is the first one again. A checksum
        that never moved cannot tell whether the change is still there (#302, #316). DrillNotStarted is raised."""
        if parse_dt(at) is None:
            raise ValueError(f"invalid RFC 3339 drill time: {at!r}")
        def checksum() -> str:
            return snapshot_text(checksum_fn(), "checksum")

        before = snapshot_ref = ""
        changed, touched = None, False              # changed: the checksum after the change; touched: the change was tried
        try:
            before = checksum()
            snapshot_ref = snapshot_text(snapshot_fn(), "reference")
            touched = True
            mutate_fn()
            changed = checksum()
            restore_fn(snapshot_ref)
            after = checksum()
        except DrillNotStarted:
            raise
        except Exception as exc:  # noqa: BLE001 -- any failing step is a failed drill
            ok, detail, restored = False, f"{type(exc).__name__}: {exc}", not touched
            if touched:
                if changed is None:                 # the change may be half made: seen now or never
                    with suppress(Exception):
                        changed = checksum()
                restored, how = self._put_back(snapshot_ref, before, changed, restore_fn, checksum)
                detail += how
        else:
            restored = after == before
            if changed == before:                   # nor does it tell whether the drill's change is still there
                ok, restored = False, False
                detail = "the drill's change did not alter the checksum, so the restore was not tested, and whether the " \
                         "target is as it was is not known"
            elif after != before:
                ok, detail = False, "checksum after the restore differs from the checksum before the snapshot"
                restored, how = self._put_back(snapshot_ref, before, changed, restore_fn, checksum)
                detail += how
            else:
                ok, detail = True, "restored state has the checksum of the snapshot"
        drills = self._drills.setdefault(target_id, [])
        record = RestoreDrillRecord(f"drill-{target_id}-{len(drills) + 1:04d}", target_id, at, ok, detail, restored)
        drills.append(record)
        return record

    @staticmethod
    def _put_back(snapshot_ref: str, before: str, changed: str | None, restore_fn: Callable[[str], None],
                  checksum: Callable[[], str]) -> tuple[bool, str]:
        """Restore the target once more after a failed drill; whether that worked, and the words for the drill's detail."""
        try:
            restore_fn(snapshot_ref)
            again = checksum()
        except Exception as exc:  # noqa: BLE001 -- the drill has failed already; this says what state it left
            return False, f"; the target was NOT restored ({type(exc).__name__}: {exc})"
        if again != before:
            return False, "; the target was NOT restored (its checksum still differs)"
        if changed is None or changed == before:
            return False, "; the target was restored afterwards, but its checksum never showed the drill's change: whether it is " \
                "as it was is not known"
        return True, "; the target was restored afterwards"

    def last_restore_drill(self, target_id: str) -> RestoreDrillRecord | None:
        """The most recent drill this service ran for `target_id` (by drill time), or None."""
        drills = self._drills.get(target_id) or []
        return max(drills, key=lambda d: parse_dt(d.at)) if drills else None  # type: ignore[arg-type,return-value]

    def assert_restore_drill_fresh(
        self,
        target_id: str,
        *,
        now: str,
        max_days: int = RESTORE_DRILL_MAX_DAYS,
    ) -> float:
        """The last drill this service recorded for `target_id` succeeded and is at most `max_days` old (default 7;
        M4-X2); return its age in days or raise PolicyDenied. Another target's drill does not count."""
        last = self.last_restore_drill(target_id)
        if last is None:
            raise PolicyDenied(f"S2 blocked: no restore drill recorded for target {target_id!r} (must be <= {max_days} days)")
        if not last.ok:
            raise PolicyDenied(f"S2 blocked: the last restore drill of target {target_id!r} failed ({last.detail})")
        last_drill_at = last.at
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

    def restore(
        self,
        snapshot_id: str,
        *,
        restore_fn: Callable[[str], None],
        verify_fn: Callable[[str], bool] | None = None,
        at: str | None = None,
    ) -> bool:
        """One restore attempt (docs/03 section 15: `restore(snapshot_ref) -> bool`). False when `restore_fn` raises or
        `verify_fn` (the checksum check after the restore) does not answer True; the record is then RESTORE_FAILED.
        An unknown snapshot is a caller error and raises RestoreFailed."""
        existing = self._records.get(snapshot_id)
        if existing is None:
            raise RestoreFailed(f"unknown snapshot_id: {snapshot_id!r}")
        ts = at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        error: str | None = None
        try:
            restore_fn(snapshot_id)
            if verify_fn is not None and verify_fn(snapshot_id) is not True:
                error = "checksum verification after the restore failed"
        except Exception as exc:  # noqa: BLE001 -- the answer is False, whatever the restore raised
            error = str(exc)
        if error is not None:
            self._restore_errors[snapshot_id] = error
            self._records[snapshot_id] = SnapshotRecord(
                snapshot_id=existing.snapshot_id,
                target_id=existing.target_id,
                created_at=existing.created_at,
                status="RESTORE_FAILED",
                restored_at=None,
                notified_contacts=existing.notified_contacts,
            )
            return False
        self._restore_errors.pop(snapshot_id, None)
        self._records[snapshot_id] = SnapshotRecord(
            snapshot_id=existing.snapshot_id,
            target_id=existing.target_id,
            created_at=existing.created_at,
            status="RESTORED",
            restored_at=ts,
            notified_contacts=(),
        )
        return True

    def restore_snapshot(
        self,
        snapshot_id: str,
        *,
        restore_fn: Callable[[str], None],
        notify_contacts: Callable[[str, str], list[str]],
        verify_fn: Callable[[str], bool] | None = None,
        at: str | None = None,
    ) -> SnapshotRecord:
        """Restore, retrying a failed attempt RESTORE_RETRIES times; when every attempt failed, notify the contacts
        once, record RESTORE_FAILED and raise RestoreFailed (M4-X2; the run then ends FAILED)."""
        attempts = 1 + RESTORE_RETRIES
        for _ in range(attempts):
            if self.restore(snapshot_id, restore_fn=restore_fn, verify_fn=verify_fn, at=at):
                return self._records[snapshot_id]
        reason = self._restore_errors.get(snapshot_id, "restore failed")
        contacts = tuple(notify_contacts(snapshot_id, reason))
        failed = self._records[snapshot_id]
        self._records[snapshot_id] = SnapshotRecord(
            snapshot_id=failed.snapshot_id,
            target_id=failed.target_id,
            created_at=failed.created_at,
            status="RESTORE_FAILED",
            restored_at=None,
            notified_contacts=contacts,
        )
        raise RestoreFailed(
            f"snapshot {snapshot_id!r} restore failed after {attempts} attempts (contacts notified: {list(contacts)}): {reason}"
        )

    def get(self, snapshot_id: str) -> SnapshotRecord | None:
        return self._records.get(snapshot_id)
