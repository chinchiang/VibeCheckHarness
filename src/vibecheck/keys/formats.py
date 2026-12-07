# SPDX-License-Identifier: Apache-2.0
"""The format checks of the validator, ported from tools/vchlib (docs/08 section 2.4; issue #117).

`date-time` is an RFC 3339 date-time with an explicit offset (keys.registry.parse_dt, the port of timeutil.parse_dt),
`date` a real calendar date written YYYY-MM-DD, `uri` an absolute URI with a scheme and a host and no whitespace
(vchlib report.is_date / is_uri, D3). tests/contract/test_vchlib_parity.py keeps the two copies equal.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any
from urllib.parse import urlsplit

from jsonschema import FormatChecker

from .registry import parse_dt

FORMATS = ("date-time", "date", "uri")


def is_datetime(value: Any) -> bool:
    return parse_dt(value) is not None


def is_date(value: Any) -> bool:
    if not isinstance(value, str) or not re.match(r"^\d{4}-\d{2}-\d{2}$", value):
        return False
    try:
        dt.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def is_uri(value: Any) -> bool:
    """D3: an absolute URI with a scheme and a host (no whitespace)."""
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        return False
    try:
        u = urlsplit(value)
        return bool(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*$", u.scheme or "")) and bool(u.hostname)
    except ValueError:
        return False


def format_checker() -> FormatChecker:
    """The validator's FormatChecker: only these three formats, and a non-string value is left to the type check."""
    fc = FormatChecker(formats=())
    fc.checks("date-time")(lambda v: not isinstance(v, str) or is_datetime(v))
    fc.checks("date")(lambda v: not isinstance(v, str) or is_date(v))
    fc.checks("uri")(lambda v: not isinstance(v, str) or is_uri(v))
    return fc
