# SPDX-License-Identifier: Apache-2.0
"""L2 rule-based PII detector shared across Z1, Z2, and Z3 (docs/08 §1.2, §11.17; #176)."""

from .detector import detect_pii_hits, normalize_sensitive, pii_stop_hits

__all__ = ["detect_pii_hits", "normalize_sensitive", "pii_stop_hits"]
