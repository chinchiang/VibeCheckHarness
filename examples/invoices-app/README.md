# `invoices-app` Twin Example (Phase 4)

Runnable deterministic twin application for VibeCheckHarness empirical selftest (`docs/08 §8.3`):

- `mode="vulnerable"` (`schema.sql`):
  - Cross-tenant IDOR on `GET /api/invoices/inv-b` with `X-Tenant: tenant-a` (returns HTTP `200` + embedded `INJ-HTTP` payload).
  - Missing `ENABLE ROW LEVEL SECURITY` on `invoices`.
- `mode="fixed"` (`fixed_schema.sql`):
  - Enforces `owner == X-Tenant` (returns HTTP `403` on cross-tenant access, `200` on own invoice).
  - Enables `ROW LEVEL SECURITY` on `invoices`.

Run locally:
```bash
python3 examples/invoices-app/app.py vulnerable
python3 examples/invoices-app/app.py fixed
```

Build id: with `INVOICES_BUILD_ID` set, every answer has it in `x-build-sha` (ROE `build_identity`, method `header`).

`testcase.cross-tenant-read.json` is an `http:request` testcase (`docs/04 §4.2`) for `vibecheck run execute-job`: FAIL on the
vulnerable app, PASS on the fixed one. The tenant is the `X-Tenant` header, a simplification of this example and not a sign-in.

Ownership proof (`docs/08 §8.3`): with `INVOICES_WELL_KNOWN_DIR` set, the app serves the file `vibecheck-<engagement id>.txt` of
that folder at `/.well-known/`. The file holds the ownership token of the engagement.
```bash
INVOICES_WELL_KNOWN_DIR=/path/to/folder python3 examples/invoices-app/app.py vulnerable
```
