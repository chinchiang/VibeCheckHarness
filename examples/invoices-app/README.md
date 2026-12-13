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
