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

`testcase.cross-tenant-read-playwright.json` is the same testcase with the adapter `playwright:api`: the same requests, sent by
Playwright in a tool container without a network (`docs/08 §11.7`; `tests/test_issue_318_playwright_api.py`). It needs Linux,
Docker, the pinned image and `VIBECHECK_PLAYWRIGHT_CORE_TGZ`.

`testcase.cross-tenant-read-roles.json` is the same read, sent as two test roles of the ROE (`docs/08 §11.8`): the app is started
with `tokens={token: {"user_id": ..., "tenant": ...}}`, answers `GET /api/me`, and takes the tenant from `Authorization: Bearer`.
The tokens are in the secret store of Z3, and `vibecheck run session-check` asks the whoami of each role before the job
(`tests/test_issue_313_sessions.py`).

`testcase.cross-tenant-write.json` is the same for `PATCH /api/invoices/{id}` (S1: it writes). It needs the invoices in a local
PostgreSQL (`schema.sql`) that the app uses: `InvoicesTwinServer(rows=...)`, as in `tests/test_issue_314_writing_job.py`; the
command below keeps them in memory. `seeds.sql` puts the two seeds back and `seed-count.sql` is the verify query: put both in
the folder of `VIBECHECK_Z3_SQL_DIR` under their hash, and the hashes in the seed manifest (`docs/08 §2.3`).

`testcase.cross-tenant-write-state.json` is that write judged by the row itself too (`state` conditions, `docs/04 §4.2`, #349):
a FAIL is a 200 after which the row of tenant-b is another one, a PASS a 403 or 404 after which it is the same. An app that
answers 200 and changes nothing, or 403 and changes the row, gets no verdict. `invoice-row.sql` is its oracle query
(`Q-invoice-b-row` of the seed manifest): put it in the folder of `VIBECHECK_Z3_SQL_DIR` under its hash
(`tests/test_issue_349_state_oracle.py`).

`testcase.cross-tenant-write-s2.json` is the same as an S2 job, for an app that also writes what `seeds.sql` does not put back:
the whole database is put back. It needs `db_access.snapshot_method: logical_dump` and the app's role in
`db_access.application_roles` of the ROE, a `run restore-drill` and a G5 (`tests/test_issue_317_snapshots.py`).

`testcase.cross-tenant-created.json` makes its own object first (`setup`, `docs/04 §4.2`): tenant-a opens a chat session with
`POST /api/chat/sessions`, and tenant-b asks for its messages by `{created:open_session}` (`tests/test_issue_315_created_ids.py`).

`testcase.cross-tenant-graphql.json` asks over GraphQL: `POST /graphql` knows two documents (`READ_INVOICE` and `SET_AMOUNT` in
`app.py`; it is no GraphQL server, any other document is answered 400). tenant-a reads the invoice of tenant-b with the id in
`variables`; a refusal is a 200 with `errors`, as GraphQL servers answer (`tests/test_issue_315_graphql.py`).
Where the seed manifest puts the seeds back before each trial (`reseed_per_trial`), such a job has one trial and is not reset
between its setup and that trial.

A finding of the white-box phase, confirmed by a test of the same run (`docs/07` MVP1-X1, #363): a tool finding of the
white-box phase (the tests hand one to W1: no scanner runs there) is a cluster, the cluster a seed threat, and the read above a testcase with that cluster as its `source_cluster_id`. The commands,
in their order: `gate approve --gate G2`, `run seed-threats`, `gate approve` for G3 and G4, `run plan-job`, `run execute-job`,
`run adjudicate --cluster … --verdict … --seed-threats …`, `run report`. On the vulnerable app the cluster is
`CONFIRMED_EXECUTABLE` in the report of a `COMPLETED` run (which also leaves the draft of a regression run, `FD-001`, in
`commander-plan.<run>-cmd5.example.json`: #372), on the fixed one `UNCORROBORATED`
(`tests/test_issue_363_b6_white_box.py`; sent by Playwright: `tests/test_issue_363_playwright_run.py`).

Ownership proof (`docs/08 §8.3`): with `INVOICES_WELL_KNOWN_DIR` set, the app serves the file `vibecheck-<engagement id>.txt` of
that folder at `/.well-known/`. The file holds the ownership token of the engagement.
```bash
INVOICES_WELL_KNOWN_DIR=/path/to/folder python3 examples/invoices-app/app.py vulnerable
```
