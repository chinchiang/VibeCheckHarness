# SPDX-License-Identifier: Apache-2.0
"""A2 static inventory acceptance, using the A1 fixtures.

Syntax references used for the controlled inputs:
https://nextjs.org/docs/13/app/building-your-application/routing/route-handlers
https://nextjs.org/docs/app/api-reference/file-conventions/dynamic-routes
https://supabase.com/docs/reference/javascript/select
https://www.postgresql.org/docs/16/sql-altertable.html
https://www.postgresql.org/docs/16/sql-createpolicy.html
"""

import hmac
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from vchlib.canonical import content_hash
from vchlib.w0_inventory import InventoryError, scan_inventory

pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/mvp0a/projects"
SQL = "supabase/migrations/0001_shared_notes.sql"


def scan(root, *, path_blacklist=(), **options):
    return scan_inventory(
        root,
        run_id="run-mvp0a-test",
        repo_commit="0000000",
        generated_at=datetime(2026, 12, 2, tzinfo=timezone.utc),
        hmac_key=b"x" * 32,
        hmac_key_ref="test-only-key",
        path_blacklist=path_blacklist,
        **options,
    )


def validate_schema(name, instance):
    schemas = ROOT / "docs/schemas"
    schema = json.loads((schemas / f"{name}.schema.json").read_text())
    common = json.loads((schemas / "common.schema.json").read_text())
    registry = Registry().with_resource(common["$id"], Resource.from_contents(common))
    Draft202012Validator(schema, registry=registry).validate(instance)


@pytest.mark.parametrize(("case", "rls"), [("findings", False), ("fixed", True), ("empty", None)])
def test_a1_project_inventory_is_schema_valid_and_has_expected_facts(case, rls):
    result = scan(FIXTURES / case)
    inventory = result.inventory
    validate_schema("inventory", inventory)
    validate_schema("redaction-map", result.redaction_map)
    assert inventory["redaction_map_ref"] == content_hash(result.redaction_map)
    assert [item["path"] for item in inventory["files"]] == sorted(
        p.relative_to(FIXTURES / case).as_posix() for p in (FIXTURES / case).rglob("*") if p.is_file()
    )
    if case == "empty":
        assert not inventory["db"]["tables"] and not inventory["env_vars"] and not inventory["endpoints"]
        return
    table, = inventory["db"]["tables"]
    assert (table["schema"], table["name"], table["rls_enabled"]) == ("public", "shared_notes", rls)
    assert table["source"] == {"file": SQL, "line": 1}
    endpoint, = inventory["endpoints"]
    assert (endpoint["kind"], endpoint["method"], endpoint["path"]) == ("baas_direct", "GET", "table:shared_notes")
    assert (endpoint["file"], endpoint["line"], endpoint["auth_required"]) == ("app/page.tsx", 6, None)
    name = "NEXT_PUBLIC_SUPABASE_ANON_KEY" if rls else "NEXT_PUBLIC_NOTES_SERVICE_ROLE_KEY"
    assert inventory["env_vars"] == [
        {"name": name, "public_prefix": True, "referenced_in": [{"file": "app/page.tsx", "line": 5}]}
    ]
    if rls:
        policy, = table["policies"]
        assert (policy["name"], policy["command"], policy["roles"]) == ("owner_reads_notes", "SELECT", ["authenticated"])


def test_later_multiline_rls_changes_ignore_comments_and_string_literals(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "findings", target)
    later = target / "supabase/migrations/0002_rls.sql"
    later.write_text(
        "ALTER TABLE public.shared_notes ENABLE ROW\nLEVEL SECURITY;\n"
        "-- ALTER TABLE public.shared_notes DISABLE ROW LEVEL SECURITY;\n"
        "SELECT 'ALTER TABLE public.shared_notes DISABLE ROW LEVEL SECURITY;';\n"
        "SELECT E'escaped \\' ; ALTER TABLE public.shared_notes DISABLE ROW LEVEL SECURITY;';\n"
    )
    assert scan(target).inventory["db"]["tables"][0]["rls_enabled"] is True
    with later.open("a") as sql:
        sql.write("ALTER TABLE public.shared_notes\nDISABLE ROW LEVEL SECURITY;\n")
    assert scan(target).inventory["db"]["tables"][0]["rls_enabled"] is False


def test_unsupported_sql_cannot_report_a_known_rls_state(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "fixed", target)
    later = target / "supabase/migrations/0002_dynamic.sql"
    later.write_text("DO $$ BEGIN NULL; END $$;")
    inventory = scan(target).inventory
    assert inventory["db"]["tables"][0]["rls_enabled"] is None
    assert any(
        spot["kind"] == "other" and "0002_dynamic.sql:1" in spot["description"] for spot in inventory["blind_spots"]
    )


def test_inventory_is_relocatable_and_does_not_emit_secret_values(tmp_path, monkeypatch, capsys):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "findings", target)
    (target / ".env.local").write_text("PASSWORD=TEST-ONLY-PRIVATE-ENV")
    (target / "app" / "route.ts").write_text(
        'export function GET() { const password = "TEST-ONLY-PRIVATE-ROUTE"; return new Response(); }\n'
    )
    first = scan(target)
    monkeypatch.chdir(tmp_path)
    second = scan(Path("repo"))
    assert first == second
    captured = capsys.readouterr()
    published = json.dumps([first.inventory, first.redaction_map]) + captured.out + captured.err
    for value in ("VCH_FIXTURE_ONLY_NONCREDENTIAL_FINDINGS", "TEST-ONLY-PRIVATE-ROUTE", "TEST-ONLY-PRIVATE-ENV", str(tmp_path)):
        assert value not in published
    entries = first.redaction_map["entries"]
    assert {entry["file"] for entry in entries} == {"app/route.ts", "prebuilt/client.js"}
    route_entry = next(entry for entry in entries if entry["file"] == "app/route.ts")
    source = (target / route_entry["file"]).read_text().splitlines()[route_entry["line"] - 1]
    value = source[route_entry["col_start"] - 1:route_entry["col_end"]]
    assert value == "TEST-ONLY-PRIVATE-ROUTE"
    assert route_entry["value_hmac"] == "hmac-sha256:" + hmac.digest(b"x" * 32, value.encode(), "sha256").hex()
    env_file = next(item for item in first.inventory["files"] if item["path"] == ".env.local")
    assert env_file["excluded"] and env_file["exclude_reason"] == "path_blacklist"


def test_routes_and_blind_spots_use_relative_locations(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    route = target / "app/(group)/notes/[id]/route.ts"
    route.parent.mkdir(parents=True)
    route.write_text("export async function GET() {}\n")
    broken = target / "app/dynamic/route.ts"
    broken.parent.mkdir()
    broken.write_text("export { handler as GET } from './handlers';\n")
    (target / "middleware.ts").write_text(
        'export function middleware() {}\nexport const config = { matcher: "/notes/:path*" };\n'
    )
    inventory = scan(target).inventory
    assert [(item["method"], item["path"], item["file"]) for item in inventory["endpoints"]] == [
        ("GET", "/notes/{id}", "app/(group)/notes/[id]/route.ts")
    ]
    assert inventory["frameworks"][0]["support"] == "partial"
    assert any("app/dynamic/route.ts" in item["description"] for item in inventory["blind_spots"])
    assert inventory["endpoints"][0]["middleware_refs"] == ["MW-001"]


def test_symlinks_and_path_blacklist_are_not_parsed(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    outside = tmp_path / "outside.ts"
    outside.write_text("export function GET() { return process.env.OUTSIDE_ONLY; }")
    (target / "app/route.ts").symlink_to(outside)
    (target / ".github/secrets").mkdir(parents=True)
    (target / ".github/secrets/route.ts").write_text("process.env.BLOCKED_ONLY")
    result = scan(target)
    assert not result.inventory["endpoints"] and not result.inventory["env_vars"]
    assert not result.redaction_map["entries"]
    assert next(item for item in result.inventory["files"] if item["path"] == "app/route.ts")["excluded"]


def test_malformed_inputs_and_failures_do_not_echo_source_or_absolute_path(tmp_path, capsys):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    (target / "package.json").write_text('{"password": "A2-PRIVATE-FIXTURE-VALUE", invalid')
    inventory = scan(target).inventory
    assert any("package.json" in spot["description"] for spot in inventory["blind_spots"])
    with pytest.raises(InventoryError) as failure:
        scan(tmp_path / "PRIVATE-PATH-DO-NOT-ECHO")
    captured = capsys.readouterr()
    published = str(failure.value) + json.dumps(inventory) + captured.out + captured.err
    for unsafe in ("A2-PRIVATE-FIXTURE-VALUE", "PRIVATE-PATH-DO-NOT-ECHO", str(tmp_path)):
        assert unsafe not in published


@pytest.mark.parametrize("value", ["secret", "public", "table"])
def test_short_redacted_values_do_not_collide_with_fixed_output_fields(tmp_path, value):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "fixed", target)
    (target / "app/route.ts").write_text(f'export function GET() {{ const password = "{value}"; }}\n')
    try:
        result = scan(target)
    except InventoryError as error:
        pytest.fail(str(error))
    entry, = result.redaction_map["entries"]
    assert entry["kind"] == "secret"
    assert entry["value_hmac"] == "hmac-sha256:" + hmac.digest(b"x" * 32, value.encode(), "sha256").hex()
    assert any(item["kind"] == "http" and item["path"] == "/" for item in result.inventory["endpoints"])


def test_single_character_secret_does_not_collide_with_generated_metadata(tmp_path):
    (tmp_path / "src.ts").write_text('const password = "a";\n', encoding="utf-8")

    result = scan(tmp_path)

    assert result.redaction_map["hash_alg"] == "hmac-sha256"
    entry, = result.redaction_map["entries"]
    assert entry["value_hmac"] == "hmac-sha256:" + hmac.digest(b"x" * 32, b"a", "sha256").hex()


def test_redacted_value_in_a_source_path_still_fails_closed(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    route = target / "app/ab/route.ts"
    route.parent.mkdir()
    route.write_text('export function GET() { const password = "a"; }\n')
    with pytest.raises(InventoryError, match="盤點產物含有已偵測的遮罩資料"):
        scan(target)


def test_redacted_value_in_derived_route_stops_inventory_publication(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    route = target / "app" / "foo" / "(group)" / "bar" / "route.ts"
    route.parent.mkdir(parents=True)
    route.write_text('export function GET() { const password = "foo/bar"; }\n', encoding="utf-8")

    with pytest.raises(InventoryError, match="盤點產物含有已偵測的遮罩資料"):
        scan(target)


def test_route_exports_are_classified_individually(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    (target / "app/route.ts").write_text(
        "export const GET = () => new Response();\n"
        "export const POST: Handler = handler;\n"
        "export const DELETE = 42;\n"
    )
    inventory = scan(target).inventory
    assert [endpoint["method"] for endpoint in inventory["endpoints"]] == ["GET"]
    assert inventory["frameworks"][0]["support"] == "partial"
    assert any("app/route.ts:2" in item["description"] for item in inventory["blind_spots"])
    assert any("app/route.ts:3" in item["description"] for item in inventory["blind_spots"])


def test_unread_route_downgrades_next_support(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    route = target / "app/route.ts"
    route.write_text("export function GET() {}\n")
    with route.open("ab") as source:
        source.truncate(2 * 1024 * 1024 + 1)
    inventory = scan(target).inventory
    assert not inventory["endpoints"]
    assert inventory["frameworks"][0]["support"] == "partial"
    assert any("app/route.ts" in item["description"] for item in inventory["blind_spots"])


def test_supabase_create_client_import_alias_preserves_table_endpoint(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "fixed", target)
    source = target / "app/page.tsx"
    source.write_text(source.read_text().replace("import { createClient }", "import { createClient as makeClient }")
                      .replace("= createClient(", "= makeClient("))
    endpoints = scan(target).inventory["endpoints"]
    assert [(item["kind"], item["path"], item["line"]) for item in endpoints] == [("baas_direct", "table:shared_notes", 6)]


@pytest.mark.parametrize("source", [
    "const label = `note ${process.env.NEXT_PUBLIC_LABEL}`;",
    "const label = `note ${format({ style: 1 }, process.env.NEXT_PUBLIC_LABEL)}`;",
])
def test_unparsed_template_environment_reference_adds_a_located_blind_spot(tmp_path, source):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    (target / "app/page.tsx").write_text(source + "\n")
    inventory = scan(target).inventory
    assert any(
        item["kind"] == "other" and "app/page.tsx:1" in item["description"] and "環境變數" in item["description"]
        for item in inventory["blind_spots"]
    )
    assert inventory["frameworks"][0]["support"] == "partial"


def test_route_inventory_ignores_regex_literal_text(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    (target / "app/route.ts").write_text(
        "const note = /export function POST()/;\n"
        "export function GET() { return new Response(note.source); }\n"
    )
    inventory = scan(target).inventory
    assert [(entry["method"], entry["line"]) for entry in inventory["endpoints"]] == [("GET", 2)]
    assert inventory["blind_spots"] == []


def test_excluded_app_directory_is_a_blind_spot_without_reading_its_contents(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    route = target / "app/private/route.ts"
    route.parent.mkdir()
    route.write_text("export function GET() { return process.env.PRIVATE_DIRECTORY; }\n")
    inventory = scan(target, path_blacklist=("app/private/**",)).inventory
    assert not inventory["endpoints"] and not inventory["env_vars"]
    assert all(item["path"] != "app/private/route.ts" for item in inventory["files"])
    assert inventory["frameworks"][0]["support"] == "partial"
    assert any("app/private/" in item["description"] for item in inventory["blind_spots"])


def test_grouped_route_exports_include_all_declared_handlers(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    (target / "app/route.ts").write_text(
        'export const GET = () => new Response("a", { status: 200 }),\n'
        '  POST = function () { return new Response("b"); };\n'
    )
    inventory = scan(target).inventory
    assert [(entry["method"], entry["line"]) for entry in inventory["endpoints"]] == [("GET", 1), ("POST", 2)]
    assert inventory["blind_spots"] == []


@pytest.mark.parametrize("extra", ["", 'const example = { matcher: "/" };\n'])
def test_dynamic_middleware_matcher_does_not_bind_a_static_route(tmp_path, extra):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    (target / "app/route.ts").write_text("export function GET() {}\n")
    (target / "middleware.ts").write_text(
        extra + 'export function middleware() {}\n'
        'export const config = { matcher: "/" + suffix };\n'
    )
    inventory = scan(target).inventory
    assert inventory["endpoints"][0]["middleware_refs"] == []
    assert inventory["frameworks"][0]["support"] == "partial"
    assert any(item["kind"] == "dynamic_route" and "middleware.ts" in item["description"] for item in inventory["blind_spots"])


@pytest.mark.parametrize("route_path", ["pages/api/health.ts", "src/pages/api/health.ts"])
def test_pages_router_api_adds_a_located_blind_spot(tmp_path, route_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "empty", target)
    route = target / route_path
    route.parent.mkdir(parents=True)
    route.write_text("export default function handler() {}\n")
    inventory = scan(target).inventory
    assert inventory["frameworks"][0]["support"] == "partial"
    assert any(route_path in item["description"] for item in inventory["blind_spots"])


def test_unbound_supabase_call_is_a_blind_spot_even_when_one_client_is_bound(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(FIXTURES / "fixed", target)
    source = target / "app/page.tsx"
    with source.open("a") as page:
        page.write("\nfunction otherQuery(url, key) {\n  return createClient(url, key).from('tags').select();\n}\n")
    inventory = scan(target).inventory
    assert [entry["path"] for entry in inventory["endpoints"]] == ["table:shared_notes"]
    assert any(
        item["kind"] == "dynamic_route" and "app/page.tsx:14" in item["description"]
        for item in inventory["blind_spots"]
    )


@pytest.mark.parametrize("provenance", [None, "prebuilt/provenance.json"])
def test_only_the_declared_bundle_is_left_to_the_bundle_check(tmp_path, provenance):
    # prebuilt/ is a fixture convention, not a rule: only the artifact a provenance record names is skipped here
    # (W1 analyses it); every other committed script is ordinary source.
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / "findings", root)
    (root / "prebuilt/config.js").write_text("export const flag = process.env.NEXT_PUBLIC_SIBLING_FLAG;\n")
    with (root / "prebuilt/client.js").open("a") as bundle:
        bundle.write("export const inlined = process.env.NEXT_PUBLIC_BUNDLE_FLAG;\n")

    inventory = scan(root, build_provenance=provenance).inventory
    references = {env["name"]: {item["file"] for item in env["referenced_in"]} for env in inventory["env_vars"]}
    assert references.get("NEXT_PUBLIC_SIBLING_FLAG") == {"prebuilt/config.js"}
    generated = [spot for spot in inventory["blind_spots"] if spot["kind"] == "generated_code"]
    if provenance is None:
        assert references.get("NEXT_PUBLIC_BUNDLE_FLAG") == {"prebuilt/client.js"}
        assert generated == []
    else:
        assert "NEXT_PUBLIC_BUNDLE_FLAG" not in references
        # the skipped artifact is reported, so an unparsed script never disappears from the inventory silently
        assert generated == [{
            "kind": "generated_code",
            "description": "prebuilt/client.js: 來源紀錄指定的前端產物，交由 W1 檢查，未抽取環境變數、端點與 BaaS 呼叫",
        }]


def test_a_declared_bundle_missing_from_the_snapshot_is_not_reported_as_skipped(tmp_path):
    # Nothing was left unparsed, so there is no generated-code blind spot to report.
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / "findings", root)
    record = root / "prebuilt/provenance.json"
    record.write_text(record.read_text(encoding="utf-8").replace('"prebuilt/client.js"', '"prebuilt/missing.js"'),
                      encoding="utf-8")

    inventory = scan(root, build_provenance="prebuilt/provenance.json").inventory
    assert [spot for spot in inventory["blind_spots"] if spot["kind"] == "generated_code"] == []


# ================================================================ R13: values recognised by their own shape
# Built at run time so that no scanner mistakes these synthetic strings for live credentials.
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "yb2xlIjoic2VydmljZV9yb2xlIn0", "c2lnbmF0dXJlLXN5bnRoZXRpYy0wMDAx"))
SHAPED = {
    "connection-string": ("const url = 'postgres://app:{}@db.internal:5432/app';\n", "Tr0ub4dor-3xample"),
    "jwt": ("const headers = {{ Authorization: 'Bearer {}' }};\n", JWT),
    "token-prefix": ("const client = connect('{}');\n", "AK" + "IA" + "Q3EXAMPLE7SYNTH0"),
}


@pytest.mark.parametrize("detector", sorted(SHAPED))
def test_a_value_with_a_secret_shape_is_redacted_under_any_name(tmp_path, detector):
    """Only a quoted value under a sensitive name, or a PEM key, was detected: a password inside a connection string, a
    bare JWT and a prefixed service key reached the inventory and the report unmasked (2026-12-07 review R13)."""
    template, value = SHAPED[detector]
    (tmp_path / "src.ts").write_text(template.format(value), encoding="utf-8")
    try:
        result = scan(tmp_path)
    except InventoryError as error:
        pytest.fail(str(error))
    entries = result.redaction_map["entries"]
    assert [(entry["detector"], entry["kind"]) for entry in entries] == [(f"w0:{detector}", "secret")], entries
    assert entries[0]["value_hmac"] == "hmac-sha256:" + hmac.digest(b"x" * 32, value.encode(), "sha256").hex()
    assert entries[0]["col_end"] - entries[0]["col_start"] + 1 == len(value)      # the value, not the text around it
    validate_schema("redaction-map", result.redaction_map)


@pytest.mark.parametrize("prefix", ["gh" + "p_" + "a1B2" * 9, "github" + "_pat_" + "a1B2_" * 8, "sk" + "_live_" + "a1B2" * 4,
                                    "xo" + "xb-" + "1234567890-abcdef"])
def test_each_prefixed_service_key_is_redacted(tmp_path, prefix):
    (tmp_path / "src.ts").write_text(f"const client = connect('{prefix}');\n", encoding="utf-8")
    entries = scan(tmp_path).redaction_map["entries"]
    assert [entry["detector"] for entry in entries] == ["w0:token-prefix"], entries
    assert entries[0]["value_hmac"] == "hmac-sha256:" + hmac.digest(b"x" * 32, prefix.encode(), "sha256").hex()


@pytest.mark.parametrize("source", [
    "const url = `postgres://app:${process.env.DB_PASS}@db.internal/app`;\n",        # a placeholder is not a value
    "const url = 'postgres://app:<password>@db.internal/app';\n",
    "const url = 'https://example.com:8443/path?to=a@b';\n",                         # a port, then a path
    f"const NEXT_PUBLIC_SUPABASE_ANON_KEY = '{JWT}';\n",                             # public by design
    "const label = 'eyJ.eyJ.short';\nconst id = 'AKIA-not-a-key';\n",
])
def test_a_placeholder_or_a_public_key_is_not_redacted(tmp_path, source):
    (tmp_path / "src.ts").write_text(source, encoding="utf-8")
    assert scan(tmp_path).redaction_map["entries"] == []
