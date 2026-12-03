# SPDX-License-Identifier: Apache-2.0
"""Static facts from the MVP-0a subset of PostgreSQL migrations."""

import re
from typing import Any

from .w0_text import blank, line_at

_IDENT = r'(?:[A-Za-z_]\w*|"[A-Za-z_]\w*")'
_TABLE = rf'{_IDENT}(?:\s*\.\s*{_IDENT})?'
_CREATE = re.compile(rf"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<table>{_TABLE})\s*\(.*\)\s*$", re.I | re.S)
_RLS = re.compile(rf"ALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>{_TABLE})\s+(ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY\s*$", re.I)
_POLICY = re.compile(
    rf"CREATE\s+POLICY\s+(?P<name>{_IDENT})\s+ON\s+(?P<table>{_TABLE})"
    rf"(?:\s+AS\s+(?:PERMISSIVE|RESTRICTIVE))?(?:\s+FOR\s+(?P<command>ALL|SELECT|INSERT|UPDATE|DELETE))?"
    rf"(?:\s+TO\s+(?P<roles>{_IDENT}(?:\s*,\s*{_IDENT})*))?(?=\s+(?:USING|WITH\s+CHECK)\b|\s*$)",
    re.I,
)
_SQL_MARKER = re.compile(r"""--|/\*|\b[eE]'|'|"|\$(?:[A-Za-z_]\w*)?\$""")
_BLOCK_MARKER = re.compile(r"/\*|\*/")
_STRING = re.compile(r"'(?:[^']|'')*'")
_ESCAPED_STRING = re.compile(r"[eE]'(?:[^'\\]|\\[\s\S]|'')*'")
_QUOTED_NAME = re.compile(r'"(?:[^"]|"")*"')


def _block_end(text: str, start: int) -> int | None:
    depth = 1
    for marker in _BLOCK_MARKER.finditer(text, start + 2):
        depth += 1 if marker[0] == "/*" else -1
        if not depth:
            return marker.end()
    return None


def _sql_code(text: str) -> tuple[str, bool]:
    """Preserve offsets while masking comments and literals before splitting statements."""
    parts = []
    cursor = 0
    while marker := _SQL_MARKER.search(text, cursor):
        start, stop = marker.span()
        delimiter = marker[0]
        parts.append(text[cursor:start])
        end: int | None
        if delimiter == "--":
            newline = text.find("\n", stop)
            end = len(text) if newline < 0 else newline
        elif delimiter == "/*":
            end = _block_end(text, start)
        elif delimiter.endswith("'") or delimiter == '"':
            quote_pattern = _QUOTED_NAME if delimiter == '"' else _STRING if delimiter == "'" else _ESCAPED_STRING
            quoted = quote_pattern.match(text, start)
            end = quoted.end() if quoted else None
        else:
            close = text.find(delimiter, stop)
            end = None if close < 0 else close + len(delimiter)
        if end is None:
            parts.append(blank(text[start:]))
            return "".join(parts), False
        value = text[start:end]
        parts.append(value if delimiter == '"' and re.fullmatch(_IDENT, value) else blank(value))
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts), True


def _identifier(value: str) -> str:
    return value[1:-1] if value.startswith('"') else value.lower()


def _table_name(value: str) -> tuple[str, str]:
    names = [_identifier(part.strip()) for part in value.split(".")]
    return (names[0], names[1]) if len(names) == 2 else ("public", names[0])


def extract_postgres(migrations: dict[str, str]) -> tuple[list[dict[str, Any]], list[str]]:
    tables: dict[tuple[str, str], dict[str, Any]] = {}
    blind_spots = []
    for path, text in sorted(migrations.items()):
        code, complete = _sql_code(text)
        if not complete:
            blind_spots.append(f"{path}: 無法解析完整的 SQL 字面值或註解")
        offset = 0
        for statement in code.split(";"):
            sql = statement.strip()
            line = line_at(code, offset + len(statement) - len(statement.lstrip()))
            offset += len(statement) + 1
            if not sql:
                continue
            source = {"file": path, "line": line}
            if match := _CREATE.fullmatch(sql):
                schema, name = _table_name(match["table"])
                tables.setdefault((schema, name), {
                    "schema": schema, "name": name, "rls_enabled": False, "source": source, "policies": [],
                })
                continue
            if (match := _RLS.fullmatch(sql)) and (table := tables.get(_table_name(match["table"]))) is not None:
                table["rls_enabled"] = match[2].upper() == "ENABLE"
                continue
            if (match := _POLICY.match(sql)) and (table := tables.get(_table_name(match["table"]))) is not None:
                table["policies"].append({
                    "name": _identifier(match["name"]), "command": (match["command"] or "ALL").upper(),
                    "roles": [_identifier(role.strip()) for role in (match["roles"] or "public").split(",")],
                    "source": source,
                })
                continue
            if not re.match(r"SELECT\s*$|(?:INSERT|UPDATE|DELETE)\b", sql, re.I):
                blind_spots.append(f"{path}:{line}: SQL 敘述超出靜態盤點範圍")
    ordered = []
    for index, (_, data) in enumerate(sorted(tables.items()), 1):
        if blind_spots:
            data["rls_enabled"] = None
        ordered.append({"table_id": f"TBL-{index:03}", **data})
    return ordered, blind_spots
