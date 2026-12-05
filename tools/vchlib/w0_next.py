# SPDX-License-Identifier: Apache-2.0
"""Static App Router and Supabase input facts for MVP-0a."""

import re
from collections import defaultdict
from pathlib import PurePosixPath
from typing import Any

from .w0_text import PUBLIC_ENV_PREFIXES, js_views, line_at

JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_NAME = r"[A-Za-z_][A-Za-z_0-9]*"
_ENV = re.compile(
    rf"""(?<![\w$.])(?:process\s*\.\s*env|import\s*\.\s*meta\s*\.\s*env)\b"""
    rf"""(?:\s*\.\s*(?P<dot>{_NAME})|\s*\[\s*(?P<quote>['"])(?P<bracket>{_NAME})(?P=quote)\s*\])?"""
)
_METHODS = "GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE"
_EXPORTED_FUNCTION = re.compile(rf"\bexport\s+(?:async\s+)?function\s+({_METHODS})\b")
_FUNCTION_PARAMS = re.compile(r"\s*\(")
_EXPORTED_VARIABLES = re.compile(r"\bexport\s+(const|let|var)\s+")
_METHOD_DECLARATOR = re.compile(rf"\s*({_METHODS})\b")
_HANDLER_INITIALIZER = re.compile(
    rf"\s*=\s*(?:async\s*)?(?:function(?:\s+{_NAME})?\s*\(|(?:{_NAME}|\([^()]*\))\s*=>)"
)
_DECLARATION_DELIMITER = re.compile(r"(?m)^[ \t]*(?:export|import|const|let|var|function|class)\b|[][(){},;]")
_ACTION = re.compile(rf"\bexport\s+(?:default\s+)?async\s+function\s+({_NAME})\s*\(")
_SDK = re.compile(r"""(?m)\bimport\s*\{(?P<imports>[^}]+)\}\s*from\s*['"]@supabase/supabase-js['"]""")
_CREATE_CLIENT_IMPORT = re.compile(rf"createClient(?:\s+as\s+({_NAME}))?")
_INTERPOLATION = re.compile(r"(?<!\\)\$\{")
_MIDDLEWARE = re.compile(r"\b(?:export\s+(?:default\s+)?(?:async\s+)?function(?:\s+middleware)?\s*\(|export\s+const\s+middleware\s*=)")
_MIDDLEWARE_PATHS = {"middleware", "src/middleware", "proxy", "src/proxy"}
_MIDDLEWARE_CONFIG = re.compile(r"\bexport\s+const\s+config\s*=\s*\{")
_MATCHER_FIELD = re.compile(r"\s*matcher\s*:")
_OBJECT_SPREAD = re.compile(r"\s*\.\.\.")
_MATCHER = re.compile(r"""\s*matcher\s*:\s*(['"])(?P<path>/[A-Za-z0-9_/-]*)(?::path\*)?\1\s*""")
_APP_SEGMENT = re.compile(rf"\[({_NAME})\]|[A-Za-z0-9_-]+")
_CLIENT_DIRECTIVE = re.compile(r"""^\s*['"]use client['"]\s*;?""")
_SERVER_DIRECTIVE = re.compile(r"""^\s*['"]use server['"]\s*;?""")
_SERVER_DIRECTIVE_ANYWHERE = re.compile(r"""(?:^|[;{\n])\s*['"]use server['"]\s*;?""")
_BAAS_VERBS = {"select": "GET", "insert": "POST", "upsert": "POST", "update": "PATCH", "delete": "DELETE"}
_PAGES_API_ROOTS = (("pages", "api"), ("src", "pages", "api"))
_NEXT_SOURCE_ROOTS = (("app",), ("src", "app"), *_PAGES_API_ROOTS)


def _app_path(parts: tuple[str, ...]) -> str | None:
    segments = []
    for part in parts:
        if re.fullmatch(r"\([A-Za-z0-9_-]+\)", part):
            continue
        match = _APP_SEGMENT.fullmatch(part)
        if not match:
            return None
        segments.append("{" + match[1] + "}" if match[1] else part)
    return "/" + "/".join(segments)


def _app_parts(path: PurePosixPath) -> tuple[str, ...] | None:
    if path.parts[:1] == ("app",):
        return path.parts[1:-1]
    if path.parts[:2] == ("src", "app"):
        return path.parts[2:-1]
    return None


def _pages_api(path: PurePosixPath) -> bool:
    return any(path.parts[:len(root)] == root for root in _PAGES_API_ROOTS)


def is_next_source_directory(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return any(parts[:len(root)] == root or root[:len(parts)] == parts for root in _NEXT_SOURCE_ROOTS)


def is_next_source(path: str) -> bool:
    source = PurePosixPath(path)
    return source.suffix in JS_SUFFIXES and (
        _app_parts(source) is not None or _pages_api(source) or source.with_suffix("").as_posix() in _MIDDLEWARE_PATHS
        or source.stem.startswith("next.config")
    )


def _declarators(code: str, start: int) -> list[tuple[int, int]]:
    """Split declarations at top-level commas, skipping balanced initializer delimiters."""
    spans = []
    depth = 0
    end = len(code)
    for delimiter in _DECLARATION_DELIMITER.finditer(code, start):
        token = delimiter[0]
        if len(token) != 1 or token == ";":
            if depth == 0:
                end = delimiter.start()
                break
        elif token in "([{":
            depth += 1
        elif token in ")]}":
            if depth == 0:
                end = delimiter.start()
                break
            depth -= 1
        elif token == "," and depth == 0:
            spans.append((start, delimiter.start()))
            start = delimiter.end()
    spans.append((start, end))
    return spans


def _route_declarations(code: str) -> list[tuple[str, int, bool]]:
    functions = [
        (match[1], match.start(), _FUNCTION_PARAMS.match(code, match.end()) is not None)
        for match in _EXPORTED_FUNCTION.finditer(code)
    ]
    variables = []
    for declaration in _EXPORTED_VARIABLES.finditer(code):
        for start, end in _declarators(code, declaration.end()):
            match = _METHOD_DECLARATOR.match(code, start, end)
            if match:
                is_handler = declaration[1] == "const" and _HANDLER_INITIALIZER.match(code, match.end(), end) is not None
                variables.append((match[1], match.start(1), is_handler))
    return sorted(functions + variables, key=lambda item: item[1])


def _static_matcher(text: str, code: str) -> re.Match[str] | None:
    config = _MIDDLEWARE_CONFIG.search(code)
    if not config:
        return None
    fields = _declarators(code, config.end())
    if any(_OBJECT_SPREAD.match(code, start, end) for start, end in fields):
        return None
    matcher_fields = [(start, end) for start, end in fields if _MATCHER_FIELD.match(code, start, end)]
    if len(matcher_fields) != 1:
        return None
    start, end = matcher_fields[0]
    return _MATCHER.fullmatch(text, start, end)


def _endpoint(kind: str, method: str, route: str, path: str, line: int, *, writes: bool | None = None) -> dict[str, Any]:
    return {
        "kind": kind, "method": method, "path": route, "file": path, "line": line,
        "auth_required": None, "middleware_refs": [], "writes": writes,
    }


def _baas_endpoints(path: str, text: str, code: str) -> tuple[list[dict[str, Any]], list[int]]:
    sdk_imports = [match["imports"].split(",") for match in _SDK.finditer(text) if code.startswith("import", match.start())]
    constructors = {
        match[1] or "createClient"
        for names in sdk_imports for name in names
        if (match := _CREATE_CLIENT_IMPORT.fullmatch(name.strip())) is not None
    }
    if not constructors:
        return [], []

    alternatives = "|".join(sorted(constructors))
    assignments = re.compile(rf"\b(?:const|let)\s+({_NAME})\s*=\s*(?P<constructor>{alternatives})\s*\(")
    bound = list(assignments.finditer(code))
    bindings = {match[1] for match in bound}
    bound_offsets = {match.start("constructor") for match in bound}
    invocations = re.compile(rf"(?<![\w$.])(?:{alternatives})\s*\(")
    endpoints = []
    unknown = [
        line_at(code, match.start()) for match in invocations.finditer(code)
        if match.start() not in bound_offsets
    ]
    for binding in sorted(bindings):
        # The table argument must be a simple literal and the operation must be known.
        call = re.compile(rf"(?<![\w$.]){re.escape(binding)}\s*\.\s*(?:from|rpc|storage)\b")
        table = re.compile(
            rf"""\.\s*from\s*\(\s*(['"])(?P<table>{_NAME})\1\s*\)\s*\.\s*(?P<verb>{'|'.join(_BAAS_VERBS)})\s*\("""
        )
        for access in call.finditer(code):
            line = line_at(code, access.start())
            dot = code.find(".", access.start(), access.end())
            match = table.match(text, dot)
            if not match:
                unknown.append(line)
                continue
            method = _BAAS_VERBS[match["verb"]]
            endpoints.append(_endpoint("baas_direct", method, f"table:{match['table']}", path, line, writes=method != "GET"))
    return endpoints, unknown


def extract_javascript(files: dict[str, str], *, nextjs: bool, bundle: str | None = None) -> dict[str, Any]:
    endpoints: list[dict[str, Any]] = []
    references: dict[str, list[dict[str, Any]]] = defaultdict(list)
    middleware: list[dict[str, Any]] = []
    matchers: dict[str, tuple[str, bool]] = {}
    blind_spots: list[dict[str, str]] = []
    client_bundle = False
    next_partial = False

    for path, text in sorted(files.items()):
        source_path = PurePosixPath(path)
        if source_path.suffix not in JS_SUFFIXES or path == bundle:
            continue
        uncommented, code, templates = js_views(text)
        for match in _ENV.finditer(uncommented):
            if code[match.start()].isspace():
                continue
            name = match["dot"] or match["bracket"]
            line = line_at(text, match.start())
            if not name:
                blind_spots.append({"kind": "other", "description": f"{path}:{line}: 動態環境變數引用"})
                continue
            location = {"file": path, "line": line}
            if location not in references[name]:
                references[name].append(location)

        for start, template in templates:
            interpolation = _INTERPOLATION.search(template)
            # Conservatively flag possible references after interpolation starts:
            # nested object literals may contain a closing brace before the reference.
            if interpolation and (reference := _ENV.search(template, interpolation.end())):
                line = line_at(text, start + reference.start())
                blind_spots.append({"kind": "other", "description": f"{path}:{line}: 未解析範本字串中的環境變數引用"})
                next_partial |= is_next_source(path)

        if _CLIENT_DIRECTIVE.match(uncommented):
            client_bundle = True
            detected, unknown = _baas_endpoints(path, uncommented, code)
            endpoints.extend(detected)
            for line in unknown:
                blind_spots.append({"kind": "dynamic_route", "description": f"{path}:{line}: 無法靜態辨識 BaaS 呼叫"})

        if not nextjs:
            continue
        if _pages_api(source_path):
            next_partial = True
            blind_spots.append({"kind": "dynamic_route", "description": f"{path}:1: Pages Router API 超出靜態盤點範圍"})
            continue
        parts = _app_parts(source_path)
        route = _app_path(parts) if parts is not None else None
        candidates = []
        if parts is not None and source_path.stem == "route":
            declarations = _route_declarations(code)
            for method, offset, handler in declarations:
                line = line_at(text, offset)
                if route is not None and handler:
                    candidates.append(_endpoint("http", method, route, path, line))
                else:
                    next_partial = True
                    blind_spots.append({"kind": "dynamic_route", "description": f"{path}:{line}: 無法靜態辨識路由處理函式"})
            if not declarations or re.search(r"\bexport\s*(?:\{|\*)", code):
                next_partial = True
                blind_spots.append({"kind": "dynamic_route", "description": f"{path}: 無法靜態辨識所有路由處理函式"})
        if _SERVER_DIRECTIVE_ANYWHERE.search(uncommented):
            actions = [
                _endpoint("server_action", "POST", route, path, line_at(text, match.start()))
                for match in _ACTION.finditer(code)
                if route is not None and source_path.stem == "page" and _SERVER_DIRECTIVE.match(uncommented)
            ]
            if not actions:
                next_partial = True
                blind_spots.append({"kind": "dynamic_route", "description": f"{path}: 無法靜態定位伺服器動作"})
            candidates.extend(actions)
        endpoints.extend(candidates)
        if source_path.with_suffix("").as_posix() in _MIDDLEWARE_PATHS:
            middleware_handler = _MIDDLEWARE.search(code)
            matcher = _static_matcher(uncommented, code)
            if middleware_handler:
                identifier = f"MW-{len(middleware) + 1:03}"
                middleware.append({
                    "middleware_id": identifier, "name": source_path.stem, "file": path,
                    "line": line_at(code, middleware_handler.start()),
                })
                if matcher:
                    matchers[identifier] = (matcher["path"].rstrip("/") or "/", ":path*" in matcher[0])
            if not middleware_handler or not matcher:
                next_partial = True
                blind_spots.append({"kind": "dynamic_route", "description": f"{path}: 未解析中介層或其 matcher"})
        if source_path.stem.startswith("next.config") and re.search(r"\b(?:rewrites|redirects)\b", code):
            next_partial = True
            blind_spots.append({"kind": "dynamic_route", "description": f"{path}: 未展開 rewrites 或 redirects"})

    unique = {}
    for entry in endpoints:
        if entry["kind"] != "baas_direct":
            route = entry["path"]
            entry["middleware_refs"] = [
                identifier for identifier, (prefix, subtree) in matchers.items()
                if route == prefix or (subtree and route.startswith(prefix.rstrip("/") + "/"))
            ]
        key = entry["kind"], entry["method"], entry["path"], entry["file"], entry["line"]
        unique[key] = entry
    return {
        "endpoints": [unique[key] for key in sorted(unique)],
        "env_vars": [
            {"name": name, "public_prefix": name.startswith(PUBLIC_ENV_PREFIXES), "referenced_in": refs}
            for name, refs in sorted(references.items())
        ],
        "middleware": middleware,
        "blind_spots": blind_spots,
        "client_bundle": client_bundle,
        "next_partial": next_partial,
    }
