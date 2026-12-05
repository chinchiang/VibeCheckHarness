# SPDX-License-Identifier: Apache-2.0
"""Offsets shared by the W0 static extractors."""

import re

PUBLIC_ENV_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "EXPO_PUBLIC_", "PUBLIC_")
PUBLIC_ENV_SUFFIXES = ("_SUPABASE_ANON_KEY", "_FIREBASE_API_KEY", "_PUBLISHABLE_KEY", "_SITE_KEY", "_CLIENT_ID")

_JS_LEXEME = re.compile(
    r"""(?P<comment>//[^\n]*|/\*[\s\S]*?(?:\*/|\Z))"""
    r"""|(?P<string>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\x60(?:\\[\s\S]|[^\x60\\])*\x60)"""
    r"""|(?P<slash>/)"""
)
_REGEX_LITERAL = re.compile(r"/(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\]\\\r\n])*\]|[^/\\[\r\n])+/[A-Za-z]*")
_REGEX_PREFIX = re.compile(r"(?:^|[=(,:;[!&|?{}]|\b(?:return|throw|case|yield))$")


def blank(value: str) -> str:
    return "".join("\n" if char == "\n" else " " for char in value)


def line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def js_views(text: str) -> tuple[str, str, list[tuple[int, str]]]:
    """Return offset-preserving views and templates outside comments and regex literals."""
    templates: list[tuple[int, str]] = []
    without_comments: list[str] = []
    code: list[str] = []
    cursor = 0
    previous = ""
    while token := _JS_LEXEME.search(text, cursor):
        start, end = token.span()
        between = text[cursor:start]
        without_comments.append(between)
        code.append(between)
        if between.rstrip():
            previous = between.rstrip()[-32:]
        value = token[0]
        if token["comment"]:
            value = blank(value)
            code_value = value
        elif token["string"]:
            if value.startswith("\x60"):
                templates.append((start, value))
            code_value = blank(value)
            previous = "value"
        elif _REGEX_PREFIX.search(previous) and (literal := _REGEX_LITERAL.match(text, start)):
            end = literal.end()
            value = blank(literal[0])
            code_value = value
            previous = "value"
        else:
            code_value = value
            previous = "/"
        without_comments.append(value)
        code.append(code_value)
        cursor = end
    tail = text[cursor:]
    return "".join(without_comments) + tail, "".join(code) + tail, templates
