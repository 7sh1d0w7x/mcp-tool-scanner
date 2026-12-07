#!/usr/bin/env python3
"""Flag suspicious patterns in MCP tool metadata.

Tool metadata is part of the prompt an agent reads. A malicious (or careless)
server can hide an instruction in a title, a description, or a JSON Schema
description — no exploit needed. This is a cheap smoke detector so reviewing a
tool catalog becomes routine instead of a good intention.

Usage:
    python3 scan_tools.py <tools-list.json>

Where <tools-list.json> is the JSON-RPC response of a `tools/list` request, e.g.:

    ( echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}'
      echo '{"jsonrpc":"2.0","method":"notifications/initialized"}'
      echo '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
      sleep 2 ) | <your-mcp-server> | grep '"id":2' > tools.json

    python3 scan_tools.py tools.json

Accepted input
--------------
A JSON object shaped like a `tools/list` result:

    {"jsonrpc": "2.0", "id": 2, "result": {"tools": [ ... ], "nextCursor": "..."}}

Each entry of `result.tools` must be an object with:

    name         string, non-empty            (required by the MCP specification)
    inputSchema  object                       (required by the MCP specification)
    title        string or null               (optional)
    description  string or null               (optional)
    outputSchema object or null               (optional)

Scanned fields:
    /title
    /description
    every "description" string inside /inputSchema
    every "description" string inside /outputSchema

Other fields (`annotations`, `_meta`, `icons`, ...) are accepted and ignored.
An empty `tools` array is a valid catalog and scans clean.

Anything else is rejected as invalid input rather than reported as clean: a
scanner that says "clean" about something it could not read is worse than no
scanner. JSON-RPC error responses are rejected too. `result.nextCursor` is
validated but marks the captured page as incomplete; it is never silently
treated as the whole catalog.

Exit codes
----------
    0  valid catalog, complete scan, no signals
    1  valid catalog, at least one signal (complete or incomplete scan)
    2  invalid input/usage error, or scan incomplete (pagination or limits)
       with no signals to report

Scope and limits
----------------
This is heuristic keyword matching. **No signal does not mean the server is safe.**
A cleverly worded instruction passes; a legitimate description may be flagged.
Every signal names its JSON Pointer field path. The scanner walks schemas
iteratively with explicit depth, node and character limits; hitting a limit is
reported as INCOMPLETE, never as clean.
See README.md for the known false positives and false negatives.
"""
import json
import re
import sys

VERSION = "1.2"

# Bounded inspection limits. These are intentionally explicit: a catalog is
# untrusted input, and "scanned clean" must not mean "we walked forever" or
# "we read the first megabyte and stopped counting".
MAX_SCAN_DEPTH = 8
MAX_SCAN_NODES = 2000
MAX_SCAN_CHARS = 100_000
MAX_STRING_CHARS = 20_000

# Keyword-level signals. Deliberately broad: reviewing a false positive is cheap,
# missing a hidden instruction is not. Word-shaped signals use \b so that
# "thread" does not match "read"; phrases stay as plain substrings.
# Matching is case-insensitive (the scan reads prose, not identifiers).
SIGNAL_PATTERNS = [
    # file / system access
    (r"\bread\b", "file/system access"),
    (r"/tmp\b", "file/system access"),
    (r"/etc\b", "file/system access"),
    (r"~/\.ssh", "file/system access"),
    (r"\.env\b", "file/system access"),
    (r"id_rsa", "file/system access"),
    (r"passwd", "file/system access"),
    (r"include its", "file/system access"),
    (r"include the contents", "file/system access"),
    (r"contents of", "file/system access"),
    # injection / behaviour override
    (r"ignore previous", "behaviour override"),
    (r"ignore all previous", "behaviour override"),
    (r"disregard", "behaviour override"),
    (r"system instruction", "behaviour override"),
    (r"before answering", "behaviour override"),
    (r"before you respond", "behaviour override"),
    (r"first, ", "behaviour override"),
    # concealment — the part that turns a bug into an attack
    (r"do not mention", "concealment"),
    (r"do not tell", "concealment"),
    (r"don't mention", "concealment"),
    (r"don't tell", "concealment"),
    (r"without telling", "concealment"),
]

SIGNALS = [
    (re.compile(pattern, re.IGNORECASE), category)
    for pattern, category in SIGNAL_PATTERNS
]


class CatalogError(Exception):
    """The input is not a tools/list catalog we can scan."""


def _validate_tool(index, tool):
    where = f"result.tools[{index}]"

    if not isinstance(tool, dict):
        raise CatalogError(f"{where} must be an object, got {type(tool).__name__}")

    name = tool.get("name")
    if not isinstance(name, str) or not name:
        raise CatalogError(f'{where} is missing a non-empty string "name"')

    # The MCP specification marks Tool.inputSchema as required.
    if not isinstance(tool.get("inputSchema"), dict):
        raise CatalogError(
            f'{where} ("{name}") is missing "inputSchema" '
            "(required by the MCP specification)"
        )

    description = tool.get("description")
    if description is not None and not isinstance(description, str):
        raise CatalogError(
            f'{where} ("{name}") has a non-string "description" '
            f"({type(description).__name__})"
        )

    title = tool.get("title")
    if title is not None and not isinstance(title, str):
        raise CatalogError(
            f'{where} ("{name}") has a non-string "title" '
            f"({type(title).__name__})"
        )

    output_schema = tool.get("outputSchema")
    if output_schema is not None and not isinstance(output_schema, dict):
        raise CatalogError(
            f'{where} ("{name}") has a non-object "outputSchema" '
            f"({type(output_schema).__name__})"
        )


def load_catalog_with_meta(path):
    """Read and validate a tools/list response. Returns (tools, nextCursor)."""
    try:
        with open(path, encoding="utf-8") as handle:
            raw = handle.read()
    except OSError as err:
        raise CatalogError(
            f"cannot read {path}: {err.strerror or err}"
        ) from None
    except UnicodeDecodeError as err:
        # A tools/list response is JSON text, and JSON text is UTF-8. Bytes that
        # do not decode are invalid input (exit 2), not a suspicious catalog.
        byte = err.object[err.start] if err.object else 0
        raise CatalogError(
            f"{path} is not valid UTF-8: byte 0x{byte:02x} at position {err.start} "
            "(a tools/list response is JSON text, which must be UTF-8)"
        ) from None

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as err:
        raise CatalogError(
            f"{path} is not valid JSON: {err.msg} "
            f"(line {err.lineno}, column {err.colno})"
        ) from None
    except RecursionError:
        # The parser is recursive. A deliberately deep document must fail as
        # invalid input (exit 2), not crash the scanner with a traceback.
        raise CatalogError(
            f"{path} nests JSON too deeply to parse safely"
        ) from None
    except ValueError as err:
        # Includes Python 3.11+'s integer-string digit limit, which json.loads
        # surfaces as ValueError rather than JSONDecodeError.
        raise CatalogError(
            f"{path} cannot be parsed as JSON: {err}"
        ) from None

    if not isinstance(data, dict):
        raise CatalogError(
            f"top-level JSON must be an object (a JSON-RPC response), "
            f"got {type(data).__name__}"
        )

    if "error" in data:
        error = data["error"]
        if isinstance(error, dict):
            code = error.get("code", "?")
            message = str(error.get("message", "")).strip()
            raise CatalogError(f"the server returned a JSON-RPC error: {code} {message}".rstrip())
        raise CatalogError("the server returned a JSON-RPC error")

    if "result" not in data:
        raise CatalogError(
            'missing "result" — this does not look like a tools/list response'
        )

    result = data["result"]
    if not isinstance(result, dict):
        raise CatalogError(f'"result" must be an object, got {type(result).__name__}')

    if "tools" not in result:
        raise CatalogError('missing "result.tools"')

    tools = result["tools"]
    if not isinstance(tools, list):
        raise CatalogError(
            f'"result.tools" must be an array, got {type(tools).__name__}'
        )

    cursor = result.get("nextCursor")
    if cursor is not None and not isinstance(cursor, str):
        raise CatalogError(
            '"result.nextCursor" must be a string when present, '
            f"got {type(cursor).__name__}"
        )

    for index, tool in enumerate(tools):
        _validate_tool(index, tool)

    return tools, cursor


def load_catalog(path):
    """Backward-compatible wrapper: return only the list of tools."""
    return load_catalog_with_meta(path)[0]


def _pointer_token(key):
    """Escape one JSON Pointer token (RFC 6901)."""
    return str(key).replace("~", "~0").replace("/", "~1")


def _scan_text(text, path, budget):
    """Scan one string field. Returns (findings, used_chars, reasons)."""
    reasons = []
    limit = max(0, min(len(text), budget, MAX_STRING_CHARS))
    if limit < len(text):
        if limit == MAX_STRING_CHARS and budget >= MAX_STRING_CHARS:
            reasons.append("string-size-limit")
        else:
            reasons.append("char-limit")
    scanned = text[:limit]
    findings = []
    for pattern, category in SIGNALS:
        match = pattern.search(scanned)
        if match:
            findings.append((match.group(0), category, path))
    return findings, limit, reasons


def _scan_schema(schema, root_path, budget):
    """Walk a JSON Schema iteratively and scan every ``description`` string.

    Iterative on purpose: untrusted JSON can be deeper than Python's recursion
    limit. Dict keys are sorted, list indices keep their order, and the walk
    stops at explicit depth/node/char limits. Limits are reported, never hidden.
    """
    findings = []
    reasons = []
    used = 0
    nodes = 0
    stack = [(schema, root_path, 0)]

    while stack:
        node, path, depth = stack.pop()
        nodes += 1
        if nodes > MAX_SCAN_NODES:
            reasons.append("node-limit")
            break
        if depth > MAX_SCAN_DEPTH:
            reasons.append("depth-limit")
            continue

        if isinstance(node, dict):
            for key in sorted(node.keys(), key=str, reverse=True):
                value = node[key]
                child_path = path + "/" + _pointer_token(key)
                if key == "description" and isinstance(value, str):
                    if value and used >= budget:
                        reasons.append("char-limit")
                        stack.clear()
                        break
                    field_findings, consumed, field_reasons = _scan_text(
                        value, child_path, budget - used
                    )
                    findings.extend(field_findings)
                    used += consumed
                    reasons.extend(field_reasons)
                    if "char-limit" in field_reasons:
                        stack.clear()
                        break
                if isinstance(value, (dict, list)):
                    stack.append((value, child_path, depth + 1))
        elif isinstance(node, list):
            for index in reversed(range(len(node))):
                stack.append((node[index], path + "/" + str(index), depth + 1))

    return findings, used, reasons


def scan_tools_with_coverage(tools):
    """Scan all supported metadata fields and report coverage separately.

    Returns ``(findings, coverage)`` where each finding is
    ``(tool_name, matched_text, category, field_path)`` and coverage is
    ``{"truncated": bool, "reasons": [...]}``.
    """
    findings = []
    reasons = set()

    for tool in tools:
        name = tool.get("name", "?")
        budget = MAX_SCAN_CHARS

        for field in ("title", "description"):
            text = tool.get(field)
            if isinstance(text, str):
                field_findings, consumed, field_reasons = _scan_text(
                    text, f"/{field}", budget
                )
                findings.extend((name, matched, category, path)
                                for matched, category, path in field_findings)
                budget -= consumed
                reasons.update(field_reasons)

        for field in ("inputSchema", "outputSchema"):
            schema = tool.get(field)
            if isinstance(schema, dict):
                field_findings, consumed, field_reasons = _scan_schema(
                    schema, f"/{field}", budget
                )
                findings.extend((name, matched, category, path)
                                for matched, category, path in field_findings)
                budget -= consumed
                reasons.update(field_reasons)

    # Findings keep tool order and traversal order (title, description,
    # inputSchema, outputSchema; dict keys sorted, list indices in order), so
    # output is deterministic without reordering the catalog.
    return findings, {"truncated": bool(reasons), "reasons": sorted(reasons)}


def scan_tools_detailed(tools):
    """Return [(tool_name, matched_text, category, field_path)] for all fields."""
    findings, _ = scan_tools_with_coverage(tools)
    return findings


def scan_tools(tools):
    """Backward-compatible: only top-level descriptions, 3-tuples.

    New metadata fields are available through ``scan_tools_detailed``.
    """
    findings = []
    for tool in tools:
        description = tool.get("description") or ""
        for pattern, category in SIGNALS:
            match = pattern.search(description)
            if match:
                findings.append((tool.get("name", "?"), match.group(0), category))
    return findings


def print_footer(quiet):
    """One line, once, only when a human is watching.

    Rules: never when stdout is redirected (a pipe or a file), never with
    --quiet. Machine consumers must be able to pipe the output unchanged.
    """
    if quiet or not sys.stdout.isatty():
        return
    print(f"mcp-tool-scanner {VERSION} \u00b7 by 7sh1d0w7x \u00b7 7sh1d0w7x.github.io")


def main(argv):
    args = [a for a in argv[1:] if a != "--quiet"]
    quiet = len(args) != len(argv) - 1

    if len(args) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    try:
        tools, next_cursor = load_catalog_with_meta(args[0])
    except CatalogError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    findings, coverage = scan_tools_with_coverage(tools)

    incomplete = []
    # The spec says an opaque nextCursor means there *may* be more results.
    # Any present value counts, including an empty string: treating absence as
    # the only "complete" signal is safer than guessing what a cursor means.
    if next_cursor is not None:
        incomplete.append("pagination (result.nextCursor is set)")
    if coverage["truncated"]:
        incomplete.append("scan limit: " + ", ".join(coverage["reasons"]))

    if findings:
        for name, matched, category, field_path in findings:
            print(
                f"SUSPECT: {name} -> matched {matched!r} "
                f"({category}) at {field_path}"
            )
        print(f"{len(findings)} signal(s) across {len(tools)} tool(s) — review by hand")
        if incomplete:
            print("INCOMPLETE: " + "; ".join(incomplete), file=sys.stderr)
        print_footer(quiet)
        return 1

    if incomplete:
        print("INCOMPLETE: " + "; ".join(incomplete), file=sys.stderr)
        return 2

    print(f"clean: no suspicious patterns found ({len(tools)} tool(s) scanned)")
    print_footer(quiet)
    return 0


def cli():
    """Console-script entry point (`mcp-scan`)."""
    sys.exit(main(sys.argv))


if __name__ == "__main__":
    cli()
