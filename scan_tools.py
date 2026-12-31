#!/usr/bin/env python3
"""Flag suspicious patterns in MCP tool metadata.

Tool metadata is part of the prompt an agent reads. A malicious (or careless)
server can hide an instruction in a title, a description, or a JSON Schema
description — no exploit needed. This is a cheap smoke detector so reviewing a
tool catalog becomes routine instead of a good intention.

Usage:
    python3 scan_tools.py [--quiet] [--fail-on-incomplete] [--format text|json] <tools-list.json>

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

Permission hints:
    /annotations/readOnlyHint   explicit true + a mutating name token
    /annotations/destructiveHint explicit false + a destructive name token,
                                  only when readOnlyHint is not true

These advisory findings are returned by `scan_tools_detailed()` and the CLI.
The legacy `scan_tools()` helper remains description-only. Other fields
(`_meta`, `icons`, ...) are accepted and ignored. Annotation hints are untrusted
advisory metadata; they never suppress a finding or authorize a tool call. An
empty `tools` array is a valid catalog and scans clean.

Anything else is rejected as invalid input rather than reported as clean: a
scanner that says "clean" about something it could not read is worse than no
scanner. JSON-RPC error responses are rejected too. `result.nextCursor` is
validated but marks the captured page as incomplete; it is never silently
treated as the whole catalog.

Exit codes
----------
    0  valid catalog, complete scan, no signals
    1  valid catalog, at least one signal (complete or incomplete scan by
       default; an incomplete scan with signals exits 2 when
       --fail-on-incomplete is used)
    2  invalid input/usage error, or scan incomplete (pagination or limits)
       with no signals to report (or with signals when --fail-on-incomplete
       is used)

Output formats
--------------
Default is human-readable text on stdout and diagnostics on stderr.
`--format json` writes one JSON object to stdout (schema
`mcp-tool-scanner-report/v1`, schema_version 1) and keeps diagnostics and
errors on stderr. Invalid input exits 2 with no JSON report on stdout. The
JSON report includes status, exit_code, scanner_version, catalog.tools_scanned,
findings (tool, matched_text, category, field_path), coverage, and incomplete.
See README.md for the schema and compatibility notes.

Scope and limits
----------------
This is heuristic keyword matching plus a conservative name-based check for
permission-claim mismatches. **No signal does not mean the server is safe.**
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
REPORT_SCHEMA = "mcp-tool-scanner-report/v1"
REPORT_SCHEMA_VERSION = 1

# Bounded inspection limits. These are intentionally explicit: a catalog is
# untrusted input, and "scanned clean" must not mean "we walked forever" or
# "we read the first megabyte and stopped counting".
MAX_SCAN_DEPTH = 8
MAX_SCAN_NODES = 2000
MAX_SCAN_CHARS = 100_000
MAX_STRING_CHARS = 20_000

# Dynamic values (tool names, field paths, error text) are rendered at the
# output boundary. Control characters and invisible formatting characters are
# escaped, and every rendered field is bounded so a hostile catalog cannot
# forge log lines or produce unbounded output.
MAX_RENDERED_CHARS = 256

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

# Tool names are untrusted labels, not runtime capabilities. These tokens are a
# conservative lexicon for advisory permission-claim mismatches: an explicit
# read-only claim on a name that declares a write, or an explicit non-destructive
# claim on a name that declares a destructive action. They are not proof of what
# the tool does.
MUTATING_NAME_TOKENS = frozenset({
    "create", "update", "delete", "remove", "write", "insert", "upsert",
    "patch", "replace", "move", "rename", "copy", "upload", "install",
    "uninstall", "deploy", "publish", "transfer", "purchase", "pay",
    "grant", "revoke", "drop", "truncate", "purge", "erase", "wipe",
    "destroy", "modify", "edit", "save", "store", "commit",
})

DESTRUCTIVE_NAME_TOKENS = frozenset({
    "delete", "remove", "drop", "truncate", "purge", "erase", "wipe",
    "destroy", "uninstall", "revoke",
})


class CatalogError(Exception):
    """The input is not a tools/list catalog we can scan."""


class OutputError(Exception):
    """The scanner could not render or write its output safely."""


def _escape_rendered_char(char):
    """Return an unambiguous, log-safe rendering of one code point."""
    code = ord(char)
    if char == "\\":
        return "\\\\"
    if char == "\n":
        return "\\n"
    if char == "\r":
        return "\\r"
    if char == "\t":
        return "\\t"
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return f"\\x{code:02x}"
    if code in (0x00AD, 0x061C, 0x180E, 0x200E, 0x200F, 0x2028, 0x2029,
                0xFEFF):
        return f"\\u{code:04x}"
    if 0x200B <= code <= 0x200D or 0x2060 <= code <= 0x206F:
        return f"\\u{code:04x}"
    if 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
        return f"\\u{code:04x}"
    if 0xE0000 <= code <= 0xE007F:
        return f"\\U{code:08x}"
    if 0xD800 <= code <= 0xDFFF:
        return f"\\u{code:04x}"
    if 0xFDD0 <= code <= 0xFDEF or (code & 0xFFFF) in (0xFFFE, 0xFFFF):
        return f"\\U{code:08x}" if code > 0xFFFF else f"\\u{code:04x}"
    return char


def _render_untrusted(value, max_chars=MAX_RENDERED_CHARS):
    """Render untrusted text for a single log line.

    The original value is never modified; escaping and truncation happen only
    here, at the rendering boundary. Characters that can affect a terminal,
    forge a line, or fail a strict output encoder are escaped. An explicit
    marker reports truncation and the original length.
    """
    text = value if isinstance(value, str) else str(value)
    marker = f"... [truncated; {len(text)} chars]"
    if max_chars <= len(marker):
        return marker[:max_chars]

    body_limit = max_chars - len(marker)
    pieces = []
    used = 0
    truncated = False
    for char in text:
        escaped = _escape_rendered_char(char)
        if used + len(escaped) > body_limit:
            truncated = True
            break
        pieces.append(escaped)
        used += len(escaped)
    if truncated:
        pieces.append(marker)
    return "".join(pieces)


def _safe_print(text, *, file=None):
    """Print text, falling back to backslash escapes for a strict encoding.

    Callers must escape untrusted values before passing them here. This
    function only protects the write itself; scanner-generated line breaks in
    trusted usage/help text are preserved.
    """
    stream = sys.stdout if file is None else file
    try:
        print(text, file=stream)
        return
    except UnicodeError:
        pass
    except OSError as err:
        raise OutputError("output write failed") from err
    except ValueError as err:
        raise OutputError("output stream is closed") from err

    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        fallback = text.encode(encoding, "backslashreplace").decode(
            encoding, "strict"
        )
        print(fallback, file=stream)
    except (UnicodeError, LookupError, OSError, ValueError) as err:
        raise OutputError("output encoding failed") from err


def _report_output_error():
    """Best-effort fixed message for an unrecoverable output failure."""
    if sys.stderr is None:
        return
    try:
        sys.stderr.write("error: scanner could not render output safely\n")
        sys.stderr.flush()
    except (UnicodeError, OSError, ValueError):
        pass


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


def _tool_name_tokens(name):
    """Split an untrusted tool name into lowercase lexical tokens.

    Supports snake_case, kebab-case, dot notation, camelCase and uppercase
    names. Non-ASCII letters are separators; the scanner's lexicon is English.
    """
    if not isinstance(name, str):
        return frozenset()
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return frozenset(
        token.lower() for token in re.split(r"[^A-Za-z0-9]+", spaced) if token
    )


def _permission_claim_findings(tool):
    """Return advisory findings for explicit permission claims that conflict
    with a mutating or destructive token in the tool name.

    Annotation hints are untrusted and are never used to suppress an existing
    finding. ``destructiveHint`` is only meaningful when ``readOnlyHint`` is
    false or absent, so it is ignored for explicit read-only tools.
    """
    if not isinstance(tool, dict):
        return []
    annotations = tool.get("annotations")
    if not isinstance(annotations, dict):
        return []

    read_only = annotations.get("readOnlyHint")
    destructive = annotations.get("destructiveHint")
    tokens = _tool_name_tokens(tool.get("name"))
    findings = []

    if read_only is True and tokens & MUTATING_NAME_TOKENS:
        findings.append((
            "readOnlyHint=true with mutating tool name",
            "permission mismatch",
            "/annotations/readOnlyHint",
        ))

    if (
        destructive is False
        and (read_only is False or read_only is None)
        and tokens & DESTRUCTIVE_NAME_TOKENS
    ):
        findings.append((
            "destructiveHint=false with destructive tool name",
            "permission mismatch",
            "/annotations/destructiveHint",
        ))

    return findings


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

        findings.extend(
            (name, matched, category, path)
            for matched, category, path in _permission_claim_findings(tool)
        )

    # Findings keep tool order and traversal order (title, description,
    # inputSchema, outputSchema, permission hints; dict keys sorted, list indices
    # in order), so output is deterministic without reordering the catalog.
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
    _safe_print(f"mcp-tool-scanner {VERSION} \u00b7 by 7sh1d0w7x \u00b7 7sh1d0w7x.github.io")


def _emit_usage_error():
    try:
        _safe_print(__doc__.strip(), file=sys.stderr)
    except OutputError:
        _report_output_error()
    return 2


def _emit_catalog_error(err):
    try:
        _safe_print(f"error: {_render_untrusted(str(err))}", file=sys.stderr)
    except OutputError:
        _report_output_error()
    return 2


def _build_report(tools, findings, coverage, next_cursor, fail_on_incomplete):
    """Build the versioned machine-readable report and its CLI exit code."""
    incomplete = []
    # The spec says an opaque nextCursor means there *may* be more results.
    # Any present value counts, including an empty string: treating absence as
    # the only "complete" signal is safer than guessing what a cursor means.
    if next_cursor is not None:
        incomplete.append("pagination (result.nextCursor is set)")
    if coverage["truncated"]:
        incomplete.append("scan limit: " + ", ".join(coverage["reasons"]))

    if findings:
        status = "findings_incomplete" if incomplete else "findings"
        exit_code = 2 if (incomplete and fail_on_incomplete) else 1
    elif incomplete:
        status = "incomplete"
        exit_code = 2
    else:
        status = "clean"
        exit_code = 0

    report = {
        "schema": REPORT_SCHEMA,
        "schema_version": REPORT_SCHEMA_VERSION,
        "scanner_version": VERSION,
        "status": status,
        "exit_code": exit_code,
        "fail_on_incomplete": fail_on_incomplete,
        "catalog": {"tools_scanned": len(tools)},
        "findings": [
            {
                "tool": name,
                "matched_text": matched,
                "category": category,
                "field_path": field_path,
            }
            for name, matched, category, field_path in findings
        ],
        "coverage": {
            "truncated": coverage["truncated"],
            "reasons": list(coverage["reasons"]),
        },
        "incomplete": incomplete,
    }
    return report


def _emit_json_report(report):
    """Write the machine-readable report to stdout; diagnostics stay stderr."""
    try:
        _safe_print(json.dumps(report, indent=2))
    except OutputError:
        _report_output_error()
        return False
    return True


def main(argv):
    args = []
    quiet = False
    fail_on_incomplete = False
    output_format = "text"
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg == "--quiet":
            quiet = True
        elif arg == "--fail-on-incomplete":
            fail_on_incomplete = True
        elif arg == "--format":
            index += 1
            if index >= len(argv):
                return _emit_usage_error()
            output_format = argv[index]
        elif arg.startswith("--format="):
            output_format = arg.split("=", 1)[1]
        else:
            args.append(arg)
        index += 1

    if output_format not in ("text", "json") or len(args) != 1:
        return _emit_usage_error()

    try:
        tools, next_cursor = load_catalog_with_meta(args[0])
    except CatalogError as err:
        return _emit_catalog_error(err)

    findings, coverage = scan_tools_with_coverage(tools)
    report = _build_report(tools, findings, coverage, next_cursor, fail_on_incomplete)
    incomplete = report["incomplete"]

    if output_format == "json":
        if not _emit_json_report(report):
            return 2
        return report["exit_code"]

    try:
        if findings:
            for name, matched, category, field_path in findings:
                _safe_print(
                    f"SUSPECT: {_render_untrusted(name)} -> matched {matched!r} "
                    f"({category}) at {_render_untrusted(field_path)}"
                )
            _safe_print(
                f"{len(findings)} signal(s) across {len(tools)} tool(s) "
                "— review by hand"
            )
            if incomplete:
                _safe_print(
                    "INCOMPLETE: " + "; ".join(incomplete), file=sys.stderr
                )
            print_footer(quiet)
            return report["exit_code"]

        if incomplete:
            _safe_print("INCOMPLETE: " + "; ".join(incomplete), file=sys.stderr)
            return 2

        _safe_print(
            f"clean: no suspicious patterns found ({len(tools)} tool(s) scanned)"
        )
        print_footer(quiet)
        return 0
    except OutputError:
        _report_output_error()
        return 2


def cli():
    """Console-script entry point (`mcp-scan`)."""
    sys.exit(main(sys.argv))


if __name__ == "__main__":
    cli()
