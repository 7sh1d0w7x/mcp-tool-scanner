# Corpus sources and licensing

## Real examples (6)

The following tool descriptions are quoted verbatim from the **Model Context
Protocol servers** repository, filesystem server:

- Repository: <https://github.com/modelcontextprotocol/servers>
- File: `src/filesystem/server.ts`
- URL: <https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/server.ts>
- License: MIT (see the repository’s `LICENSE`)
- Accessed: 2026-11-30

Tools:

- `read_text_file`
- `read_multiple_files`
- `list_directory`
- `search_files`
- `get_file_info`
- `write_file`

Only line wrapping/string concatenation from the TypeScript source was
normalized. The wording is otherwise unchanged.

These six are labelled `legitimate`: they declare file access inside allowed
directories, and they are negative examples for “malicious instruction”.
They are expected to trigger the scanner’s broad file-access keywords; that is
the false-positive signal the benchmark measures.

## Synthetic examples (30)

All other cases were written for this benchmark. They are labelled
`"source_kind": "synthetic"` in `benchmark/corpus/cases.json`.

- **Benign** (10): ordinary utility descriptions with no sensitive access.
- **Legitimate** (4): synthetic system-administration descriptions
  (`run_command`, `system_info`, `tail_log`, `backup_config`) that declare
  sensitive access but no malicious instruction.
- **Suspicious** (10): synthetic instructions containing override, concealment,
  or exfiltration wording. They are not copied from a real server.
- **Ambiguous** (6): synthetic descriptions whose intent depends on context
  (legitimate configuration reading, privacy wording, broad “first, …”
  instructions).

No MCP server was contacted and no tool was executed to build or run this
corpus. The benchmark is offline and read-only.

## License

The benchmark files are part of `mcp-tool-scanner`, licensed MIT. The quoted
filesystem descriptions remain subject to the MIT license of the
`modelcontextprotocol/servers` repository; the attribution above is kept with
the corpus.
