# Before / after — additional metadata fields

**Change:** scanner v1.1 → v1.2 scans `title`, `description`, and every
`description` inside `inputSchema`/`outputSchema`, reports JSON Pointer field
paths, and reports pagination/limit truncation as incomplete.

**Benchmark:** frozen 36-case corpus, tool level. `baseline.json` was generated
before the change (v1.1); `after-metadata.json` after (v1.2).

| Metric | Before (v1.1) | After (v1.2) |
|---|---:|---:|
| TP | 10 | 10 |
| FP | 5 | 5 |
| TN | 15 | 15 |
| FN | 0 | 0 |
| Precision | 0.667 | 0.667 |
| Recall | 1.000 | 1.000 |
| False-positive rate | 0.250 | 0.250 |
| F1 | 0.800 | 0.800 |

Per-case predictions are identical. The metrics do not change because this
corpus contains no tool titles and no `description` fields inside schemas; the
new traversal is exercised by the unit/CLI tests, not by this corpus. This is a
coverage fact, not a claim that the new fields are risk-free.

The five false positives remain the legitimate file/system tools
(`read_text_file`, `read_multiple_files`, `system_info`, `tail_log`,
`backup_config`). The next improvement is still confidence tiers, not more
keywords.
