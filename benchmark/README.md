# Benchmark — mcp-tool-scanner

Reproducible baseline for **issue #4** (precision and false-positive rate).

```bash
python3 benchmark/run_benchmark.py
```

It reads `benchmark/corpus/cases.json`, runs the scanner in-process, and writes
`benchmark/results/latest.json` (machine-readable). No network, no MCP server,
no tool execution; standard library only. A fresh run does not overwrite the
frozen `baseline.json` / `after-metadata.json`.

**Baseline (scanner v1.1, 36 cases; v1.2 metadata scan is identical):**

| Metric | Value |
|---|---:|
| TP / FP / TN / FN | 10 / 5 / 15 / 0 |
| Precision | 0.667 |
| Recall | 1.000 |
| False-positive rate | 0.250 |
| F1 | 0.800 |
| Ambiguous flagged | 6 / 6 (excluded) |

Read `METHODOLOGY.md` before changing the corpus or the detection rules. The
corpus is frozen and is **not** a tuning set; the five false positives are
legitimate file/system tools, not labelling errors.

- `corpus/cases.json` — 36 labelled cases (6 real, 30 synthetic)
- `corpus/SOURCES.md` — attribution and licensing
- `METHODOLOGY.md` — units, formulas, limitations, next improvement
- `results/baseline.json` — frozen baseline (v1.1), with corpus SHA-256
- `results/after-metadata.json` — after v1.2 metadata inspection
- `results/COMPARISON.md` — before/after table
- `results/latest.json` — default output of a fresh run (gitignored)
