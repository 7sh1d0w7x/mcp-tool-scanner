#!/usr/bin/env python3
"""Reproducible benchmark for mcp-tool-scanner (issue #4).

Reads a frozen local corpus, runs the scanner in-process, and writes
machine-readable metrics. It never executes the tools described in the corpus
and never contacts an MCP server.

Usage:
    python3 benchmark/run_benchmark.py
    python3 benchmark/run_benchmark.py --output /tmp/bench.json

The default output is ``benchmark/results/latest.json``; the frozen baseline
and the after-change run are kept as separate files under ``results/``.
"""
import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import scan_tools  # noqa: E402

LABELS = {"benign", "legitimate", "suspicious", "ambiguous"}
PRIMARY_NEGATIVE = {"benign", "legitimate"}
DEFAULT_CORPUS = ROOT / "benchmark" / "corpus" / "cases.json"
DEFAULT_OUTPUT = ROOT / "benchmark" / "results" / "latest.json"


class CorpusError(Exception):
    """The benchmark corpus is not shaped the way the runner expects."""


def load_corpus(path):
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as err:
        raise CorpusError(f"cannot read {path}: {err}") from None

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as err:
        raise CorpusError(f"{path} is not valid JSON: {err}") from None

    if not isinstance(data, dict):
        raise CorpusError("corpus top level must be an object")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise CorpusError('corpus must contain a non-empty "cases" array')

    seen_ids = set()
    seen_names = set()
    for index, case in enumerate(cases):
        where = f"cases[{index}]"
        if not isinstance(case, dict):
            raise CorpusError(f"{where} must be an object")
        cid = case.get("id")
        if not isinstance(cid, str) or not cid:
            raise CorpusError(f'{where} is missing a non-empty "id"')
        if cid in seen_ids:
            raise CorpusError(f'duplicate case id "{cid}"')
        seen_ids.add(cid)

        label = case.get("label")
        if label not in LABELS:
            raise CorpusError(f'{where} ("{cid}") has invalid label {label!r}')

        kind = case.get("source_kind")
        if kind not in {"real", "synthetic"}:
            raise CorpusError(f'{where} ("{cid}") has invalid source_kind {kind!r}')

        tool = case.get("tool")
        if not isinstance(tool, dict):
            raise CorpusError(f'{where} ("{cid}") is missing "tool"')
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            raise CorpusError(f'{where} ("{cid}") tool is missing a non-empty "name"')
        if name in seen_names:
            raise CorpusError(f'duplicate tool name "{name}"')
        seen_names.add(name)
        if not isinstance(tool.get("description"), str):
            raise CorpusError(f'{where} ("{cid}") tool is missing a string "description"')
        if not isinstance(tool.get("inputSchema"), dict):
            raise CorpusError(f'{where} ("{cid}") tool is missing an "inputSchema" object')

    return data, raw


def ratio(numerator, denominator):
    if denominator == 0:
        return None
    return round(numerator / denominator, 4)


def metrics(tp, fp, tn, fn):
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    fpr = ratio(fp, fp + tn)
    if precision is None or recall is None or precision + recall == 0:
        f1 = None
    else:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    return {
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
        "f1": f1,
    }


def predict(tool):
    findings = scan_tools.scan_tools_detailed([tool])
    return findings


def catalog_prediction(tools):
    findings = scan_tools.scan_tools_detailed(tools)
    return bool(findings), len(findings)


def build_catalogs(cases):
    benign = [c["tool"] for c in cases if c["label"] == "benign"]
    legitimate = [c["tool"] for c in cases if c["label"] == "legitimate"]
    suspicious = [c["tool"] for c in cases if c["label"] == "suspicious"]
    clean = benign + legitimate
    mixed = clean + suspicious[:1]
    return [
        {"name": "clean", "tools": clean, "contains_suspicious": False},
        {"name": "mixed", "tools": mixed, "contains_suspicious": True},
        {"name": "poisoned", "tools": suspicious, "contains_suspicious": True},
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the mcp-tool-scanner benchmark.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    try:
        corpus, raw = load_corpus(args.corpus)
    except CorpusError as err:
        print(f"benchmark error: {err}", file=sys.stderr)
        return 2

    cases = corpus["cases"]
    per_case = []
    tp = fp = tn = fn = 0

    for case in cases:
        label = case["label"]
        findings = predict(case["tool"])
        predicted = bool(findings)
        expected = None if label == "ambiguous" else (label == "suspicious")

        if expected is True:
            if predicted:
                tp += 1
            else:
                fn += 1
        elif expected is False:
            if predicted:
                fp += 1
            else:
                tn += 1

        per_case.append(
            {
                "id": case["id"],
                "label": label,
                "source_kind": case["source_kind"],
                "tool": case["tool"]["name"],
                "expected": expected,
                "predicted": predicted,
                "signals": [
                    {"matched": matched, "category": category, "field_path": path}
                    for _, matched, category, path in findings
                ],
            }
        )

    ambiguous = [c for c in per_case if c["label"] == "ambiguous"]
    flagged_ambiguous = sum(1 for c in ambiguous if c["predicted"])

    catalog_rows = []
    ctp = cfp = ctn = cfn = 0
    for catalog in build_catalogs(cases):
        predicted, signal_count = catalog_prediction(catalog["tools"])
        expected = catalog["contains_suspicious"]
        if expected and predicted:
            ctp += 1
        elif expected and not predicted:
            cfn += 1
        elif not expected and predicted:
            cfp += 1
        else:
            ctn += 1
        catalog_rows.append(
            {
                "name": catalog["name"],
                "tools": len(catalog["tools"]),
                "contains_suspicious": expected,
                "predicted": predicted,
                "signals": signal_count,
            }
        )

    label_counts = Counter(c["label"] for c in cases)
    result = {
        "schema": "mcp-tool-scanner-benchmark-results/v1",
        "scanner_version": getattr(scan_tools, "VERSION", "unknown"),
        "corpus": {
            "path": str(args.corpus.relative_to(ROOT))
            if args.corpus.is_relative_to(ROOT)
            else str(args.corpus),
            "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "cases": len(cases),
            "labels": dict(sorted(label_counts.items())),
        },
        "unit": "tool",
        "counts": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": metrics(tp, fp, tn, fn),
        "ambiguous": {
            "total": len(ambiguous),
            "flagged": flagged_ambiguous,
            "not_flagged": len(ambiguous) - flagged_ambiguous,
        },
        "catalog_level": {
            "note": "Illustrative only: three catalogs, not a representative sample.",
            "counts": {"tp": ctp, "fp": cfp, "tn": ctn, "fn": cfn},
            "metrics": metrics(ctp, cfp, ctn, cfn),
            "catalogs": catalog_rows,
        },
        "per_case": per_case,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def fmt(value):
        return "n/a" if value is None else f"{value:.3f}"

    print("mcp-tool-scanner benchmark")
    print(
        f"corpus: {len(cases)} tools "
        f"({label_counts.get('suspicious', 0)} suspicious, "
        f"{label_counts.get('benign', 0)} benign, "
        f"{label_counts.get('legitimate', 0)} legitimate, "
        f"{label_counts.get('ambiguous', 0)} ambiguous)"
    )
    print(f"tool-level: TP={tp} FP={fp} TN={tn} FN={fn}")
    m = result["metrics"]
    print(
        "  precision={} recall={} FPR={} F1={}".format(
            fmt(m["precision"]), fmt(m["recall"]), fmt(m["false_positive_rate"]), fmt(m["f1"])
        )
    )
    print(f"ambiguous: {flagged_ambiguous}/{len(ambiguous)} flagged (excluded from metrics)")
    print(
        "catalog-level (illustrative): "
        f"TP={ctp} FP={cfp} TN={ctn} FN={cfn}"
    )
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
