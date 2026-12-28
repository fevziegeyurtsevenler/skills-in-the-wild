#!/usr/bin/env python3
"""Scan the collected corpus with uncloak and emit a labeled findings dataset.

Input:  data/manifest.jsonl  (pointers) + corpus/<sha>.dat  (cached content)
Output: raw/findings.jsonl  (one row per finding, with repository names; local only)
        raw/files.jsonl     (one row per file: worst severity + finding count)

run publish.py afterwards to write the de-identified files in data/.

A pattern match is NOT proof of malice; see METHODOLOGY.md. Evidence snippets are
short and, for hidden-Unicode rules, contain the decoded payload (the interesting
part). We never redistribute whole third-party files.
"""
from __future__ import annotations

import json
import os

from uncloak import engine
from uncloak.findings import Severity

HERE = os.path.dirname(__file__)
CORPUS = os.path.join(HERE, "corpus")
DATA = os.path.join(HERE, "data")
RAW = os.path.join(HERE, "raw")  # git-ignored
MANIFEST = os.path.join(DATA, "manifest.jsonl")


def main():
    rows = [json.loads(l) for l in open(MANIFEST, encoding="utf-8")]
    os.makedirs(RAW, exist_ok=True)
    fout = open(os.path.join(RAW, "findings.jsonl"), "w", encoding="utf-8")
    filo = open(os.path.join(RAW, "files.jsonl"), "w", encoding="utf-8")
    n_files = 0
    n_findings = 0
    for r in rows:
        blob = os.path.join(CORPUS, f"{r['sha']}.dat")
        if not os.path.exists(blob):
            continue
        with open(blob, "rb") as fh:
            text = fh.read().decode("utf-8", errors="replace")
        # Use the original filename so uncloak classifies skill/mcp/rules correctly.
        findings = engine.scan_text(text, path=r["path"])
        n_files += 1
        worst = max((f.severity for f in findings), default=Severity.INFO)
        filo.write(json.dumps({
            "sha": r["sha"], "repo": r["repo"], "path": r["path"],
            "surface": r["surface"], "size": r.get("size"),
            "n_findings": len(findings), "worst_severity": worst.label,
            "rule_ids": sorted({f.rule_id for f in findings}),
        }, ensure_ascii=False) + "\n")
        for f in findings:
            n_findings += 1
            fout.write(json.dumps({
                "sha": r["sha"], "repo": r["repo"], "path": r["path"],
                "surface": r["surface"], "rule_id": f.rule_id, "title": f.title,
                "severity": f.severity.label, "category": f.category,
                "line": f.line, "evidence": f.evidence,
            }, ensure_ascii=False) + "\n")
    fout.close()
    filo.close()
    print(f"scanned {n_files} files, {n_findings} findings")


if __name__ == "__main__":
    main()
