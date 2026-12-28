#!/usr/bin/env python3
"""Turn the raw scan output into the published, de-identified files.

Input:  raw/files.jsonl, raw/findings.jsonl  (local only, never committed)
Output: data/files.jsonl, data/findings.jsonl

Repository name, path, blob SHA, size and line number are dropped. Rows get a random
id and are sorted by it, so they cannot be joined back to manifest.jsonl by key or
by order. Evidence is kept only when it is a generic keyword such as ".env".
"""
from __future__ import annotations

import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
RAW, DATA = os.path.join(HERE, "raw"), os.path.join(HERE, "data")
GENERIC = {".env", "password", "api-key", "api_key", "credential", "apikey", "access-token",
           "keychain", "| bash", "| sh", "/.ssh/", "child_process", "private-key",
           "client-secret", "bash -c", "server command: bash -c"}
CATEGORY = {"sensitive-data-exfiltration": "sensitive-reference"}
TITLE = {"UC301": "Mentions a credential or secret", "UC302": "Mentions a sensitive file path",
         "UC303": "Mentions a network endpoint pattern", "UC304": "Mentions a DNS lookup pattern"}


def load(name):
    with open(os.path.join(RAW, name), encoding="utf-8") as fh:
        return [json.loads(line) for line in fh]


def save(name, rows):
    with open(os.path.join(DATA, name), "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def main():
    files, findings = load("files.jsonl"), load("findings.jsonl")
    order = [f["sha"] for f in files]
    random.SystemRandom().shuffle(order)
    ids = {sha: f"f{i:04d}" for i, sha in enumerate(order, 1)}
    save("files.jsonl", sorted(({
        "file_id": ids[f["sha"]], "surface": f["surface"], "n_findings": f["n_findings"],
        "rule_severity": f["worst_severity"], "rule_ids": f["rule_ids"],
    } for f in files), key=lambda r: r["file_id"]))
    save("findings.jsonl", sorted(({
        "file_id": ids[f["sha"]], "surface": f["surface"], "rule_id": f["rule_id"],
        "title": TITLE.get(f["rule_id"], f["title"]), "rule_severity": f["severity"],
        "category": CATEGORY.get(f["category"], f["category"]),
        "evidence": f["evidence"] if f["evidence"].lower() in GENERIC else None,
    } for f in findings), key=lambda r: (r["file_id"], r["rule_id"])))
    print(f"published {len(files)} files, {len(findings)} findings")


if __name__ == "__main__":
    main()
