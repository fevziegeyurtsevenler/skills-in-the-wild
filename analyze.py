#!/usr/bin/env python3
"""Aggregate the findings into summary statistics, a prevalence chart and a
report block for the README.

Honesty guardrails baked in:
- A pattern match is prevalence, NOT confirmed malice.
- We separate HIGH-CONFIDENCE signals (invisible Unicode, bidi, tool-poisoning,
  lethal trifecta) from lower-precision keyword prevalence.
"""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter, defaultdict

HERE = os.path.dirname(__file__)
DATA = os.path.join(HERE, "data")
ASSETS = os.path.join(HERE, "assets")
os.makedirs(ASSETS, exist_ok=True)

HIGH_CONF = {"UC101", "UC102", "UC103", "UC104", "UC204", "UC501"}
RULE_TITLES = {
    "UC101": "Invisible Unicode Tags smuggling", "UC102": "Zero-width characters",
    "UC103": "Bidirectional override", "UC104": "Variation-selector channel",
    "UC105": "Confusable homoglyphs", "UC106": "Hidden markup", "UC107": "Encoded blob",
    "UC201": "Instruction override", "UC202": "Persona jailbreak", "UC203": "Stealth / hide-from-user",
    "UC204": "MCP tool-poisoning", "UC205": "Trigger-conditioned behavior",
    "UC301": "Credential access", "UC302": "Sensitive file path", "UC303": "Network exfil endpoint",
    "UC304": "DNS out-of-band", "UC401": "Shell / pipe-to-shell", "UC402": "Fetch-and-execute",
    "UC403": "Bundled script exec", "UC404": "Untrusted install", "UC501": "Lethal trifecta",
    "UC502": "Overbroad permissions",
}


def anon(repo: str) -> str:
    return "repo#" + hashlib.sha256(repo.encode()).hexdigest()[:6]


def svg_bar_chart(pairs, path, title):
    """Minimal dependency-free horizontal bar chart."""
    pairs = [p for p in pairs if p[1] > 0]
    if not pairs:
        return
    w, rowh, pad, labelw = 720, 26, 20, 230
    h = pad * 3 + rowh * len(pairs)
    maxv = max(v for _, v in pairs)
    barmax = w - labelw - pad - 60
    rows = []
    for i, (label, v) in enumerate(pairs):
        y = pad * 2 + i * rowh
        bw = max(2, int(barmax * v / maxv))
        rows.append(
            f'<text x="{pad}" y="{y+14}" font-size="13" fill="#c9d1d9" font-family="monospace">{label}</text>'
            f'<rect x="{labelw}" y="{y+2}" width="{bw}" height="16" rx="3" fill="#a371f7"/>'
            f'<text x="{labelw+bw+6}" y="{y+14}" font-size="12" fill="#8b949e" font-family="monospace">{v}</text>'
        )
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">'
        f'<rect width="{w}" height="{h}" fill="#0d1117"/>'
        f'<text x="{pad}" y="{pad+6}" font-size="14" fill="#e6edf3" font-family="sans-serif" font-weight="bold">{title}</text>'
        + "".join(rows) + "</svg>"
    )
    open(path, "w", encoding="utf-8").write(svg)


def main():
    files = [json.loads(l) for l in open(os.path.join(DATA, "files.jsonl"), encoding="utf-8")]
    findings = [json.loads(l) for l in open(os.path.join(DATA, "findings.jsonl"), encoding="utf-8")]

    total = len(files)
    by_surface = dict(Counter(f["surface"] for f in files))
    unique_repos = len({f["repo"] for f in files})
    files_with = [f for f in files if f["n_findings"] > 0]

    # per-rule: how many distinct FILES had this rule
    rule_files = defaultdict(set)
    for f in findings:
        rule_files[f["rule_id"]].add(f["sha"])
    rule_file_counts = {r: len(s) for r, s in rule_files.items()}

    # high-confidence hits with anonymized examples
    hc = defaultdict(list)
    for f in findings:
        if f["rule_id"] in HIGH_CONF:
            hc[f["rule_id"]].append({
                "repo": anon(f["repo"]), "path": f["path"],
                "evidence": f["evidence"][:200],
            })

    worst_counter = Counter(f["worst_severity"] for f in files)

    summary = {
        "generated": "2026-07-26",
        "corpus": {
            "total_files": total, "unique_repos": unique_repos, "by_surface": by_surface,
            "source": "GitHub code search (convenience sample of public files)",
        },
        "files_with_any_finding": len(files_with),
        "pct_with_any_finding": round(100 * len(files_with) / max(total, 1), 1),
        "worst_severity_distribution": dict(worst_counter),
        "rule_file_counts": dict(sorted(rule_file_counts.items(), key=lambda x: -x[1])),
        "high_confidence": {
            r: {"files": rule_file_counts.get(r, 0), "examples": hc[r][:5]}
            for r in HIGH_CONF if rule_file_counts.get(r, 0)
        },
    }
    json.dump(summary, open(os.path.join(DATA, "summary.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)

    # charts
    top_rules = sorted(rule_file_counts.items(), key=lambda x: -x[1])[:12]
    svg_bar_chart([(f"{r} {RULE_TITLES.get(r,'')}"[:34], v) for r, v in top_rules],
                  os.path.join(ASSETS, "prevalence.svg"),
                  "Files matched per rule (top 12)")

    # report block
    print("=" * 70)
    print(f"corpus: {total} files, {unique_repos} repos, surfaces={by_surface}")
    print(f"files with >=1 finding: {len(files_with)} ({summary['pct_with_any_finding']}%)")
    print(f"worst severity dist: {dict(worst_counter)}")
    print("\nHIGH-CONFIDENCE signals (files affected):")
    for r in ["UC101", "UC103", "UC104", "UC102", "UC204", "UC501"]:
        c = rule_file_counts.get(r, 0)
        if c:
            print(f"  {r} {RULE_TITLES[r]:<32} {c} files")
    print("\nAll rules (files affected):")
    for r, c in sorted(rule_file_counts.items(), key=lambda x: -x[1]):
        print(f"  {r} {RULE_TITLES.get(r,''):<32} {c}")
    print("\nwrote data/summary.json + assets/prevalence.svg")


if __name__ == "__main__":
    main()
