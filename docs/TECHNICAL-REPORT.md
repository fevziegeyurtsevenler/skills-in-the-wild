# Hidden Instructions in the Wild: An Open Audit of Public AI Agent Extensions

**Author:** Fevzi Ege Yurtsevenler (AltaySec)
**Date:** 2026-07-26 · **Version:** 1.0

## Abstract

AI agents increasingly install third-party *extensions* — Agent/Claude **Skills**,
**Model Context Protocol (MCP)** servers, and IDE **rules files**
(`.cursorrules`, `CLAUDE.md`, `AGENTS.md`) — that are read and, in effect, trusted
as instructions or executed as code. Reported prevalence of malicious or vulnerable
extensions comes almost entirely from closed-data vendor studies. We present the
first **open, reproducible** audit: a convenience sample of **3,168 public
agent-extension files across 2,965 GitHub repositories**, scanned with the open
tool [`uncloak`](https://github.com/fevziegeyurtsevenler/uncloak). We find that
**invisible-instruction smuggling is essentially absent in this public sample**
(0 Unicode Tags-block payloads, 0 bidirectional-override tricks, 0 variation-selector
channels; 2 files with zero-width characters fragmenting text), while the larger,
mundane exposure is references to credentials/secrets, sensitive file paths, and
bundled executable code. We also report a methodological finding: naive
"hidden-character" detection is a false-positive minefield — an initial 42 flagged
files collapsed to 2 after excluding emoji, non-Latin scripts, and byte-order marks —
which motivated precision fixes in the scanner.

## 1. Motivation

The agent-extension supply chain behaves like a package ecosystem, but the review
model has not caught up. Vendor analyses (e.g., Snyk's *ToxicSkills*: 3,984
marketplace skills, ~36% flawed, 76 malicious payloads; Koi Security: 341 malicious
skills in one marketplace) established the threat, yet their datasets, labels, and
detection rules are not public. Without open data, the field cannot verify, extend,
or track these numbers over time. This work provides an open, reproducible
counterpart over a different population — public GitHub rather than a marketplace.

## 2. Method

- **Collection.** GitHub code search (2026-07-25/26) over three surfaces: Skills
  (`SKILL.md`), rules files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`,
  `.windsurfrules`, `.clinerules`), and MCP configs (`claude_desktop_config.json`,
  `mcp.json`, files containing `mcpServers`). Best-match pages per query; **this is a
  convenience sample, not a random or exhaustive one.** Deduplicated by Git blob SHA.
- **Corpus.** 3,168 files across 2,965 repositories: 373 Skills, 1,782 rules files,
  1,013 MCP configs.
- **Scanning.** Each file classified by filename and scanned with `uncloak` (22-rule
  catalog mapped to OWASP LLM Top 10 and MITRE ATLAS). Findings recorded per file and
  per finding.
- **Ethics.** We publish the corpus list, findings under random ids that do not point to a
  repository, and aggregates — not wholesale copies of third-party files. No repository is
  labeled malicious.

## 3. Results

- **576 files (18.2%)** matched at least one rule; the large majority are
  capability/keyword prevalence rather than exploits.
- **Hidden/invisible text — near-absent:** UC101 Tags-block **0**, UC103 bidi **0**,
  UC104 variation-selector channel **0**, UC102 zero-width **2** (one repository;
  reviewed as likely a copy-paste artifact).
- **Explicit prompt-injection phrasing — rare:** instruction-override 3, persona
  jailbreak 3, stealth 3; several read as documentation. None confirmed malicious.
- **Executable/command surface — common:** bundled executable scripts 134, shell
  execution 35, `curl … | sh` fetch-and-run 11, untrusted install 4.
- **Sensitive-capability references — very common:** credential/secret references
  268, sensitive file paths 237 (topic prevalence, not vulnerabilities).

Files with ≥1 finding by surface: rules 399, MCP 95, Skills 82.

## 4. A methodological finding: precision is the hard part

A first pass flagged 42 files for "hidden characters." Manual review showed all but 2
were benign: the emoji variation selector `U+FE0F` (e.g., ⚠️), emoji ZWJ sequences,
Indic-script joiners (Telugu `U+200C`), and byte-order marks. Two additional rules
also over-fired (localhost read as exfiltration; Indonesian *"dan"* — "and" — read as
the "DAN" jailbreak). These false positives drove precision fixes (uncloak 0.1.1):
counting only runs of ≥2 consecutive variation selectors, ignoring benign zero-width
contexts, case-sensitive `DAN`, and excluding private/localhost IPs. **The lesson: a
detector for invisible attacks must be built against real-world Unicode, or it
becomes noise.**

## 5. Discussion

The exotic, headline-grabbing attack — instructions hidden in invisible Unicode — is
real (it has a working proof of concept) but was **not prevalent** in this public
sample. The practical exposure is more ordinary: extensions routinely reference
secrets and sensitive paths and ship executable payloads that an agent may run. This
argues for treating agent extensions like any other dependency (provenance, pinning,
sandboxing, least privilege) rather than focusing solely on exotic evasion.

## 6. Limitations

Convenience sampling (relevance-ranked, capped) may over-represent popular/templated
files; percentages are not population rates. Static analysis only; runtime-only or
self-extracting payloads are out of scope. MCP tool definitions living in server code
(not static JSON) are not captured. Intent patterns cover English and Turkish; other
languages less so.

## 7. Availability

Code, dataset (manifest, per-file and per-finding records, aggregate summary), and
the exact method are at <https://github.com/fevziegeyurtsevenler/skills-in-the-wild>
(code Apache-2.0; data CC-BY-4.0). Scanner:
<https://github.com/fevziegeyurtsevenler/uncloak>.

## References

- OWASP Top 10 for LLM Applications (2025); OWASP Agentic Skills Top 10.
- MITRE ATLAS. Trojan Source (CVE-2021-42574). S. Willison, "The lethal trifecta."
- Snyk, *ToxicSkills*; Koi Security marketplace audit (vendor reports).
