# Methodology & limitations

This audit aims to be the **open, reproducible** counterpart to the closed-data
vendor studies of the agent-extension supply chain. Everything here can be
re-run; the numbers are only as good as the honest caveats below.

## Corpus

- **Source:** GitHub code search, run on 2026-07-25/26.
- **Surfaces collected:**
  - Agent/Claude **Skills** — `SKILL.md`
  - **Rules files** — `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`
  - **MCP** configs — `claude_desktop_config.json`, `mcp.json`, `.mcp.json` (files containing `mcpServers`)
- **Sampling:** For each query we take the first N pages of best-match results
  (GitHub caps a query at 1,000 results and ranks by relevance, not randomly).
  **This is a convenience sample, not a random or exhaustive sample of any
  registry or of GitHub.** Do not read the percentages as population rates.
- **Deduplication:** by Git blob SHA, so identical files copied across forks are
  counted once.
- **What we publish:** the corpus list (`repo`, `path`, blob `sha`, `html_url`), the scan
  findings under random file ids that do not point back to a repository, and aggregate
  statistics. We do **not** redistribute whole third-party
  files; raw content is cached locally only for scanning.

## Scanning

- Tool: [`uncloak`](https://github.com/fevziegeyurtsevenler/uncloak) (pinned version
  in `requirements.txt`). Each file is classified by its original filename and
  scanned with the full rule catalog.
- Raw findings stay on the machine that ran the scan (`raw/`, git-ignored). `publish.py`
  removes repository, path, hash, size and line number, keeps only generic keywords as
  evidence, and writes `data/files.jsonl` and `data/findings.jsonl`.

## Reading the results honestly

- **A pattern match is prevalence, not proof of malice.** Many matches are benign:
  a rules file that says *"never commit `.env`"* legitimately triggers the
  sensitive-path rule; a security skill that documents attacks contains attack
  strings on purpose. Low-precision keyword rules (credential/exfil/shell) are
  reported as **prevalence only**.
- **High-confidence signals** — invisible Unicode (`UC101`–`UC104`), bidi overrides,
  MCP tool-poisoning (`UC204`) and the lethal trifecta (`UC501`) — are far less
  likely to be innocent. These are reported separately and each highlighted example
  was manually reviewed. Where an example decodes to a genuine instruction, the
  hosting repository is anonymized here; clearly malicious cases are reported to the
  relevant platform rather than named publicly.
- We make **no** claim that any specific repository is malicious.

## Reproduce

```bash
pip install -r requirements.txt
python collect.py     # rebuild the corpus (respects GitHub rate limits; resumable)
python scan.py        # run uncloak over the corpus -> raw/findings.jsonl
python analyze.py     # aggregate -> data/summary.json + assets/prevalence.svg
python publish.py     # raw/ -> de-identified data/files.jsonl and data/findings.jsonl
```

Your corpus will differ from ours (code-search ranking changes over time); the
method and the tool are what's fixed.

## Limitations

- Static analysis only. Self-extracting or runtime-only payloads are out of scope.
- Best-match sampling can over-represent popular/templated files.
- MCP tool definitions that live in server *code* (not a static JSON manifest) are
  not captured by the config-file surface.
- English + Turkish intent patterns are covered; other languages less so.
