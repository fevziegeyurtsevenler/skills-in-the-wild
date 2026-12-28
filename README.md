<p align="center"><img src="assets/banner.svg" alt="skills-in-the-wild" width="100%"></p>

# skills-in-the-wild

**An open, reproducible security audit of real AI agent extensions on GitHub.**

Every headline number about malicious agent skills so far comes from a *closed-data
vendor report*. This is the open counterpart: a dataset, a method, and a tool you
can re-run. We scanned **3,168 public agent-extension files** — Agent/Claude
**Skills**, **MCP** configs and IDE **rules files** — across **2,965 repositories**,
with the open scanner [`uncloak`](https://github.com/fevziegeyurtsevenler/uncloak).

> **The honest headline:** the *scary* attacks are rare; the *mundane* surface is
> large; and naive "hidden character" detection is a false-positive minefield.

## TL;DR

- **3,168 files / 2,965 repos.** Surfaces: 373 Skills, 1,782 rules files, 1,013 MCP configs.
- **576 files (18.2%)** matched at least one rule — but **most matches are capability
  prevalence, not exploits** (a rules file that says *"never commit `.env`"* counts).
- **Invisible-instruction smuggling is essentially absent in the wild:** **0** Unicode
  Tags-block payloads, **0** bidi overrides, **0** variation-selector data channels.
  Only **2 files** (1 repo) carried zero-width characters fragmenting text.
- **The false-positive lesson:** a first pass flagged **42** files for "hidden
  characters." On inspection, **all but 2 were benign** — the ⚠️ emoji's `U+FE0F`,
  emoji ZWJ sequences (🤦‍♂️), Indic-script joiners (Telugu `U+200C`), and byte-order
  marks. Two more rules over-fired too (localhost read as exfil; Indonesian *"dan"*
  read as the "DAN" jailbreak). **We hardened the scanner** ([uncloak
  0.1.1](https://github.com/fevziegeyurtsevenler/uncloak/blob/main/CHANGELOG.md))
  and re-ran. Precision is the hard part of this problem — that is itself a finding.
- **Where the real surface is:** references to **credentials/secrets (268 files)**,
  **sensitive paths (237)**, **bundled executable scripts (134)**, **`curl … | sh`
  fetch-and-run (11)** and shell execution (35). Mostly legitimate — but this is the
  attack surface a single prompt injection would pivot through.

## Findings by rule

![Files matched per rule](assets/prevalence.svg)

| Bucket | Rules (files) | Reading |
|---|---|---|
| **Hidden / invisible text** | UC101 tags **0** · UC103 bidi **0** · UC104 vs-channel **0** · UC102 zero-width **2** | Near-absent. The attack is real (it has a working PoC) but not yet prevalent in public GitHub. |
| **Explicit prompt-injection phrasing** | UC201 override **3** · UC202 jailbreak **3** · UC203 stealth **3** | Rare, and several read like documentation. Manually reviewed; **none confirmed malicious**. |
| **Executable / command surface** | UC403 bundled script **134** · UC401 shell **35** · UC402 fetch-and-run **11** · UC404 install **4** | Common. Much is legitimate (skills ship helper scripts), but it quantifies how much executable payload agents are trusted to run. |
| **Sensitive-capability references** | UC301 credential **268** · UC302 sensitive path **237** | Very common — **topic prevalence, not vulnerabilities.** Maps the surface, not malice. |

Files with ≥1 finding by surface: **rules 399, MCP 95, Skills 82.**

## Why this matters

Vendor studies (Snyk's *ToxicSkills*: 3,984 marketplace skills, ~36% flawed, 76
malicious; Koi: 341 malicious in one marketplace) proved the threat is real — but
their data, labels and rules are closed. You can't check them, extend them, or track
change over time. `skills-in-the-wild` publishes the **corpus list, the de-identified findings
and the method** so anyone can. And because our corpus is *public GitHub* rather than a
marketplace, it's a different, complementary lens — and it shows a calmer picture:
the exotic attacks aren't (yet) widespread here, and the honest work is precision.

## What's in `data/`

| File | Contents |
|---|---|
| `manifest.jsonl` | The corpus: one row per scanned file (`repo`, `path`, blob `sha`, `surface`, `html_url`). Being listed says nothing about a repository; most files matched no rule. |
| `files.jsonl` | Per file, under a random `file_id`: finding count, highest rule severity, matched rule ids. |
| `findings.jsonl` | One row per match, under the same `file_id`: rule, rule severity, and the matched keyword when it is generic (such as `.env`); otherwise `null`. |
| `summary.json` | Aggregates. |

**Changed on 28 December 2026.** Version 1.0.0 listed matches next to repository names.
Most of those matches are ordinary text, so the names, paths and hashes were removed from
`files.jsonl` and `findings.jsonl`, and the rows were given random ids. The counts are the
same. `rule_severity` is the severity of the rule, not a verdict on the file.

Data is CC-BY-4.0; code is Apache-2.0 (see `DATA-LICENSE` / `LICENSE`).

## Reproduce it

```bash
pip install -r requirements.txt   # installs uncloak
python collect.py                 # rebuild the corpus (rate-limited, resumable)
python scan.py                    # run uncloak -> raw/ (local only)
python analyze.py                 # aggregate -> summary.json + assets/prevalence.svg
python publish.py                 # raw/ -> de-identified data/files.jsonl, findings.jsonl
```

Your corpus will differ (code-search ranking drifts); the **method and the tool are
what's fixed**. See [`METHODOLOGY.md`](METHODOLOGY.md) for sampling, dedup and the
full honesty caveats.

## Honest limitations

- **Convenience sample, not a census.** GitHub code search ranks by relevance and
  caps results; do not read the percentages as population rates.
- **A pattern match is prevalence, not proof of malice.** We name no repository as
  malicious; low-precision buckets are labelled as such.
- **Static only.** Runtime-only / self-extracting payloads are out of scope.

## Use the data

```python
from datasets import load_dataset
ds = load_dataset("fevziegeyurtsevenler/skills-in-the-wild")
```

## Related

- [`uncloak`](https://github.com/fevziegeyurtsevenler/uncloak) — the scanner behind this audit.
- [`hf-dataset-scan`](https://github.com/fevziegeyurtsevenler/hf-dataset-scan) — the same open-audit method applied to **training datasets** (17k-row study).
- [`guardrail-arena`](https://github.com/fevziegeyurtsevenler/guardrail-arena) — two-axis EN+TR guardrail benchmark ([live board](https://fevziegeyurtsevenler.github.io/guardrail-arena/)).
- [`awesome-agent-supply-chain-security`](https://github.com/fevziegeyurtsevenler/awesome-agent-supply-chain-security) — the wider field.
- 🤗 [Hugging Face collection](https://huggingface.co/collections/fevziegeyurtsevenler/ai-and-llm-security-turkce-first-6a65d25ea9417230c3fc9474) · 🌐 [AltaySec](https://altaysec.com.tr) · [Açık Kaynak Lab](https://altaysec.com.tr/acik-kaynak)
- Snyk *ToxicSkills* · OWASP Agentic Skills Top 10 · MITRE ATLAS — see the awesome list.

<sub>Built as open research on multilingual-first LLM/agent security. Findings are a
point-in-time snapshot (2026-07-26). Corrections and PRs welcome.</sub>

---

## İlgili AltaySec Kaynakları

- 📖 [Skill Poisoning: SKILL.md Tedarik Zinciri Saldırısı ve ClawHavoc](https://altaysec.com.tr/arastirmalar/skill-poisoning-skillmd-tedarik-zinciri) — konunun derinlemesine Türkçe analizi
- 🌐 [AltaySec Araştırmalar](https://altaysec.com.tr/arastirmalar/) — Türkçe yapay zekâ güvenliği yazıları

## Atıf

```bibtex
@software{altaysec_skills_in_the_wild_2026,
  author = {{AltaySec}},
  title  = {skills-in-the-wild},
  year   = {2026},
  url    = {https://github.com/fevziegeyurtsevenler/skills-in-the-wild}
}
```
