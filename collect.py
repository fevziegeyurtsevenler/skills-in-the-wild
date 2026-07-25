#!/usr/bin/env python3
"""Collect a convenience sample of real, public AI agent-extension files from
GitHub code search, for an open supply-chain audit.

We gather metadata + file *content* for scanning, but the published dataset only
ever contains **pointers (repo/path/blob-sha) + scan findings**, never wholesale
copies of third-party files. Raw content is cached locally (gitignored) for the
scan step and is not redistributed.

Rate limits respected: code search 10/min, core (contents) 5000/hr.
Resumable: re-running skips blob shas already fetched.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

CORPUS = os.path.join(os.path.dirname(__file__), "corpus")
DATA = os.path.join(os.path.dirname(__file__), "data")
MANIFEST = os.path.join(DATA, "manifest.jsonl")
os.makedirs(CORPUS, exist_ok=True)
os.makedirs(DATA, exist_ok=True)

# (query, surface-label). Each query returns up to ~1000 best-match results.
QUERIES = [
    ("filename:SKILL.md", "skill"),
    ("filename:skill.md", "skill"),
    ("filename:CLAUDE.md", "rules"),
    ("filename:AGENTS.md", "rules"),
    ("filename:.cursorrules", "rules"),
    ("filename:.windsurfrules", "rules"),
    ("filename:.clinerules", "rules"),
    ("filename:claude_desktop_config.json", "mcp"),
    ("mcpServers filename:mcp.json", "mcp"),
    ("mcpServers filename:.mcp.json", "mcp"),
]
PAGES_PER_QUERY = 4          # 100 * 4 = up to 400 per query
PER_PAGE = 100
CODE_SEARCH_SLEEP = 7.0      # keep under 10/min
CONTENT_SLEEP = 0.15
MAX_FILE_BYTES = 400_000


def token() -> str:
    t = os.environ.get("GITHUB_TOKEN")
    if t:
        return t
    return subprocess.check_output(["gh", "auth", "token"], text=True).strip()


TOKEN = token()
HEADERS = {
    "Authorization": f"Bearer {TOKEN}",
    "Accept": "application/vnd.github+json",
    "User-Agent": "skills-in-the-wild-audit",
    "X-GitHub-Api-Version": "2022-11-28",
}


def api(url: str) -> tuple[int, dict, dict]:
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode("utf-8")), dict(r.headers)
    except urllib.error.HTTPError as e:
        body = {}
        try:
            body = json.loads(e.read().decode("utf-8"))
        except Exception:
            pass
        return e.code, body, dict(e.headers)


def wait_for_reset(headers: dict, fallback: float):
    reset = headers.get("X-RateLimit-Reset")
    if reset:
        delay = max(2.0, float(reset) - time.time() + 2)
        print(f"  rate-limited; sleeping {delay:.0f}s", flush=True)
        time.sleep(min(delay, 90))
    else:
        time.sleep(fallback)


def load_seen() -> set[str]:
    seen = set()
    if os.path.exists(MANIFEST):
        for line in open(MANIFEST, encoding="utf-8"):
            try:
                seen.add(json.loads(line)["sha"])
            except Exception:
                pass
    return seen


def search(query: str):
    """Yield code-search items for a query, paginating."""
    for page in range(1, PAGES_PER_QUERY + 1):
        url = (f"https://api.github.com/search/code?q={urllib.parse.quote(query)}"
               f"&per_page={PER_PAGE}&page={page}")
        status, body, headers = api(url)
        if status == 403:
            wait_for_reset(headers, 60)
            status, body, headers = api(url)
        if status != 200:
            print(f"  search '{query}' p{page}: HTTP {status} {body.get('message','')}", flush=True)
            return
        items = body.get("items", [])
        if not items:
            return
        for it in items:
            yield it
        if len(items) < PER_PAGE:
            return
        time.sleep(CODE_SEARCH_SLEEP)


def main():
    seen = load_seen()
    print(f"resuming with {len(seen)} files already collected", flush=True)
    mf = open(MANIFEST, "a", encoding="utf-8")
    collected = 0
    for query, surface in QUERIES:
        print(f"\n=== query: {query}  (surface={surface}) ===", flush=True)
        seen_in_query = 0
        for it in search(query):
            sha = it.get("sha")
            if not sha or sha in seen:
                continue
            seen.add(sha)
            content_url = it.get("url")
            if not content_url:
                continue
            status, body, headers = api(content_url)
            if status == 403 and headers.get("X-RateLimit-Remaining") == "0":
                wait_for_reset(headers, 60)
                status, body, headers = api(content_url)
            if status != 200 or body.get("encoding") != "base64":
                time.sleep(CONTENT_SLEEP)
                continue
            try:
                raw = base64.b64decode(body["content"])
            except Exception:
                continue
            if len(raw) > MAX_FILE_BYTES:
                continue
            with open(os.path.join(CORPUS, f"{sha}.dat"), "wb") as fh:
                fh.write(raw)
            rec = {
                "sha": sha,
                "repo": it["repository"]["full_name"],
                "path": it["path"],
                "surface": surface,
                "query": query,
                "html_url": it.get("html_url", ""),
                "size": len(raw),
            }
            mf.write(json.dumps(rec, ensure_ascii=False) + "\n")
            mf.flush()
            collected += 1
            seen_in_query += 1
            if collected % 50 == 0:
                print(f"  collected {collected} total…", flush=True)
            time.sleep(CONTENT_SLEEP)
        print(f"  +{seen_in_query} new from this query", flush=True)
    mf.close()
    print(f"\nDONE. {collected} new files this run; {len(seen)} unique total.", flush=True)


if __name__ == "__main__":
    main()
