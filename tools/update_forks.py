"""Refresh agentlook/signatures/forks.yaml from the public GitHub API.

For each tracked agent it reads the hundred most starred forks of the repository named in
sigs.yaml. One request per agent; without a token GitHub allows 60 requests an hour, so set
GITHUB_TOKEN to refresh more often. A repository that no longer answers keeps its previous list.

    poetry run python tools/update_forks.py
"""
from __future__ import annotations

import datetime
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

SIGS = Path(__file__).resolve().parent.parent / "agentlook" / "signatures"
HEADER = """# Forks of the tracked agents, as listed by the public GitHub API (tools/update_forks.py).
# Generated file: do not edit by hand, put hand-written entries in `related:` of sigs.yaml.
# Per agent: the hundred most starred forks at most. A fork is a copy of the source, not a use of the tool.
"""


def get(url: str) -> tuple[int, list]:
    headers = {"User-Agent": "python-urllib", "Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as f:
            return f.status, json.load(f)
    except urllib.error.HTTPError as e:
        return e.code, []


def main() -> int:
    tools = yaml.safe_load((SIGS / "sigs.yaml").read_text(encoding="utf-8"))["tools"]
    path = SIGS / "forks.yaml"
    old = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("forks", {}) if path.exists() else {}
    today, out = datetime.date.today().isoformat(), {}
    for slug, tool in tools.items():
        repo = str(tool.get("repo") or "").split("github.com/")[-1].strip("/")
        if not repo:
            continue
        status, rows = get(f"https://api.github.com/repos/{repo}/forks?sort=stargazers&per_page=100")
        if status != 200:
            print(f"{slug}: HTTP {status} for {repo}, previous list kept", file=sys.stderr)
            if slug in old:
                out[slug] = old[slug]
            continue
        out[slug] = {"checked": today, "source": repo,
                     "forks": [{"repo": r["full_name"], "stars": r["stargazers_count"], "created": r["created_at"][:10],
                                "pushed": r["pushed_at"][:10]} for r in rows]}
        time.sleep(1)
    path.write_text(HEADER + yaml.safe_dump({"forks": out}, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(f"{sum(len(v['forks']) for v in out.values())} forks for {len(out)} agents")
    return 0


if __name__ == "__main__":
    sys.exit(main())
