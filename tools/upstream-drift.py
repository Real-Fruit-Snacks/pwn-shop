"""Prints, as Markdown, which recipes are behind their upstream's latest GitHub release.

    upstream-drift.py [<recipes folder>]

It asks api.github.com for the latest release of the repository each manifest names as its
upstream, and changes nothing. GH_TOKEN, when set, is sent with each request: without one GitHub
answers 60 an hour. A recipe is current when its recipe.toml names the release's tag, as in a
download URL, or when its version is the tag's. One versioned by the date of a commit is current
when that commit is no older than the release. An upstream with no releases, or not on GitHub,
is listed apart. The exit status is 1 only when no upstream could be asked at all.
"""

import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RECIPES = Path(__file__).resolve().parent.parent / "recipes"
TIMEOUT = 30
_REPOSITORY = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?")
_DATE = re.compile(r"(\d{4})\.(\d{2})\.(\d{2})")


def latest_release(repository: str) -> dict | None:
    """The latest release as GitHub gives it, or None when there is none."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "pwn-shop"}
    if token := os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    url = f"https://api.github.com/repos/{repository}/releases/latest"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=TIMEOUT) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as exc:
        with exc:
            if exc.code == 404:
                return None
        raise


def _numbers(text: str) -> str:
    """A version without what comes before its first digit: v1.2, V1.2 and tool_1_2 are 1.2."""
    return re.sub(r"^\D+", "", text).replace("_", ".")


def is_current(version: str, recipe_text: str, release: dict) -> bool:
    tag = release["tag_name"]
    if f"/{tag}/" in recipe_text or _numbers(tag) == _numbers(version):
        return True
    dated = _DATE.fullmatch(version)
    return dated is not None and "-".join(dated.groups()) >= (release.get("published_at") or "")[:10]


def check(folder: Path, ask: Callable[[str], dict | None] = latest_release) -> tuple[str, str, str]:
    """(state, the recipe's version, what upstream has), the state one of current, behind, none, failed."""
    text = (folder / "recipe.toml").read_text(encoding="utf-8")
    version = tomllib.loads(text)["version"]
    upstream = tomllib.loads((folder / "manifest.toml").read_text(encoding="utf-8")).get("upstream", "")
    found = _REPOSITORY.fullmatch(upstream)
    if found is None:
        return "none", version, "not on GitHub"
    try:
        release = ask(found[1])
        if release is None:
            return "none", version, "no releases"
        state = "current" if is_current(version, text, release) else "behind"
        return state, version, f"{release['tag_name']}, {(release.get('published_at') or '')[:10]}"
    except (OSError, ValueError, KeyError) as exc:
        return "failed", version, f"{type(exc).__name__}: {exc}"


def report(results: dict[str, tuple[str, str, str]]) -> str:
    def rows(state: str) -> list[str]:
        return [f"| `{name}` | {version} | {has} |" for name, (s, version, has) in results.items() if s == state]

    current = sum(1 for state, _version, _has in results.values() if state == "current")
    lines = [f"# Upstream releases\n\n{current} of {len(results)} recipes are at their upstream's latest release."]
    for state, title in (
        ("behind", "Behind"),
        ("failed", "Could not be checked"),
        ("none", "Nothing to compare with"),
    ):
        if found := rows(state):
            lines += [f"\n## {title}\n\n| Recipe | Version | Upstream |\n| --- | --- | --- |", *found]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    folders = sorted(p.parent for p in (Path(argv[0]) if argv else RECIPES).glob("*/recipe.toml"))
    with ThreadPoolExecutor(8) as pool:
        results = dict(zip((f.name for f in folders), pool.map(check, folders), strict=True))
    print(report(results))
    asked = [state for state, _version, _has in results.values() if state != "none"]
    return 1 if all(state == "failed" for state in asked) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
