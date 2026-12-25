"""Say whether a CI run has to build, install and publish the packages.

    package-changes.py <base commit> <plan> <releases>

<base commit> is the last commit those jobs are known to be right for; an empty one, or one
this checkout does not have, means the packages are needed. <plan> is what `build.py plan`
prints, and <releases> the tags that have a release, one on a line: a build without one still
has to be published, whatever this run changed.

The answer goes to stdout with its reason, and to $GITHUB_OUTPUT as packages=true or
packages=false. Only files known to have no part in a package are left out, so a new kind of
file counts until it is named here.
"""

import os
import subprocess
import sys
from pathlib import Path

# folders and files that build.py, the install check and the publish job never read
LEFT_OUT_FOLDERS = ("docs/", "tests/", ".github/ISSUE_TEMPLATE/")
LEFT_OUT_FILES = {
    ".gitattributes",
    ".gitignore",
    ".github/pull_request_template.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "SECURITY.md",
}


def counts(path: str) -> bool:
    """Whether a change to this file can change a package or the way it is tested."""
    return path not in LEFT_OUT_FILES and not path.startswith(LEFT_OUT_FOLDERS)


def changed_since(base: str) -> list[str] | None:
    """The files that differ from the base commit; None when it is not in this checkout."""
    known = subprocess.run(
        ["git", "cat-file", "-e", f"{base}^{{commit}}"], capture_output=True, check=False
    )
    if known.returncode != 0:
        return None
    # without rename detection, so a file moved out of recipes/ is listed under its old name
    out = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD"],
        capture_output=True, check=True,
    ).stdout
    return [name for name in out.decode("utf-8", "surrogateescape").split("\0") if name]


def decide(base: str, plan: str, releases: str) -> tuple[bool, str]:
    released = {line.strip() for line in releases.splitlines()}
    waiting = [
        tag for _tool, tag, _file in (line.split() for line in plan.splitlines() if line.strip())
        if tag not in released
    ]
    if waiting:
        return True, f"{len(waiting)} with no release, first {waiting[0]}"
    if not base:
        return True, "no earlier commit to compare with"
    changed = changed_since(base)
    if changed is None:
        return True, f"{base} is not in this checkout"
    for path in changed:
        if counts(path):
            return True, f"{path} changed since {base[:12]}"
    return False, f"nothing a package is made or tested with changed since {base[:12]}"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    base, plan, releases = argv
    needed, why = decide(
        base,
        Path(plan).read_text(encoding="utf-8"),
        Path(releases).read_text(encoding="utf-8"),
    )
    print(f"ok    packages {'needed' if needed else 'not needed'}: {why}")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as out:
            out.write(f"packages={'true' if needed else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
