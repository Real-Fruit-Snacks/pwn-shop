""".github/scripts/package-changes.py, run in a small repository of its own."""

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / ".github" / "scripts" / "package-changes.py"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

PLAN = "tool tool-v1.0-1 tool-1.0-1.zip\n"
RELEASED = "index\ntool-v1.0-1\n"


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("package_changes", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(folder: Path, *args: str) -> str:
    # none of the machine's own settings: no signing, no hooks, no line-ending conversion
    env = {
        **{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    done = subprocess.run(
        ["git", *args], cwd=folder, env=env, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def commit(folder: Path, *paths: str) -> None:
    for path in paths:
        file = folder / path
        file.parent.mkdir(parents=True, exist_ok=True)
        with file.open("a", encoding="utf-8") as out:
            out.write("a line\n")
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "-m", "x")


@pytest.fixture(scope="module")
def first(tmp_path_factory):
    folder = tmp_path_factory.mktemp("first") / "shop"
    folder.mkdir()
    git(folder, "init", "-q")
    commit(folder, "recipes/tool/recipe.toml", "README.md", "docs/guide.md")
    return folder, git(folder, "rev-parse", "HEAD")


@pytest.fixture
def shop(first, tmp_path, monkeypatch):
    """A checkout with one commit, as the current folder, and that commit's id."""
    folder, base = first
    shutil.copytree(folder, tmp_path / "shop")
    monkeypatch.chdir(tmp_path / "shop")
    return tmp_path / "shop", base


def test_a_change_to_the_documentation_alone_needs_no_packages(script, shop):
    folder, base = shop
    commit(folder, "README.md", "docs/guide.md", "CHANGELOG.md", "tests/test_build.py")
    needed, why = script.decide(base, PLAN, RELEASED)
    assert needed is False
    assert "nothing a package is made or tested with changed" in why


@pytest.mark.parametrize("path", [
    "recipes/tool/recipe.toml", "recipes/new/LICENSE", "build.py", "ci-requirements.txt",
    "build-tools.lock",
    "fetch.sh", "global.json", "tools/runtime-licence.py", ".github/workflows/ci.yml",
    ".github/scripts/install-check.py", ".gitattributes", "a-new-kind-of-file",
])
def test_every_other_file_counts(script, path):
    assert script.counts(path)


def test_a_change_two_commits_back_still_needs_them(script, shop):
    # a push whose run was dropped or failed leaves its commits to the next one
    folder, base = shop
    commit(folder, "build.py")
    commit(folder, "README.md")
    assert script.decide(base, PLAN, RELEASED) == (True, f"build.py changed since {base[:12]}")


def test_a_file_moved_out_of_a_recipe_needs_them(script, shop):
    folder, base = shop
    git(folder, "mv", "recipes/tool/recipe.toml", "docs/recipe.toml")
    git(folder, "commit", "-q", "-m", "x")
    needed, why = script.decide(base, PLAN, RELEASED)
    assert needed is True
    assert "recipes/tool/recipe.toml" in why


def test_a_build_with_no_release_needs_them_whatever_changed(script, shop):
    _folder, base = shop
    assert script.decide(base, PLAN, RELEASED)[0] is False
    needed, why = script.decide(base, PLAN, "index\ntool-v1.0-2\n")
    assert needed is True
    assert "tool-v1.0-1" in why


@pytest.mark.parametrize("base", ["", "0" * 40, "1" * 40])
def test_an_unknown_base_needs_them(script, shop, base):
    assert script.decide(base, PLAN, RELEASED)[0] is True


@pytest.mark.parametrize(("releases", "answer"), [(RELEASED, "false"), ("index\n", "true")])
def test_the_answer_goes_to_the_jobs_output(script, shop, tmp_path, monkeypatch, capsys, releases, answer):
    _folder, base = shop
    (tmp_path / "plan.txt").write_text(PLAN, encoding="utf-8")
    (tmp_path / "releases.txt").write_text(releases, encoding="utf-8")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output.txt"))
    args = [base, str(tmp_path / "plan.txt"), str(tmp_path / "releases.txt")]
    assert script.main(args) == 0
    assert (tmp_path / "output.txt").read_text(encoding="utf-8") == f"packages={answer}\n"
    assert capsys.readouterr().out.startswith("ok    packages ")
