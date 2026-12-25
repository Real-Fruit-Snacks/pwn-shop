"""tools/upstream-drift.py, with made-up releases in place of GitHub's."""

import importlib.util
import urllib.error
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "tools" / "upstream-drift.py"


@pytest.fixture(scope="module")
def drift():
    spec = importlib.util.spec_from_file_location("upstream_drift", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recipe(tmp_path: Path, version: str, *, upstream="https://github.com/o/tool", url="") -> Path:
    folder = tmp_path / "tool"
    folder.mkdir()
    (folder / "recipe.toml").write_text(f'version = "{version}"\nurl = "{url}"\n', encoding="utf-8")
    (folder / "manifest.toml").write_text(f'upstream = "{upstream}"\n', encoding="utf-8")
    return folder


def released(tag: str, day: str = "2026-12-01"):
    return lambda repository: {"tag_name": tag, "published_at": f"{day}T10:00:00Z"}


@pytest.mark.parametrize(
    ("version", "url", "tag", "state"),
    [
        ("1.2.3", "", "v1.2.3", "current"),
        ("0.13.1", "", "impacket_0_13_1", "current"),
        ("1.20", "", "V1.20", "current"),
        ("1.2.3", "", "v1.3.0", "behind"),
        # a version older than the date of a release, and one versioned by a later commit
        ("2026.11.22", "", "20261222-9951953f", "behind"),
        ("2026.12.02", "", "v3.0.0", "current"),
        # the release's own tag in the download URL
        ("3.13.18", "https://github.com/o/tool/releases/download/20261110/python.tar.gz", "20261110", "current"),
        ("3.13.18", "https://github.com/o/tool/releases/download/20261110/python.tar.gz", "20261215", "behind"),
    ],
)
def test_a_recipe_is_held_against_the_latest_release(drift, tmp_path, version, url, tag, state):
    found = drift.check(recipe(tmp_path, version, url=url), released(tag))
    assert found == (state, version, f"{tag}, 2026-12-01")


def test_an_upstream_with_nothing_to_compare_is_said_so(drift, tmp_path):
    folder = recipe(tmp_path, "0.85", upstream="https://www.example.org/putty/")
    assert drift.check(folder, released("v1")) == ("none", "0.85", "not on GitHub")
    (folder / "manifest.toml").write_text('upstream = "https://github.com/o/tool.git"\n', encoding="utf-8")
    asked = []
    assert drift.check(folder, asked.append) == ("none", "0.85", "no releases")
    assert asked == ["o/tool"]


def test_a_failure_is_reported_and_only_a_run_of_nothing_else_fails(drift, tmp_path, monkeypatch, capsys):
    def refuse(repository):
        raise urllib.error.URLError("no network")

    folder = recipe(tmp_path, "1.0")
    assert drift.check(folder, refuse)[0] == "failed"
    results = iter([("failed", "1.0", "URLError"), ("behind", "1.0", "v1.1, 2026-12-01")])
    monkeypatch.setattr(drift, "check", lambda folder: next(results))
    assert drift.main([str(tmp_path)]) == 1
    assert "## Could not be checked" in capsys.readouterr().out
    assert drift.main([str(tmp_path)]) == 0
    assert "## Behind\n\n| Recipe | Version | Upstream |\n| --- | --- | --- |\n| `tool` | 1.0 | v1.1, 2026-12-01 |" in capsys.readouterr().out


def test_every_recipe_names_an_upstream(drift):
    for folder in drift.RECIPES.iterdir():
        assert drift.check(folder, released("v0"))[0] in ("behind", "current", "none"), folder.name
