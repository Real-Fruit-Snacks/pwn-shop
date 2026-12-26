"""Checks on the committed recipes that need no network and no build."""

import hashlib
import re
import shutil
from pathlib import Path

import pytest
import tomli_w

import build

RECIPES = Path(__file__).resolve().parent.parent / "recipes"
FOLDERS = sorted(p for p in RECIPES.iterdir() if p.is_dir())
PLACEHOLDERS = {"ip", "hostname", "domain", "lhost"}


def test_there_are_recipes():
    assert FOLDERS


@pytest.fixture(params=FOLDERS, ids=lambda p: p.name)
def loaded(request):
    return build.load_recipe(request.param)


def test_recipe_has_a_licence(loaded):
    text = (loaded.folder / "LICENSE").read_bytes()
    assert text.strip()
    assert b"\r" not in text


def test_manifest_passes_the_manifest_rules(loaded):
    # the builder fills the [python] table when it stages a package
    manifest, _ = build._python_manifest(loaded)
    build._check_manifest(manifest)


# The SHA-256 of manifest.toml inside a published build of each of these schema 1 recipes, and
# that build's number. The staged manifest must not change, or a rebuild would differ from what
# was published. Build 2 of pspy, ligolo-ng and peass-ng names its source code, which is in the
# card and not in the manifest: its manifest is build 1's with the build number raised.
PUBLISHED_MANIFESTS = {
    "kerbrute": (1, "6763e79cc260e80783473c03daafb09cdcd139cac0a6d92e95bad6be79ba1332"),
    "pspy": (1, "fc25f8f08fd3a101149754a567e3466fa3c0d4a3400c9022674e5af12b10d30b"),
    "ligolo-ng": (1, "5f9f01035f0db052735f8cefe7efcdfa8e797b0e2393af69efb9a8299a9d68b7"),
    "peass-ng": (1, "e5623d5035ef01de19d2321e8c1c52ccbb50b2c11444e75136dbf2705a9b3e58"),
}


@pytest.mark.parametrize("name", sorted(PUBLISHED_MANIFESTS))
def test_a_schema_1_recipe_stages_its_published_manifest(name):
    published_build, sha256 = PUBLISHED_MANIFESTS[name]
    recipe = build.load_recipe(RECIPES / name)
    manifest, is_python = build._python_manifest(recipe)
    assert not is_python and manifest["schema"] == 1
    assert "source_code" not in manifest
    staged = tomli_w.dumps({**manifest, "build": published_build}).encode("utf-8")
    assert hashlib.sha256(staged).hexdigest() == sha256


# ---- the source code of the packages under a copyleft licence

_RELEASE_FILE = re.compile(r"https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)/[^/]+")
_RAW_FILE = re.compile(r"https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/.+")
_COMMIT_ARCHIVE = re.compile(r"https://github\.com/([^/]+/[^/]+)/archive/([0-9a-f]{40})\.(?:zip|tar\.gz)")


def test_a_copyleft_recipe_names_its_source_code(loaded):
    # load_recipe refuses one that does not; this is the list a reader can check it against
    copyleft = re.search(r"GPL|MPL", loaded.manifest["licence"]) is not None
    assert build.needs_source_code(loaded.manifest["licence"]) == copyleft
    if copyleft:
        assert loaded.source_code


def test_source_code_is_the_tag_or_commit_the_files_come_from(loaded):
    """The recipe's own pins say where each file was downloaded from: a release of a tag, a file
    at a tag or a commit, or a commit's archive. The source named has to be that tag or commit,
    in that repository, so a recipe moved to a new upstream version cannot keep the old one."""
    code = loaded.source_code
    if not code:
        return
    upstream = loaded.manifest["upstream"]
    assert upstream.startswith("https://github.com/")
    repo = upstream.removeprefix("https://github.com/")
    refs = [code["commit"], *([code["tag"]] if "tag" in code else [])]
    for source in loaded.sources:
        found = (
            _RELEASE_FILE.fullmatch(source.url)
            or _RAW_FILE.fullmatch(source.url)
            or _COMMIT_ARCHIVE.fullmatch(source.url)
        )
        assert found, source.url
        assert found[1] == repo
        if _RELEASE_FILE.fullmatch(source.url):
            # a release is made from its tag
            assert found[2] == code.get("tag")
        else:
            assert found[2] in refs
    if "tag" in code:
        assert code["url"] == f"https://github.com/{repo}/archive/refs/tags/{code['tag']}.tar.gz"
    else:
        found = _COMMIT_ARCHIVE.fullmatch(code["url"])
        assert found and (found[1], found[2]) == (repo, code["commit"])
    if not loaded.sources:
        # the tool is a wheel from PyPI, pinned by requirements.lock: the tag is that version's
        pins = build.read_requirements_lock(loaded.folder / build.REQUIREMENTS_LOCK, loaded.name)
        assert loaded.version in {p.version for p in pins}
        assert code["tag"] == f"v{loaded.version}"


def test_packages_md_lists_the_source_code_of_each_copyleft_package():
    text = (RECIPES.parent / "docs" / "PACKAGES.md").read_text(encoding="utf-8")
    section = text.split("\n## Source code\n", 1)[1].split("\n## ", 1)[0]
    listed = {}
    for line in section.splitlines():
        row = re.fullmatch(r"\| `([^`]+)` \| (`[^`]+`|none) \| `([0-9a-f]+)` \| <([^>]+)> \|", line)
        if row:
            assert row[1] not in listed
            listed[row[1]] = (None if row[2] == "none" else row[2].strip("`"), row[3], row[4])
    declared = {}
    for folder in FOLDERS:
        code = build.load_recipe(folder).source_code
        if code:
            declared[folder.name] = (code.get("tag"), code["commit"], code["url"])
    assert listed == declared


def test_sources_are_pinned(loaded):
    sources = [*loaded.sources, *(wheel.source for wheel in loaded.wheel_sources)]
    if loaded.dotnet:
        sources += [loaded.dotnet.source, loaded.dotnet.reference]
    for source in sources:
        assert source.url.startswith("https://")
        assert re.fullmatch(r"[0-9a-f]{64}", source.sha256)
        assert source.size > 0


def test_python_tools_carry_their_lock(loaded):
    if "python" in loaded.manifest:
        assert (loaded.folder / build.REQUIREMENTS_IN).is_file()
        pins = build.read_requirements_lock(loaded.folder / build.REQUIREMENTS_LOCK, loaded.name)
        assert pins
        assert all(n in {build._norm_name(p.name) for p in pins} for n in loaded.build_from_source)


def test_manifest_text_for_the_user(loaded):
    m = loaded.manifest
    assert not re.search(r"[!\u2600-\U0001faff]", m["description"])
    assert m["description"][0].isupper() and not m["description"].endswith(".")
    if m["kind"] == "runtime":
        # a runtime is never listed, searched or run, so it has no tags and no examples
        assert "tags" not in m and "examples" not in m
        return
    if m["kind"] == "notes":
        # notes are listed and searched, but nothing is run at the prompt: :Pb is the note's
        assert m["tags"] and all(re.fullmatch(r"[a-z0-9]+", t) for t in m["tags"])
        assert "examples" not in m
        return
    assert m["tags"] and all(re.fullmatch(r"[a-z0-9]+", t) for t in m["tags"])
    assert 2 <= len(m["examples"]) <= 3
    for example in m["examples"]:
        assert set(re.findall(r"\{(\w+)\}", example)) <= PLACEHOLDERS


def test_shell_tunnel_examples_listen_safely_and_name_a_host():
    # a listener without -N is a shell on Kali for anyone with the tool's published default
    # password; and the target is a host, with the port in -p: host:port is taken for a host
    # name on the default port
    examples = build.load_recipe(RECIPES / "shell-tunnel").manifest["examples"]
    listening = [e.split() for e in examples if "-l" in e.split()]
    dialling = [e.split() for e in examples if "-l" not in e.split()]
    assert listening and dialling
    assert all("-N" in words for words in listening)
    for words in dialling:
        assert words[-1] == "{lhost}" and "-p" in words[:-1]


def test_no_two_recipes_share_a_command():
    seen: dict[str, str] = {}
    for folder in FOLDERS:
        recipe = build.load_recipe(folder)
        for command in recipe.manifest.get("command", []):
            assert command["name"] not in seen, f"{recipe.name} and {seen[command['name']]}"
            seen[command["name"]] = recipe.name


# ---- file names and lock lines

_HASH = r"--hash=sha256:[0-9a-f]{64}"
_LOCK_LINE = re.compile(rf"[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9.!+_-]*(?: {_HASH})+")


def unsourced_files(recipe) -> set[str]:
    """Files the manifest names that no source of the recipe puts in the package."""
    manifest, _ = build._python_manifest(recipe)
    named, _wheels, _lock = build._check_manifest(manifest)
    sourced = {s.to for s in recipe.sources}
    if recipe.dotnet:
        sourced.add(recipe.dotnet.source.to)
    return {
        name for name in named
        if name not in sourced
        and not any(s.unpack and name.startswith(s.to + "/") for s in recipe.sources)
    }


def lock_problems(lock: Path, build_from_source: list[str]) -> list[str]:
    problems = []
    logical, current = [], ""
    for raw in lock.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            current += line[:-1].strip() + " "
            continue
        logical.append((current + line).strip())
        current = ""
    if current.strip():
        logical.append(current.strip())
    pinned = set()
    for line in logical:
        if line.startswith("-"):
            problems.append(f"option line: {line[:40]}")
        elif ";" in line:
            problems.append(f"environment marker: {line[:40]}")
        elif not _LOCK_LINE.fullmatch(line):
            problems.append(f"not name==version with sha256 hashes: {line[:40]}")
        else:
            pinned.add(build._norm_name(line.split("==")[0]))
    if not pinned:
        problems.append("pins nothing")
    problems += [f"build_from_source {n} is not pinned" for n in build_from_source if n not in pinned]
    return problems


def test_manifest_files_come_from_sources(loaded):
    assert unsourced_files(loaded) == set()


def test_a_notes_root_comes_from_an_unpacked_source(loaded):
    if loaded.manifest["kind"] != "notes":
        return
    root = loaded.manifest["notes"]["root"]
    assert any(
        s.unpack and (root == s.to or root.startswith(s.to + "/")) for s in loaded.sources
    ), f"{root} is not in a folder an unpacked source fills"


def test_lock_lines_are_plain_hashed_pins(loaded):
    lock = loaded.folder / build.REQUIREMENTS_LOCK
    if "python" in loaded.manifest or lock.exists():
        assert lock_problems(lock, loaded.build_from_source) == []


def copy_recipe(name: str, dest: Path) -> Path:
    """Copies a recipe, and the runtime recipes it requires, under dest."""
    shutil.copytree(RECIPES / name, dest / name)
    for runtime in build.load_recipe(RECIPES / name).requires:
        if not (dest / runtime).exists():
            shutil.copytree(RECIPES / runtime, dest / runtime)
    return dest / name


def test_unsourced_command_path_is_caught(tmp_path):
    folder = copy_recipe("kerbrute", tmp_path)
    manifest = folder / "manifest.toml"
    manifest.write_text(
        manifest.read_text().replace("files/kerbrute_linux_amd64", "files/kerbrute"), encoding="utf-8"
    )
    assert unsourced_files(build.load_recipe(folder)) == {"files/kerbrute"}


def test_unsourced_upload_path_is_caught(tmp_path):
    folder = copy_recipe("pspy", tmp_path)
    manifest = folder / "manifest.toml"
    manifest.write_text(manifest.read_text().replace('"files/pspy32s"', '"files/other"'), encoding="utf-8")
    assert unsourced_files(build.load_recipe(folder)) == {"files/other"}


def test_unsourced_script_is_caught(tmp_path):
    folder = copy_recipe("targetedkerberoast", tmp_path)
    manifest = folder / "manifest.toml"
    manifest.write_text(
        manifest.read_text().replace('script = "files/targetedKerberoast.py"', 'script = "files/x.py"'),
        encoding="utf-8",
    )
    assert unsourced_files(build.load_recipe(folder)) == {"files/x.py"}


def broken_lock(tmp_path, edit):
    folder = copy_recipe("certipy", tmp_path)
    lock = folder / build.REQUIREMENTS_LOCK
    lines = lock.read_text(encoding="utf-8").splitlines()
    lock.write_text("\n".join(edit(lines)) + "\n", encoding="utf-8")
    return lock


def test_lock_marker_is_caught(tmp_path):
    lock = broken_lock(tmp_path, lambda ls: [ls[0].replace("\\", "; sys_platform == 'win32' \\", 1), *ls[1:]])
    assert any("environment marker" in p for p in lock_problems(lock, []))


def test_lock_pin_without_hash_is_caught(tmp_path):
    lock = broken_lock(tmp_path, lambda ls: [*ls, "extra==1.0"])
    assert any("sha256" in p for p in lock_problems(lock, []))


def test_lock_option_line_is_caught(tmp_path):
    lock = broken_lock(tmp_path, lambda ls: ["--index-url https://example.invalid/simple", *ls])
    assert any("option line" in p for p in lock_problems(lock, []))


def test_lock_unpinned_source_build_is_caught(tmp_path):
    lock = broken_lock(tmp_path, lambda ls: ls)
    assert lock_problems(lock, ["nothere"]) == ["build_from_source nothere is not pinned"]


# ---- what a build from source is built with


def test_the_build_tools_are_pinned_and_none_is_missing():
    asked = build.BUILD_TOOLS.with_name("build-tools.in").read_text(encoding="utf-8")
    names = [
        build._norm_name(re.match(r"[A-Za-z0-9._-]+", ln)[0])
        for ln in asked.splitlines() if ln and ln[0] != "#"
    ]
    assert "setuptools" in names, "pip builds an archive that names no build tool with setuptools"
    assert lock_problems(build.BUILD_TOOLS, names) == []


def test_ci_installs_a_pip_that_can_read_the_build_tools():
    pins = build.read_requirements_lock(build.BUILD_TOOLS.with_name("ci-requirements.txt"), "CI")
    pip = next(p.version for p in pins if p.name == "pip")
    assert tuple(int(n) for n in pip.split(".")[:2]) >= (26, 1)
