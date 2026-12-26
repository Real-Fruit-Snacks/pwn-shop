"""The parts of build.py that CI's publish steps use: plan, compare and notes."""

import tomllib

import pytest
import tomli_w

import build
from conftest import PLAIN_MANIFEST, PY_MANIFEST, make_python_recipe, make_recipe, make_runtime_recipe


def card_of(**changes) -> dict:
    base = {
        "name": "kerbrute",
        "version": "1.0.3",
        "build": 1,
        "kind": "kali",
        "description": "Kerberos user enumeration",
        "tags": ["kerberos"],
        "upstream": "https://github.com/ropnop/kerbrute",
        "licence": "Apache-2.0",
        "arch": "x86_64",
        "needs_root": False,
        "commands": ["kerbrute"],
        "file": "kerbrute-1.0.3-1.zip",
        "size": 100,
        "sha256": "a" * 64,
    }
    return {**base, **changes}


def write_card(path, card):
    path.write_bytes(tomli_w.dumps(card).encode())
    return path


# ---- card_changes


def test_identical_cards_have_no_changes():
    assert build.card_changes(card_of(), card_of()) == []


def test_changed_fields_are_named_in_order():
    changed = build.card_changes(card_of(), card_of(licence="MIT", description="x", size=5))
    assert changed == ["description", "licence", "size"]


def test_a_field_missing_on_one_side_counts():
    published = card_of()
    del published["arch"]
    assert build.card_changes(card_of(), published) == ["arch"]


def test_ignored_fields_are_left_out():
    changed = build.card_changes(card_of(), card_of(size=5, sha256="b" * 64), ignore=("size", "sha256"))
    assert changed == []


# ---- compare

def recipe_for(tmp_path, net, *, python=False):
    if python:
        folder = make_python_recipe(tmp_path / "pytool", net, [])
        return build.load_recipe(folder)
    return build.load_recipe(make_recipe(tmp_path / "kerbrute", net))


def test_compare_passes_when_the_cards_match(tmp_path, net):
    recipe = recipe_for(tmp_path, net)
    one = write_card(tmp_path / "a.toml", card_of())
    two = write_card(tmp_path / "b.toml", card_of())
    build.compare_cards(one, two, recipe)


def test_compare_fails_on_a_changed_hash_without_wheels(tmp_path, net):
    recipe = recipe_for(tmp_path, net)
    one = write_card(tmp_path / "a.toml", card_of(sha256="c" * 64))
    two = write_card(tmp_path / "b.toml", card_of())
    with pytest.raises(build.BuildError) as err:
        build.compare_cards(one, two, recipe)
    text = str(err.value)
    assert "sha256" in text
    assert "raise build in recipes/kerbrute/recipe.toml" in text
    assert "1.0.3-1" in text


def test_compare_fails_on_a_changed_hash_with_wheels(tmp_path, net):
    recipe = recipe_for(tmp_path, net, python=True)
    one = write_card(tmp_path / "a.toml", card_of(size=1, sha256="c" * 64))
    two = write_card(tmp_path / "b.toml", card_of())
    with pytest.raises(build.BuildError) as err:
        build.compare_cards(one, two, recipe)
    assert "sha256" in str(err.value) and "size" in str(err.value)


def test_compare_ignores_size_and_hash_when_a_wheel_is_built_from_source(tmp_path, net):
    recipe = build.load_recipe(
        make_python_recipe(tmp_path / "pytool", net, [], build_from_source=("beta",))
    )
    one = write_card(tmp_path / "a.toml", card_of(size=1, sha256="c" * 64))
    two = write_card(tmp_path / "b.toml", card_of())
    build.compare_cards(one, two, recipe, pkg(tmp_path / "1.zip"), pkg(tmp_path / "2.zip"))


def test_compare_with_build_from_source_still_fails_on_other_fields(tmp_path, net):
    recipe = build.load_recipe(
        make_python_recipe(tmp_path / "pytool", net, [], build_from_source=("beta",))
    )
    one = write_card(tmp_path / "a.toml", card_of(size=1, description="new words"))
    two = write_card(tmp_path / "b.toml", card_of())
    with pytest.raises(build.BuildError) as err:
        build.compare_cards(one, two, recipe, pkg(tmp_path / "1.zip"), pkg(tmp_path / "2.zip"))
    assert "description" in str(err.value)
    assert "size" not in str(err.value)


def test_compare_command_names_the_recipe_and_exits_1(tmp_path, net, capsys):
    make_recipe(tmp_path / "recipes" / "kerbrute", net)
    one = write_card(tmp_path / "a.toml", card_of(licence="MIT"))
    two = write_card(tmp_path / "b.toml", card_of())
    code = build.main(["compare", str(one), str(two), str(one), str(two), "--recipes", str(tmp_path / "recipes")])
    assert code == 1
    assert "licence" in capsys.readouterr().err


def test_compare_command_succeeds_on_a_match(tmp_path, net, capsys):
    make_recipe(tmp_path / "recipes" / "kerbrute", net)
    one = write_card(tmp_path / "a.toml", card_of())
    two = write_card(tmp_path / "b.toml", card_of())
    assert build.main(["compare", str(one), str(two), str(one), str(two), "--recipes", str(tmp_path / "recipes")]) == 0
    assert capsys.readouterr().out.startswith("ok kerbrute 1.0.3-1")


def test_compare_command_refuses_a_card_with_no_recipe(tmp_path, net, capsys):
    (tmp_path / "recipes").mkdir()
    one = write_card(tmp_path / "a.toml", card_of())
    two = write_card(tmp_path / "b.toml", card_of())
    assert build.main(["compare", str(one), str(two), str(one), str(two), "--recipes", str(tmp_path / "recipes")]) == 1
    assert "kerbrute" in capsys.readouterr().err


# ---- plan


def test_plan_lists_name_tag_and_zip(tmp_path, net, capsys):
    make_recipe(tmp_path / "recipes" / "kerbrute", net)
    other = dict(PLAIN_MANIFEST, command=[{"name": "other", "type": "binary", "path": "files/kerbrute"}])
    make_recipe(tmp_path / "recipes" / "other", net, version="2.0", build_no=3, manifest=other)
    assert build.main(["plan", "--recipes", str(tmp_path / "recipes")]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "kerbrute kerbrute-v1.0.3-1 kerbrute-1.0.3-1.zip",
        "other other-v2.0-3 other-2.0-3.zip",
    ]


def test_plan_with_no_recipes_is_an_error(tmp_path, capsys):
    (tmp_path / "recipes").mkdir()
    assert build.main(["plan", "--recipes", str(tmp_path / "recipes")]) == 1
    assert "no recipes" in capsys.readouterr().err


# ---- plan, with the published index: the recipe's build has to become the tool's latest


def published_index(tmp_path, *builds, name="kerbrute"):
    """The index of a tool's published builds, each a (version, build)."""
    cards = [
        card_of(name=name, version=version, build=number, file=f"{name}-{version}-{number}.zip",
                commands=[name])
        for version, number in builds
    ]
    path = tmp_path / "published-index.toml"
    index = build.build_index(build.card_order(cards), base_url="https://h/{tag}/{file}")
    path.write_bytes(tomli_w.dumps(index).encode())
    return path


def plan(tmp_path, *more):
    return build.main(["plan", "--recipes", str(tmp_path / "recipes"), *more])


@pytest.mark.parametrize(
    "version, number, published",
    [
        ("1.0.3", 1, []),
        ("1.0.3", 1, [("1.0.3", 1)]),
        ("1.0.3", 2, [("1.0.3", 1)]),
        ("1.0.4", 1, [("1.0.3", 1), ("1.0.3", 2)]),
        ("1.10", 1, [("1.9", 3)]),
        ("2026.11.26", 1, [("2026.11.3", 1), ("2026.11.25", 1)]),
        ("1.0", 1, [("1.0-rc1", 1)]),
    ],
)
def test_plan_passes_a_build_that_is_or_will_be_the_latest(tmp_path, net, capsys, version, number, published):
    make_recipe(tmp_path / "recipes" / "kerbrute", net, version=version, build_no=number)
    index = published_index(tmp_path, *published) if published else published_index(tmp_path, ("9", 1), name="other")
    assert plan(tmp_path, "--index", str(index)) == 0
    assert capsys.readouterr().out == f"kerbrute kerbrute-v{version}-{number} kerbrute-{version}-{number}.zip\n"


@pytest.mark.parametrize(
    "version, number, published, stays",
    [
        # a tool versioned by its commit's date moves to upstream's first numbered release
        ("2.1.0", 1, [("2026.11.03", 1)], "2026.11.03-1"),
        # the recipe is put back to an older version, or to an older build of this one
        ("1.0.3", 3, [("1.0.3", 1), ("1.0.4", 1)], "1.0.4-1"),
        ("1.0.3", 1, [("1.0.3", 1), ("1.0.3", 2)], "1.0.3-2"),
        # a version with something after its numbers is older than the one without
        ("1.0-rc2", 1, [("1.0", 1)], "1.0-1"),
    ],
)
def test_plan_refuses_a_build_that_would_not_be_the_latest(tmp_path, net, capsys, version, number, published, stays):
    make_recipe(tmp_path / "recipes" / "kerbrute", net, version=version, build_no=number)
    index = published_index(tmp_path, *published)
    # what build_index itself would call latest, with the recipe's build among the cards
    cards = [card_of(version=v, build=n, file=f"kerbrute-{v}-{n}.zip") for v, n in {*published, (version, number)}]
    assert build.build_index(build.card_order(cards), base_url=None)["tool"][0]["latest"] == stays
    assert plan(tmp_path, "--index", str(index)) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert f"kerbrute: {version}-{number} would not be the latest build" in err
    assert f"The published {stays} sorts after it" in err
    assert "tool install kerbrute would never install this one" in err


def test_plan_passes_over_a_published_build_that_has_been_withdrawn(tmp_path, net, capsys):
    # its release is gone, and the index still lists it until the next publish
    make_recipe(tmp_path / "recipes" / "kerbrute", net, version="2.1.0")
    index = published_index(tmp_path, ("2026.11.03", 1), ("2026.11.20", 1))
    releases = tmp_path / "releases.txt"
    releases.write_bytes(b"index\nkerbrute-v2026.11.20-1\nother-v1-1\n")
    assert plan(tmp_path, "--index", str(index), "--releases", str(releases)) == 1
    assert "The published 2026.11.20-1 sorts after it" in capsys.readouterr().err
    releases.write_bytes(b"index\nother-v1-1\n\n")
    assert plan(tmp_path, "--index", str(index), "--releases", str(releases)) == 0
    assert capsys.readouterr().out.startswith("kerbrute kerbrute-v2.1.0-1 ")


def test_plan_reads_releases_only_with_an_index(tmp_path, net, capsys):
    make_recipe(tmp_path / "recipes" / "kerbrute", net)
    (tmp_path / "releases.txt").write_bytes(b"index\n")
    assert plan(tmp_path, "--releases", str(tmp_path / "releases.txt")) == 1
    assert "--releases is only read with --index" in capsys.readouterr().err
    index = published_index(tmp_path, ("1.0.3", 1))
    assert plan(tmp_path, "--index", str(index), "--releases", str(tmp_path / "missing.txt")) == 1
    assert "cannot read" in capsys.readouterr().err


@pytest.mark.parametrize(
    "text",
    ["tool = 1\n", "[[tool]]\nname = 1\n", "[[tool]]\nname = 'kerbrute'\nbuild = [1]\n",
     "[[tool]]\nname = 'kerbrute'\n[[tool.build]]\nversion = '1'\nbuild = true\n", "not toml ["],
)
def test_plan_refuses_an_index_it_cannot_read(tmp_path, net, capsys, text):
    make_recipe(tmp_path / "recipes" / "kerbrute", net)
    index = tmp_path / "published-index.toml"
    index.write_bytes(text.encode())
    assert plan(tmp_path, "--index", str(index)) == 1
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("fail ")


# ---- notes


def test_notes_come_from_the_card_and_are_plain():
    text = build.release_notes(card_of(sha256="d" * 64, size=8286607))
    lines = text.splitlines()
    assert lines[0] == "kerbrute 1.0.3, build 1"
    assert "Kerberos user enumeration" in text
    assert "Upstream: https://github.com/ropnop/kerbrute" in text
    assert "Licence: Apache-2.0" in text
    assert f"SHA-256: {'d' * 64}" in text
    assert "kerbrute-1.0.3-1.zip" in text
    assert "!" not in text
    assert text.endswith("\n")
    assert "\r" not in text


def test_notes_command_reads_a_card(tmp_path, capsys):
    card = write_card(tmp_path / "kerbrute-1.0.3-1.toml", card_of())
    assert build.main(["notes", str(card)]) == 0
    assert capsys.readouterr().out.startswith("kerbrute 1.0.3, build 1\n")


def test_notes_command_refuses_a_file_that_is_not_a_card(tmp_path, capsys):
    path = tmp_path / "x.toml"
    path.write_text("name = 'x'\n")
    assert build.main(["notes", str(path)]) == 1
    assert "not a card" in capsys.readouterr().err


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"size": True}, "size must be a int"),
        ({"build": "1"}, "build must be a int"),
        ({"requires": "python-3.13"}, "requires must be a list of strings"),
        ({"requires": [3]}, "requires must be a list of strings"),
        ({"sources": [1]}, "sources must be a list of strings"),
        ({"depends": ["helper"],
          "backend": [{"name": "fast", "package": "helper", "commands": ["helper"], "description": "x"}]},
         "cannot be both a dependency and an optional backend"),
    ],
)
def test_a_card_with_a_field_of_the_wrong_kind_is_refused(tmp_path, changes, message):
    path = write_card(tmp_path / "kerbrute-1.0.3-1.toml", card_of(**changes))
    with pytest.raises(build.BuildError, match=message):
        build._read_card(path)


def test_a_real_card_round_trips_into_notes(tmp_path, net):
    recipe = build.load_recipe(make_recipe(tmp_path / "kerbrute", net))
    zip_path = build.build_one(recipe, tmp_path / "dist", tmp_path / "cache", fetch_fn=net)
    card = tomllib.loads(zip_path.with_suffix(".toml").read_text())
    assert build.card_changes(card, card) == []
    assert card["sha256"] in build.release_notes(card)


def test_python_manifest_helper_marks_wheel_packages(tmp_path, net):
    assert "python" in PY_MANIFEST
    assert build.has_bundled_wheels(recipe_for(tmp_path, net, python=True))
    assert not build.has_bundled_wheels(recipe_for(tmp_path / "x", net))


# ---- the contents of two zips with wheels


FIXED = (1980, 1, 1, 0, 0, 0)
BETA_FILES = {
    "beta/__init__.py": "print('beta')\n",
    "{info}/METADATA": "Metadata-Version: 2.1\nName: beta\nVersion: 2.0\n",
    "{info}/entry_points.txt": "[console_scripts]\nbeta = beta:main\n",
}


def wheel_of(files=None, *, info="beta-2.0.dist-info", tool="setuptools (80.0.0)", when=FIXED):
    """A wheel as a build tool writes it: WHEEL names the tool, and RECORD lists every file."""
    import io
    import zipfile

    files = {name.format(info=info): text for name, text in (files or BETA_FILES).items()}
    files[f"{info}/WHEEL"] = f"Wheel-Version: 1.0\nGenerator: {tool}\nRoot-Is-Purelib: true\n"
    files[f"{info}/RECORD"] = "".join(f"{name},sha256={len(text)},{tool}\n" for name, text in files.items())
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(zipfile.ZipInfo(name, when), text)
    return data.getvalue()


LOCK = "alpha==1.0 --hash=sha256:" + "a" * 64 + "\nbeta==2.0 --hash=sha256:" + "b" * 64 + "\n"
MEMBERS = {
    "LICENSE": "licence",
    "files/tool.py": "print('hi')",
    "wheels/alpha-1.0-py3-none-any.whl": "alpha",
    "wheels/beta-2.0-py3-none-any.whl": wheel_of(),
}


def pkg(path, *, manifest="name = 'x'\nexamples = ['one']\n", lock=LOCK, members=None):
    import zipfile

    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr(zipfile.ZipInfo("manifest.toml", FIXED), manifest)
        if lock is not None:
            zf.writestr(zipfile.ZipInfo("wheels.lock", FIXED), lock)
        for name, data in (MEMBERS if members is None else members).items():
            zf.writestr(zipfile.ZipInfo(name, FIXED), data)
    return path


def own_card(tmp_path, recipe, zip_path):
    # the two zips of one build have one file name, in different folders
    data = {**build.card(recipe, zip_path), "file": "pytool-1.0.3-1.zip"}
    return write_card(tmp_path / (zip_path.stem + ".toml"), data)


@pytest.fixture
def wheel_recipe(tmp_path, net):
    return recipe_for(tmp_path, net, python=True)


@pytest.fixture
def source_recipe(tmp_path, net):
    return build.load_recipe(
        make_python_recipe(tmp_path / "srctool", net, [], build_from_source=("beta",))
    )


def compare_zips(tmp_path, recipe, built, published):
    """Compares the way CI does: each zip with the card made from it."""
    build.compare_cards(
        own_card(tmp_path, recipe, built), own_card(tmp_path, recipe, published), recipe,
        built, published,
    )


def compare_source(tmp_path, recipe, built, published):
    """For a recipe with build_from_source, whose cards are not compared by size and hash."""
    one = write_card(tmp_path / "a.toml", card_of())
    two = write_card(tmp_path / "b.toml", card_of())
    build.compare_cards(one, two, recipe, built, published)


def test_equal_packages_pass(tmp_path, wheel_recipe):
    compare_zips(tmp_path, wheel_recipe, pkg(tmp_path / "1.zip"), pkg(tmp_path / "2.zip"))


def test_a_changed_script_with_the_same_build_fails(tmp_path, wheel_recipe):
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "files/tool.py": "print('changed')"})
    with pytest.raises(build.BuildError) as err:
        compare_zips(tmp_path, wheel_recipe, new, pkg(tmp_path / "2.zip"))
    assert "sha256" in str(err.value)
    assert "raise build in recipes/pytool/recipe.toml" in str(err.value)


def test_a_changed_licence_with_the_same_build_fails(tmp_path, wheel_recipe):
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "LICENSE": "other terms"})
    with pytest.raises(build.BuildError):
        compare_zips(tmp_path, wheel_recipe, new, pkg(tmp_path / "2.zip"))


def test_a_changed_example_in_the_manifest_fails(tmp_path, wheel_recipe):
    new = pkg(tmp_path / "1.zip", manifest="name = 'x'\nexamples = ['two']\n")
    with pytest.raises(build.BuildError):
        compare_zips(tmp_path, wheel_recipe, new, pkg(tmp_path / "2.zip"))


def test_without_build_from_source_the_zips_are_not_opened(tmp_path, wheel_recipe):
    one = write_card(tmp_path / "a.toml", card_of())
    build.compare_cards(one, one, wheel_recipe, tmp_path / "nope1.zip", tmp_path / "nope2.zip")


# with build_from_source = ["beta"]: every member is compared. beta's wheel is compared by what is in
# it apart from WHEEL and RECORD, not by its own bytes or the hash on its line in wheels.lock; the
# wheel's distribution and version and the line's version still count


def test_equal_packages_pass_with_build_from_source(tmp_path, source_recipe):
    compare_source(tmp_path, source_recipe, pkg(tmp_path / "1.zip"), pkg(tmp_path / "2.zip"))


# what a build from source is made from is on its card: a new commit at the same version, or a new
# archive under the same pin, is a change to the recipe


@pytest.fixture
def pinned_source_recipe(tmp_path, net):
    from conftest import make_python_recipe

    folder = make_python_recipe(tmp_path / "srcpin", net, [("beta", "2.0", [b"beta source"])], build_from_source=("beta",))
    recipe = build.load_recipe(folder)
    source = build.Source("https://example.invalid/beta-2.0.tar.gz", 11, "d" * 64, "wheels")
    recipe.wheel_sources = [build.WheelSource("beta", "2.0", source, {})]
    return recipe


def test_the_card_of_a_build_from_source_names_its_sources(tmp_path, pinned_source_recipe):
    from conftest import digest

    zip_path = pkg(tmp_path / "1.zip")
    sources = build.card(pinned_source_recipe, zip_path)["sources"]
    # the lock's line for it, and the [[wheel_source]] archive
    assert f"beta==2.0 sha256:{digest(b'beta source')}" in sources
    assert "beta==2.0 sha256:" + "d" * 64 in sources


def test_a_lock_hash_moved_under_the_same_version_fails(tmp_path, pinned_source_recipe):
    from conftest import lock_text

    published = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "2.zip"))
    lock = pinned_source_recipe.folder / "requirements.lock"
    lock.write_bytes(lock_text([("beta", "2.0", [b"another beta source"])]).encode())
    built = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "1.zip"))
    with pytest.raises(build.BuildError, match="sources"):
        build.compare_cards(built, published, pinned_source_recipe, tmp_path / "1.zip", tmp_path / "2.zip")


def test_a_wheel_source_s_build_environment_is_one_of_its_sources(tmp_path, pinned_source_recipe):
    published = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "2.zip"))
    pinned_source_recipe.wheel_sources[0].env = {"BUILD_FLAG": "1"}
    built = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "1.zip"))
    with pytest.raises(build.BuildError, match="sources"):
        build.compare_cards(built, published, pinned_source_recipe, tmp_path / "1.zip", tmp_path / "2.zip")


def test_two_build_environments_never_read_as_one(tmp_path, pinned_source_recipe):
    pinned_source_recipe.wheel_sources[0].env = {"CFLAGS": "-O2 LDFLAGS=-s"}
    one = build.card(pinned_source_recipe, pkg(tmp_path / "1.zip"))["sources"]
    pinned_source_recipe.wheel_sources[0].env = {"CFLAGS": "-O2", "LDFLAGS": "-s"}
    two = build.card(pinned_source_recipe, pkg(tmp_path / "2.zip"))["sources"]
    assert one != two


def test_a_wheel_source_that_is_also_the_lock_s_line_is_named_once(tmp_path, pinned_source_recipe):
    from conftest import digest

    pinned_source_recipe.wheel_sources[0].source.sha256 = digest(b"beta source")
    sources = build.card(pinned_source_recipe, pkg(tmp_path / "1.zip"))["sources"]
    assert sources == [f"beta==2.0 sha256:{digest(b'beta source')}"]


def test_a_card_whose_sources_are_not_strings_is_refused(tmp_path, pinned_source_recipe):
    import tomllib

    card = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "1.zip"))
    data = tomllib.loads(card.read_text(encoding="utf-8"))
    data["sources"] = [1, 2]
    write_card(card, data)
    with pytest.raises(build.BuildError, match="sources must be a list of strings"):
        build.compare_cards(card, card, pinned_source_recipe, tmp_path / "1.zip", tmp_path / "1.zip")


def test_two_wheels_of_one_source_built_distribution_are_refused(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "wheels/Beta-2.0-py2.py3-none-any.whl": wheel_of()})
    with pytest.raises(build.BuildError, match="more than once"):
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))


def test_a_card_without_build_from_source_has_no_sources(tmp_path, wheel_recipe):
    assert "sources" not in build.card(wheel_recipe, pkg(tmp_path / "1.zip"))


def test_a_source_moved_under_the_same_version_fails(tmp_path, pinned_source_recipe):
    published = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "2.zip"))
    pinned_source_recipe.wheel_sources[0].source.sha256 = "e" * 64
    built = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "1.zip"))
    with pytest.raises(build.BuildError, match="sources"):
        build.compare_cards(built, published, pinned_source_recipe, tmp_path / "1.zip", tmp_path / "2.zip")


def test_a_published_card_from_before_sources_were_recorded_still_compares(tmp_path, pinned_source_recipe):
    import tomllib

    published = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "2.zip"))
    data = tomllib.loads(published.read_text(encoding="utf-8"))
    del data["sources"]
    write_card(published, data)
    built = own_card(tmp_path, pinned_source_recipe, pkg(tmp_path / "1.zip"))
    build.compare_cards(built, published, pinned_source_recipe, tmp_path / "1.zip", tmp_path / "2.zip")


def test_a_listed_wheel_built_again_to_other_bytes_passes(tmp_path, source_recipe):
    # another version of the build tool and another day: WHEEL, RECORD and the wheel's own bytes
    # differ, and what it installs does not
    again = wheel_of(tool="setuptools (81.2.0)", when=(2026, 11, 27, 12, 0, 0))
    assert again != MEMBERS["wheels/beta-2.0-py3-none-any.whl"]
    new = pkg(
        tmp_path / "1.zip",
        lock=LOCK.replace("b" * 64, "c" * 64),
        members={**MEMBERS, "wheels/beta-2.0-py3-none-any.whl": again},
    )
    compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))


@pytest.mark.parametrize(
    "name, text",
    [
        ("beta/__init__.py", "import os\nprint('beta')\n"),
        ("beta/extra.py", "print('more')\n"),
        ("{info}/entry_points.txt", "[console_scripts]\nbeta = beta.other:main\n"),
        ("{info}/METADATA", "Metadata-Version: 2.1\nName: beta\nVersion: 2.0\nRequires-Dist: gamma\n"),
    ],
)
def test_a_listed_wheel_that_installs_something_else_fails(tmp_path, source_recipe, name, text):
    # the same distribution and version, built from the same pinned archive, with other code,
    # another file, another entry point or another requirement in it: only other build tools can
    # have made the difference
    other = wheel_of({**BETA_FILES, name: text})
    new = pkg(
        tmp_path / "1.zip",
        lock=LOCK.replace("b" * 64, "c" * 64),
        members={**MEMBERS, "wheels/beta-2.0-py3-none-any.whl": other},
    )
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    inner = name.format(info="dist-info")
    assert f"wheels/beta==2.0 ({inner})" in str(err.value)
    assert "wheels.lock" not in str(err.value)


def test_a_listed_wheel_missing_a_file_fails(tmp_path, source_recipe):
    less = {k: v for k, v in BETA_FILES.items() if k != "{info}/entry_points.txt"}
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "wheels/beta-2.0-py3-none-any.whl": wheel_of(less)})
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    assert "wheels/beta==2.0 (dist-info/entry_points.txt)" in str(err.value)


def test_a_listed_wheel_that_is_not_a_wheel_is_refused(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "wheels/beta-2.0-py3-none-any.whl": "not a zip"})
    with pytest.raises(build.BuildError, match="cannot be read as a wheel"):
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))


def test_a_listed_wheel_with_a_file_twice_is_refused(tmp_path, source_recipe):
    import io
    import warnings
    import zipfile

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as zf, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        zf.writestr("beta/__init__.py", "one")
        zf.writestr("beta/__init__.py", "two")
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "wheels/beta-2.0-py3-none-any.whl": data.getvalue()})
    with pytest.raises(build.BuildError, match="more than once"):
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))


def test_the_same_distribution_built_twice_in_one_package_is_refused(tmp_path, source_recipe):
    # two spellings of one name: installing would take either
    twice = {**MEMBERS, "wheels/Beta-2.0-py2.py3-none-any.whl": wheel_of(info="Beta-2.0.dist-info")}
    new = pkg(tmp_path / "1.zip", members=twice)
    with pytest.raises(build.BuildError, match="wheels/beta==2.0 appears more than once"):
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))


def test_a_listed_wheel_over_the_limits_is_refused(tmp_path, monkeypatch, source_recipe):
    one, two = pkg(tmp_path / "1.zip"), pkg(tmp_path / "2.zip")
    wheel = MEMBERS["wheels/beta-2.0-py3-none-any.whl"]
    monkeypatch.setattr(build, "MAX_MEMBERS", 4)
    with pytest.raises(build.BuildError, match="has 5 entries; the limit is 4"):
        compare_source(tmp_path, source_recipe, one, two)
    monkeypatch.undo()
    # deflated in the package, so what counts is what the wheel unpacks to
    monkeypatch.setattr(build, "MAX_UNPACKED_BYTES", 100)
    with pytest.raises(build.BuildError, match="beta unpacks to more than 100 bytes"):
        build._wheel_payload(wheel, "beta")


def test_a_package_over_the_limits_is_refused(tmp_path, monkeypatch, source_recipe):
    one, two = pkg(tmp_path / "1.zip"), pkg(tmp_path / "2.zip")
    monkeypatch.setattr(build, "WHEELS_LOCK_LIMIT", 10)
    with pytest.raises(build.BuildError, match="1.zip: wheels.lock is too large"):
        compare_source(tmp_path, source_recipe, one, two)
    monkeypatch.setattr(build, "MAX_UNPACKED_BYTES", 100)
    with pytest.raises(build.BuildError, match="1.zip: unpacks to more than 100 bytes"):
        compare_source(tmp_path, source_recipe, one, two)


def test_one_member_is_read_only_when_there_is_one_and_it_is_small_enough(tmp_path):
    import warnings
    import zipfile

    path = tmp_path / "x.zip"
    with zipfile.ZipFile(path, "w") as zf, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        zf.writestr("one", "12345")
        zf.writestr("two", "a")
        zf.writestr("two", "b")
        zf.writestr("folder/", "")
    assert build._zip_member(path, "one", 5) == b"12345"
    assert build._zip_member(path, "none", 5) is None
    for name, limit, message in (
        ("one", 4, "one is too large"), ("two", 5, "two appears more than once"),
        ("folder/", 5, "folder/ is a folder"),
    ):
        with pytest.raises(build.BuildError, match=message):
            build._zip_member(path, name, limit)
    path.write_bytes(b"not a zip")
    with pytest.raises(build.BuildError, match="x.zip: cannot be read as a zip"):
        build._zip_member(path, "one", 5)


def test_a_listed_wheel_built_with_other_tags_or_spelling_passes(tmp_path, source_recipe):
    # build-tools.lock may have moved since a distribution was built from source: a newer tool may spell
    # the name or tag the wheel differently, and only the distribution and its version count
    members = {k: v for k, v in MEMBERS.items() if k != "wheels/beta-2.0-py3-none-any.whl"}
    spelt = wheel_of(info="Beta-2.0.dist-info")
    new = pkg(tmp_path / "1.zip", members={**members, "wheels/Beta-2.0-py2.py3-none-any.whl": spelt})
    compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))


def test_a_listed_wheel_of_another_version_fails(tmp_path, source_recipe):
    # a new version of the tool or of a dependency built from source is a change to the recipe:
    # without a new build it would never be published, and the recipe would not say what is
    members = {k: v for k, v in MEMBERS.items() if k != "wheels/beta-2.0-py3-none-any.whl"}
    new = pkg(
        tmp_path / "1.zip",
        lock=LOCK.replace("beta==2.0", "beta==2.1").replace("b" * 64, "c" * 64),
        members={**members, "wheels/beta-2.1-py3-none-any.whl": wheel_of(info="beta-2.1.dist-info")},
    )
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    assert "beta==2.1" in str(err.value) and "wheels.lock" in str(err.value)


def test_a_listed_lock_line_of_another_version_fails_alone(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", lock=LOCK.replace("beta==2.0", "beta==2.1"))
    with pytest.raises(build.BuildError, match="wheels.lock"):
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))


def test_a_differing_script_fails_with_build_from_source(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "files/tool.py": "print('changed')"})
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    assert "files/tool.py" in str(err.value)


def test_a_differing_licence_fails_with_build_from_source(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "LICENSE": "other"})
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    assert "LICENSE" in str(err.value)


def test_a_differing_unlisted_wheel_fails_with_build_from_source(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "wheels/alpha-1.0-py3-none-any.whl": "x"})
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    assert "wheels/alpha-1.0-py3-none-any.whl" in str(err.value)


def test_a_member_in_only_one_zip_fails_with_build_from_source(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", members={**MEMBERS, "files/extra": "x"})
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    assert "files/extra" in str(err.value)


def test_a_changed_manifest_fails_with_build_from_source(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", manifest="name = 'x'\nexamples = ['two']\n")
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    assert "manifest.toml" in str(err.value)
    assert "wheels.lock" not in str(err.value)


def test_a_changed_pin_in_wheels_lock_fails_with_build_from_source(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", lock=LOCK.replace("alpha==1.0", "alpha==1.1"))
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))
    assert "wheels.lock" in str(err.value)
    assert "manifest.toml" not in str(err.value)


def test_a_different_hash_for_another_name_still_fails(tmp_path, source_recipe):
    new = pkg(tmp_path / "1.zip", lock=LOCK.replace("a" * 64, "c" * 64))
    with pytest.raises(build.BuildError):
        compare_source(tmp_path, source_recipe, new, pkg(tmp_path / "2.zip"))


def test_a_published_zip_with_no_wheels_lock_fails_with_build_from_source(tmp_path, source_recipe):
    old = pkg(tmp_path / "2.zip", lock=None)
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, pkg(tmp_path / "1.zip"), old)
    assert "wheels.lock" in str(err.value)


def test_a_zip_with_the_member_twice_is_refused(tmp_path, source_recipe):
    import warnings
    import zipfile

    path = tmp_path / "1.zip"
    with zipfile.ZipFile(path, "w") as zf, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        zf.writestr("manifest.toml", "a")
        zf.writestr("manifest.toml", "b")
        zf.writestr("wheels.lock", LOCK)
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, path, pkg(tmp_path / "2.zip"))
    assert "more than once" in str(err.value)


def test_an_oversized_manifest_is_refused(tmp_path, source_recipe):
    big = pkg(tmp_path / "1.zip", manifest="#" * (build.MANIFEST_LIMIT + 1))
    with pytest.raises(build.BuildError) as err:
        compare_source(tmp_path, source_recipe, big, pkg(tmp_path / "2.zip"))
    assert "too large" in str(err.value)


def test_build_from_source_without_zips_is_an_error(tmp_path, source_recipe):
    one = write_card(tmp_path / "a.toml", card_of())
    with pytest.raises(build.BuildError):
        build.compare_cards(one, one, source_recipe)


def test_compare_command_takes_the_zips(tmp_path, net, capsys):
    make_python_recipe(tmp_path / "recipes" / "pytool", net, [], build_from_source=("beta",))
    one = write_card(tmp_path / "a.toml", card_of(name="pytool", file="pytool-1.0.3-1.zip"))
    a, b = pkg(tmp_path / "1.zip"), pkg(tmp_path / "2.zip", manifest="x = 1\n")
    args = ["compare", str(one), str(one), str(a), str(b), "--recipes", str(tmp_path / "recipes")]
    assert build.main(args) == 1
    assert "manifest.toml" in capsys.readouterr().err
    args[4] = str(a)
    assert build.main(args) == 0


# ---- notes keep the description literal


def test_a_description_with_markup_sits_in_a_fenced_block():
    text = build.release_notes(card_of(description="[click](http://evil.invalid) @someone ``` x"))
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if set(line) == {"`"})
    fence = lines[start]
    assert len(fence) >= 4
    assert lines[start + 1] == "[click](http://evil.invalid) @someone ``` x"
    assert lines[start + 2] == fence
    assert "@someone" not in "\n".join(lines[:start] + lines[start + 3 :])


# ---- runtimes and the tools that require one


def test_notes_name_what_a_tool_requires():
    text = build.release_notes(card_of(requires=["python-3.13"]))
    assert (
        "Licence: Apache-2.0\nRequires: python-3.13\nPackage: kerbrute-1.0.3-1.zip (100 bytes)\n"
    ) in text
    assert "Requires" not in build.release_notes(card_of())


def test_notes_say_a_runtime_is_installed_with_its_tools():
    card = card_of(name="python-3.13", version="3.13.18", kind="runtime", commands=[],
                   file="python-3.13-3.13.18-1.zip")
    text = build.release_notes(card)
    assert text.splitlines()[0] == "python-3.13 3.13.18, build 1"
    assert (
        "A runtime: pwn-broker installs it with the tools that require it.\n"
        "Package: python-3.13-3.13.18-1.zip (100 bytes)\n"
    ) in text
    assert "!" not in text


def test_compare_finds_a_changed_requires(tmp_path, net):
    recipe = recipe_for(tmp_path, net)
    one = write_card(tmp_path / "a.toml", card_of(requires=["python-3.13"]))
    two = write_card(tmp_path / "b.toml", card_of())
    with pytest.raises(build.BuildError, match="requires"):
        build.compare_cards(one, two, recipe)


def test_compare_command_handles_a_runtime(tmp_path, net, capsys):
    make_runtime_recipe(tmp_path / "recipes" / "python-3.13", net)
    card = card_of(name="python-3.13", version="3.13.18", kind="runtime", commands=[],
                   file="python-3.13-3.13.18-1.zip")
    one = write_card(tmp_path / "a.toml", card)
    two = write_card(tmp_path / "b.toml", card)
    args = ["compare", str(one), str(two), str(one), str(two), "--recipes", str(tmp_path / "recipes")]
    assert build.main(args) == 0
    assert capsys.readouterr().out.startswith("ok python-3.13 3.13.18-1 matches")


# ---- the source code of a copyleft package

SOURCE_CODE = {
    "tag": "v1.2.1",
    "commit": "f9e6a1590a4312b9faa093d8dc84e19567977a6d",
    "url": "https://github.com/DominicBreuker/pspy/archive/refs/tags/v1.2.1.tar.gz",
}


def test_notes_name_the_source_code_under_the_licence():
    text = build.release_notes(card_of(licence="GPL-3.0", source_code=SOURCE_CODE))
    assert (
        "Licence: GPL-3.0\n"
        "Source code: tag v1.2.1, commit f9e6a1590a4312b9faa093d8dc84e19567977a6d, "
        "https://github.com/DominicBreuker/pspy/archive/refs/tags/v1.2.1.tar.gz\n"
        "Package: kerbrute-1.0.3-1.zip (100 bytes)\n"
    ) in text
    assert "!" not in text and "\r" not in text


def test_notes_name_a_commit_that_has_no_tag():
    code = {"commit": "ebed0790002dfae503eb5e5525a0630f131fa117",
            "url": "https://github.com/ShutdownRepo/targetedKerberoast/archive/ebed0790002dfae503eb5e5525a0630f131fa117.tar.gz"}
    text = build.release_notes(card_of(licence="GPL-3.0", source_code=code, requires=["python-3.13"]))
    assert (
        "Licence: GPL-3.0\n"
        f"Source code: commit {code['commit']}, {code['url']}\n"
        "Requires: python-3.13\n"
    ) in text


def test_notes_of_a_card_without_source_code_are_as_before():
    assert "Source code" not in build.release_notes(card_of())
    assert "Licence: Apache-2.0\nPackage: kerbrute-1.0.3-1.zip (100 bytes)\n" in build.release_notes(card_of())


def test_a_built_card_s_notes_name_its_source_code(tmp_path, net, capsys):
    folder = make_recipe(tmp_path / "recipes" / "kerbrute", net, manifest={**PLAIN_MANIFEST, "licence": "GPL-3.0"})
    path = folder / "recipe.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    path.write_bytes(tomli_w.dumps({**data, "source_code": SOURCE_CODE}).encode())
    zip_path = build.build_one(build.load_recipe(folder), tmp_path / "dist", tmp_path / "cache", fetch_fn=net)
    assert build.main(["notes", str(zip_path.with_suffix(".toml"))]) == 0
    out = capsys.readouterr().out
    assert f"Source code: tag v1.2.1, commit {SOURCE_CODE['commit']}, {SOURCE_CODE['url']}\n" in out


def test_compare_fails_when_a_recipe_gains_source_code_without_a_new_build(tmp_path, net):
    # the published card has no source_code, so naming one changes the card: a new build
    recipe = recipe_for(tmp_path, net)
    built = write_card(tmp_path / "a.toml", card_of(source_code=SOURCE_CODE))
    published = write_card(tmp_path / "b.toml", card_of())
    with pytest.raises(build.BuildError, match="differs from its published build in source_code; raise build"):
        build.compare_cards(built, published, recipe)


def test_compare_fails_when_the_source_code_moves_under_the_same_build(tmp_path, net):
    recipe = recipe_for(tmp_path, net)
    moved = {**SOURCE_CODE, "commit": "0" * 40}
    built = write_card(tmp_path / "a.toml", card_of(source_code=moved))
    published = write_card(tmp_path / "b.toml", card_of(source_code=SOURCE_CODE))
    with pytest.raises(build.BuildError, match="in source_code"):
        build.compare_cards(built, published, recipe)
    same = write_card(tmp_path / "c.toml", card_of(source_code=SOURCE_CODE))
    build.compare_cards(same, published, recipe)
