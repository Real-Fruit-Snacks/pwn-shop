"""Check the artwork in isolation, using just the two master SVG files."""
import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[1]
THEMES = ("dark", "light")


def draw(root: Path) -> dict[str, bytes]:
    subprocess.run(
        [sys.executable, "-I", str(root / "docs" / "art" / "make-panel.py")],
        cwd=root,
        check=True,
        capture_output=True,
        timeout=30,
    )
    return {
        name: (root / "docs" / "assets" / f"panel-{name}.svg").read_bytes()
        for name in THEMES
    }


@pytest.fixture
def artwork(tmp_path):
    assets = tmp_path / "docs" / "assets"
    assets.mkdir(parents=True)
    art = tmp_path / "docs" / "art"
    art.mkdir()
    shutil.copy(ROOT / "docs" / "art" / "make-panel.py", art)
    for theme in THEMES:
        shutil.copy(ROOT / "docs" / "assets" / f"cover-{theme}.svg", assets)
    return tmp_path


def test_the_script_writes_the_same_bytes_twice(artwork):
    assert draw(artwork) == draw(artwork)


def test_the_committed_panels_are_what_the_script_writes(artwork):
    for theme, raw in draw(artwork).items():
        assert raw == (ROOT / "docs" / "assets" / f"panel-{theme}.svg").read_bytes()


def test_panels_are_self_contained_and_adaptive(artwork):
    panels = draw(artwork)
    assert panels["dark"] != panels["light"]
    for raw in panels.values():
        root = ET.fromstring(raw)
        assert root.get("viewBox") == "0 0 820 328"
        assert root.get("aria-label")
        assert root.find(".//*[@id='lettering']") is not None
        assert root.find(".//*[@id='art-object']") is not None
        for element in root.iter():
            assert element.tag.split("}")[-1] not in {"script", "text", "image", "use"}
