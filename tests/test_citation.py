"""The release moves CITATION.cff, and the check fails when it did not."""

import datetime
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FILES = (
    "services/api/main.py",
    "CHANGELOG.md",
    "CITATION.cff",
    "scripts/sync_citation.py",
)


def run(root, *arguments):
    command = [sys.executable, str(root / "scripts/sync_citation.py"), *arguments]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def edit(root, name, pattern, replacement):
    """Replace the first match, which must exist."""
    text = (root / name).read_text(encoding="utf-8")
    text, found = re.subn(pattern, lambda _: replacement, text, count=1, flags=re.M)
    assert found, f"{name}: nothing matches {pattern}"
    (root / name).write_text(text, encoding="utf-8")


def release(root, month):
    """Write version 9.8.7 and its CHANGELOG section."""
    edit(root, "services/api/main.py", "^API_VERSION = .*$", 'API_VERSION = "9.8.7"')
    section = f"## [9.8.7] - A title (and more) ({month})\n\n## ["
    edit(root, "CHANGELOG.md", r"^## \[(?=\d)", section)


def cited(root):
    return (root / "CITATION.cff").read_text(encoding="utf-8").splitlines()


def today():
    return datetime.datetime.now(datetime.timezone.utc).date()


@pytest.fixture
def root(tmp_path):
    for name in FILES:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / name, tmp_path / name)
    return tmp_path


def test_the_citation_names_the_current_release():
    result = run(REPO, "--check")
    assert result.returncode == 0, result.stderr


def test_a_release_moves_the_version_and_the_day_and_no_other_line(root):
    before = today()
    release(root, before.strftime("%b %Y"))
    assert run(root, "--check").returncode != 0
    result = run(root)
    if today() != before:
        pytest.skip("midnight UTC passed during the test")
    assert result.returncode == 0, result.stderr
    moved = {
        "version:": 'version: "9.8.7"',
        "date-released:": f'date-released: "{before}"',
    }
    expected = [moved.get(line.split(" ")[0], line) for line in cited(REPO)]
    assert cited(root) == expected
    assert run(root, "--check").returncode == 0


def test_running_it_again_keeps_the_day(root):
    release(root, "Feb 2031")
    edit(root, "CITATION.cff", "^version: .*$", 'version: "9.8.7"')
    edit(root, "CITATION.cff", "^date-released: .*$", 'date-released: "2031-02-03"')
    before = cited(root)
    assert run(root).returncode == 0
    assert cited(root) == before


def test_a_new_release_headed_with_another_month_writes_nothing(root):
    release(root, "Feb 2001")
    assert run(root).returncode != 0
    assert cited(root) == cited(REPO)


@pytest.mark.parametrize(
    "field, value, message",
    [
        ("version", "0.0.1", "version is 0.0.1"),
        ("date-released", "2001-01-01", "the release day is 2001-01-01"),
    ],
)
def test_the_check_fails_on_a_wrong_version_or_month(root, field, value, message):
    edit(root, "CITATION.cff", f"^{field}: .*$", f'{field}: "{value}"')
    result = run(root, "--check")
    assert result.returncode != 0
    assert message in result.stderr


@pytest.mark.parametrize("field", ["version", "date-released"])
@pytest.mark.parametrize("times", [0, 2])
def test_a_missing_or_repeated_line_is_an_error(root, field, times):
    line = next(line for line in cited(root) if line.startswith(f"{field}:"))
    edit(root, "CITATION.cff", f"^{field}: .*\n", f"{line}\n" * times)
    before = cited(root)
    assert run(root, "--check").returncode != 0
    assert run(root).returncode != 0
    assert cited(root) == before
