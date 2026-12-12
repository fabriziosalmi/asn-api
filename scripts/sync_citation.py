#!/usr/bin/env python3
"""CITATION.cff names the version in services/api/main.py and the day of its release.

GitHub's "Cite this repository" reads the file, and the tagged tree is what
people cite. Run this while preparing a release, before the tag, once
API_VERSION and the CHANGELOG section are written.

    python3 scripts/sync_citation.py          rewrite the two lines
    python3 scripts/sync_citation.py --check  fail if they differ

CHANGELOG.md gives the month of a release, not the day. Moving to a new version
writes today in UTC, running it again keeps that day, and both fail if the day
is outside the month the section states.
"""

import datetime
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def only(name, pattern):
    """What the one line of a file that matches says; none, or two, is an error."""
    found = re.findall(pattern, read(name), re.MULTILINE)
    if len(found) != 1:
        raise SystemExit(f"{name}: {len(found)} lines match {pattern}, expected 1")
    return found[0]


def main(arguments):
    if arguments not in ([], ["--check"]):
        raise SystemExit("usage: sync_citation.py [--check]")
    version = only("services/api/main.py", r'^API_VERSION = "(.*)"$')
    section = rf"^## \[{re.escape(version)}\] - .*\((\w{{3}} \d{{4}})\)$"
    month = only("CHANGELOG.md", section)
    cited = only("CITATION.cff", r'^version: "(.*)"$')
    day = only("CITATION.cff", r'^date-released: "(\d{4}-\d{2}-\d{2})"$')

    if arguments and cited != version:
        raise SystemExit(
            f"CITATION.cff: version is {cited}, expected {version}\n"
            "Run: python3 scripts/sync_citation.py"
        )
    if cited != version:
        day = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    released = datetime.date.fromisoformat(day)
    if f"{MONTHS[released.month - 1]} {released.year}" != month:
        raise SystemExit(
            f"CITATION.cff: the release day is {day}, CHANGELOG.md says {month}: "
            "correct the wrong one"
        )
    if not arguments:
        text = re.sub(
            r"(?m)^version: .*$", f'version: "{version}"', read("CITATION.cff")
        )
        text = re.sub(r"(?m)^date-released: .*$", f'date-released: "{day}"', text)
        (ROOT / "CITATION.cff").write_text(text, encoding="utf-8")
    print(f"CITATION.cff names {version}, released {day}")


if __name__ == "__main__":
    main(sys.argv[1:])
