#!/usr/bin/env python3
"""Builds the homexdr.com site into an output folder.

Copies site/ and fills in what changes with every push: the version (latest
v* tag) and the "Recently shipped" list (recent commit subjects on HEAD).
Run from anywhere inside the repository:

    python3 site/build.py OUT_DIR
"""
import html
import re
import shutil
import subprocess
import sys
from pathlib import Path

SITE = Path(__file__).resolve().parent
SKIP = {"build.py", ".wrangler", ".DS_Store"}
MAX_CHANGES = 8
REPO_URL = "https://github.com/Netdoodle/HomeXDR"


def git(*args):
    return subprocess.run(["git", "-C", str(SITE), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


def latest_version():
    try:
        return git("describe", "--tags", "--abbrev=0", "--match", "v[0-9]*")
    except subprocess.CalledProcessError:
        return None


def recent_changes():
    out = git("log", "-n", str(MAX_CHANGES), "--no-merges", "--format=%H%x09%as%x09%s")
    items = []
    for line in out.splitlines():
        sha, day, subject = line.split("\t", 2)
        items.append(
            f'    <li><time datetime="{day}">{day}</time>'
            f'<a href="{REPO_URL}/commit/{sha}">{html.escape(subject)}</a></li>'
        )
    return "\n".join(items)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: build.py OUT_DIR")
    out = Path(sys.argv[1])
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(SITE, out, ignore=lambda d, names: [n for n in names if n in SKIP])

    page = out / "index.html"
    text = page.read_text()

    version = latest_version()
    if version:
        text, n = re.subn(r"v\d+(?:\.\d+)*(?= beta)", version, text)
        if n == 0:
            sys.exit("build.py: no version text found in index.html")

    changes = recent_changes()
    text, n = re.subn(r"(<!-- CHANGES:START -->).*?(\s*<!-- CHANGES:END -->)",
                      lambda m: m.group(1) + "\n" + changes + m.group(2),
                      text, flags=re.S)
    if n != 1:
        sys.exit("build.py: CHANGES markers missing from index.html")

    page.write_text(text)
    print(f"built {out} (version {version or 'unchanged'}, {changes.count('<li>')} changes)")


if __name__ == "__main__":
    main()
