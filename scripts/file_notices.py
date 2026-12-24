#!/usr/bin/env python3
# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""Keep the notices at the top of amberowl's files.

A file that comes from Strix and was changed names Strix as its origin, for good: the
Apache License asks for it (sections 4b and 4c). A file that amberowl wrote itself has
amberowl's own notice. scripts/strix_files.txt lists the files from Strix with the hash of
their original text, so nothing here needs the repository of Strix.

Without an option, missing notices are added. ``--check`` only reports, and also compares
with origin/main: a notice that names Strix must not disappear, nor a line of the list.
``--sync`` updates the list after changes of Strix were merged and committed (it needs
``git fetch upstream main``). Lines never leave the list: a deleted file gets the path "-".

Not visible to a program: a new file that takes over code from Strix needs
``CONTAINS_STRIX`` at the top, by hand. Files that cannot carry a comment, such as JSON
and images, are named in NOTICE by hand.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple


ROOT = Path(__file__).resolve().parent.parent
LIST = "scripts/strix_files.txt"
NOTICE = (
    "Modified for amberowl, © 2026 Jakob Kretz. "
    "Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)"
)
OWN = "Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0."
CONTAINS_STRIX = "Contains code from Strix, © 2025 OmniSecure Inc. (Apache-2.0), modified."
# Parts of the sandbox image: a comment would make every user build it again. They get
# their notice with the next version of the image, then this is empty.
WAITING = re.compile(r"containers/(?:Dockerfile\.\w+|[\w-]+\.sh)")
# The build writes the notice into the pages.
_BUILT = re.compile(r"strix/interface/(?:viewer|web)/static/.+")

# How a comment looks, and what must stay above it.
_HASH = "# {}\n"
_SLASHES = "// {}\n"
_MARKUP = "<!-- {} -->\n"
_STYLES = {
    ".go": _SLASHES + "\n",  # with the empty line it is not the package documentation
    ".ts": _SLASHES,
    ".tsx": _SLASHES,
    ".js": _SLASHES,
    ".css": "/* {} */\n",
    ".html": _MARKUP,
    ".md": _MARKUP,
    ".mdx": "{{/* {} */}}\n",
    ".jinja": "{{# {} -#}}\n",  # the dash keeps the line break out of the prompt
    **dict.fromkeys((".py", ".sh", ".yml", ".yaml", ".toml", ".spec"), _HASH),
}
_NAMES = {"Makefile": _HASH, ".gitignore": _HASH, "Dockerfile": _HASH}
_DOCUMENTS = {".md", ".mdx"}
_FIRST = re.compile(r"(?:#!.*\n)?(?:# -\*-.*\n|# syntax=.*\n|<!doctype html>\n)?", re.IGNORECASE)
_FRONT_MATTER = re.compile(r"---\r?\n")
DELETED = "-"
_TOP_LINES = 5


class Origin(NamedTuple):
    """One line of the list: the original text, where it is in Strix, and where it is here."""

    blob: str
    original: str
    path: str


def _git(*args: str) -> str:
    result = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return result.stdout


def _known(ref: str) -> str:
    """The commit where this branch left ``ref``, or "" without its history."""
    try:
        return _git("merge-base", ref, "HEAD").strip()
    except subprocess.CalledProcessError:
        return ""


def style(path: Path) -> str | None:
    """None for files that cannot carry a comment; NOTICE names those."""
    return _NAMES.get(path.name) or _STYLES.get(path.suffix)


def with_notice(text: str, comment: str, notice: str = NOTICE) -> str:
    # The settings at the top of a document or skill are YAML, and agents never see them.
    settings = _FRONT_MATTER.match(text)
    if settings:
        return settings[0] + _HASH.format(notice) + text[settings.end() :]
    match = _FIRST.match(text)
    end = match.end() if match else 0
    return text[:end] + comment.format(notice) + text[end:]


def _top(text: str) -> str:
    return "\n".join(text.splitlines()[:_TOP_LINES])


def names_strix(text: str) -> bool:
    """Whether the top of a file says that it comes from Strix."""
    return NOTICE in _top(text) or CONTAINS_STRIX in _top(text)


def parse_list(text: str) -> list[Origin]:
    rows = [line.split("\t") for line in text.splitlines() if line and not line.startswith("#")]
    return [Origin(*row) for row in rows]


def _origins() -> list[Origin]:
    return parse_list((ROOT / LIST).read_text(encoding="utf-8"))


def _read(name: str) -> str:
    return (ROOT / name).read_bytes().decode("utf-8", "replace")


def _is_original(origin: Origin) -> bool:
    data = (ROOT / origin.path).read_bytes()
    # git on Windows may have written CRLF.
    return any(
        hashlib.sha1(b"blob %d\0" % len(text) + text, usedforsecurity=False).hexdigest()
        == origin.blob
        for text in (data, data.replace(b"\r\n", b"\n"))
    )


def _named_in_notice() -> set[str]:
    lines = _read("NOTICE").splitlines()
    return {line.removeprefix("- ").split(" (")[0] for line in lines if line.startswith("- ")}


def missing_origin() -> list[str]:
    """Changed files from Strix that could name it at the top and do not."""
    return [
        origin.path
        for origin in _origins()
        if style(Path(origin.path))
        and (ROOT / origin.path).is_file()
        and not _is_original(origin)
        and NOTICE not in _top(_read(origin.path))
    ]


def missing_own() -> list[str]:
    """Code that amberowl wrote itself, without a notice."""
    strix = {origin.path for origin in _origins()}
    return [
        name
        for name in _git("ls-files", "-z").split("\0")
        if name
        and name not in strix
        and style(Path(name))
        and Path(name).suffix not in _DOCUMENTS
        and not WAITING.fullmatch(name)
        and not _BUILT.fullmatch(name)
        and (ROOT / name).is_file()
        and OWN not in _top(_read(name))
        and not names_strix(_read(name))
    ]


def problems() -> list[str]:
    """What has to be put right by hand."""
    origins = _origins()
    named = _named_in_notice()
    found = []
    for origin in origins:
        if origin.path == DELETED:
            continue
        if not (ROOT / origin.path).is_file():
            found.append(
                f"{origin.path}: is in {LIST} but not here. After a move enter the new path, "
                "after a deletion enter -"
            )
        elif not (style(Path(origin.path)) or origin.path in named or _is_original(origin)):
            found.append(f"{origin.path}: name it in NOTICE")
    return found


def lost(before: dict[str, str], moved: dict[str, str]) -> list[str]:
    """Origins that were there ``before``, by path and text, and are gone.

    ``moved`` has the new path of files that were renamed.
    """
    now = {origin.original: origin.path for origin in _origins()}
    unchanged = {
        origin.path
        for origin in _origins()
        if (ROOT / origin.path).is_file() and _is_original(origin)
    }
    origins = parse_list(before.get(LIST, ""))
    # The list knows a move better than a comparison of the texts.
    moved = moved | {
        origin.path: now[origin.original]
        for origin in origins
        if origin.original in now and (ROOT / now[origin.original]).is_file()
    }
    found = []
    for old, text in before.items():
        new = moved.get(old, old)
        if new in unchanged or not (ROOT / new).is_file():
            continue
        if names_strix(text) and not names_strix(_read(new)):
            found.append(f"{new}: the notice that names Strix was removed, put it back")
    found += [
        f"{origin.original}: its line in {LIST} was removed, put it back"
        for origin in origins
        if origin.original not in now
    ]
    return found


def _strix_files(base: str) -> dict[str, str]:
    """The files of Strix in ``base`` with the hashes of their texts."""
    entries = filter(None, _git("ls-tree", "-r", "-z", base).split("\0"))
    return {name: info.split()[2] for info, _, name in (e.partition("\t") for e in entries)}


def outdated(before: list[Origin], strix: dict[str, str]) -> list[str]:
    """Lines that do not fit the files ``strix`` that were merged last.

    ``before`` is the list in main. Without the history of Strix, no hash may change.
    """
    known = {origin.original: origin for origin in _origins()}
    old = {origin.original: origin.blob for origin in before}
    found = [
        f"{name}: Strix changed it, run scripts/file_notices.py --sync"
        for name, blob in strix.items()
        if (
            known[name].path != DELETED and known[name].blob != blob
            if name in known
            else (ROOT / name).is_file()
        )
    ]
    found += [
        f"{name}: its hash in {LIST} was changed, but Strix did not change the file"
        for name, origin in known.items()
        if name not in strix and origin.blob != old.get(name, origin.blob)
    ]
    return found


def _moves(commit: str) -> dict[str, str]:
    """Files that were renamed since ``commit``: the old path and the new one."""
    # Renamed files count even when most of their text is new, however many there are.
    parts = _git("diff", "--name-status", "-z", "--find-renames=30%", "-l0", commit).split("\0")
    return {
        parts[i + 1]: parts[i + 2] for i, kind in enumerate(parts) if re.fullmatch(r"R\d+", kind)
    }


def main_commit() -> str:
    """What to compare with: where the branch left main, or the last commit on main itself."""
    commit = _known("origin/main")
    if commit and commit == _git("rev-parse", "HEAD").strip():
        return _known("HEAD^")
    return commit


def lost_since(commit: str) -> list[str]:
    names = _git("grep", "-lz", "-e", "OmniSecure Inc. (Apache-2.0)", commit).split("\0")
    before = {
        name: _git("show", f"{commit}:{name}")
        for name in {entry.partition(":")[2] for entry in names if entry}
        | set(_git("ls-tree", "--name-only", commit, LIST).split())
    }
    return lost(before, _moves(commit))


def sync(base: str) -> None:
    """Enter the files of Strix as they are in ``base``; no line is ever dropped here."""
    known = {origin.original: origin for origin in _origins()} if (ROOT / LIST).exists() else {}
    moved = _moves(base)
    for original, blob in _strix_files(base).items():
        path = known[original].path if original in known else moved.get(original, original)
        if (ROOT / path).is_file():
            known[original] = Origin(blob, original, path)
    lines = [
        "# The files from Strix: hash of the original text, path in Strix, path here or -.",
        "# Written by scripts/file_notices.py --sync. After a move change the last column by hand.",
    ]
    lines += ["\t".join(origin) for origin in sorted(known.values(), key=lambda o: o.original)]
    (ROOT / LIST).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str]) -> int:
    base = _known("upstream/main")
    if "--sync" in argv:
        if not base:
            sys.exit("The history of Strix is missing: git fetch upstream main")
        sync(base)
    check = "--check" in argv
    main_branch = main_commit()
    in_main = main_branch and _git("ls-tree", "--name-only", main_branch, LIST)
    before = parse_list(_git("show", f"{main_branch}:{LIST}")) if in_main else []
    if wrong := outdated(before, _strix_files(base) if base else {}):
        # First the list, or files from Strix would be marked as amberowl's own.
        print("\n".join(wrong))  # noqa: T201
        return 1
    missing = [(name, NOTICE) for name in missing_origin()]
    missing += [(name, OWN) for name in missing_own()]
    for name, notice in missing:
        print(f"{name}: needs the notice '{notice}'" if check else name)  # noqa: T201
        if not check:
            text = with_notice(_read(name), style(Path(name)) or _HASH, notice)
            (ROOT / name).write_text(text, encoding="utf-8", newline="\n")
    by_hand = problems()
    if main_branch:
        by_hand += lost_since(main_branch)
    elif check:
        print("Not compared with origin/main, its history is missing.")  # noqa: T201
    for problem in by_hand:
        print(problem)  # noqa: T201
    return 1 if by_hand or (missing and check) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
