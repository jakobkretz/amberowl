# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""Changed files of upstream Strix carry a notice, and it changes nothing else."""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
from pathlib import Path

import pytest
from jinja2 import Environment

from strix.skills import _parse_skill_content


ROOT = Path(__file__).resolve().parent.parent
LICENCE_OF_STRIX = "7db9697134251e314bd8d39257fe170c98b3e2ad9b2ed67e97acaf9613e7b9e3"
_spec = importlib.util.spec_from_file_location("file_notices", ROOT / "scripts/file_notices.py")
assert _spec is not None
assert _spec.loader is not None
file_notices = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(file_notices)


def _marked(name: str, text: str) -> str:
    comment = file_notices.style(Path(name))
    assert comment is not None
    result: str = file_notices.with_notice(text, comment)
    assert file_notices.NOTICE in result
    return result


@pytest.mark.parametrize(
    ("name", "first"),
    [
        ("run.sh", "#!/bin/bash\n"),
        ("app.spec", "# -*- mode: python ; coding: utf-8 -*-\n"),
        ("Dockerfile", "# syntax=docker/dockerfile:1\n"),
        ("index.html", "<!doctype html>\n"),
        ("page.mdx", "---\n"),
    ],
)
def test_lines_that_must_come_first_stay_first(name: str, first: str) -> None:
    assert _marked(name, first + "rest\n").startswith(first)


def test_a_prompt_renders_as_before() -> None:
    prompt = "You are {{ name }}.\n\nRules\n"
    rendered = Environment(autoescape=True).from_string(_marked("a.jinja", prompt)).render(name="x")
    assert rendered == Environment(autoescape=True).from_string(prompt).render(name="x")


def test_agents_do_not_see_the_notice_of_a_skill() -> None:
    skill = "---\nname: idor\ndescription: x\n---\n\n# IDOR\n"
    marked = _marked("idor.md", skill)
    assert _parse_skill_content(marked) == _parse_skill_content(skill)


def test_the_built_pages_have_the_notice() -> None:
    interface = ROOT / "strix" / "interface"
    built = [
        *(interface / "viewer" / "static" / "assets").iterdir(),
        *(interface / "web" / "static").glob("app.*"),
    ]
    assert len(built) == 4
    for path in built:
        assert path.read_text(encoding="utf-8").startswith(f"/* {file_notices.NOTICE} */"), path


def test_the_go_notice_is_not_the_package_documentation() -> None:
    assert "\n\npackage app\n" in _marked("a.go", "package app\n")


def test_the_texts_stay_as_they_are() -> None:
    """Every notice in the files has these words. A changed text would unmark them all."""
    assert file_notices.NOTICE == (
        "Modified for amberowl, © 2026 Jakob Kretz. "
        "Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)"
    )
    assert file_notices.CONTAINS_STRIX == (
        "Contains code from Strix, © 2025 OmniSecure Inc. (Apache-2.0), modified."
    )
    assert file_notices.OWN == ("Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.")
    licence = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(licence).hexdigest() == LICENCE_OF_STRIX


def test_changed_files_from_strix_name_it() -> None:
    assert file_notices.missing_origin() == [], "run scripts/file_notices.py"
    assert file_notices.problems() == []


def test_own_code_has_the_own_notice() -> None:
    if not (ROOT / ".git").exists():
        pytest.skip("needs a git checkout")
    assert file_notices.missing_own() == [], "run scripts/file_notices.py"


def test_no_notice_was_removed_since_main() -> None:
    main_branch = file_notices.main_commit()
    if not main_branch:
        pytest.skip("needs the history of origin/main")
    assert file_notices.lost_since(main_branch) == []


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A small checkout: one changed file from Strix, one unchanged, one of its own."""
    monkeypatch.setattr(file_notices, "ROOT", tmp_path)
    original = "print('strix')\n"
    blob = hashlib.sha1(
        b"blob %d\0" % len(original) + original.encode(), usedforsecurity=False
    ).hexdigest()
    (tmp_path / "scripts").mkdir()
    (tmp_path / file_notices.LIST).write_text(
        "".join(f"{blob}\t{name}\t{name}\n" for name in ("changed.py", "same.py")), "utf-8"
    )
    (tmp_path / "NOTICE").write_text("NOTICE\n", "utf-8")
    changed = file_notices.with_notice(original + "print('more')\n", "# {}\n")
    (tmp_path / "changed.py").write_text(changed, "utf-8")
    (tmp_path / "same.py").write_text(original, "utf-8")
    own = file_notices.with_notice("print('own')\n", "# {}\n", file_notices.OWN)
    (tmp_path / "own.py").write_text(own, "utf-8")
    for command in (
        ("init", "-q", "-b", "main"),
        ("add", "-A"),
        ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x"),
    ):
        subprocess.run(["git", *command], cwd=tmp_path, check=True)  # noqa: S603, S607
    assert _complaints() == []
    return tmp_path


def _complaints() -> list[str]:
    return [
        *file_notices.missing_origin(),
        *file_notices.missing_own(),
        *file_notices.problems(),
        *file_notices.lost_since("HEAD"),
    ]


def test_a_removed_notice_is_found(repository: Path) -> None:
    (repository / "changed.py").write_text("print('more')\n", "utf-8")
    assert file_notices.missing_origin() == ["changed.py"]
    assert "put it back" in file_notices.lost_since("HEAD")[0]


def test_the_own_notice_does_not_replace_the_one_that_names_strix(repository: Path) -> None:
    text = file_notices.with_notice("print('more')\n", "# {}\n", file_notices.OWN)
    (repository / "changed.py").write_text(text, "utf-8")
    assert file_notices.missing_origin() == ["changed.py"]
    assert len(file_notices.lost_since("HEAD")) == 1


def test_a_file_cannot_be_taken_off_the_list(repository: Path) -> None:
    (repository / file_notices.LIST).write_text("", "utf-8")
    own = file_notices.with_notice("print('more')\n", "# {}\n", file_notices.OWN)
    (repository / "changed.py").write_text(own, "utf-8")
    found = "\n".join(file_notices.lost_since("HEAD"))
    assert "changed.py: the notice that names Strix was removed" in found
    assert "changed.py: its line" in found
    assert "same.py: its line" in found


def test_a_moved_file_keeps_its_notice(repository: Path) -> None:
    subprocess.run(["git", "mv", "changed.py", "moved.py"], cwd=repository, check=True)  # noqa: S607
    listed = repository / file_notices.LIST
    assert "enter the new path" in file_notices.problems()[0]

    listed.write_text(listed.read_text("utf-8").replace("\tchanged.py\n", "\tmoved.py\n"), "utf-8")
    assert _complaints() == []

    moved = repository / "moved.py"
    moved.write_text(moved.read_text("utf-8").replace(file_notices.NOTICE, "nothing"), "utf-8")
    assert "moved.py: the notice" in file_notices.lost_since("HEAD")[0]


def test_a_deleted_file_stays_on_the_list(repository: Path) -> None:
    (repository / "changed.py").unlink()
    listed = repository / file_notices.LIST
    text = listed.read_text("utf-8")
    listed.write_text(text.replace("\tchanged.py\n", "\t-\n"), "utf-8")
    assert _complaints() == []
    listed.write_text(text.splitlines(keepends=True)[1], "utf-8")
    assert "changed.py: its line" in file_notices.lost_since("HEAD")[0]


def test_a_rewritten_file_cannot_leave_the_list(repository: Path) -> None:
    """Moved, every line new and marked as own: git no longer sees the move."""
    (repository / "changed.py").unlink()
    text = file_notices.with_notice("x = 1\ny = 2\n", "# {}\n", file_notices.OWN)
    (repository / "other.py").write_text(text, "utf-8")
    listed = repository / file_notices.LIST
    listed.write_text(listed.read_text("utf-8").splitlines(keepends=True)[1], "utf-8")
    assert "changed.py: its line" in file_notices.lost_since("HEAD")[0]


def test_going_back_to_the_original_text_is_fine(repository: Path) -> None:
    (repository / "changed.py").write_text("print('strix')\n", "utf-8")
    assert _complaints() == []


@pytest.mark.usefixtures("repository")
def test_the_list_has_to_fit_the_files_of_strix() -> None:
    origins = file_notices._origins()
    strix = {origin.original: origin.blob for origin in origins}
    assert file_notices.outdated(origins, strix) == []
    assert file_notices.outdated(origins, {}) == []
    # Strix changed a file, or brought a new one, and nobody ran --sync.
    assert len(file_notices.outdated(origins, {**strix, "same.py": "0" * 40})) == 1
    assert len(file_notices.outdated(origins, {**strix, "own.py": "0" * 40})) == 1
    # Someone entered the hash of a changed text, so that it looks like the original.
    forged = [origin._replace(blob="0" * 40) for origin in origins]
    assert len(file_notices.outdated(forged, {})) == 2
    assert file_notices.outdated(forged, strix) == []


def test_settings_with_windows_line_ends_stay_at_the_top() -> None:
    text = file_notices.with_notice("---\r\nname: x\r\n---\r\n", "<!-- {} -->\n")
    assert text.startswith("---\r\n# Modified for amberowl")


def test_a_new_file_that_names_strix_needs_no_own_notice(repository: Path) -> None:
    for name, notice in (("a.py", file_notices.NOTICE), ("b.py", file_notices.CONTAINS_STRIX)):
        text = file_notices.with_notice("x = 1\n", "# {}\n", notice)
        (repository / name).write_text(text, "utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repository, check=True)  # noqa: S607
    assert _complaints() == []


def test_missing_notices_are_added(repository: Path) -> None:
    (repository / "same.py").write_text("print('strix, changed')\n", "utf-8")
    (repository / "new.py").write_text("print('new')\n", "utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repository, check=True)  # noqa: S607
    assert file_notices.main(["--check"]) == 1
    file_notices.main([])
    assert file_notices.NOTICE in (repository / "same.py").read_text("utf-8")
    assert file_notices.OWN in (repository / "new.py").read_text("utf-8")
    assert _complaints() == []
