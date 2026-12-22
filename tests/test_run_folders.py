"""Scans live in amberowl_runs; those from the old strix_runs folder stay usable."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING

import pytest

from strix.core.paths import latest_run_dir, run_dir_for, stored_run_dirs
from strix.interface.viewer.server import build_runs_payload, resolve_run_dir
from strix.report.runs import list_run_summaries


if TYPE_CHECKING:
    from pathlib import Path


def _run(base: Path, folder: str, name: str, *, age: int = 0) -> Path:
    run_dir = base / folder / name
    run_dir.mkdir(parents=True)
    record = run_dir / "run.json"
    record.write_text(json.dumps({"run_name": name, "status": "completed"}), encoding="utf-8")
    os.utime(record, (1_700_000_000 - age, 1_700_000_000 - age))
    return run_dir


@pytest.fixture(autouse=True)
def _in_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def test_a_new_run_goes_into_the_new_folder(tmp_path: Path) -> None:
    (tmp_path / "strix_runs").mkdir()
    assert run_dir_for("fresh") == tmp_path / "amberowl_runs" / "fresh"


def test_an_old_run_is_continued_where_it_is(tmp_path: Path) -> None:
    old = _run(tmp_path, "strix_runs", "old")
    assert run_dir_for("old") == old
    assert not (tmp_path / "amberowl_runs").exists()


def test_a_folder_without_a_record_is_no_old_run(tmp_path: Path) -> None:
    (tmp_path / "strix_runs" / "junk").mkdir(parents=True)
    assert run_dir_for("junk") == tmp_path / "amberowl_runs" / "junk"


def test_lists_show_both_folders_and_prefer_the_new_one(tmp_path: Path) -> None:
    _run(tmp_path, "strix_runs", "old", age=10)
    _run(tmp_path, "strix_runs", "twice", age=20)
    new = _run(tmp_path, "amberowl_runs", "twice", age=5)
    assert [run.run_name for run in list_run_summaries()] == ["twice", "old"]
    assert latest_run_dir() == new
    assert new in stored_run_dirs(tmp_path / "strix_runs")


def test_only_an_old_folder_is_enough(tmp_path: Path) -> None:
    old = _run(tmp_path, "strix_runs", "old")
    assert latest_run_dir() == old


def test_the_viewer_reaches_both_folders_and_nothing_else(tmp_path: Path) -> None:
    old = _run(tmp_path, "strix_runs", "old")
    new = _run(tmp_path, "amberowl_runs", "new")
    _run(tmp_path, "elsewhere", "other")
    base = new.parent
    assert build_runs_payload(base, verified=True)["count"] == 2
    assert resolve_run_dir(base, "old", new) == old.resolve()
    for outside in ("../elsewhere/other", "..", "other"):
        assert resolve_run_dir(base, outside, new) is None


def test_other_folders_are_not_mixed(tmp_path: Path) -> None:
    mine = _run(tmp_path, "elsewhere", "mine")
    _run(tmp_path, "amberowl_runs", "new")
    assert stored_run_dirs(mine.parent) == [mine]
