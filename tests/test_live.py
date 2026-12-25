"""The checks in tests/live, in a throw-away project with a real database and Redis (see arc.testing; needs ARC_TEST_PG_DSN)."""

from pathlib import Path

from arc.testing import live_project


def test_files(tmp_path):
    with live_project(tmp_path, Path(__file__).parents[2]) as project:
        project.run(Path(__file__).parent / "live" / "files.py")


def test_storages_on_this_machine(tmp_path):
    with live_project(tmp_path, Path(__file__).parents[2]) as project:
        project.run(Path(__file__).parent / "live" / "storages_inside.py")
