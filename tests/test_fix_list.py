"""Tests that the file written by --fix-list is safe for root to run."""

import stat
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "checkperms.py"


def write_fix_list(tmp_path, name):
    """Scan a world-readable directory and save the fix list.

    Args:
        tmp_path: Pytest temporary directory.
        name: Name of the directory to create.

    Returns:
        Tuple of the directory and the fix list path.
    """
    directory = tmp_path / "scan" / name
    directory.mkdir(parents=True)
    directory.chmod(0o705)
    fix_list = tmp_path / "fix-list"
    subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--debug",
            "--fix-list",
            str(fix_list),
            str(directory.parent),
        ],
        stderr=subprocess.DEVNULL,
        check=True,
    )
    return directory, fix_list


def test_ordinary_path_is_not_quoted(tmp_path):
    """Ordinary paths look the same as they always have.

    Args:
        tmp_path: Pytest temporary directory.
    """
    directory, fix_list = write_fix_list(tmp_path, "lab")
    assert fix_list.read_text() == f"chmod o-rwx {directory}\n"


@pytest.mark.parametrize(
    "name",
    ["lab;touch injected", "lab\ntouch injected", "lab$(touch injected)", "l'ab"],
    ids=["semicolon", "newline", "substitution", "single_quote"],
)
def test_hostile_name_runs_nothing_else(tmp_path, name):
    """A command hidden in a directory name is not run, and the chmod still works.

    Args:
        tmp_path: Pytest temporary directory.
        name: Hostile directory name.
    """
    directory, fix_list = write_fix_list(tmp_path, name)
    subprocess.run(["sh", str(fix_list)], cwd=str(tmp_path), check=True)
    assert not (tmp_path / "injected").exists()
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
