"""Tests for access granted by something other than the world permission bits."""

import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "checkperms.py"


@pytest.mark.parametrize("has_files", [False, True], ids=["empty", "has_files"])
def test_access_without_world_bits_is_an_error(tmp_path, has_files):
    """A listable directory is reported whether or not it has files in it.

    Owner access stands in for an ACL: both let the scanning account list the
    directory with no world bits set, and it needs no ACL tools or support.

    Args:
        tmp_path: Pytest temporary directory to scan.
        has_files: Whether the scanned directory contains a file.
    """
    directory = tmp_path / "lab"
    directory.mkdir()
    directory.chmod(0o700)
    if has_files:
        (directory / "data").touch()

    result = subprocess.run(
        [sys.executable, SCRIPT, "--debug", tmp_path],
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )

    assert result.returncode == 0, result.stderr
    assert (
        f"AUTOFS_PERMISSION_ERROR: {directory} allowed access without posix"
        in result.stderr
    )
