"""Tests for what --allow-obscurity does and does not excuse."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "checkperms.py"


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses permission checks")
@pytest.mark.parametrize(
    "mode, expect_error",
    [(0o100, False), (0o300, True)],
    ids=["execute_only", "write_and_execute"],
)
def test_allow_obscurity_still_reports_writable(tmp_path, mode, expect_error):
    """Only execute without write is excused by --allow-obscurity.

    Args:
        tmp_path: Pytest temporary directory to scan.
        mode: Owner permission bits standing in for world bits.
        expect_error: Whether the directory should be reported.
    """
    directory = tmp_path / "lab"
    directory.mkdir()
    directory.chmod(mode)

    try:
        result = subprocess.run(
            [sys.executable, SCRIPT, "--debug", "--allow-obscurity", tmp_path],
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
    finally:
        directory.chmod(0o700)

    assert result.returncode == 0, result.stderr
    assert (f"AUTOFS_PERMISSION_ERROR: {directory}" in result.stderr) == expect_error


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses permission checks")
def test_relative_scan_path_still_reports_writable(tmp_path):
    """The write check must look in the right place when the scan path is relative.

    Args:
        tmp_path: Pytest temporary directory.
    """
    directory = tmp_path / "scan" / "lab"
    directory.mkdir(parents=True)
    directory.chmod(0o300)

    try:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--debug", "--allow-obscurity", "scan"],
            stderr=subprocess.PIPE,
            universal_newlines=True,
            cwd=str(tmp_path),
        )
    finally:
        directory.chmod(0o700)

    assert result.returncode == 0, result.stderr
    assert f"AUTOFS_PERMISSION_ERROR: {directory}" in result.stderr
