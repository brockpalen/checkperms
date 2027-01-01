"""Tests for the permissions checkperms reports."""

import os
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "checkperms.py"


def test_stat_uses_trailing_slash_to_trigger_automount(tmp_path, monkeypatch):
    """Without the trailing slash stat() reports the autofs placeholder.

    Args:
        tmp_path: Pytest temporary directory to scan.
        monkeypatch: Pytest fixture used to record calls to os.stat.
    """
    (tmp_path / "lab").mkdir()
    stat_paths = []
    real_stat = os.stat

    def recording_stat(path, *args, **kwargs):
        """Record the path, then call the real os.stat.

        Args:
            path: Path being checked.
            *args: Passed through to os.stat.
            **kwargs: Passed through to os.stat.

        Returns:
            The real os.stat result.
        """
        stat_paths.append(path)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", recording_stat)
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--debug", str(tmp_path)])
    runpy.run_path(str(SCRIPT), run_name="__main__")

    assert f"{tmp_path}/lab/" in stat_paths


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses permission checks")
def test_accept_risk_logs_each_directorys_own_permissions(tmp_path):
    """A closed directory must not be logged with another directory's mode.

    Args:
        tmp_path: Pytest temporary directory to scan.
    """
    modes = {"closed_a": 0o000, "closed_b": 0o070}
    for name, mode in modes.items():
        (tmp_path / name).mkdir()
        (tmp_path / name).chmod(mode)

    try:
        result = subprocess.run(
            [sys.executable, SCRIPT, "--debug", "--user-accepts-risk", tmp_path],
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
    finally:
        for name in modes:
            (tmp_path / name).chmod(0o700)

    assert result.returncode == 0, result.stderr
    assert f"{tmp_path}/closed_a Permissions: d---------" in result.stderr
    assert f"{tmp_path}/closed_b Permissions: d---rwx---" in result.stderr
