"""Tests for explaining access that is not from the world permission bits."""

import os
import runpy
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "checkperms.py"
NOT_ROOT = pytest.mark.skipif(
    os.geteuid() == 0, reason="root bypasses permission checks"
)
OTHER_ID = 987654

MOUNTINFO = r"""1 0 8:1 / / rw - ext4 /dev/sda1 rw
2 1 0:30 / /nfs/lab rw - autofs /etc/auto.nfs rw
3 2 0:31 / /nfs/lab rw shared:5 - nfs4 server:/export/lab rw
4 3 0:32 / /nfs/lab/nested rw - nfs other:/nested rw
5 1 0:33 / /nfs/my\040lab rw - nfs4 server:/export/my\040lab rw
"""


@pytest.fixture
def script(monkeypatch):
    """Load the script's functions without running a scan.

    Args:
        monkeypatch: Pytest fixture used to set the command line.

    Returns:
        Namespace holding the script's globals.
    """
    # the script parses arguments on import, and --debug keeps it out of syslog
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--debug", "/"])
    return SimpleNamespace(**runpy.run_path(str(SCRIPT), run_name="checkperms"))


def run_scan(*arguments, cwd=None):
    """Run checkperms and return what it logged.

    Args:
        *arguments: Command line arguments after --debug.
        cwd: Directory to run from.

    Returns:
        The log output.
    """
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--debug", *map(str, arguments)],
        stderr=subprocess.PIPE,
        universal_newlines=True,
        cwd=cwd,
    )
    assert result.returncode == 0, result.stderr
    return result.stderr


@pytest.mark.parametrize(
    "is_owner, in_group, mode, expected",
    [
        (True, True, 0o770, "owner"),
        (False, True, 0o770, f"group({OTHER_ID})"),
        (False, False, 0o770, "acl-or-storage"),
        (False, True, 0o710, "acl-or-storage"),
        (True, False, 0o070, "acl-or-storage"),
        (True, True, 0o070, "acl-or-storage"),
    ],
    ids=[
        "owner",
        "group",
        "neither",
        "group_without_read",
        "owner_without_read",
        "owner_without_read_but_group_has_it",
    ],
)
def test_access_reason(script, monkeypatch, is_owner, in_group, mode, expected):
    """Owner and group are only blamed if they match and grant the access.

    Args:
        script: Loaded script functions.
        monkeypatch: Pytest fixture used to set group membership.
        is_owner: Whether the scanning account owns the directory.
        in_group: Whether the scanning account is in the directory's group.
        mode: Permission bits of the directory.
        expected: Expected reason.
    """
    monkeypatch.setattr(os, "getgroups", lambda: [OTHER_ID] if in_group else [])
    status = SimpleNamespace(
        st_uid=os.geteuid() if is_owner else OTHER_ID,
        st_gid=OTHER_ID,
        st_mode=stat.S_IFDIR | mode,
    )
    assert script.access_reason(status, os.R_OK) == expected


@pytest.mark.parametrize(
    "path, expected",
    [
        ("/nfs/lab", ("nfs4", "server:/export/lab")),
        ("/nfs/lab/nested/data", ("nfs", "other:/nested")),
        ("/nfs/lab2", ("ext4", "/dev/sda1")),
        ("/nfs/my lab", ("nfs4", "server:/export/my lab")),
    ],
    ids=["over_autofs", "nested", "similar_prefix", "escaped_space"],
)
def test_find_mount(script, tmp_path, path, expected):
    """The most specific, most recent mount is returned.

    Args:
        script: Loaded script functions.
        tmp_path: Pytest temporary directory.
        path: Path to look up.
        expected: Expected filesystem type and source.
    """
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(MOUNTINFO)
    assert script.find_mount(path, mountinfo) == expected


def test_find_mount_without_proc(script, tmp_path):
    """A missing mountinfo file is not an error.

    Args:
        script: Loaded script functions.
        tmp_path: Pytest temporary directory.
    """
    assert script.find_mount("/nfs/lab", tmp_path / "missing") is None


NFS4_ACL = """# file: /nfs/lab/
A:fdg:othergroup@example.edu:rxtncy
A:fdi:OWNER@:rwaDdxtTnNcCoy
A::OWNER@:rwaDxtTnNcCy
"""


@pytest.fixture
def acl_tool(tmp_path, monkeypatch):
    """Put a fake nfs4_getfacl first on the PATH.

    Args:
        tmp_path: Pytest temporary directory.
        monkeypatch: Pytest fixture used to change the PATH.

    Returns:
        Function that takes the shell script body for the tool.
    """
    monkeypatch.setenv("PATH", str(tmp_path), prepend=os.pathsep)

    def install(body):
        """Write the fake tool.

        Args:
            body: Shell script body.
        """
        tool = tmp_path / "nfs4_getfacl"
        tool.write_text(f"#!/bin/sh\n{body}\n")
        tool.chmod(0o755)

    return install


def test_read_acl_skips_header_and_inherit_only_entries(script, acl_tool):
    """Only entries that apply to the directory itself are returned.

    Args:
        script: Loaded script functions.
        acl_tool: Installs a fake nfs4_getfacl.
    """
    acl_tool(f"cat <<'END'\n{NFS4_ACL}\nEND")
    assert script.read_acl("/nfs/lab", "nfs4") == (
        "A:fdg:othergroup@example.edu:rxtncy,A::OWNER@:rwaDxtTnNcCy"
    )


@pytest.mark.parametrize("body", ["echo A::x:r; exit 1", "exec sleep 5", "exit 0"])
def test_read_acl_failure_is_not_an_error(script, acl_tool, monkeypatch, body):
    """A tool that fails, hangs or prints nothing gives no ACL.

    Args:
        script: Loaded script functions.
        acl_tool: Installs a fake nfs4_getfacl.
        monkeypatch: Pytest fixture used to shorten the timeout.
        body: Shell script body of the fake tool.
    """
    monkeypatch.setitem(script.read_acl.__globals__, "ACL_TIMEOUT_SECONDS", 0.5)
    acl_tool(body)
    assert script.read_acl("/nfs/lab", "nfs4") is None


def test_read_acl_without_a_tool(script, monkeypatch):
    """A missing tool or unknown filesystem gives no ACL.

    Args:
        script: Loaded script functions.
        monkeypatch: Pytest fixture used to empty the PATH.
    """
    monkeypatch.setenv("PATH", "/nonexistent")
    assert script.read_acl("/nfs/lab", "nfs4") is None
    assert script.read_acl("/nfs/lab", "unheard-of") is None


@pytest.mark.skipif(not shutil.which("getfacl"), reason="getfacl is not installed")
def test_read_acl_with_real_getfacl(script, tmp_path):
    """The options passed to getfacl work and give plain entries.

    Args:
        script: Loaded script functions.
        tmp_path: Pytest temporary directory.
    """
    tmp_path.chmod(0o750)
    assert script.read_acl(tmp_path, "ext4") == "user::rwx,group::r-x,other::---"


@pytest.mark.parametrize(
    "reason, expected",
    [
        ("acl-or-storage", ' source=source acl="entries"'),
        ("group(lab)", " source=source"),
    ],
)
def test_acl_is_only_logged_when_unexplained(script, monkeypatch, reason, expected):
    """Messages stay short when owner or group explain the access.

    Args:
        script: Loaded script functions.
        monkeypatch: Pytest fixture used to fake the lookups.
        reason: Reason found for the access.
        expected: Expected end of the details.
    """
    script_globals = script.access_details.__globals__
    monkeypatch.setitem(script_globals, "access_reason", lambda *_: reason)
    monkeypatch.setitem(script_globals, "find_mount", lambda _: ("nfs4", "source"))
    monkeypatch.setitem(script_globals, "read_acl", lambda *_: "entries")
    details = script.access_details(None, "/nfs/lab", os.R_OK)
    assert details == f"reason={reason} fs=nfs4{expected}"


def test_message_keeps_wording_and_adds_reason(tmp_path):
    """New fields go after the existing text so log patterns keep working.

    Args:
        tmp_path: Pytest temporary directory to scan.
    """
    directory = tmp_path / "lab"
    directory.mkdir()
    directory.chmod(0o700)
    assert (
        f"AUTOFS_PERMISSION_ERROR: {directory} allowed access without posix "
        "permisions: drwx------ reason=owner"
    ) in run_scan(tmp_path)


@NOT_ROOT
@pytest.mark.parametrize(
    "mode", [0o100, 0o200, 0o700], ids=["execute_only", "write_only", "listable"]
)
def test_fix_list_has_only_a_comment_without_world_bits(tmp_path, mode):
    """chmod o-rwx can't fix access that did not come from world bits.

    Args:
        tmp_path: Pytest temporary directory.
        mode: Permission bits of the directory.
    """
    directory = tmp_path / "scan" / "lab"
    directory.mkdir(parents=True)
    fix_list = tmp_path / "fix-list"
    directory.chmod(mode)
    try:
        run_scan("--fix-list", fix_list, directory.parent)
    finally:
        directory.chmod(0o700)
    (line,) = fix_list.read_text().splitlines()
    assert line.startswith("# no automatic fix")
    assert "reason=owner" in line
    assert line.endswith(f": {directory}")


@NOT_ROOT
@pytest.mark.parametrize("mode", [0o101, 0o705], ids=["execute_only", "listable"])
def test_fix_list_has_plain_chmod_for_world_bits(tmp_path, mode):
    """World access gets one chmod, unquoted when the path is ordinary.

    Args:
        tmp_path: Pytest temporary directory.
        mode: Permission bits of the directory.
    """
    directory = tmp_path / "scan" / "lab"
    directory.mkdir(parents=True)
    fix_list = tmp_path / "fix-list"
    directory.chmod(mode)
    try:
        run_scan("--fix-list", fix_list, directory.parent)
    finally:
        directory.chmod(0o700)
    assert fix_list.read_text() == f"chmod o-rwx {directory}\n"


@pytest.mark.parametrize("mode", [0o700, 0o705], ids=["comment", "chmod"])
@pytest.mark.parametrize(
    "name",
    ["lab;touch injected", "lab\ntouch injected", "lab$(touch injected)", "l'ab"],
    ids=["semicolon", "newline", "substitution", "single_quote"],
)
def test_fix_list_is_safe_to_run(tmp_path, name, mode):
    """Running the list must never run a command hidden in a directory name.

    Args:
        tmp_path: Pytest temporary directory.
        name: Hostile directory name.
        mode: Permission bits of the directory.
    """
    directory = tmp_path / "scan" / name
    directory.mkdir(parents=True)
    directory.chmod(mode)
    fix_list = tmp_path / "fix-list"
    run_scan("--fix-list", fix_list, directory.parent)

    subprocess.run(["sh", str(fix_list)], cwd=tmp_path, check=True)

    assert not (tmp_path / "injected").exists()
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700


@NOT_ROOT
def test_allow_obscurity_with_relative_path(tmp_path):
    """A writable directory is reported when the scan path is relative.

    Args:
        tmp_path: Pytest temporary directory.
    """
    directory = tmp_path / "scan" / "lab"
    directory.mkdir(parents=True)
    directory.chmod(0o300)
    try:
        output = run_scan("--allow-obscurity", "scan", cwd=tmp_path)
    finally:
        directory.chmod(0o700)
    assert f"AUTOFS_PERMISSION_ERROR: {directory}" in output
