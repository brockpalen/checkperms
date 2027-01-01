#!python3

# Brock Palen 8/2020
# brockp@umich.edu

import argparse
import grp
import logging
import logging.handlers
import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path


# Discussion of what --fix-list should do when access is not from world permissions
ACL_FIX_ISSUE = "https://github.com/brockpalen/checkperms/issues/7"

# Commands that print the ACL for a filesystem type as named in /proc/self/mountinfo
# getfacl: access entries only, without header or effective rights comments
ACL_COMMANDS = {
    "nfs4": ["nfs4_getfacl"],
    "nfs": ["getfacl", "-acpE"],
    "ext4": ["getfacl", "-acpE"],
    "xfs": ["getfacl", "-acpE"],
}
ACL_TIMEOUT_SECONDS = 10


# Custom Log Formater
# https://stackoverflow.com/questions/1343227/can-pythons-logging-format-be-modified-depending-on-the-message-log-level
class MyFormatter(logging.Formatter):
    """Don't leave it up to the user to corrrectly prefix log messages for log watcher to pick up."""

    err_fmt = "%(module)s AUTOFS_PERMISSION_ERROR: %(msg)s"
    warn_fmt = "%(module)s AUTOFS_PERMISSION_WARNING: %(msg)s"
    info_fmt = "%(module)s AUTOFS_PERMISSION_INFO: %(msg)s"
    dbg_fmt = "%(module)s AUTOFS_PERMISSION_DEBUG: %(msg)s"

    def __init__(self):
        super().__init__(fmt="%(levelno)d: %(msg)s", datefmt=None, style="%")

    def format(self, record):

        # Save the original format configured by the user
        # when the logger formatter was instantiated
        format_orig = self._style._fmt

        # Replace the original format with one customized by logging level
        if record.levelno == logging.DEBUG:
            self._style._fmt = MyFormatter.dbg_fmt

        elif record.levelno == logging.INFO:
            self._style._fmt = MyFormatter.info_fmt

        elif record.levelno == logging.WARNING:
            self._style._fmt = MyFormatter.warn_fmt

        elif record.levelno == (logging.ERROR or logging.CRITICAL):
            self._style._fmt = MyFormatter.err_fmt

        else:  # Unknown log level
            self._style._fmt = MyFormatter.err_fmt

        # Call the original formatter class to do the grunt work
        result = logging.Formatter.format(self, record)

        # Restore the original format configured by the user
        self._style._fmt = format_orig

        return result


parser = argparse.ArgumentParser(
    description="""
checkperms is for warning/notifying if directories have world permission bits set of any kind

AUTOFS_PERMISSION_DEBUG    Extra Debug information
AUTOFS_PERMISSION_INFO     Information on current state
AUTOFS_PERMISSION_WARNING  Entry defined in autofs but server not exporting
AUTOFS_PERMISSION_ERROR    User has world permission bits set

INFO messages are always logged.  This allows for knowing _when_ an export become to permissive.

It is on the admin to setup a log handler to raise alerts on ERROR of permissive access.

Eg: python3 checkperms.py --debug /nfs/turbo
"""
)

parser.add_argument("path", help="Path to scan", type=str)
parser.add_argument(
    "-d",
    "--debug",
    help="Print extra debugging and print output to stderr",
    action="store_true",
)
parser.add_argument(
    "--user-accepts-risk",
    help="check the existence of accept_risk and skip checks",
    action="store_true",
)
parser.add_argument(
    "--ignore",
    help="comma list of mounts to ignore. Used for common shared data eg med-genomes",
    type=str,
    default=False,
)
parser.add_argument(
    "--fix-list",
    help="Path to save a list of paths that can be fixed by simple POSIX permissions",
    default=False,
)
parser.add_argument(
    "--allow-obscurity",
    help="Don't raise ERROR when using posix execute bit to allow access but not list folders eg o+x but o-r. Folders that are also writable still raise ERROR",
    action="store_true",
)

args = parser.parse_args()

fmt = MyFormatter()
# setup log interface and setup syslog
logger = logging.getLogger(__name__)
# set default level for all handlers
logger.setLevel(logging.DEBUG)


# stream / stderr handler used for all cases
st_handler = logging.StreamHandler()
st_handler.setFormatter(fmt)

if args.debug:
    # debug requsted
    st_handler.setLevel(logging.DEBUG)
else:
    # syslog handler used production run only
    sl_handler = logging.handlers.SysLogHandler(address="/dev/log")
    sl_handler.setFormatter(fmt)
    sl_handler.setLevel(logging.INFO)
    logger.addHandler(sl_handler)

    # set stream / stderr handler level
    st_handler.setLevel(logging.CRITICAL)

logger.addHandler(st_handler)


class cd:
    """Context manager for changing the current working directory.

    Borrowed from https://stackoverflow.com/questions/431684/equivalent-of-shell-cd-command-to-change-the-working-directory
    """

    def __init__(self, newPath):
        self.newPath = os.path.expanduser(newPath)

    def __enter__(self):
        self.savedPath = os.getcwd()
        os.chdir(self.newPath)

    def __exit__(self, etype, value, traceback):
        os.chdir(self.savedPath)


def any_world_access(st):
    """ Check if any of the world permission bits are set """
    # https://docs.python.org/3/library/stat.html
    return bool(st.st_mode & stat.S_IRWXO)


def posix_issue(st, fullpath, fix_list=None):
    """Log and optionally writeout fixes for posix permissions."""
    # some world bits are set log it
    logger.error(f"{fullpath} Permissions: {stat.filemode(st.st_mode)}")
    if fix_list:
        with open(fix_list, "a+") as fl:
            # quoted because root runs this file and users may be able to pick the name
            fl.write(f"chmod o-rwx {shlex.quote(str(fullpath))}\n")


def in_ignore_list(mount, ignore=False):
    """Check if mount name matches any in the ignore list"""
    if not ignore:
        # no ignores found skip
        return False

    ignore_list = ignore.split(",")
    if mount in ignore_list:
        logger.info(f"AUTOFS_PERMISSION_INFO {mount} in ignore list skipping check")
        return True
    else:
        return False


def access_reason(st, access):
    """Find the likely reason this account has access without world permissions.

    Args:
        st: os.stat_result of the directory.
        access: Access that was granted, one of os.R_OK, os.W_OK or os.X_OK.

    Returns:
        "owner", "group(<name>)", or "acl-or-storage" if neither explains it.
    """
    # os.R_OK, W_OK and X_OK have the same values as the rwx bits of a mode
    if st.st_uid == os.geteuid():
        # only the owner bits apply to the owner, even if the group bits allow more
        return "owner" if (st.st_mode >> 6) & access else "acl-or-storage"

    if st.st_gid in {os.getegid(), *os.getgroups()} and (st.st_mode >> 3) & access:
        try:
            group_name = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            group_name = st.st_gid
        return f"group({group_name})"

    return "acl-or-storage"


def find_mount(fullpath, mountinfo="/proc/self/mountinfo"):
    """Find the filesystem a path is on.

    Args:
        fullpath: Path to look up. Must already be mounted if it is automounted.
        mountinfo: File to read mounts from, in the format described in proc(5).

    Returns:
        Tuple of filesystem type and source, eg ("nfs4", "server:/export"), or None
        if it can't be determined.
    """

    def unescape(field):
        """Decode the octal escapes used for spaces and similar characters.

        Args:
            field: Field as written in mountinfo.

        Returns:
            The decoded field.
        """
        return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), field)

    real_path = os.path.realpath(fullpath)
    best_mount_point = ""
    found = None
    try:
        with open(mountinfo, encoding="utf-8", errors="replace") as mounts:
            for line in mounts:
                mount_fields, _, filesystem_fields = line.partition(" - ")
                mount_point = unescape(mount_fields.split()[4])
                # >= because a later mount covers an earlier one at the same place,
                # eg the NFS mount on top of its autofs entry
                if os.path.commonpath([mount_point, real_path]) == mount_point and len(
                    mount_point
                ) >= len(best_mount_point):
                    best_mount_point = mount_point
                    filesystem_type, source = filesystem_fields.split()[:2]
                    found = (filesystem_type, unescape(source))
    except OSError:
        return None
    return found


def read_acl(fullpath, filesystem_type):
    """Read the ACL entries that apply to a directory.

    Args:
        fullpath: Directory to read.
        filesystem_type: Filesystem type as named in /proc/self/mountinfo.

    Returns:
        Comma separated ACL entries, or None if they can't be read.
    """
    command = ACL_COMMANDS.get(filesystem_type)
    if not command:
        return None

    try:
        result = subprocess.run(
            command + [f"{fullpath}/"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=ACL_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        # The ACL is only extra detail, so a missing tool must not stop the scan
        return None
    if result.returncode != 0:
        return None

    entries = [
        line for line in result.stdout.splitlines() if line and not line.startswith("#")
    ]
    if filesystem_type == "nfs4":
        # type:flags:who:permissions, where flag i means the entry is only a template
        # for new files and does not apply to the directory itself
        entries = [entry for entry in entries if not re.match(r"[^:]*:[^:]*i", entry)]
    return ",".join(entries) or None


def access_details(st, fullpath, access):
    """Describe why access was possible and where an admin should look next.

    Args:
        st: os.stat_result of the directory.
        fullpath: Path being checked.
        access: Access that was granted, one of os.R_OK, os.W_OK or os.X_OK.

    Returns:
        Space separated key=value fields for the log message.
    """
    reason = access_reason(st, access)
    details = f"reason={reason}"
    mount = find_mount(fullpath)
    if mount:
        filesystem_type, source = mount
        details += f" fs={filesystem_type} source={source}"
        # owner or group already explain the access, so keep those messages short
        acl = read_acl(fullpath, filesystem_type) if reason == "acl-or-storage" else None
        if acl:
            details += f' acl="{acl}"'
    return details


def posix_or_acl(st, fullpath, access, fix_list=None):
    """Log whether access came from world permissions or some other reason.

    Args:
        st: os.stat_result of the directory.
        fullpath: Path being checked.
        access: Access that was granted, one of os.R_OK, os.W_OK or os.X_OK.
        fix_list: Path to write fixes to if --fix-list was given.
    """
    if any_world_access(st):
        posix_issue(st, fullpath, fix_list)
    else:
        #  only called after access was proven, so it was granted by ownership, group,
        #  ACL or other method than world permissions eg AFS
        logger.error(
            f"{fullpath} allowed access without posix permisions: {stat.filemode(st.st_mode)}"
            f" {access_details(st, fullpath, access)}"
        )
        if fix_list:
            comment = (
                "# no automatic fix, access is not from world permissions "
                f"reason={access_reason(st, access)} see {ACL_FIX_ISSUE}: {fullpath}"
            )
            with open(fix_list, "a+") as fl:
                # escaped because a newline in the name would end the comment and root
                # would run the rest of the name as a command
                fl.write(comment.encode("unicode_escape").decode("ascii") + "\n")


####  MAIN  ####
if __name__ == "__main__":
    # check that option given is a directory
    # absolute because the cd below would break relative paths.  Not resolve() so
    # symlinks are logged as the admin gave them
    path = Path(os.path.abspath(args.path))
    if not path.is_dir():
        logger.critical(f"{path} is not a directory exiting")
        sys.exit(-2)

    # if --fix-list delete if log exists
    if args.fix_list:
        fix_list = Path(args.fix_list)
        if fix_list.is_file():
            logger.debug(f"Prior fix-list found {fix_list} removing")
            fix_list.unlink()
    else:
        fix_list = None

    # walk top level directory itterating over ever directory
    for mount in next(os.walk(path))[1]:
        fullpath = path / mount
        logger.debug(f"Checking: {fullpath}")

        try:
            # The trailing slash matters: stat() on an autofs mount point that isn't
            # mounted yet does not trigger the mount, and returns the mode of the
            # autofs placeholder directory instead of the real export.  Path()
            # strips trailing slashes so this must be passed as a string.
            # Must also run before anything that can raise PermissionError, or the
            # handler below would log the previous directory's permissions.
            st = os.stat(f"{fullpath}/")
            logger.debug(st)

            # check if we allow users to opt out of the check
            if args.user_accepts_risk:
                accept = fullpath / "accept_risk"
                logger.debug(f"Checking for {accept}")
                if accept.is_file():
                    logger.info(
                        f"{fullpath} {accept} user accepted risk skipping further checks"
                    )
                    continue
                else:
                    logger.debug(f"{accept} not found further checks will be processed")

            # try and list items in the directory if not it will raise an PermissionError
            items = os.listdir(fullpath)

            # beyond this location we were able to list the directory

            # check if path is in ignore list
            if in_ignore_list(mount, args.ignore):
                # found in ignore list skip over rest
                continue

            # If here we can list what's in the directory AND it's not in the ingore list
            # why can we and log it
            posix_or_acl(st, fullpath, os.R_OK, fix_list)

        except PermissionError:
            # GOOD we cannot access this path
            logger.info(f"{fullpath} Permissions: {stat.filemode(st.st_mode)}")

            # while we can't list check for obsurity issues, eg POSIX permission for X bit only.
            # allows to cd but not list. A clever user could guess file/folder names and copy out data
            try:
                with cd(fullpath):
                    # if we are here we could cd into the folder but not list it's contents
                    # Write plus execute is never just obscurity.  Without listing the folder
                    # any user can add files, and unless the sticky bit is set delete or
                    # replace entries whose names they know or guess (eg swap a script a
                    # lab member later runs), even if they cannot write to the file itself.
                    # os.access() asks the kernel/file server rather than reading mode bits
                    # so write granted to this account by an ACL is caught too.
                    if not args.allow_obscurity or os.access(fullpath, os.W_OK):
                        posix_or_acl(st, fullpath, os.X_OK, fix_list)
            except PermissionError:

                # Check is there is trailing write access even if no read (r) or execute/traverse (x) permissions
                # This effectively isn't for security other than cleanup
                if os.access(fullpath, os.W_OK):
                    logger.error(
                        f"{fullpath} has write permissions but does not allow read (r) or execute/traverse (x) treating as error"
                    )
                    posix_or_acl(st, fullpath, os.W_OK, fix_list)

                # expected to have permission issue again let slide cannot cd into location
                pass

        except FileNotFoundError:
            # BAD when defined in /etc/autofs.d/  but not currently exported to host or server down
            logger.warning(
                f"{fullpath} Not exported but in autofs config or server not responding"
            )
        except Exception:
            # BAD something else happened and that's unexpected/bad
            logger.critical(f"Unknown Error", exc_info=True)
            sys.exit(-1)
