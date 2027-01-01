# Checkperms

Used to raise awareness of any mounts where users may have changed their world permissoins to over epxose data.
Checkperms will check every directory in a given path step into it to tigger autofs if present and send to syslog 

All log messages are prefixed so they can be easily picked up by logwatch and sent to pager systems etc.

```
AUTOFS_PERMISSION_INFO     Debugging information
AUTOFS_PERMISSION_WARNING  Entry defined in autofs but server not exporting to that system or not responding
AUTOFS_PERMISSION_ERROR    User has world permission bits set
```

## Example Log Messages

```
Aug 27 22:08:58 gl-build journal: checkperms AUTOFS_PERMISSION_ERROR: /nfs/autofs/topermissive Permissions: dr-xr-xr-x
Aug 27 22:08:58 gl-build journal: checkperms AUTOFS_PERMISSION_INFO: /nfs/autofs/correctexport Permissions: drwxrws---
Aug 27 22:11:43 gl-build journal: checkperms AUTOFS_PERMISSION_WARNING: /nfs/autofs/brokenexport Not exported but in autofs config or server not responding
```

## Access without world permissions

If checkperms can get into a directory that has no world permission bits set, it
adds what it can work out to the end of the message:

```
checkperms AUTOFS_PERMISSION_ERROR: /nfs/autofs/lab allowed access without posix permisions: drwxrws--- reason=acl-or-storage fs=nfs4 source=server:/export/lab acl="A:g:othergroup@example.edu:rxtncy,A::OWNER@:rwaDxtTnNcCy,A::GROUP@:rwaDxtTnNcy"
```

| Field | Meaning |
|---|---|
| `reason` | `owner` or `group(<name>)` if the account running the scan is the owner or in the group, otherwise `acl-or-storage` |
| `fs`, `source` | Filesystem type and where it is mounted from |
| `acl` | ACL entries for the directory. Only for `acl-or-storage`, and left out if they can't be read |

* `reason` is the first of owner, group, then `acl-or-storage` that fits the
  permission bits. It does not take the ACL into account, so it is the likely
  cause and not proof. With a POSIX ACL the group bits shown are the ACL mask, not what the group itself has.
* Only access for the account running the scan is checked. Run it as an account with
  no special group memberships.
* On storage with its own permission model, such as multi-protocol NFS/SMB, the ACL
  shown to the client may be an approximation. Check on the storage side.
* `acl` needs `nfs4_getfacl` (NFSv4) or `getfacl` (NFSv3, ext4, xfs) installed. It lists
  every entry, not just the one that gave access. NFSv4 entries that only apply to new
  files are left out. For other filesystems look by hand, eg `mmgetacl` for GPFS or
  `fs listacl` for AFS.
* On NFSv3 `getfacl` may show nothing even though the server enforces an ACL.

## Usage


Run printing nothing to stdout/stderr all information to syslog

```
python3 checkperms.py /nfs/autofs
```

Run including extra debug information including all messages to stderr

```
python3 checkperms.py --debug /nfs/autofs
```

## Ignoring specific mounts

You may have mounts in the same location that should have world permissions such as public shared data, reference genomes etc you can ignore them

```
python3 checkperms.py --ignore public,ref-genomes /nfs/autofs
```

## Allow users to opt out of the check

Not recomended for high sensitivity environments.  The option `--user
-accepts-risk` will check for the existance of an `accept_risk` file in the root of
the path being checked. If found further checks are skipped. 

This check allows the user to 'opt into' that they know what they are doing.

## Security by Obscurity

By default the checkperms will also try to `cd` into the folder. This is a
check for folders with execute but no read bit.  This is often used to give
another user access to a specific path but not allow them to list the path.
This is security by obscurity because with enough effort or clever guessing any
user has access to data in the folder even if they can't list it.

To disable treating the ability to `cd` but not list it's contents as an error
pass `--allow-obscurity`

Folders that are also writable (eg `drwxrws-wx`) are still an error with
`--allow-obscurity`. Any user can add files to them and, unless the sticky bit
is set, delete or replace files whose names they know or can guess, even files
they have no permission to write to. Replacing a script that a lab member later
runs would run the attacker's code as that lab member.

Write access is tested as the account running the scan, so access given by an
ACL is found only if the ACL applies to that account. An ACL entry for some other
user or group is not detected.

```
checkperms --debug /home

AUTOFS_PERMISSION_DEBUG: Checking: /home/user
AUTOFS_PERMISSION_INFO: /home/user Permissions: drwxr-x--x
AUTOFS_PERMISSION_ERROR: /home/user Permissions: drwxr-x--x

checkperms --allow-obscurity --debug /home

AUTOFS_PERMISSION_DEBUG: Checking: /home/user
AUTOFS_PERMISSION_INFO: /home/user Permissions: drwxr-x--x
```

## Save list of paths and commands that can fix with chmod

```
python3 checkperms.py --fix-list /var/spool/fix-list /nfs/autofs

#fix-list is
chmod o-rwx <path>
```

Paths are quoted if needed, so run the file with a shell, eg `sh /var/spool/fix-list`.

On some storage `chmod` can rewrite or remove an ACL. Before running the list on
directories with ACLs, save the ACL and try it on a test directory first.

Access that is not from `other` permissions, such as an ACL, only gets a comment for
now. What to do about these is being discussed in https://github.com/brockpalen/checkperms/issues/7

```
# no automatic fix, access is not from world permissions reason=acl-or-storage see https://github.com/brockpalen/checkperms/issues/7: <path>
```

Commands are only saved for paths that can step into because of `other` permissions.  This is mostly used to follow up with a script to `chmod` automatically.


## Limitations

The tool can only check mounts that are static defined in autofs or not using autofs at all. 
It will not work with automount wildcard matches 

Eg. `*    server:/export/home/&`
