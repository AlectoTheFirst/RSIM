"""Read-only Linux storage checks for the isolated Compose qualification host.

The caller supplies expected values from its verified deployment record. This
probe never trusts a marker inside the mounted volume and cannot authorize a
launch or attest to the host firewall or independent watchdog.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from uuid import UUID


class Refused(Exception):
    """Fixed labels only. The caller must not include operating system errors."""


def need(valid, label):
    if not valid:
        raise Refused(label)


@dataclass(frozen=True)
class Mount:
    boot: str
    target: str
    mount_id: int
    device: str
    backing: str
    luks_uuid: str
    filesystem: str
    writable: bool
    uid: int
    gid: int
    mode: int


def match_mount(expected: Mount, actual: Mount):
    need(expected == actual, "mount identity")
    need(actual.mount_id > 0 and actual.filesystem in ("ext4", "xfs"), "filesystem")
    need(actual.device != actual.backing, "backing device")
    for number in [actual.device, actual.backing]:
        need(re.fullmatch(r"[0-9]+:[0-9]+", number), "device number")
    for value in [actual.boot, actual.luks_uuid]:
        need(UUID(value).int != 0 and str(UUID(value)) == value, "storage identifier")
    need(type(actual.writable) is bool, "mount flags")
    need(actual.mode & 0o007 == 0, "mount permissions")


def mount_fields(target: str, table: str):
    # Reject ambiguous, overmounted and nested paths, including a separate WAL.
    need(re.fullmatch(r"/[A-Za-z0-9_./-]+", target), "mount path")
    records = [line.split() for line in table.splitlines()]
    hits = [row for row in records if row[4] == target]
    need(len(hits) == 1, "dedicated mount")
    need(not any(row[4].startswith(target + "/") for row in records), "nested mount")
    row = hits[0]
    need(row[3] == "/", "filesystem root")
    flags = set(row[5].split(","))
    need({"nodev", "nosuid", "noexec"} <= flags, "mount flags")
    need(len(flags & {"rw", "ro"}) == 1, "access mode")
    return int(row[0]), row[2], row[row.index("-") + 1], "rw" in flags


def check_mapping(dm_uuid: str, luks_uuid: str, suspended: str, status: str):
    need(suspended == "0", "mapping suspended")
    need(re.search(r"^\s*type:\s+LUKS2\s*$", status, re.MULTILINE), "mapping type")
    need(dm_uuid.startswith(f"CRYPT-LUKS2-{UUID(luks_uuid).hex}-"), "mapping identity")


def cryptsetup(action: str, name: str):
    command = ["/usr/sbin/cryptsetup", action, name]
    return subprocess.run(command, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"},
                          capture_output=True, timeout=5, check=True, text=True).stdout.strip()


def canonical(path: Path):
    need(path.is_absolute() and path.resolve(strict=True) == path, "path identity")
    return path.lstat()


def device_id(number: int):
    return f"{os.major(number)}:{os.minor(number)}"


def observe(path: Path):
    meta = canonical(path)
    need(stat.S_ISDIR(meta.st_mode), "mount directory")
    mount, dev, fs, writable = mount_fields(str(path), Path("/proc/self/mountinfo").read_text())
    need(device_id(meta.st_dev) == dev, "mount device")
    mapper = Path("/sys/dev/block") / dev
    dm = mapper / "dm"
    name = (dm / "name").read_text().strip()
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name), "mapping name")
    children = list((mapper / "slaves").iterdir())
    need(len(children) == 1, "backing count")
    backing = (children[0] / "dev").read_text().strip()
    node = "/dev/block/" + backing
    need(device_id(os.stat(node).st_rdev) == backing, "backing identity")
    luks_uuid = cryptsetup("luksUUID", node)
    check_mapping((dm / "uuid").read_text().strip(), luks_uuid,
                  (dm / "suspended").read_text().strip(), cryptsetup("status", name))
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    return Mount(boot, str(path), mount, dev, backing, luks_uuid, fs, writable,
                 meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode))


def verify_storage(expected: Mount, postgres=False):
    target = Path(expected.target)
    match_mount(expected, observe(target))
    if postgres:
        need(expected.writable, "database read-only")
        data = target / "data"
        for path in (data, data / "pg_wal", data / "pg_tblspc"):
            meta = canonical(path)
            need(stat.S_ISDIR(meta.st_mode) and device_id(meta.st_dev) == expected.device,
                 "database directory")
            need(meta.st_uid == expected.uid and stat.S_IMODE(meta.st_mode) == 0o700,
                 "database owner")
        need(not any((data / "pg_tblspc").iterdir()), "external tablespace")
        version = data / "PG_VERSION"
        need(stat.S_ISREG(canonical(version).st_mode) and version.read_bytes() == b"17\n",
             "database version")
    match_mount(expected, observe(target))
    return hashlib.sha256(json.dumps(asdict(expected), sort_keys=True).encode()).hexdigest()


def role_files(folder: Path, uid: int, names: set[str]):
    metadata = canonical(folder)
    need(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == uid and
         stat.S_IMODE(metadata.st_mode) in (0o500, 0o700), "private directory")
    need({p.name for p in folder.iterdir()} == names, "credential scope")
    for name in names:
        entry = canonical(folder / name)
        need(stat.S_ISREG(entry.st_mode) and entry.st_uid == uid and
             stat.S_IMODE(entry.st_mode) in (0o400, 0o600) and
             entry.st_nlink == 1 and entry.st_size > 0, "private file")
        if name == "dump.pgpass":
            need(stat.S_IMODE(entry.st_mode) == 0o400, "dump file mode")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asset", choices=("postgres", "storage", "db", "backup-db", "tls"), required=True)
    parser.add_argument("--expected", type=Path, required=True,
                        help="Expected mount or file metadata from the verified host profile")
    args = parser.parse_args()
    try:
        expected = json.loads(args.expected.read_text())
        if args.asset in ("db", "backup-db", "tls"):
            names = {"server.key", "server.pem"} if args.asset == "tls" else {"password", "ca.pem"}
            if args.asset == "backup-db":
                names.add("dump.pgpass")
            role_files(Path(expected["target"]), expected["uid"], names)
            print("private file checks passed")
        else:
            print("mount digest", verify_storage(Mount(**expected), args.asset == "postgres"))
        return 0
    except Refused as error:
        print("preflight refused", error, file=sys.stderr)
    except (OSError, ValueError, TypeError, LookupError, subprocess.SubprocessError, RuntimeError):
        print("preflight refused unavailable evidence", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
