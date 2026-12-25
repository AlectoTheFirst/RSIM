"""Measure an approved Linux pilot container from the host PID namespace."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat


class Refused(Exception):
    pass


def check(ok, label):
    if not ok:
        raise Refused(label)


def sha(data):
    return hashlib.sha256(data).digest()


def inode(path):
    item = path.stat()
    return item.st_dev, item.st_ino


def program(path, pin=None):
    item = path.stat()
    check(item.st_uid == 0 and stat.S_ISREG(item.st_mode)
          and not item.st_mode & 0o6022 and item.st_mode & 0o111, "program mode")
    with path.open("rb") as stream:
        fd = os.fstat(stream.fileno())
        check((fd.st_dev, fd.st_ino) == (item.st_dev, item.st_ino), "program replaced")
        value = hashlib.file_digest(stream, "sha256").digest()
    check(pin is None or value == pin, "program digest")
    return (item.st_dev, item.st_ino), value


def executable(role):
    if role == "postgres":
        return "/usr/lib/postgresql/17/bin/postgres"
    if role == "migrator":
        return "/usr/local/bin/rsim-migrate"
    check(re.fullmatch(r"[a-z][a-z-]+", role), "role")
    return "/usr/local/libexec/rsim/" + role


def unescape(field):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), field)


def mounts(proc):
    result = {}
    for line in (proc / "mountinfo").read_text().splitlines():
        fields = line.split()
        name = unescape(fields[4])
        check(name not in result, "stacked mount")
        flags = fields[5].split(",")
        check(("ro" in flags) != ("rw" in flags), "mount mode")
        result[name] = (int(fields[0]), "ro" in flags)
    check(result["/"][1], "writable root")
    return result


def credentials(proc, uid, gid):
    status = {}
    for line in (proc / "status").read_text().splitlines():
        name, _, data = line.partition(":")
        status[name] = data.split()
    check(status["Uid"] == [str(uid)] * 4 and status["Gid"] == [str(gid)] * 4 and uid != 0,
          "role identity")
    check(all(int(status[field][0], 16) == 0 for field in ("CapEff", "CapPrm", "CapBnd")),
          "role capabilities")
    check(status["NoNewPrivs"] == ["1"], "role elevation")
    check(status["State"][0] not in ("T", "t", "Z", "X"), "role stopped")
    return int(status["NSpid"][-1])


@dataclass(frozen=True)
class Bound:
    source: Path
    target: str
    number: int
    device: int
    inode: int
    uid: int
    readonly: bool

    def config(self):
        return dict(path=self.target, mount_id=self.number, device=self.device,
                    inode=self.inode, owner=self.uid)

    def verify(self, proc, actual):
        check(actual[self.target] == (self.number, self.readonly), "changed mount")
        source = self.source.lstat()
        check((source.st_dev, source.st_ino, source.st_uid) == (self.device, self.inode, self.uid),
              "changed source")
        item = (proc / "root" / self.target[1:]).lstat()
        check((item.st_dev, item.st_ino, item.st_uid) == (self.device, self.inode, self.uid),
              "wrong source")


class Workload:
    """Hold a process identity, never an engine-supplied path or callback."""

    def __init__(self, pid, container, role, uid, gid, bindings, boot, launcher_pin, role_pin):
        check(pid > 1 and re.fullmatch(r"[0-9a-f]{64}", container), "container")
        self.pid = pid
        self.uid, self.gid = uid, gid
        self.role, self.boot = role, boot
        self.proc = Path("/proc", str(pid))
        self.start = self.started()
        self.cgroup = (self.proc / "cgroup").read_bytes()
        check(self.cgroup.startswith(b"0::/") and container.encode() in self.cgroup,
              "container cgroup")
        check(credentials(self.proc, uid, gid) == 1, "container leader")
        root = self.proc / "root"
        self.namespace = inode(self.proc / "ns/mnt")
        self.launcher, _ = program(root / "usr/local/bin/rsim-pilot", launcher_pin)
        self.binary, self.executable = program(root / executable(role)[1:], role_pin)
        actual = mounts(self.proc)
        self.bindings = {}
        for record in bindings:
            source, name = Path(record["source"]), record["target"]
            check(source.is_absolute() and source.resolve(strict=True) == source, "source path")
            check(name.startswith("/") and ".." not in Path(name).parts and name not in self.bindings,
                  "mount target")
            expected = record.get("read_only", False)
            number, mode = actual[name]
            check(mode == expected, "different access mode")
            item = source.lstat()
            check(stat.S_ISREG(item.st_mode) or stat.S_ISDIR(item.st_mode), "mount type")
            self.bindings[name] = Bound(source, name, number, item.st_dev, item.st_ino, item.st_uid, mode)
        paths = ("/etc/rsim", "/run/rsim", "/var/lib/rsim", "/var/lib/postgresql")
        for target in actual:
            if any(target == path or target.startswith(path + "/") for path in paths):
                check(target in self.bindings, "undeclared mount")
        self.validate(pid, 2)

    def started(self):
        return int((self.proc / "stat").read_text().rsplit(")", 1)[1].split()[19])

    def validate(self, pid, action):
        check(action in (1, 2, 3, 4, 5), "action")
        check(Path("/proc/sys/kernel/random/boot_id").read_text().strip() == self.boot,
              "changed boot")
        check(self.started() == self.start, "reused PID")
        check((self.proc / "cgroup").read_bytes() == self.cgroup, "leader cgroup")
        proc = Path("/proc", str(pid))
        check((proc / "cgroup").read_bytes() == self.cgroup, "peer cgroup")
        check(inode(proc / "ns/mnt") == self.namespace, "peer mount namespace")
        peer = credentials(proc, self.uid, self.gid)
        if action in (2, 4, 5):
            check(pid == self.pid and peer == 1, "unexpected caller")
        if action == 3:
            check(pid != self.pid and credentials(self.proc, self.uid, self.gid) == 1,
                  "unhealthy process")
            check(inode(self.proc / "exe") == self.binary, "service executable")
        expected = self.binary if action in (4, 5) else self.launcher
        check(inode(proc / "exe") == expected, "unexpected executable")
        actual = mounts(proc)
        for binding in self.bindings.values():
            binding.verify(proc, actual)

    def measurement(self):
        return dict(role=self.role, uid=self.uid, gid=self.gid, boot=self.boot,
                    cgroup=list(sha(self.cgroup)), executable=list(self.executable),
                    bindings=[dict(item.config(), read_only=item.readonly)
                              for item in self.bindings.values()])
