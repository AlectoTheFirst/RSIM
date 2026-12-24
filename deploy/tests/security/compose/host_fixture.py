"""Run on the isolated Linux CI worker. All inputs are disposable fixtures."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import secrets
import subprocess
import time

from fence import Stamp, Writer, locked
from preflight import Refused, role_files


def covered(reason, run):
    try:
        run()
    except Refused as e:
        if str(e) == reason:
            return
        raise
    raise AssertionError(reason)


def paused(directory):
    lock = directory / "writer.lock"
    lock.touch(mode=0o440)
    lock.chmod(0o440)
    meta = lock.stat()
    inode = meta.st_dev, meta.st_ino
    one = Writer("install-a", "primary-a", "boot-a", "collector", "collector-a", 1)
    two = replace(one, epoch=2, role="rotation", instance="rotation-b")
    stamp = Stamp(one, 0, 60_000, True, True, True, "collector-only")
    clock = 0

    def acquire(holder, policy):
        return locked(lock, inode, holder, policy, lambda: stamp, lambda: clock)

    def transfer():
        with acquire(two, "rotation-only") as check:
            check()

    with acquire(one, "collector-only") as first:
        first()
        # Leave the old descriptor open while advancing the controlled clock.
        clock = 60_001
        stamp = Stamp(two, clock, clock+30_000, False, True, True, "rotation-only")
        covered("writer busy", transfer)
        covered("writer identity", first)
        covered("writer retired", first)
    covered("previous writer", transfer)
    stamp = replace(stamp, prior_isolated=True)
    transfer()
    print("E01 paused_writer 6 assertions")


def credentials(directory):
    folder = directory / "db"
    folder.mkdir(mode=0o700)
    names = {"password", "ca.pem", "dump.pgpass"}
    uid = os.geteuid()
    for name in names:
        path = folder / name
        if name == "ca.pem":
            path.write_bytes((directory / "root.pem").read_bytes())
        else:
            prefix = "postgres:5432:rsim:rsim_dump:" if name == "dump.pgpass" else ""
            path.write_text(prefix + secrets.token_hex(32) + "\n")
        path.chmod(0o400)

    def check():
        role_files(folder, uid, names)

    check()
    covered("credential scope", lambda: role_files(folder, uid, {"password", "ca.pem"}))
    (folder / "dump.pgpass").chmod(0o600)
    covered("dump file mode", check)
    (folder / "dump.pgpass").chmod(0o400)
    (folder / "ca.pem").rename(directory / "removed.pem")
    covered("credential scope", check)
    (folder / "ca.pem").symlink_to(directory / "removed.pem")
    covered("path identity", check)
    print("E05 credential_scope 5 assertions")


def tls(directory):
    def openssl(*args, expected=None):
        output = subprocess.run(["openssl", *args], cwd=directory, capture_output=True,
                                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, timeout=30)
        if expected is None:
            if output.returncode != 0:
                raise AssertionError("certificate fixture failed")
        elif output.returncode == 0 or expected not in output.stderr:
            raise AssertionError("certificate rejection reason")

    for name in ["root", "other"]:
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3",
                "-subj", "/CN=fixture-" + name, "-keyout", name + ".key", "-out", name + ".pem")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=postgres",
            "-keyout", "server.key", "-out", "server.csr")
    (directory / "ext").write_text("subjectAltName=DNS:postgres\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-days", "1",
            "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial",
            "-extfile", "ext", "-out", "server.pem")

    def verify(host, root, when, reason=None):
        openssl("verify", "-purpose", "sslserver", "-attime", str(when),
                "-verify_hostname", host, "-CAfile", root, "server.pem", expected=reason)

    now = int(time.time()) + 1
    verify("postgres", "root.pem", now)
    verify("different", "root.pem", now, b"hostname mismatch")
    verify("postgres", "other.pem", now, b"unable to get local issuer certificate")
    verify("postgres", "root.pem", now + 2*86400, b"certificate has expired")
    print("E05 fixture_certificates 4 assertions")


if __name__ == "__main__":
    os.umask(0o077)
    with TemporaryDirectory() as root:
        path = Path(root).resolve()
        paused(path)
        tls(path)
        credentials(path)
