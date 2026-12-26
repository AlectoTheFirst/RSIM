#!/usr/bin/env python3
"""Inventory a staged offline kit or verify it against independently held evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import time


PIN = re.compile("[0-9a-f]{64}")
COMMIT = re.compile("[0-9a-f]{40}")
ROLE_USERS = {
    "api": "65531:65532",
    "audit": "65518:65518",
    "backup": "65519:65532",
    "collector": "65532:65532",
    "converter": "65526:65532",
    "demo-seed": "65528:65532",
    "git": "65521:65521",
    "grant-admin": "65523:65523",
    "key-release": "65517:65517",
    "migrator": "65522:65522",
    "postgres": "999:999",
    "prune": "65529:65532",
    "restore": "65527:65532",
    "rotation": "65530:65532",
    "stage": "65532:65532",
    "verifier": "65524:65524",
    "verify-api": "65525:65532",
    "webhook": "65520:65520",
}
ROLES = frozenset(ROLE_USERS)
TOOLS = {
    "rsim-clients": {"rsim", "rsim-mcp", "rsim-tui"},
    "rsim-host-tools": {"rsim-" + name for name in (
        "supervisor", "pilot-relay", "authority", "recovery-witness", "recovery-monitor",
        "recovery-operator", "provision", "receive", "recovery-audit", "recovery-plan", "table-decoder")},
    "rsim-owner-tools": {"rsim-approve-conversion", "rsim-approve-access", "rsim-recovery-station"},
}
SITE = ("trust", "receipts", "denials", "profiles", "configuration", "approvers", "dependencies",
        "expected-answers", "time", "naming", "certificates", "rollback", "deployment")
GUIDES = ("deployment", "recovery", "operator", "offline", "monitor", "receivers", "provision",
          "approvals", "copies", "exercise", "site")


def require(ok):
    if not ok:
        raise ValueError("unverified kit")


def unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs))
    return data


def regular(path):
    m = path.lstat()
    require(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_size > 0
            and not m.st_mode & 0o022 and path.resolve(strict=True) == path)
    return m


def small(path, limit=1 << 20):
    require(regular(path).st_size <= limit)
    return path.read_bytes()


def fingerprint(stream):
    h = hashlib.sha256()
    size = 0
    while block := stream.read(1 << 20):
        h.update(block)
        size += len(block)
    return size, h.hexdigest()


def inspect_package(path, names):
    seen = set()
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            require(member.isfile() and member.name in names and member.name not in seen
                    and member.mode == 0o555 and 0 < member.size <= 1 << 30)
            seen.add(member.name)
    require(seen == names)


def inspect_launch(settings, role, commit):
    config = settings["config"]
    require(config.get("Labels", {}).get("org.opencontainers.image.revision") == commit)
    require(config.get("User") == ROLE_USERS[role])
    require(config.get("Entrypoint") == ["/usr/local/bin/rsim-pilot"])
    require(config.get("Cmd") == ["run", "--role", role, "--profile", "/etc/rsim/profile.json"])


def inspect_image(path, pin, role, commit):
    # Inspect the OCI graph in place. Never unpack or invoke an image during review.
    blobs = {}
    index = None
    layout = False
    with tarfile.open(path, "r|") as archive:
        for member in archive:
            if member.isdir() and member.name in ("blobs", "blobs/sha256", "."):
                continue
            require(member.isfile() and len(blobs) < 4096 and 0 < member.size <= 8 << 30)
            stream = archive.extractfile(member)
            if member.name == "index.json":
                require(index is None and member.size <= 1 << 20)
                index = json.load(stream, object_pairs_hook=unique)
            elif member.name == "oci-layout":
                require(not layout and member.size <= 1024)
                require(json.load(stream, object_pairs_hook=unique)["imageLayoutVersion"] == "1.0.0")
                layout = True
            else:
                require(re.fullmatch("blobs/sha256/[a-f0-9]{64}", member.name))
                name = member.name.rsplit("/", 1)[1]
                require(name not in blobs)
                metadata = None
                if member.size <= 1 << 20 and sum(v[0] for v in blobs.values() if v[1] is not None) + member.size <= 64 << 20:
                    metadata = stream.read()
                    digest = hashlib.sha256(metadata).hexdigest()
                    size = len(metadata)
                else:
                    size, digest = fingerprint(stream)
                require(size == member.size and name == digest)
                blobs[name] = (size, metadata)
    require(layout and index["schemaVersion"] == 2 and len(index["manifests"]) == 1)
    pending = index["manifests"][:]
    runnable = 0
    require(pending[0]["digest"] == "sha256:" + pin)
    visited = set()
    while pending:
        child = pending.pop()
        require(re.fullmatch("sha256:[0-9a-f]{64}", child["digest"]))
        name = child["digest"][7:]
        size, metadata = blobs[name]
        require(size == child["size"])
        if name in visited:
            continue
        visited.add(name)
        kind = child["mediaType"]
        if kind in ("application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json"):
            rows = json.loads(metadata, object_pairs_hook=unique)["manifests"]
            require(rows and any(r.get("platform", {}).get("os") == "linux"
                                 and r["platform"].get("architecture") == "amd64" for r in rows))
            pending.extend(rows)
        elif kind in ("application/vnd.oci.image.manifest.v1+json",
                      "application/vnd.docker.distribution.manifest.v2+json"):
            body = json.loads(metadata, object_pairs_hook=unique)
            require(body["schemaVersion"] == 2 and body["layers"])
            config = body["config"]["digest"]
            require(re.fullmatch("sha256:[0-9a-f]{64}", config))
            settings = json.loads(blobs[config[7:]][1], object_pairs_hook=unique)
            system = (settings.get("os"), settings.get("architecture"))
            if "platform" in child:
                platform = child["platform"]
                require((platform["os"], platform["architecture"]) == system)
            if system == ("linux", "amd64"):
                inspect_launch(settings, role, commit)
                runnable += 1
            pending.extend([body["config"], *body["layers"]])
        else:
            require(name != pin)
    require(runnable == 1 and visited == set(blobs))


def check_release(root, entries):
    # The release workflow checksums the image lock, all three tool archives
    # and deployment bundles. The sealed site records contain the bundles.
    sums = {}
    manifest = small(root / "SHA256SUMS")
    require(hashlib.sha256(manifest).hexdigest() == entries["SHA256SUMS"]["sha256"])
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-zA-Z0-9][a-zA-Z0-9+._-]*)", line)
        require(match and match[2] not in sums)
        sums[match[2]] = match[1]
    for path in ["images.lock.json", *("tools/" + name + "-linux-amd64.tar.gz" for name in TOOLS)]:
        require(sums.get(Path(path).name) == entries[path]["sha256"])


def inventory(root):
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir())
    require(not root.stat().st_mode & 0o022)
    required = {"images.lock.json", "targets.json", "SHA256SUMS"}
    required.update("site/" + section + ".sealed" for section in SITE)
    required.update("guides/" + guide + ".md" for guide in GUIDES)
    required.update("images/" + role + ".oci" for role in ROLES)
    required.update("tools/" + name + "-linux-amd64.tar.gz" for name in TOOLS)
    entries = {}
    for folder, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        base = Path(folder)
        for directory in dirs:
            require(base == root and directory in ("site", "guides", "images", "tools"))
            mode = (base / directory).lstat().st_mode
            require(stat.S_ISDIR(mode) and not mode & 0o022)
        for file in files:
            path = base / file
            name = path.relative_to(root).as_posix()
            require(name in required and name not in entries)
            m = regular(path)
            with path.open("rb") as stream:
                size, digest = fingerprint(stream)
            require(m.st_size == size and m == regular(path))
            entries[name] = {"size": size, "sha256": digest}
    require(set(entries) == required)
    check_release(root, entries)
    targets = json.loads(small(root / "targets.json"), object_pairs_hook=unique)
    lock = json.loads(small(root / "images.lock.json"), object_pairs_hook=unique)
    require(set(targets) == {"roles", "packages"} and set(targets["roles"]) == ROLES == set(lock["images"]))
    require(sorted(targets["packages"]) == sorted(TOOLS))
    require(set(lock) == {"version", "commit", "images"} and type(lock["version"]) is int
            and lock["version"] == 1 and COMMIT.fullmatch(lock["commit"]) and int(lock["commit"], 16))
    distinct = set()
    for role, value in lock["images"].items():
        target = targets["roles"][role]
        require(re.fullmatch("rsim(?:-[a-z-]+)?", target))
        require(re.fullmatch(r"[a-z0-9.:-]+(?:/[a-z0-9._-]+)*/" + re.escape(target) + "@sha256:[0-9a-f]{64}", value))
        pin = value.rsplit(":", 1)[1]
        require(pin not in distinct)
        distinct.add(pin)
        inspect_image(root / ("images/" + role + ".oci"), pin, role, lock["commit"])
    for name, members in TOOLS.items():
        inspect_package(root / ("tools/" + name + "-linux-amd64.tar.gz"), members)
    return lock["commit"], entries


def fail(error):
    raise error


def review(args):
    root, manifest = args.root, args.manifest
    require(manifest.is_absolute() and manifest.resolve() == manifest and not manifest.is_relative_to(root))
    if args.action == "prepare":
        commit, files = inventory(root)
        require(PIN.fullmatch(args.set_digest) and int(args.set_digest, 16) and args.sequence > 0)
        require(re.fullmatch("[a-f0-9]{32}", args.site) and int(args.site, 16))
        now = int(time.time())
        require(args.expires > now)
        body = dict(format="rsim.kit.v1", profile=args.profile, site=args.site, commit=commit,
                    sequence=args.sequence, set_digest=args.set_digest, created=now, expires=args.expires, files=files)
        raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
        with os.fdopen(os.open(manifest, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o400), "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        print("Review request", hashlib.sha256(raw).hexdigest())
        return
    require(PIN.fullmatch(args.expected) and args.key.is_absolute() and args.signature.is_absolute())
    for resource in (args.key, args.signature):
        require(not resource.is_relative_to(root))
    raw = small(manifest)
    require(hashlib.sha256(raw).hexdigest() == args.expected and len(small(args.signature, 64)) == 64)
    require(len(small(args.key, 4096)) > 0)
    subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(args.key),
                    "-sigfile", str(args.signature), "-in", str(manifest)], check=True,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(small(manifest) == raw)
    body = json.loads(raw, object_pairs_hook=unique)
    require(set(body) == {"format", "profile", "site", "commit", "sequence", "set_digest", "created", "expires", "files"})
    require(all(type(body[k]) is int and body[k] > 0 for k in ("created", "expires", "sequence")))
    require(body["format"] == "rsim.kit.v1" and body["created"] <= int(time.time()) < body["expires"])
    require(body["profile"] in ("compose", "helm"))
    require(re.fullmatch("[a-f0-9]{32}", body["site"]) and int(body["site"], 16))
    require(PIN.fullmatch(body["set_digest"]) and int(body["set_digest"], 16))
    commit, files = inventory(root)
    require(body["files"] == files and body["commit"] == commit)
    # Large archives can take longer to read than the remaining approval window.
    require(body["created"] <= int(time.time()) < body["expires"])
    print("Offline inventory verified. Check custody and current denials before release.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="action", required=True)
    for mode in ("prepare", "verify"):
        command = modes.add_parser(mode)
        command.add_argument("root", type=Path)
        command.add_argument("manifest", type=Path)
        if mode == "prepare":
            command.add_argument("--site", required=True)
            command.add_argument("--profile", required=True, choices=["compose", "helm"])
            command.add_argument("--sequence", required=True, type=int)
            command.add_argument("--set-digest", required=True)
            command.add_argument("--expires", required=True, type=int)
        else:
            command.add_argument("--key", required=True, type=Path)
            command.add_argument("--signature", required=True, type=Path)
            command.add_argument("--expected", required=True)
    try:
        review(cli.parse_args())
    except Exception:
        sys.exit("Offline inventory refused. Keep recovery closed.")
