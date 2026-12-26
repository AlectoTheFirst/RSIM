#!/usr/bin/env python3
"""The installed launch path always requires a complete, digest-pinned release."""
import json
import os
from pathlib import Path
import re

import yaml


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def pins(path, targets, require):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
            and 0 < path.stat().st_size <= 32768, "release file")
    data = json.loads(path.read_bytes(), object_pairs_hook=unique)
    require(type(data) is dict and set(data) == {"version", "commit", "images"}
            and type(data["version"]) is int and data["version"] == 1
            and re.fullmatch(r"[a-f0-9]{40}", data["commit"]), "release format")
    images = data["images"]
    require(type(images) is dict and set(images) == set(targets), "incomplete release")
    for role, name in targets.items():
        require(re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)*/"
                             + re.escape(name) + r"@sha256:[0-9a-f]{64}", images[role])
                and all(part not in ("", ".", "..") for part in images[role].split("/")),
                "role image")
    require(len({image.split("@")[1] for image in images.values()}) == len(images),
            "shared role image")
    # Resolve the shared base template without accepting environment pins.
    for kind, role in (("PG", "postgres"), ("PILOT", "api")):
        repo, digest = images[role].split("@sha256:")
        os.environ[f"RSIM_{kind}_REPOSITORY"] = repo
        os.environ[f"RSIM_{kind}_DIGEST"] = digest
    return images


def bind(source, target):
    return {"type": "bind", "source": str(source), "target": target,
            "read_only": True, "bind": {"create_host_path": False}}


def installed(doc, images, base_path, require):
    """Project only the files for each signed program, before provider expansion."""
    services = doc["services"]
    require(set(services) == set(images) | {"recovery-postgres", "conversion-postgres"},
            "unexpected release services")
    control = Path(os.environ["RSIM_CONTROL_ROOT"])
    private = Path(os.environ["RSIM_PRIVATE_ROOT"])
    base = yaml.safe_load(base_path.read_bytes())["services"]
    for name, service in services.items():
        role = "postgres" if name.endswith("-postgres") else name
        service["image"] = images[role]
        mounts = service["volumes"]
        profiles = [Path(m["source"]) for m in mounts if m["target"] == "/etc/rsim/profile.json"]
        require(len(profiles) == 1, "missing profile")
        zone = profiles[0].relative_to(control).parts[0]
        require(zone in {"live", "recovery", "conversion"}, "unknown installation")
        mounts.append(bind(control / zone / "anchor", "/usr/local/share/rsim"))
        if role == "collector":
            mounts[:] = [m for m in mounts if m["target"] != "/run/rsim/device"]
            service["healthcheck"] = base["collector"]["healthcheck"]
            mounts.append(bind(private / zone / role / "device-keys", "/run/rsim/device-keys"))
        if role == "converter":
            mounts.append(bind(private / zone / role / "migration", "/run/rsim/migration"))
            progress = bind(private / zone / role / "journal", "/var/lib/rsim/migration")
            progress["read_only"] = False
            mounts.append(progress)
        if role == "demo-seed":
            mounts.append(bind(private / zone / role / "device", "/run/rsim/device"))
        if role in {"postgres", "migrator", "key-release", "restore", "verifier"}:
            mounts[:] = [m for m in mounts if m["target"] != "/run/rsim/control"]
        if role == "audit":
            mounts[:] = [m for m in mounts if m["target"] != "/run/rsim/keys"]
        if role == "webhook":
            mounts.append(bind(private / zone / role / "tls", "/run/rsim/tls"))
            service["ports"] = [{"host_ip": "127.0.0.1", "published": "8788",
                                 "target": 8787, "protocol": "tcp"}]
        if role in {"collector", "git", "api", "webhook"}:
            network = f"external-{role}"
            doc["networks"][network] = {}
            service["networks"].append(network)
        require(len({m["target"] for m in mounts}) == len(mounts), "duplicate target")
    return doc
