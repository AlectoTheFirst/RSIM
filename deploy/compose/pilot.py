#!/usr/bin/env python3
"""Render the signed pilot or start one role with either Linux Compose provider."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import yaml


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "compose.yaml"
PILOT = ROOT / "compose.pilot.yaml"
ROLES = {"stage", "postgres", "recovery-postgres", "migrator", "grant-admin", "api",
         "audit", "collector", "backup", "rotation", "key-release", "restore",
         "verify-api", "verifier"}


class Refused(Exception):
    pass


def require(ok, label):
    if not ok:
        raise Refused(label)


def environment():
    project = os.environ.get("RSIM_PROJECT", "")
    require(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project), "project name")
    roots = []
    for kind in ("CONTROL", "PRIVATE", "DATA"):
        value = os.environ.get(f"RSIM_{kind}_ROOT", "")
        path = Path(value)
        require(re.fullmatch(r"/[A-Za-z0-9._/-]+", value) and ".." not in path.parts
                and value == str(path) and not value.startswith("//"), "root path")
        require(all(p != path and p not in path.parents and path not in p.parents for p in roots),
                "overlapping roots")
        roots.append(path)
    for kind in ("PG", "PILOT"):
        require(re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+",
                             os.environ.get(f"RSIM_{kind}_REPOSITORY", "")), "image repository")
        require(re.fullmatch(r"[a-f0-9]{64}", os.environ.get(f"RSIM_{kind}_DIGEST", "")), "image pin")
    return project


def expand(value):
    if isinstance(value, dict):
        return {key: expand(item) for key, item in value.items()}
    if isinstance(value, list):
        return [expand(item) for item in value]
    if not isinstance(value, str):
        return value
    value = re.sub(r"\$\{(RSIM_[A-Z_]+):\?\}", lambda m: os.environ[m[1]], value)
    require("$" not in value, "unsupported substitution")
    return value


def stack(pilot, *, replacement_audit=False):
    base = yaml.safe_load(BASE.read_bytes())
    # Expand the exact overlay before handing it to a provider. A volume
    # replacement always uses the container path as its key.
    if pilot:
        patch = yaml.safe_load(PILOT.read_bytes())
        for role, extra in patch["services"].items():
            services = base["services"]
            if role == "stage":
                require(role not in services, "duplicate stage")
                services[role] = extra
                continue
            require(set(extra) <= {"volumes", "group_add", "healthcheck"}, "overlay fields")
            service = services[role]
            mounts = {m["target"]: m for m in service["volumes"]}
            require(len(mounts) == len(service["volumes"]), "ambiguous source mount")
            for m in extra["volumes"]:
                path = m["target"]
                require(path not in mounts or (role, path) == ("key-release", "/var/lib/rsim/archive"),
                        "unexpected mount replacement")
                mounts[path] = m
            service.update(extra, volumes=list(mounts.values()))
    doc = expand({k: v for k, v in base.items() if not k.startswith("x-")})
    for service in doc["services"].values():
        require(service.get("profiles") and service.get("pull_policy") == "never", "service mode")
        for mount in service["volumes"]:
            require(mount["type"] == "bind" and mount["bind"]["create_host_path"] is False,
                    "implicit volume")
            path = Path(mount["source"])
            mount["source"] = str(path if path.is_absolute() else ROOT / path)
        for i, port in enumerate(service.get("ports", [])):
            address, public, inner = port.split(":")
            service["ports"][i] = {"host_ip": address, "published": public, "target": int(inner),
                                   "protocol": "tcp"}
    if replacement_audit:
        require(pilot, "replacement audit requires the pilot")
        mounts = doc["services"]["recovery-postgres"]["volumes"]
        rules = [m for m in mounts if m["target"] == "/etc/rsim/pg_hba.conf"]
        require(len(rules) == 1 and rules[0]["read_only"]
                and rules[0]["source"] == str(ROOT / "deploy/tests/security/compose/recovery.hba"),
                "unexpected recovery login policy")
        rules[0]["source"] = str(ROOT / "deploy/compose/replacement.hba")
    return doc


def profiles(doc):
    return sorted({p for s in doc["services"].values() for p in s["profiles"]})


def command(engine, project, name, modes):
    flags = [arg for mode in modes for arg in ("--profile", mode)]
    return [engine, "compose", "--env-file", "/dev/null", "-p", project, "-f", name, *flags]


def selected(doc, role):
    service = doc["services"][role]
    dependencies = set(service.get("depends_on", {}))
    for dependency in sorted(dependencies):
        dependencies.update(doc["services"][dependency].get("depends_on", {}))
    require(dependencies <= ROLES, "unsupported dependency")
    for item in dependencies | {role}:
        for volume in doc["services"][item]["volumes"]:
            path = Path(volume["source"])
            require(path.exists() and path.resolve(strict=True) == path and (path.is_dir() or path.is_file()),
                    "missing or redirected mount")
    return service["profiles"][:1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=["docker", "podman"], required=True)
    parser.add_argument("--base", action="store_true", help="inspect the base configuration only")
    parser.add_argument("--admission-seconds", type=int, default=0, metavar="SECONDS",
                        help="wait for the supervisor to publish a signed profile after creation")
    parser.add_argument("--replacement-audit", action="store_true",
                        help="replace import access with the recovery audit login on the restored primary")
    parser.add_argument("--paired-verification", action="store_true",
                        help="measure both verification processes before either is admitted")
    parser.add_argument("action", choices=["config", "up"])
    parser.add_argument("role", nargs="?", choices=sorted(ROLES))
    args = parser.parse_args()
    require((args.action == "up") == bool(args.role), "select exactly one role for up")
    require(not args.base or args.action == "config", "base is for inspection")
    project = environment()
    require(not args.replacement_audit or (args.role in (None, "recovery-postgres")
            and not args.base and not args.paired_verification), "replacement audit requires the restored primary")
    doc = stack(not args.base, replacement_audit=args.replacement_audit)
    # No provider-specific wildcard semantics or implicit service activation.
    modes = selected(doc, args.role) if args.role else profiles(doc)
    require(0 <= args.admission_seconds <= 120, "admission interval")
    if args.paired_verification:
        require(not args.base and args.admission_seconds and args.role in (None, "verifier"),
                "paired verification requires timed pilot admission for the verifier")
        # The independent guard needs both cgroups before it can admit the
        # reader. Compose cannot wait for the guarded reader to report ready
        # before creating the second process. Only these launchers can overlap.
        deps = doc["services"]["verifier"]["depends_on"]
        require(deps == {"verify-api": {"condition": "service_healthy"}}, "verification dependency")
        deps["verify-api"]["condition"] = "service_started"
    if args.admission_seconds:
        for service in doc["services"].values():
            service.setdefault("environment", {})["RSIM_ADMISSION_WAIT_SECONDS"] = str(args.admission_seconds)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml") as file:
        json.dump(doc, file)
        file.flush()
        cmd = command(args.engine, project, file.name, modes)
        if args.action == "config":
            result = subprocess.run([*cmd, "config"], capture_output=True, timeout=60, check=True)
            actual = yaml.safe_load(result.stdout)
            require(actual and set(actual["services"]) == set(doc["services"]), "missing service")
            json.dump(actual, sys.stdout)
            sys.stdout.write("\n")
        else:
            for role in (["verify-api", "verifier"] if args.paired_verification else [args.role]):
                found = subprocess.run(
                    [args.engine, "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}",
                     "--filter", f"label=com.docker.compose.service={role}"],
                    capture_output=True, timeout=30, check=True)
                require(not found.stdout.strip(), "role already exists")
            subprocess.run([*cmd, "up", "-d", "--no-recreate", args.role], check=True)


if __name__ == "__main__":
    try:
        main()
    except Refused as error:
        sys.exit(f"Compose refused {error}")
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError, subprocess.SubprocessError):
        sys.exit("Compose input or provider unavailable")
