#!/usr/bin/env python3
"""Start a signed role with either Linux Compose provider. Use --images for a release."""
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
RELEASE = ROLES | {"git", "webhook", "prune", "demo-seed", "converter", "conversion-postgres"}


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
    require(dependencies <= RELEASE, "unsupported dependency")
    for item in dependencies | {role}:
        for volume in doc["services"][item]["volumes"]:
            path = Path(volume["source"])
            require(path.exists() and path.resolve(strict=True) == path and (path.is_dir() or path.is_file()),
                    "missing or redirected mount")
    return service["profiles"][:1]


def service_ids(engine, project, role):
    result = subprocess.run(
        [engine, "ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project={project}",
         "--filter", f"label=com.docker.compose.service={role}"],
        capture_output=True, timeout=30, check=True)
    return result.stdout.decode().split()


def podman_service(project, name, service, *, dependency):
    ids = service_ids("podman", project, name)
    require(len(ids) == 1 and re.fullmatch(r"[a-f0-9]{64}", ids[0]), "expected one service")
    result = subprocess.run(["podman", "container", "inspect", ids[0]],
                            capture_output=True, timeout=30, check=True)
    info, = json.loads(result.stdout)
    config, state = info["Config"], info["State"]
    labels = config["Labels"]
    require(info["Id"] == ids[0] and labels["com.docker.compose.project"] == project
            and labels["com.docker.compose.service"] == name and not info["RestartCount"]
            and config["Image"] == service["image"] and config["User"] == service["user"]
            and info["HostConfig"]["ReadonlyRootfs"] is True, "service identity")
    mounts = {m["Destination"]: m for m in info["Mounts"]}
    for expected in service["volumes"]:
        mount = mounts[expected["target"]]
        require(mount["Type"] == "bind" and mount["Source"] == expected["source"]
                and mount["RW"] == (not expected["read_only"]), "service mount")
    running = state["Running"] and state["Status"] == "running" and not state.get("Paused")
    if dependency:
        require(running and state["Health"]["Status"] == "healthy", "dependency not ready")
    else:
        completed = (name in {"stage", "migrator", "grant-admin", "backup", "rotation", "collector",
                              "verifier", "restore", "key-release"} and state["Status"] in ("exited", "stopped")
                     and state["ExitCode"] == 0 and not state.get("OOMKilled"))
        require(running or completed, "service did not start")
    return ids[0]


def podman_dependencies(doc, project, starting):
    # Some providers try to create and start dependencies even with
    # --no-recreate. Only submit edges between the new launchers.
    services = doc["services"]
    checked = {}
    for role in starting:
        for name, policy in services[role].get("depends_on", {}).items():
            if name in starting:
                require((role, name) == ("verifier", "verify-api")
                        and policy == {"condition": "service_started"}, "unexpected pair")
            else:
                require(name in ("postgres", "recovery-postgres", "conversion-postgres", "verify-api")
                        and policy == {"condition": "service_healthy"}, "unknown dependency")
                checked[name] = podman_service(project, name, services[name], dependency=True)
    # Keep one stable launch document across profiles. A different project
    # hash can trigger provider teardown even with --no-recreate.
    paired = set(starting) == {"verify-api", "verifier"}
    for role in services:
        if not (role == "verifier" and paired):
            services[role].pop("depends_on", None)
    return checked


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
    parser.add_argument("--images", type=Path, help="absolute path to the release images.lock.json")
    parser.add_argument("role", nargs="?", choices=sorted(RELEASE))
    args = parser.parse_args()
    require((args.action == "up") == bool(args.role), "select exactly one role for up")
    require(not args.base or args.action == "config", "base is for inspection")
    if args.images:
        from release import installed, pins
        import json
        require(not args.base, "release needs the full profile")
        targets = json.loads((ROOT / "deploy/release/targets.json").read_bytes())["roles"]
        images = pins(args.images, targets, require)
    else:
        require(args.role is None or args.role in ROLES, "role requires a release")
    project = environment()
    require(not args.replacement_audit or (args.role in (None, "recovery-postgres")
            and not args.base and not args.paired_verification), "replacement audit requires the restored primary")
    doc = stack(not args.base, replacement_audit=args.replacement_audit)
    if args.images:
        doc = installed(doc, images, BASE, require)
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
    starting = ["verify-api", "verifier"] if args.paired_verification else [args.role]
    if args.action == "up":
        for role in starting:
            require(not service_ids(args.engine, project, role), "role already exists")
        if args.engine == "podman":
            checked = podman_dependencies(doc, project, starting)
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
            subprocess.run([*cmd, "up", "-d", "--no-recreate", args.role], check=True)
            if args.engine == "podman":
                for name, token in checked.items():
                    require(podman_service(project, name, doc["services"][name], dependency=True) == token,
                            "dependency changed during launch")
                for role in starting:
                    podman_service(project, role, doc["services"][role], dependency=False)


if __name__ == "__main__":
    try:
        main()
    except Refused as error:
        sys.exit(f"Compose refused {error}")
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError, subprocess.SubprocessError):
        sys.exit("Compose input or provider unavailable")
