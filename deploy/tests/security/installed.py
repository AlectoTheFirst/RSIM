#!/usr/bin/env python3
"""Check all pinned installed profiles with synthetic image IDs, without starting an engine."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "deploy/compose"))
import pilot
import release


def render(name, values, *opts, fail=False):
    chart = ROOT / "deploy/helm" / name
    cmd = ["helm", "template", "release", str(chart), "-f", str(chart / "installed.yaml"), "-f", "-", *opts]
    proc = subprocess.run(cmd, input=json.dumps(values), text=True, capture_output=True)
    if fail:
        assert proc.returncode != 0
        return []
    assert proc.returncode == 0, proc.stderr
    return [doc["spec"]["template"]["spec"] for doc in yaml.safe_load_all(proc.stdout)
            if doc and doc["kind"] in {"Deployment", "Job", "StatefulSet"}]


def mounts(container):
    entries = container.get("volumes", container.get("volumeMounts"))
    result = {v.get("target", v.get("mountPath")): v.get("read_only", v.get("readOnly", False))
              for v in entries}
    assert len(result) == len(entries)
    assert result["/usr/local/share/rsim"]
    return result


def main():
    spec = json.loads((ROOT / "deploy/release/targets.json").read_bytes())
    targets = spec["roles"]
    images = {role: "registry.example.invalid/" + name + "@sha256:" + hashlib.sha256(name.encode()).hexdigest()
              for role, name in targets.items()}
    text = (ROOT / "Containerfile").read_text()
    for name in [*targets.values(), *spec["packages"]]:
        assert text.count(" AS " + name + "\n") == 1, name
    for binary in ("rsim-api", "rsim-collect", "rsim-inventory", "rsim", "rsim-mcp", "rsim-pilot-collector"):
        assert not any(line.strip().split()[:2] == ["--bin", binary] for line in text.splitlines())
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder).resolve() / "pins.json"
        lock = {"version": 1, "commit": "e" * 40, "images": images}
        path.write_text(json.dumps(lock))
        os.environ.update(RSIM_PROJECT="synthetic", RSIM_DATA_ROOT="/files", RSIM_PRIVATE_ROOT="/private",
                          RSIM_CONTROL_ROOT="/controls")
        pins = release.pins(path, targets, pilot.require)
        pilot.environment()
        doc = release.installed(pilot.stack(True), pins, pilot.BASE, pilot.require)
        for invalid in ({**images, "git": images["api"]}, {**images, "api": "registry.example.invalid/rsim:latest"},
                        {k: v for k, v in images.items() if k != "audit"}):
            path.write_text(json.dumps(dict(lock, images=invalid)))
            try:
                release.pins(path, targets, pilot.require)
            except pilot.Refused:
                continue
            raise AssertionError("invalid image accepted")
    services = doc["services"]
    db = ROOT / "deploy/helm/rsim-database/ci"
    values = yaml.safe_load((db / "application.yaml").read_bytes())
    values.update(profile="standard", pilot=False, collector=True, webhook=True, devices=[
        {"address": "192.0.2.41", "port": 443}], git={"address": "192.0.2.42", "host": "git.example.invalid",
        "port": 443}, images={k: v for k, v in images.items() if k != "postgres"})
    seen = set()
    for operation in ("serve", "stage", "git", "prune", "demo-seed", "rotation", "backup", "migrator",
                      "grant-admin", "key-release", "restore", "verify", "converter"):
        opts = dict(values, operation=operation)
        if operation != "serve":
            opts.update(collector=False, webhook=False, devices=[])
        if operation in ("key-release", "restore", "verify", "converter", "demo-seed"):
            for name in ("apiProxy", "callbackProxy", "audit", "git"):
                opts.pop(name, None)
            if operation == "demo-seed":
                opts.update(profile="demo")
            else:
                opts.update(zone="conversion" if operation == "converter" else "recovery")
        if operation == "verify":
            opts.update(verifyService="192.0.2.43")
        for pod in render("rsim", opts):
            container, = pod["containers"]
            role = container["name"]
            seen.add(role)
            service = services[role]
            assert container["image"] == images[role] == service["image"]
            assert pod["securityContext"]["runAsUser"] == int(service["user"].split(":")[0])
            assert container["args"] == service["command"]
            assert pod["initContainers"][0]["args"][0] == "preflight"
            assert all(mounts(pod["initContainers"][0])[target] for target in mounts(container) if target != "/tmp")
            def scoped(m):
                return {k: v for k, v in m.items() if k not in
                        {"/tmp", "/etc/rsim", "/etc/rsim/profile.json"}}
            assert scoped(mounts(service)) == scoped(mounts(container)), (role, mounts(service), mounts(container))
    assert seen == set(images) - {"postgres"}
    for role in ("postgres", "recovery-postgres", "conversion-postgres"):
        assert services[role]["image"] == images["postgres"]
        mounts(services[role])
    config = yaml.safe_load((db / "live.yaml").read_bytes())
    config.update(image=images["postgres"])
    primary, = render("rsim-database", config)
    mounts(primary["containers"][0])
    render("rsim", dict(values, pilot=True), fail=True)
    render("rsim", dict(values, images={**values["images"], "api": images["git"]}), fail=True)
    assert "/run/rsim/device-keys" in mounts(services["collector"])
    assert "/run/rsim/device-keys" not in mounts(services["api"])
    assert "/run/rsim/keys" not in mounts(services["prune"])
    assert "/run/rsim/keys" not in mounts(services["restore"])
    print(f"Installed profiles agree for {len(images)} role images and three database zones.")


if __name__ == "__main__":
    main()
