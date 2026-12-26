"""Verify the recovery primary's login policy before and after the import."""
import os
from pathlib import Path
import subprocess
import sys

import yaml

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "deploy/compose"))
import pilot


def check(ok, label):
    if not ok:
        raise RuntimeError(label)


def compose():
    os.environ["RSIM_PROJECT"] = "install-c"
    for key in ("CONTROL", "PRIVATE", "DATA"):
        os.environ[f"RSIM_{key}_ROOT"] = "/test/" + key.lower()
    for key in ("PG", "PILOT"):
        os.environ[f"RSIM_{key}_REPOSITORY"] = "registry.example.invalid/" + key.lower()
        os.environ[f"RSIM_{key}_DIGEST"] = "1" * 64
    before = pilot.stack(True)
    after = pilot.stack(True, replacement_audit=True)
    for doc, expected in ((before, "rsim_restore,rsim_authority,rsim_api"),
                          (after, "rsim_authority,rsim_api,rsim_audit")):
        mounts = doc["services"]["recovery-postgres"]["volumes"]
        rule, = [v for v in mounts if v["target"] == "/etc/rsim/pg_hba.conf"]
        lines = Path(rule.pop("source")).read_text().splitlines()
        check(rule["read_only"] and [s for s in lines if not s.startswith("#")] == [
            "local all all reject", "hostnossl all all all reject",
            f"hostssl rsim {expected} all scram-sha-256", "host all all all reject"], "Compose access")
    check(before == after, "unrelated service changes")


def helm(zone, client, enabled):
    chart = ROOT / "deploy/helm/rsim-database"
    values = yaml.safe_load((chart / "ci/live.yaml").read_text())
    values.update(zone=zone, clients=[dict(release="stage", role=client)], replacementAudit=enabled)
    result = subprocess.run(["helm", "template", "primary", str(chart), "-f", "-"],
                            input=yaml.safe_dump(values), text=True, capture_output=True, timeout=30)
    if enabled and (zone != "recovery" or client == "restore"):
        check(result.returncode and not result.stdout and
              ("Retire the importer" if client == "restore" else "requires the recovery zone") in result.stderr,
              "invalid replay selection")
        return
    check(result.returncode == 0, "primary render")
    config, = [v for v in yaml.safe_load_all(result.stdout) if v and v["kind"] == "ConfigMap"]
    names = "rsim_api,rsim_audit,rsim_authority" if enabled else "rsim_api,rsim_authority"
    check(config["data"]["pg_hba.conf"].splitlines() == [
        "local all all reject", "hostnossl all all all reject",
        f"hostssl install_c {names} all scram-sha-256 clientcert=verify-full",
        "host all all all reject"], "Helm access")


if __name__ == "__main__":
    compose()
    helm("recovery", "verify-api", False)
    helm("recovery", "verify-api", True)
    helm("recovery", "restore", True)
    helm("live", "api", True)
    print("Verified Compose and Helm replacement audit access and drill isolation.")
