"""Check both normalized launch modes with the installed Compose provider. No containers start."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=["docker", "podman"], required=True)
    args = parser.parse_args()
    tool = Path(__file__).resolve().parents[3] / "compose/pilot.py"

    def render(*flags, denied=False):
        result = subprocess.run([sys.executable, "-B", tool, "--engine", args.engine, *flags, "config"],
                                capture_output=True, timeout=85)
        if denied:
            require(result.returncode and b"Compose refused paired verification" in result.stderr,
                    "incompatible paired admission accepted")
            return
        require(result.returncode == 0, "could not render provider configuration")
        return json.loads(result.stdout)["services"]

    timeout = ("--admission-seconds", "120")
    flag = "--paired-verification"
    render(flag, denied=True)
    render(flag, *timeout, "--base", denied=True)
    standard = render(*timeout)
    paired = render(flag, *timeout)
    require(standard.keys() == paired.keys(), "changed service set")
    dependency = standard["verifier"]["depends_on"]["verify-api"]
    require(dependency["condition"] == "service_healthy", "ordinary verifier readiness")
    dependency["condition"] = "service_started"
    require(standard == paired, "unexpected change outside the verification dependency")
    require(paired["verify-api"]["depends_on"]["recovery-postgres"]["condition"] == "service_healthy",
            "recovery primary readiness")
    for role in ("verify-api", "verifier"):
        require(str(paired[role]["environment"]["RSIM_ADMISSION_WAIT_SECONDS"]) == "120",
                "missing admission window")
    print(args.engine, "paired admission checked for", len(paired), "services")


if __name__ == "__main__":
    main()
