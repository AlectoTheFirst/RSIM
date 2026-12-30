"""Bind tested trees and optional image artifacts to successful Actions runs."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import zipfile


NONE = "0-0-none"
SOURCE = re.compile(r"([1-9]\d*)-([1-9]\d*)-([0-9a-f]{64})")


def api(path):
    endpoint = f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"
    return json.loads(subprocess.check_output(["gh", "api", endpoint]))


def runs(sha):
    return api(f"actions/workflows/ci.yml/runs?head_sha={sha}&per_page=100")["workflow_runs"]


def artifacts(run_id):
    return api(f"actions/runs/{run_id}/artifacts?per_page=100")["artifacts"]


def verified(run, sha, number, tree):
    if (run["path"] != ".github/workflows/ci.yml" or run["head_sha"] != sha
            or run["conclusion"] != "success"):
        return None
    if number:
        if run["event"] != "pull_request":
            return None
    elif run["event"] not in ("push", "workflow_dispatch") or run["head_branch"] != "main":
        return None

    prefix = f"tested-{run['run_attempt']}-"
    matches = [a["name"][len(prefix):] for a in artifacts(run["id"])
               if a["name"].startswith(prefix) and not a["expired"]]
    if len(matches) > 1:
        raise ValueError("Ambiguous verification record")
    identity = f"{number}-{tree}-"
    if not matches or not matches[0].startswith(identity):
        return None
    source = matches[0][len(identity):]
    if source != NONE and not SOURCE.fullmatch(source):
        raise ValueError("Invalid verification record")
    return source


def merge(sha, tree):
    prs = [p for p in api(f"commits/{sha}/pulls") if p["merged_at"]
           and p["base"]["ref"] == "main" and p["merge_commit_sha"] == sha]
    if len(prs) != 1:
        raise ValueError("Expected one PR merged to main. Run CI manually on main to verify this tree.")
    pr = prs[0]
    head = pr["head"]["sha"]
    for run in runs(head):
        source = verified(run, head, pr["number"], tree)
        if source is None:
            continue
        print(f"Matched PR #{pr['number']} run {run['id']} and tree {tree}")
        # A fork, changed build instructions or a different run cannot supply
        # binaries to the protected workflow. Build from the verified tree instead.
        if (source == NONE or not source.startswith(f"{run['id']}-")
                or (run["head_repository"] or {}).get("full_name") != os.environ["GITHUB_REPOSITORY"]):
            return NONE
        changed = subprocess.run(["git", "diff", "--quiet", pr["base"]["sha"], "HEAD", "--",
                                  ".github", "Containerfile", ".dockerignore", "docker-bake.hcl"])
        if changed.returncode not in (0, 1):
            changed.check_returncode()
        return NONE if changed.returncode else source
    raise ValueError("No successful PR run for the merged tree. Run CI manually on main.")


def protected(sha, tree):
    # A tag can arrive while the protected push is still checking the merge.
    for attempt in range(31):
        candidates = runs(sha)
        for run in candidates:
            source = verified(run, sha, 0, tree)
            if source is not None:
                print(f"Verified main run {run['id']} and tree {tree}")
                return source
        if attempt == 30 or (candidates and not any(
            r["head_branch"] == "main" and r["status"] != "completed" for r in candidates
        )):
            break
        time.sleep(10)
    raise ValueError("Missing successful CI for this exact main commit and tree")


def published(sha):
    # A previous protected manual push can supply both immutable digests.
    results = api(f"actions/workflows/image.yml/runs?head_sha={sha}&event=workflow_dispatch&per_page=100")
    for run in results["workflow_runs"]:
        if (run["path"] != ".github/workflows/image.yml" or run["head_sha"] != sha
                or run["head_branch"] != "main" or run["event"] != "workflow_dispatch"
                or run["conclusion"] != "success"):
            continue
        prefix = f"published-{run['run_attempt']}-"
        matches = [a["name"][len(prefix):] for a in artifacts(run["id"])
                   if a["name"].startswith(prefix) and not a["expired"]]
        if matches:
            if len(matches) != 1 or not re.fullmatch(r"[a-f0-9]{64}-[a-f0-9]{64}", matches[0]):
                raise ValueError("Invalid image publication record")
            return matches[0]
    return ""


def download(source, directory):
    if source == NONE:
        return False
    run, artifact, digest = SOURCE.fullmatch(source).groups()
    matches = [a for a in artifacts(run) if str(a["id"]) == artifact and not a["expired"]]
    if not matches:
        return False
    if matches[0]["digest"] != f"sha256:{digest}":
        raise ValueError("Candidate artifact metadata changed")
    archive = directory / "candidate.zip"
    endpoint = f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/artifacts/{artifact}/zip"
    with archive.open("wb") as out:
        subprocess.run(["gh", "api", endpoint], stdout=out, check=True)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("Candidate archive digest mismatch")
    with zipfile.ZipFile(archive) as bundle:
        if bundle.namelist() != ["images.tar"]:
            raise ValueError("Expected exactly one image archive")
        with bundle.open("images.tar") as src, (directory / "images.tar").open("xb") as dst:
            shutil.copyfileobj(src, dst)
    return True


def main():
    env = os.environ
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    directory = Path(env["RUNNER_TEMP"])
    if sys.argv[1:] == ["record"]:
        if env["SECRETS_RESULT"] != "success":
            raise ValueError("Secret scanning must succeed")
        if env["GITHUB_EVENT_NAME"] == "push":
            source = merge(env["GITHUB_SHA"], tree)
        else:
            source = NONE
            if env["CANDIDATE"] or env["DIGEST"]:
                digest = env["DIGEST"].removeprefix("sha256:")
                source = f"{env['GITHUB_RUN_ID']}-{env['CANDIDATE']}-{digest}"
                if not SOURCE.fullmatch(source):
                    raise ValueError("Invalid candidate identity")
        (directory / "tree").write_text(tree + "\n")
        result = f"name=tested-{env['GITHUB_RUN_ATTEMPT']}-{env['PR']}-{tree}-{source}"
    elif sys.argv[1:] == ["resolve"]:
        source = protected(env["GITHUB_SHA"], tree)
        receipt = published(env["GITHUB_SHA"])
        reuse = not receipt and download(source, directory)
        result = f"published={receipt}\nreuse={str(reuse).lower()}\nverified_tree={tree}"
    else:
        raise ValueError("Expected record or resolve")
    with Path(env["GITHUB_OUTPUT"]).open("a") as out:
        print(result, file=out)


if __name__ == "__main__":
    main()
