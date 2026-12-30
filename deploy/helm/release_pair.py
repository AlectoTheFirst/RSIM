"""Verify a release and select both images in one Helm values file."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def stable_chart(data):
    """Helm stamps each member with the packaging time. Keep a retry byte-identical."""
    result = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as source, \
            gzip.GzipFile(fileobj=result, mode="wb", mtime=0) as compressed, \
            tarfile.open(fileobj=compressed, mode="w") as archive:
        for member in sorted(source, key=lambda item: item.name):
            member.mtime = 0
            archive.addfile(member, source.extractfile(member) if member.isfile() else None)
    return result.getvalue()


def identity(repository, tag, commit, tree):
    require(re.fullmatch(r"[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+", repository), "Invalid repository")
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-zA-Z.-]+)?", tag), "Invalid tag")
    for value in (commit, tree):
        require(re.fullmatch("[0-9a-f]{40}", value), "Invalid source revision or tree")
    return dict(repository=repository, tag=tag, source=commit, tree=tree,
                workflow=f"{repository}/.github/workflows/release.yml@refs/tags/{tag}")


def record(source, chart, api, collector, receipt):
    for digest in (api, collector):
        require(re.fullmatch("sha256:[0-9a-f]{64}", digest), "Missing or invalid image digest")
    require(receipt == api[7:] + "-" + collector[7:], "Publication receipt does not match the two images")
    owner = source["repository"].split("/")[0].lower()
    values = {
        "verifiedRelease": dict(source, schema=1, chartSha256=checksum(chart), receipt=receipt),
        "image": {"repository": f"ghcr.io/{owner}/rsim", "digest": api, "tag": ""},
        "collector": {"image": {"repository": f"ghcr.io/{owner}/rsim-collect", "digest": collector, "tag": ""}},
    }
    return (json.dumps(values, sort_keys=True, indent=2) + "\n").encode()


def archive_name(source):
    return "rsim-" + source["tag"][1:] + ".tgz"


def checksums(source, chart, pair):
    return f"{checksum(chart)}  {archive_name(source)}\n{checksum(pair)}  release.json\n".encode()


def write_once(path, data):
    if path.exists():
        require(path.read_bytes() == data, f"Different contents already exist for {path.name}")
    else:
        with path.open("xb") as target:
            target.write(data)


def package(directory, source, env):
    require(source["tree"] == env["VERIFIED_TREE"], "Verification covered another source tree")
    require(source["source"] == env["GITHUB_SHA"], "Checkout does not match the release commit")
    require(source["workflow"] == env["GITHUB_WORKFLOW_REF"], "Unexpected release workflow or tag")
    name = archive_name(source)
    with tempfile.TemporaryDirectory() as work:
        subprocess.run(["helm", "package", "deploy/helm/rsim", "--destination", work], check=True)
        chart = stable_chart((Path(work) / name).read_bytes())
    pair = record(source, chart, env["RSIM_DIGEST"], env["RSIM_COLLECT_DIGEST"], env["RECEIPT"])
    directory.mkdir(exist_ok=True)
    write_once(directory / name, chart)
    write_once(directory / "release.json", pair)
    write_once(directory / "SHA256SUMS", checksums(source, chart, pair))


def select(directory, source, output):
    """Only replace the selected revision after every field and both checksums match."""
    chart = (directory / archive_name(source)).read_bytes()
    pair = (directory / "release.json").read_bytes()
    require((directory / "SHA256SUMS").read_bytes() == checksums(source, chart, pair),
            "Release asset checksum mismatch")
    values = json.loads(pair)
    expected = record(source, chart, values["image"]["digest"], values["collector"]["image"]["digest"],
                      values["verifiedRelease"]["receipt"])
    require(pair == expected, "The release record differs from the tagged source or the verified image pair")
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        candidate = Path(work) / output.name
        candidate.write_bytes(pair)
        os.replace(candidate, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["package", "select"])
    parser.add_argument("--assets", required=True, type=Path)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    commit, tree = subprocess.check_output(["git", "rev-parse", "HEAD", "HEAD^{tree}"], text=True).split()
    source = identity(args.repository, args.tag, commit, tree)
    if args.action == "package":
        package(args.assets, source, os.environ)
    else:
        if not args.output:
            parser.error("select requires --output")
        tagged = subprocess.check_output(["git", "rev-parse", "--verify", f"refs/tags/{args.tag}^{{commit}}"], text=True).strip()
        require(commit == tagged, "Check out the selected release tag first")
        select(args.assets, source, args.output)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, tarfile.TarError) as error:
        raise SystemExit(f"Cannot use this release. {error}") from error
