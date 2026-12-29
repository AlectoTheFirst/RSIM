"""Check source coverage and local links in the contributor index and guides."""

from collections import defaultdict
from pathlib import Path
import posixpath
import re
import subprocess
import sys
import tomllib
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
INDEX = "CONTRIBUTING.md"
GUIDES = "docs/contributing/"
INGEST = "crates/rsim-ingest/src/"
LINK = re.compile(r"\]\(([^)]+)\)")


def checkout_files():
    # Include new files during local editing and ignore unstaged deletions.
    names = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
    ).decode().split("\0")
    return {name for name in names if name and (ROOT / name).is_file()}


def rows(index, errors):
    """Read the three-column guide tables. Each header sets its own path prefix."""
    prefix = ""
    for number, line in enumerate(index.splitlines(), 1):
        if not line.startswith("|"):
            continue
        columns = [cell.strip() for cell in line.strip("|").split("|")]
        location = f"{INDEX}:{number}"
        if len(columns) != 3:
            errors.append(f"{location}: expected guide, paths and tests")
            continue
        guide, paths, tests = columns
        if guide == "Guide":
            prefix = "".join(re.findall(r"`([^`]+)`", paths))
            continue
        if guide.startswith("---"):
            continue
        links = LINK.findall(guide)
        if len(links) != 1 or not links[0].startswith(GUIDES) or not links[0].endswith(".md"):
            errors.append(f"{location}: expected a contributor guide link")
            continue
        if not any(path.startswith(("crates/", "ui/")) for path in LINK.findall(tests)):
            errors.append(f"{location}: missing local test link")
        for path in paths.split(","):
            match = re.fullmatch(r"`([^`]+)`", path.strip())
            if not match:
                errors.append(f"{location}: invalid path {path}")
                continue
            yield prefix + match[1], links[0]


def check_coverage(files, index, members, vendors, errors):
    guides = defaultdict(set)
    rust = {path for path in files if path.endswith(".rs")}
    missing = rust.copy()
    for pattern, guide in rows(index, errors):
        guides[pattern].add(guide)
        if pattern.endswith("/**"):
            matches = {path for path in files if path.startswith(pattern[:-2])}
        else:
            regex = re.compile(re.escape(pattern).replace(r"\*", "[^/]*"))
            matches = {path for path in files if regex.fullmatch(path)}
        if not matches:
            errors.append(f"{INDEX}: no files match {pattern}")
        missing.difference_update(matches)

    for path in sorted(missing):
        errors.append(f"{path}: no contributor guide")
    for member in members:
        if not any(g.startswith(GUIDES + "components/") for g in guides[member + "/**"]):
            errors.append(f"{member}: missing workspace component guide")

    # Shared protocols have component guides. Each collector vendor needs a vendor guide.
    modules = {
        path.split("/")[-2] for path in files
        if re.fullmatch(INGEST + r"[^/]+/mod\.rs", path)
    }
    for module in sorted(modules | vendors):
        pattern = INGEST + module + "/**"
        if module in vendors:
            if not any(g.startswith(GUIDES + "vendors/") for g in guides[pattern]):
                errors.append(f"{module}: missing vendor guide for {pattern}")
        elif not guides[pattern]:
            errors.append(f"{module}: missing guide for {pattern}")
    return len(rust)


def headings(page):
    for heading in re.findall(r"^#{1,6}\s+(.+)$", page, re.MULTILINE):
        yield re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-")


def check_links(files, errors):
    pages = {"AGENTS.md", INDEX}
    pages.update(
        path for path in files
        if path.endswith(".md") and path.startswith((GUIDES, ".agents/skills/"))
    )
    linked = set()
    for page in sorted(pages):
        links = LINK.findall((ROOT / page).read_text())
        if page == "AGENTS.md" and INDEX not in links:
            errors.append(f"{page}: missing link to {INDEX}")
        for link in links:
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            target = page
            if url.path:
                target = posixpath.normpath(posixpath.join(posixpath.dirname(page), unquote(url.path)))
            if target not in files:
                if not any(path.startswith(target + "/") for path in files):
                    errors.append(f"{page}: missing target {link}")
                continue
            if target.endswith(".md") and url.fragment:
                if unquote(url.fragment) not in headings((ROOT / target).read_text()):
                    errors.append(f"{page}: missing heading {link}")
            if page == INDEX:
                linked.add(target)
    for page in sorted(pages - linked):
        if page.startswith(GUIDES):
            errors.append(f"{page}: missing from {INDEX}")


def main():
    files = checkout_files()
    members = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["members"]
    device = (ROOT / "crates/rsim-collect/src/device.rs").read_text()
    vendors = set(re.findall(r'Vendor::\w+\s*=>\s*"(\w+)"', device))
    errors = []
    if not vendors:
        errors.append("No vendor IDs found in rsim-collect/src/device.rs")
    total = check_coverage(files, (ROOT / INDEX).read_text(), members, vendors, errors)
    check_links(files, errors)
    if errors:
        sys.exit("\n".join(errors))
    print(f"Checked {len(members)} workspace crates, {total} Rust files and {len(vendors)} vendors.")


if __name__ == "__main__":
    main()
