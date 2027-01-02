"""Check the workspace inventory and run exact nextest selections for deep verification."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib


MANIFEST = Path(__file__).with_suffix(".toml")
IGNORED = {"slow", "evpn"}
CASES = {"properties": "2000", "sweep": "1000"}


def check(label, expected, actual):
    expected, actual = Counter(expected), Counter(actual)
    missing = expected - actual
    unexpected = actual - expected
    if missing or unexpected:
        raise ValueError(f"{label} missing {list(missing.elements())}, unexpected {list(unexpected.elements())}")


def load_suites(path=MANIFEST):
    data = tomllib.loads(path.read_text())
    check("suite names", ["properties", "standard", "frames", "slow", "evpn"], data.keys())
    suites = {}
    seen = set()
    for suite, binaries in data.items():
        tests = set()
        for binary, names in binaries.items():
            if not re.fullmatch(r"rsim-[a-z0-9-]+(?:::integration)?", binary) or not names:
                raise ValueError(f"invalid or empty binary {binary}")
            for name in names:
                if not re.fullmatch(r"\w+(?:::\w+)*", name):
                    raise ValueError(f"invalid test identity {binary} {name}")
                if (binary, name) in seen:
                    raise ValueError(f"duplicate test {binary} {name}")
                seen.add((binary, name))
                tests.add((binary, name))
        suites[suite] = tests
    suites["sweep"] = {
        test for test in suites["properties"] if test[0].split("::")[0] == "rsim-engine"
    }
    for suite, tests in suites.items():
        if not tests:
            raise ValueError(f"empty suite {suite}")
    return suites


# Nextest reports ignored tests but cannot distinguish a proptest from a regular
# test. Require each proptest! block to close at the indentation of the macro.
BLOCK = re.compile(r"^([ \t]*)(?:proptest::)?proptest!\s*\{(.*?)^\1\}", re.M | re.S)
FUNCTION = re.compile(r"\bfn\s+(\w+)\s*\(")


def check_sources(suites, crates=Path("crates")):
    properties, frames, ignored = [], [], []
    for path in crates.rglob("*.rs"):
        relative = path.relative_to(crates)
        source = path.read_text()
        if "proptest" in source:
            blocks = BLOCK.findall(source)
            if len(blocks) != len(re.findall(r"\bproptest\s*!", source)):
                raise ValueError(f"unrecognized proptest block in {path}")
            for _, block in blocks:
                names = FUNCTION.findall(block)
                if not names or len(names) != block.count("#[test]"):
                    raise ValueError(f"unrecognized proptest registration in {path}")
                properties.extend((relative, name) for name in names)
        for marker in re.finditer(r"RSIM_DEEP_TESTS", source):
            functions = FUNCTION.findall(source[:marker.start()])
            if not functions:
                raise ValueError(f"unrecognized frame registration in {path}")
            frames.append((relative, functions[-1]))
        for marker in re.finditer(r"#\s*\[\s*ignore\b", source):
            function = FUNCTION.search(source, marker.end())
            if not function:
                raise ValueError(f"unrecognized ignored test in {path}")
            ignored.append((relative, function[1]))

    def registered(*groups):
        for group in groups:
            for binary, name in suites[group]:
                package, _, target = binary.partition("::")
                *module, function = name.split("::")
                if target:
                    directory = crates / package / "tests" / target
                else:
                    directory = crates / package / "src"
                file = directory.joinpath(*module).with_suffix(".rs")
                if module[-1:] == ["tests"] and not file.exists():
                    file = directory.joinpath(*module[:-1]).with_suffix(".rs")
                yield file.relative_to(crates), function

    check("property registrations", registered("properties", "standard"), properties)
    check("frame registrations", registered("frames"), frames)
    check("ignored registrations", registered(*IGNORED), ignored)


def filterset(tests):
    terms = []
    for binary in sorted({binary for binary, _ in tests}):
        names = " | ".join(f"test(={name})" for b, name in sorted(tests) if b == binary)
        terms.append(f"(binary_id(={binary}) & ({names}))")
    return " | ".join(terms)


def members(suite, suites):
    if suite == "frames-and-slow":
        return suites["frames"] | suites["slow"]
    return suites[suite]


def selection(suite, suites):
    args = ["--locked", "--profile", "deep" if suite in CASES else "ci"]
    if suite == "inventory":
        return args + ["--workspace", "--run-ignored", "all", "--ignore-default-filter"]
    tests = members(suite, suites)
    for package in sorted({binary.split("::")[0] for binary, _ in tests}):
        args.extend(["-p", package])
    if any("::" not in binary for binary, _ in tests):
        args.append("--lib")
    if any(binary.endswith("::integration") for binary, _ in tests):
        args.extend(["--test", "integration"])
    if suite == "sweep":
        args.extend(["--features", "sweep-check"])
    if suite == "frames-and-slow":
        args.extend(["--run-ignored", "all"])
    elif suite in IGNORED:
        args.extend(["--run-ignored", "only"])
    if suite == "evpn":
        args.append("--release")
    return args + ["-E", filterset(tests)]


def read_report(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate entry in compiled inventory: {key}")
            result[key] = value
        return result

    return json.loads(data, object_pairs_hook=unique)


def matched_tests(report):
    matched = {}
    for binary, details in report["rust-suites"].items():
        for name, case in details["testcases"].items():
            if case["filter-match"]["status"] == "matches":
                if type(case["ignored"]) is not bool:
                    raise ValueError(f"invalid ignore status for {binary} {name}")
                matched[binary, name] = case["ignored"]
    return matched


def check_list(suite, suites, report):
    matched = matched_tests(report)
    if not matched:
        raise ValueError(f"{suite} matched no tests")
    if suite == "inventory":
        ignored = {test for test, flag in matched.items() if flag}
        check("compiled ignored tests", suites["slow"] | suites["evpn"], ignored)
        for group in ("standard", "properties", "frames"):
            missing = suites[group] - matched.keys()
            if missing:
                raise ValueError(f"missing compiled {group} tests {sorted(missing)}")
    else:
        check(suite, members(suite, suites), matched.keys())
        ignored_tests = suites["slow"] | suites["evpn"]
        if any(ignored != (test in ignored_tests) for test, ignored in matched.items()):
            raise ValueError(f"unexpected ignore status in {suite}")
    print(f"{suite} matched {len(matched)} tests", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=["inventory", "properties", "sweep", "frames", "slow", "evpn", "frames-and-slow"])
    suite = parser.parse_args().suite
    suites = load_suites()
    check_sources(suites)
    args = selection(suite, suites)
    env = os.environ.copy()
    if suite in CASES:
        env["PROPTEST_CASES"] = CASES[suite]
    if suite in ("frames", "frames-and-slow"):
        env["RSIM_DEEP_TESTS"] = "1"
    report = subprocess.check_output(
        ["cargo", "nextest", "list", "--message-format", "json", *args], env=env
    )
    check_list(suite, suites, read_report(report))
    if suite != "inventory":
        if suite == "evpn":
            args.extend(["--test-threads", "1"])
        subprocess.run(["cargo", "nextest", "run", "--no-tests", "fail", *args], env=env, check=True)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        sys.exit(str(error))
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
