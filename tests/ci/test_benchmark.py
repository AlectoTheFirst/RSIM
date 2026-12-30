"""Check cache isolation and sample accounting without compiling Rust."""

import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/ci"))
import benchmark


class Benchmark(unittest.TestCase):
    @patch.object(benchmark.subprocess, "check_output", return_value="host: x86_64-unknown-linux-gnu\n")
    def test_strategies_use_private_state(self, _):
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, CARGO_TARGET_DIR="other", RUSTC_WRAPPER="other", SCCACHE_GHA_ENABLED="on"
        ):
            root = Path(directory)
            for strategy in benchmark.STRATEGIES:
                env = benchmark.environment(root, strategy)
                self.assertEqual(env["CARGO_TARGET_DIR"], str(root / "target"))
                self.assertEqual(env["CARGO_BUILD_BUILD_DIR"], str(root / "target"))
                self.assertEqual(env["CARGO_INCREMENTAL"], "1" if strategy == "incremental" else "0")
                self.assertNotIn("SCCACHE_GHA_ENABLED", env)
                self.assertNotIn("RSIM_BLESS", env)
                if strategy == "sccache":
                    self.assertEqual(env["RUSTC_WRAPPER"], "sccache")
                    self.assertEqual(env["SCCACHE_DIR"], str(root / "compiler"))
                else:
                    self.assertNotIn("RUSTC_WRAPPER", env)

    def test_warm_samples_restore_the_same_seed_and_rebuild_test_executables(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "target" / "test"
            links = root / "links"
            calls = []

            def run(args, env, stdout=None):
                calls.append(args[:3])
                if args[:2] == ["tar", "--use-compress-program=unzstd"]:
                    self.assertEqual(args[3], root / "seed.tar.zst")
                elif args[:3] == ["cargo", "nextest", "list"]:
                    binary.parent.mkdir()
                    binary.touch()
                    links.write_text("0.12\n0.23\n")
                    json.dump({"rust-binaries": {"test": {"binary-path": str(binary)}}}, stdout)
                elif args[:3] == ["cargo", "nextest", "run"]:
                    self.assertTrue(binary.exists())
                    self.assertIn("--binaries-metadata", args)
                elif args[:2] == ["tar", "--use-compress-program=zstd"]:
                    self.assertFalse(binary.exists())
                    self.assertEqual(args[3], root / "sample.tar.zst")
                    args[3].write_bytes(b"sample")
                return 1.0

            with patch.object(benchmark, "timed", run):
                row = benchmark.sample(root, {"LINK_LOG": str(links)}, "workspace", "rsim-contract", True)
            self.assertEqual(row["links"], 2)
            self.assertAlmostEqual(row["linker_sum_s"], 0.35)
            self.assertEqual(row["archive_bytes"], 6)
            self.assertEqual(len(calls), 4)

    def test_compiler_cache_stops_on_failure_and_uses_a_fresh_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = {"LINK_LOG": str(root / "links")}
            sockets = []

            def fail_compile(args, env, stdout=None):
                if args == ["sccache", "--start-server"]:
                    sockets.append(env["SCCACHE_SERVER_UDS"])
                elif args[0] == "cargo":
                    raise RuntimeError("compile failed")

            with patch.object(benchmark, "timed", side_effect=fail_compile) as timed:
                for _ in range(2):
                    with self.assertRaisesRegex(RuntimeError, "compile failed"):
                        benchmark.sample(root, env, "sccache", "rsim-contract", False)
                    self.assertEqual(timed.call_args.args[0], ["sccache", "--stop-server"])
                self.assertNotEqual(*sockets)

    def test_measurement_counts_and_summary(self):
        output = io.StringIO()
        with patch.object(sys, "argv", ["benchmark.py", "--strategy", "dependencies"]), \
                patch.object(benchmark, "environment", return_value={}), \
                patch.object(benchmark.subprocess, "check_output", return_value="abc\n"), \
                patch.object(benchmark, "sample", side_effect=[{"build_s": v} for v in range(8)]), \
                patch.object(sys, "stdout", output):
            benchmark.main()
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([r["phase"] for r in rows[:-1]], ["cold"] * 3 + ["warm"] * 5)
        self.assertEqual(rows[-1]["cold"], {"build_s": 1})
        self.assertEqual(rows[-1]["warm"], {"build_s": 5})
        self.assertEqual(rows[-1]["package"], "rsim-engine")
