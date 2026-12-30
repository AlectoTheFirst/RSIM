"""Benchmark instrumentation and workload controls."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/ci"))
from bench_report import compare


class BenchmarkReport(unittest.TestCase):
    def test_isolated_measurements(self):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root) / "a", Path(root) / "b"
            header = ("bench=scale mode=time counted=false sampled=false bgp_metrics=false "
                      "revision=before fixture=base order=2 profile=bench available_threads=8 rayon_threads=1")
            data = "\nfib JSON page returned=10000 matches=63700 us=100\n"
            a.write_text(header + data)
            b.write_text(header.replace("before", "after").replace("order=2", "order=1") + data.replace("us=100", "us=80"))
            result = compare("fib JSON page", "us", [a], [b])
            self.assertEqual(result["after"]["median"], 80)
            self.assertEqual(result["before"]["samples"][0]["order"], 2)
            for original, changed in (("counted=false", "counted=true"), ("sampled=false", "sampled=true"),
                                      ("fixture=base", "fixture=other"), ("profile=bench", "profile=debug"),
                                      ("rayon_threads=1", "rayon_threads=2"), ("matches=63700", "matches=10000")):
                b.write_text((header + data).replace(original, changed))
                with self.assertRaises(ValueError):
                    compare("fib JSON page", "us", [a], [b])
            b.write_text(header.replace("time counted=false", "heap counted=true") + data.replace("us=100", "us=20 peak_bytes=10"))
            with self.assertRaises(ValueError):
                compare("fib JSON page", "us", [a], [b])
            self.assertEqual(compare("fib JSON page", "peak_bytes", [b], [b])["after"]["median"], 10)
