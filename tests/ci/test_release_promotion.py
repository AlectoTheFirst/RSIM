"""Exercise interrupted image promotions and rollback across release versions."""

from pathlib import Path
import tempfile
import unittest

from test_release_pair import API, COLLECTOR, pair, test_publish

OLD = pair.identity("Example/RSIM", "v0.0.1", "c" * 40, "d" * 40)


class Promotion(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.selected = self.root / "current.json"
        self.source = pair.identity("Example/RSIM", "v1.0.0", "f" * 40, "e" * 40)
        self.previous = self.commit(OLD, COLLECTOR, API, "b" * 64 + "-" + "a" * 64)

    def commit(self, source, api, collector, receipt):
        chart = source["tag"].encode()
        record = pair.record(source, chart, api, collector, receipt)
        directory = self.root / source["tag"]
        directory.mkdir(exist_ok=True)
        pair.write_once(directory / pair.archive_name(source), chart)
        pair.write_once(directory / "release.json", record)
        pair.write_once(directory / "SHA256SUMS", pair.checksums(source, chart, record))
        pair.select(directory, source, self.selected)
        return record

    def registry(self):
        registry = test_publish.PairPublication()
        registry.setUp()
        self.addCleanup(registry.doCleanups)
        return registry

    def refuse_incomplete_publication(self, registry, failure):
        expected = (registry.commits + registry.tags if failure.startswith("drift-")
                    else [failure.removeprefix("interrupt-")])
        self.assertEqual(registry.publish(failure=failure, success=False), expected, failure)
        with self.assertRaisesRegex(ValueError, "receipt"):
            self.commit(self.source, API, COLLECTOR, (registry.root / "outputs").read_text())
        self.assertEqual(self.selected.read_bytes(), self.previous)

    def test_interrupted_publication_preserves_previous_version_until_complete(self):
        registry = self.registry()
        for name in registry.commits + registry.tags:
            self.refuse_incomplete_publication(registry, name)
            self.refuse_incomplete_publication(registry, "interrupt-" + name)
        self.assertEqual(registry.publish(), [])
        receipt = dict(line.split("=", 1) for line in (registry.root / "outputs").read_text().splitlines())
        selected = self.commit(self.source, receipt["rsim_digest"], receipt["rsim_collect_digest"],
                               receipt["receipt"])
        self.assertEqual(self.selected.read_bytes(), selected)
        pair.select(self.root / OLD["tag"], OLD, self.selected)
        self.assertEqual(self.selected.read_bytes(), self.previous)

    def test_drift_preserves_both_prior_pins(self):
        registry = self.registry()
        self.refuse_incomplete_publication(registry, "drift-" + registry.tags[1])

    def test_contradictory_receipt_for_a_released_version_cannot_replace_its_assets(self):
        with self.assertRaisesRegex(ValueError, "Different contents"):
            self.commit(OLD, API, COLLECTOR, test_publish.PAIR)
        self.assertEqual(self.selected.read_bytes(), self.previous)
        self.assertEqual((self.root / OLD["tag"] / "release.json").read_bytes(), self.previous)
