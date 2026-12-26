"""Synthetic inventory and alarm checks. No application services are started."""
from pathlib import Path
import tempfile
import hashlib
import io
import json
import subprocess
import tarfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import contextlib
import alarms
import kit


def add(tar, name, data, mode=0o444):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    tar.addfile(info, io.BytesIO(data))


def image(path, role, revision="1" * 40, user=None, command=None):
    with tarfile.open(path, "w") as archive:
        def blob(data, kind):
            raw = json.dumps(data).encode()
            pin = hashlib.sha256(raw).hexdigest()
            add(archive, "blobs/sha256/" + pin, raw)
            return dict(size=len(raw), digest="sha256:" + pin, mediaType="application/vnd.oci.image." + kind)
        launch = dict(User=user or kit.ROLE_USERS[role], Entrypoint=["/usr/local/bin/rsim-pilot"],
                      Cmd=command or ["run", "--role", role, "--profile", "/etc/rsim/profile.json"],
                      Labels={"org.opencontainers.image.revision": revision})
        config = blob(dict(os="linux", architecture="amd64", config=launch), "config.v1+json")
        layer = blob(role, "layer.v1.tar")
        item = blob(dict(schemaVersion=2, config=config, layers=[layer]), "manifest.v1+json")
        add(archive, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        add(archive, "index.json", json.dumps(dict(schemaVersion=2, manifests=[item])).encode())
        return item["digest"]


class Offline(unittest.TestCase):
    def test_release_targets(self):
        root = Path(kit.__file__).resolve().parents[2]
        targets = json.loads((root / "deploy/release/targets.json").read_bytes())["roles"]
        self.assertEqual(set(targets), kit.ROLES)
        stages = {}
        for line in (root / "Containerfile").read_text().splitlines():
            if line.startswith("FROM "):
                _, base, _, stage = line.split()
                stages[stage] = dict(stages.get(base, {}))
            elif line.startswith(("USER ", "CMD ", "ENTRYPOINT ")):
                key, value = line.split(" ", 1)
                stages[stage][key] = value if key == "USER" else json.loads(value)
        for role, name in targets.items():
            with self.subTest(role=role):
                target = stages[name]
                self.assertEqual(target["USER"], kit.ROLE_USERS[role])
                self.assertEqual(target["ENTRYPOINT"], ["/usr/local/bin/rsim-pilot"])
                self.assertEqual(target["CMD"], ["run", "--role", role, "--profile", "/etc/rsim/profile.json"])

    def test_launch_matches_release(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "image.oci"
            for change in (dict(revision="2" * 40), dict(user="65532:65532"),
                           dict(command=["run", "--role", "collector", "--profile", "/etc/rsim/profile.json"])):
                with self.subTest(change=change):
                    digest = image(path, "api", **change)
                    with self.assertRaises(ValueError):
                        kit.inspect_image(path, digest[7:], "api", "1" * 40)
            digest = image(path, "api")
            kit.inspect_image(path, digest[7:], "api", "1" * 40)

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stdout(io.StringIO()):
            parent = Path(work).resolve()
            root = parent / "kit"
            for name in ("tools", "site", "images", "guides"):
                (root / name).mkdir(parents=True)
            data = (Path(kit.__file__).resolve().parents[1] / "release" / "targets.json").read_bytes()
            (root / "targets.json").write_bytes(data)
            targets = json.loads(data)
            images = {r: "example.test/" + t + "@" + image(root / f"images/{r}.oci", r)
                      for r, t in targets["roles"].items()}
            lock = dict(version=1, commit="1" * 40, images=images)
            (root / "images.lock.json").write_text(json.dumps(lock))
            for part in kit.SITE:
                (root / f"site/{part}.sealed").write_bytes(b"synthetic envelope")
            for part in kit.GUIDES:
                (root / f"guides/{part}.md").write_bytes(b"synthetic instructions")
            for name, members in kit.TOOLS.items():
                with tarfile.open(root / f"tools/{name}-linux-amd64.tar.gz", "w:gz") as archive:
                    for command in members:
                        add(archive, command, b"synthetic member", 0o555)
            packages = [root / "images.lock.json", *sorted((root / "tools").iterdir())]
            sums = "".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in packages)
            release = root / "SHA256SUMS"
            first, *tools = sums.splitlines(keepends=True)
            wrong_tool = "0" * 64 + tools[0][64:]
            for invalid in ("".join(tools), sums + first, first + "".join(tools[1:]),
                            first + wrong_tool + "".join(tools[1:])):
                release.write_text(invalid)
                with self.assertRaises(ValueError):
                    kit.inventory(root)
            release.write_text(sums)
            args = SimpleNamespace(action="prepare", root=root, manifest=parent / "inventory.json",
                                   set_digest="2"*64, sequence=3, site="4"*32, profile="helm",
                                   expires=int(kit.time.time()) + 600)
            kit.review(args)
            args.action = "verify"
            args.expected = hashlib.sha256(args.manifest.read_bytes()).hexdigest()
            args.key = parent / "public.pem"
            args.signature = parent / "signature"
            seed = parent / "fixture.key"
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", seed], check=True)
            subprocess.run(["openssl", "pkey", "-in", seed, "-pubout", "-out", args.key], check=True)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", seed,
                            "-in", args.manifest, "-out", args.signature], check=True)
            kit.review(args)
            with patch.object(kit.time, "time", side_effect=[args.expires - 1, args.expires]):
                with self.assertRaises(ValueError):
                    kit.review(args)
            (root / "site/trust.sealed").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                kit.review(args)
            (root / "site/trust.sealed").write_bytes(b"synthetic envelope")
            args.signature.write_bytes(bytes(64))
            with self.assertRaises(subprocess.CalledProcessError):
                kit.review(args)

    def test_ambiguous_measurements(self):
        with self.assertRaises(ValueError):
            alarms.decode('{"observed":100,"observed":101}')

    def test_alarm_boundaries(self):
        sample = dict(observed=9900, last_activity_receipt=9800, last_denial_receipt=9800,
                      cut=3600, verified=4200, next_expiry=9950, cut_ready=0, outstanding=2,
                      free_events=200, event_alert=10, free_bytes=1000, byte_alert=100,
                      emergency_free=99, emergency_required=100, primary_current=True,
                      authority_current=True, clock_trusted=True, provider_ready=True, exclusive=True,
                      durable=True, zero_loss=False, receiver_available=True, reconciled=True,
                      test_event=True, readiness=True)
        a = alarms.check(sample, 9900)
        self.assertIn("eligible_cut_age", a["check"])
        boundary = alarms.check(dict(sample, free_events=12, readiness=False), 9900)
        self.assertIn("audit_backlog", boundary["check"])
        self.assertIn("verify_restart", boundary["stop_normal"])
        self.assertTrue(a["stop_recovery"])
        self.assertFalse(a["stop_normal"])
        sample.update(last_activity_receipt=6300, free_events=2, emergency_free=100)
        a = alarms.check(sample, 9900)
        self.assertEqual(len(a["stop_normal"]), 2)
        self.assertFalse(a["stop_recovery"])
        with self.assertRaises(ValueError):
            alarms.check(sample, 9931)


if __name__ == "__main__":
    unittest.main()
