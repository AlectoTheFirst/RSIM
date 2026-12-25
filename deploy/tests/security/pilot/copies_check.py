"""Static controls for the synthetic copy inventory."""
from copies import BLOCK, CLASSES, ESTATE, PRIVATE, Inventory, Refused
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory


def fingerprint(data):
    return sha256(data).hexdigest()


def inspect(root, record, reason=None):
    data = json.dumps(record).encode()
    try:
        result = Inventory(data, fingerprint(data)).check(root)
    except Refused as failure:
        if reason is None or str(failure) != reason:
            raise
        return
    if reason is not None or result["files"] != len(CLASSES):
        raise AssertionError("incorrect inventory decision")


def main():
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        files = {}
        for group in CLASSES:
            (root / group).mkdir()
            payload = group.encode() * 32
            (root / group / "asset").write_bytes(payload)
            files[group] = {"asset": fingerprint(payload)}
        private = {name: [fingerprint(name.encode())] for name in PRIVATE}
        record = {"fixture": "rsim-synthetic-estate-v1", "profile": "helm", "installation": "install-a",
                  "set": files["backups"]["asset"], "operation": "01" * 16,
                  "ordinary": files, "private": private}
        inspect(root, record)
        inspect(root, dict(record, profile="compose"))
        inspect(root, dict(record, set="11" * 32), "missing set envelope")
        log = root / "logs" / "asset"
        log.write_bytes(b"logs" * 16)
        inspect(root, record, "copy digest")
        log.write_bytes(b"authority")
        files["logs"]["asset"] = fingerprint(log.read_bytes())
        inspect(root, record, "private fixture file")
        marker = json.loads(ESTATE.read_bytes())["marker"].encode()
        log.write_bytes(b"x" * (BLOCK - 1) + marker)
        files["logs"]["asset"] = fingerprint(log.read_bytes())
        inspect(root, record, "protected fixture marker")
        log.write_bytes(b"clean")
        files["logs"]["asset"] = fingerprint(log.read_bytes())
        files["logs"]["missing"] = fingerprint(b"missing")
        inspect(root, record, "missing copy")
        del files["logs"]["missing"]
        (root / "logs" / "extra").write_bytes(b"extra")
        inspect(root, record, "unlisted copy")
    print("E14 ordinary_inventory_controls assertions=8")


if __name__ == "__main__":
    main()
