"""Synthetic controls for the browser log reader. No browser or service is started."""
from pathlib import Path
import json
import tempfile
import unittest

from exercise import check_log


class LogReview(unittest.TestCase):
    def test_complete_run_and_refusals(self):
        def row(path, status):
            return dict(method="POST" if path.startswith("/v1/") else "GET",
                        path=path, status=status, cache="no-store", referrer=None)

        people = [dict(name="fixture_one", password="sample-one-only"), dict(name="fixture_two", password="sample-two-only")]
        stream = [row("/", 200), row("/assets/app.js", 200), row("/v1/operations", 401)]
        for _ in people:
            stream += [row("/v1/auth/access", 202), row("/v1/auth/access", 200),
                       row("/v1/operations", 200), row("/v1/operations", 200),
                       row("/v1/auth/logout", 204), row("/", 200), row("/v1/operations", 401)]
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp).resolve() / "synthetic.jsonl"
            def review(records):
                file.write_bytes(b"".join(json.dumps(r).encode() + b"\n" for r in records))
                return check_log(file, people)
            self.assertEqual(review(stream)["requests"], 17)
            with self.assertRaises(ValueError):
                review(stream[:-1])
            for patch in ({"referrer": "old"}, {"path": "/?value=fixture_one"}, {"path": "/v1/legacy"},
                          {"cache": "public"}, {"detail": "sample-two-only"}, {"query": ""}):
                with self.assertRaises(ValueError):
                    review([dict(stream[0], **patch), *stream[1:]])


if __name__ == "__main__":
    unittest.main()
