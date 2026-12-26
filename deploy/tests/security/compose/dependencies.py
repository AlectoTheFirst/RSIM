"""Check the exact project and dependency selection without starting an engine."""
import copy
import importlib.util
import json
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch
from subprocess import CompletedProcess

spec = importlib.util.spec_from_file_location("pilot", Path(__file__).resolve().parents[3] / "compose/pilot.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


class Dependencies(TestCase):
    def setUp(self):
        self.services = {name: {} for name in pilot.ROLES}
        self.db = self.services["postgres"]
        self.db.update(image="fixture/pg@sha256:" + "a" * 64, user="999:999",
                       volumes=[dict(source="/fixture/data", target="/data", read_only=False)])
        self.services["api"]["depends_on"] = {"postgres": {"condition": "service_healthy"}}
        self.services["collector"]["depends_on"] = {"postgres": {"condition": "service_healthy"}}
        self.services["verify-api"]["depends_on"] = {"recovery-postgres": {"condition": "service_healthy"}}
        self.services["verifier"]["depends_on"] = {"verify-api": {"condition": "service_healthy"}}
        self.info = dict(Id="b" * 64, RestartCount=0,
                         Config=dict(Labels={"com.docker.compose.project": "pilot",
                                             "com.docker.compose.service": "postgres"},
                                     User=self.db["user"], Image=self.db["image"]),
                         HostConfig=dict(ReadonlyRootfs=True),
                         Mounts=[dict(Type="bind", Source="/fixture/data", Destination="/data", RW=True)],
                         State=dict(Running=True, Status="running", Health=dict(Status="healthy")))

    def dependencies(self, *roles):
        doc = {"services": copy.deepcopy(self.services)}
        checked = pilot.podman_dependencies(doc, "pilot", roles)
        return checked, doc["services"]

    def inspect(self, token, info):
        return patch.object(pilot.subprocess, "run", side_effect=[
            CompletedProcess([], 0, stdout=token.encode()),
            CompletedProcess([], 0, stdout=json.dumps([info]).encode())])

    def test_database_survives_role_selection(self):
        checked, db = self.dependencies("postgres")
        self.assertEqual(checked, {})
        for role in ("api", "collector"):
            with self.inspect(self.info["Id"], self.info):
                checked, selected = self.dependencies(role)
            self.assertEqual(checked, {"postgres": self.info["Id"]})
            self.assertEqual(selected, db)
            self.assertNotIn("depends_on", selected[role])

    def test_independent_reader_and_primary(self):
        self.services["verifier"]["depends_on"]["verify-api"]["condition"] = "service_started"
        with patch.object(pilot, "podman_service", return_value=self.info["Id"]) as inspect:
            checked, selected = self.dependencies("verify-api", "verifier")
        self.assertEqual(checked, {"recovery-postgres": self.info["Id"]})
        inspect.assert_called_once_with("pilot", "recovery-postgres", {}, dependency=True)
        self.assertEqual(selected["verifier"]["depends_on"], {"verify-api": {"condition": "service_started"}})
        self.assertNotIn("depends_on", selected["verify-api"])

    def test_refuses_unavailable_or_changed_dependency(self):
        token = self.info["Id"]
        for ids in ("", token + "\n" + token, "c" * 64):
            with self.inspect(ids, self.info), self.assertRaises(pilot.Refused):
                self.dependencies("api")
        for path, value in [(("State", "Health", "Status"), "starting"), (("State", "Running"), False),
                            (("Config", "User"), "0:0"), (("Config", "Image"), "other"),
                            (("Config", "Labels", "com.docker.compose.project"), "another"),
                            (("Mounts", 0, "RW"), False), (("Mounts", 0, "Source"), "/other"),
                            (("RestartCount",), 1)]:
            data = copy.deepcopy(self.info)
            node = data
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.inspect(token, data), self.assertRaises(pilot.Refused):
                self.dependencies("collector")


if __name__ == "__main__":
    main()
