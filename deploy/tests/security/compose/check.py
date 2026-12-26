"""Static contract tests. Optionally read the normalized engine output from stdin."""
from dataclasses import replace
from pathlib import Path
import copy
import json
import subprocess
import sys

from fence import Stamp, Writer, check_writer
from preflight import Mount, Refused, check_mapping, match_mount, mount_fields

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[3]
SERVICES = {
    "live": {"api", "collector", "rotation", "prune", "demo-seed", "grant-admin", "migrator",
             "git", "webhook", "backup", "audit"},
    "recovery": {"restore", "verify-api", "verifier", "key-release"},
    "conversion": {"converter"},
}
WRITERS = {"collector", "prune", "rotation", "restore", "converter", "demo-seed"}
READERS = {"api", "verify-api", "backup"}
KEYS = {"api", "collector", "rotation", "git", "audit", "webhook", "backup",
        "key-release", "verify-api", "demo-seed", "converter"}
REMOTE = {"verifier", "key-release"}
BIN = "/usr/local/bin/rsim-pilot"
PROFILE = "/etc/rsim/profile.json"
CHECKS = 0


def require(condition, label):
    global CHECKS
    if not condition:
        raise AssertionError(label)
    CHECKS += 1


def refused(label, action):
    try:
        action()
    except Refused as reason:
        require(str(reason) == label, "wrong refusal")
        return
    raise AssertionError(label)


def parse(text):
    # Use the same safe YAML loader for source and normalized Compose output.
    script = "puts JSON.generate(YAML.safe_load(STDIN.read, aliases:true))"
    proc = subprocess.run(["ruby", "-ryaml", "-rjson", "-e", script],
                          input=text, capture_output=True, timeout=10)
    if proc.returncode:
        raise AssertionError("invalid YAML")
    return json.loads(proc.stdout)


def wanted(role, domain, server):
    paths = {PROFILE: ("control", f"{domain}/{role}/profile.json"),
             "/run/rsim/control": ("control", f"{domain}/{role}/control"),
             "/run/rsim/proof": ("control", f"{domain}/{role}/proof")}
    if server:
        paths["/var/lib/postgresql/data"] = ("data", f"{domain}/postgres/data")
        paths["/run/rsim/tls"] = ("private", f"{domain}/postgres/tls")
        paths["/etc/rsim/pg_hba.conf"] = ("source", f"{domain}.hba")
        paths["/etc/rsim/postgresql.conf"] = ("source", "postgresql.conf")
        return paths
    if role not in REMOTE:
        paths["/run/rsim/db"] = ("private", f"{domain}/{role}/db")
    if role in KEYS or role == "verifier":
        material = "client" if role == "verifier" else "keys"
        paths["/run/rsim/" + material] = ("private", f"{domain}/{role}/{material}")
    if role in WRITERS:
        paths["/var/lib/rsim/store"] = ("data", f"{domain}/writers/{role}/store")
        paths["/var/lib/rsim/fence"] = ("data", f"{domain}/fence")
    if role in READERS:
        paths["/var/lib/rsim/store"] = ("data", f"{domain}/store")
    if role in {"backup", "key-release"}:
        paths["/var/lib/rsim/archive"] = ("data", f"{domain}/archive")
    if role == "converter":
        paths["/var/lib/rsim/legacy"] = ("data", "conversion/legacy")
    return paths


def mounts(service, role, domain, server, rendered):
    required = wanted(role, domain, server)
    rows = service["volumes"]
    require(len(rows) == len(required) and {r["target"] for r in rows} == set(required),
            "mount scope")
    for item in rows:
        target = item["target"]
        root, relative = required[target]
        if root == "source":
            source = str(HERE / relative) if rendered else "./deploy/tests/security/compose/" + relative
        else:
            prefix = "/fixture/" + root if rendered else "${RSIM_" + root.upper() + "_ROOT:?}"
            source = prefix + "/" + relative
        require(item["type"] == "bind" and item["source"] == source, "mount source")
        bind = item.get("bind", {})
        # Some normalized formats omit the false zero value.
        require(bind.get("create_host_path", False if rendered else None) is False,
                "directory creation")
        writable = (server and target == "/var/lib/postgresql/data" or
                    role in WRITERS and target == "/var/lib/rsim/store" or
                    role == "backup" and target == "/var/lib/rsim/archive")
        require(item.get("read_only", False) is not writable, "mount access")


def client(service, name, database):
    login = {"demo-seed": "collector", "verify-api": "api"}.get(name, name.replace("-", "_"))
    if name in REMOTE:
        require(not service.get("environment"), "indirect client")
        return
    env = {"RSIM_INVENTORY_URL": f"postgresql://rsim_{login}@{database}:5432/rsim?sslmode=require",
           "RSIM_INVENTORY_CA_FILE": "/run/rsim/db/ca.pem",
           "RSIM_INVENTORY_PASSWORD_FILE": "/run/rsim/db/password"}
    if name == "backup":
        env["PGPASSFILE"] = "/run/rsim/db/dump.pgpass"
    require(service["environment"] == env, "credential scope")
    require(service["depends_on"][database]["condition"] == "service_healthy", "readiness")


def validate(doc, rendered=False):
    require(not doc.get("volumes") and not doc.get("secrets"), "global storage")
    uids = set()
    seen = set()
    nets = set()
    for domain, group in SERVICES.items():
        pg = "postgres" if domain == "live" else domain + "-postgres"
        for name in sorted(group | {pg}):
            service = doc["services"][name]
            seen.add(name)
            server = name == pg
            role = "postgres" if server else name
            family = "PG" if server else "PILOT"
            expected = ("${RSIM_" + family + "_REPOSITORY:?}@sha256:${RSIM_" + family + "_DIGEST:?}")
            if rendered:
                expected = "fixture.invalid/" + family.lower() + "@sha256:" + ("a" if server else "b") * 64
            require(service["image"] == expected and service["pull_policy"] == "never", "image pin")
            require(service["entrypoint"] == [BIN] and
                    service["command"] == ["run", "--role", role, "--profile", PROFILE],
                    "launcher")
            require(service.get("profiles") and service["read_only"] is True, "explicit profile")
            require(not any(service.get(k) for k in ("privileged", "cap_add", "devices", "build",
                        "env_file", "volumes_from", "pid", "ipc", "extra_hosts")), "privileges")
            require(service["cap_drop"] == ["ALL"] and
                    service["security_opt"] == ["no-new-privileges:true"], "privileges")
            require(service["ulimits"]["core"] == {"soft": 0, "hard": 0} and
                    service["logging"]["driver"] == "none", "copy protection")
            uid, gid = map(int, service["user"].split(":"))
            require(uid > 0 and gid > 0, "root user")
            if server:
                require(service["environment"] == {"PGDATA": "/var/lib/postgresql/data"},
                        "no automatic bootstrap")
                expected_nets = {"db-" + member for member in group - REMOTE}
                if domain != "conversion":
                    expected_nets.add("db-authority" if domain == "live" else "db-recovery-authority")
            else:
                require(uid not in uids and uid != 999, "role UID")
                uids.add(uid)
                client(service, name, pg)
                expected_nets = set() if name in REMOTE else {"db-" + name}
                if name in {"verifier", "verify-api"}:
                    expected_nets.add("verification")
            if server or name in {"api", "verify-api", "collector", "audit", "webhook"}:
                require(service["healthcheck"]["test"] ==
                        ["CMD", BIN, "ready", "--role", role, "--profile", PROFILE], "ready")
            require(set(service.get("networks", {})) == expected_nets, "network isolation")
            require(service.get("network_mode") == ("none" if name == "key-release" else None),
                    "network mode")
            nets.update(expected_nets)
            if name == "api":
                ports = service["ports"]
                if rendered:
                    require(len(ports) == 1 and ports[0]["host_ip"] == "127.0.0.1" and
                            str(ports[0]["published"]) == "8787" and ports[0]["target"] == 8787,
                            "API ingress")
                else:
                    require(ports == ["127.0.0.1:8787:8787"], "API ingress")
            else:
                require(not service.get("ports"), "private service")
            mounts(service, role, domain, server, rendered)
    require(set(doc["services"]) == seen and set(doc["networks"]) == nets, "topology")
    require(all(v["internal"] is True for v in doc["networks"].values()), "egress")


def postgres():
    options = dict(line.split(" = ") for line in (HERE / "postgresql.conf").read_text().splitlines()
                   if line and not line.startswith("#"))
    for name in ("ssl", "fsync", "synchronous_commit", "full_page_writes"):
        require(options[name] == "on", name)
    require(options["ssl_min_protocol_version"] == "'TLSv1.2'" and
            options["hba_file"] == "'/etc/rsim/pg_hba.conf'" and
            options["ssl_key_file"] == "'/run/rsim/tls/server.key'" and
            options["ssl_cert_file"] == "'/run/rsim/tls/server.pem'", "server TLS")
    for domain, group in SERVICES.items():
        roles = {"rsim_" + role.replace("-", "_") for role in group - REMOTE - {"demo-seed", "verify-api"}}
        if domain == "live":
            roles.update(("rsim_authority", "rsim_dump"))
        if domain == "recovery":
            roles.update(("rsim_authority", "rsim_api"))
        rules = [line.split() for line in (HERE / (domain + ".hba")).read_text().splitlines()
                 if line and not line.startswith("#")]
        require(len(rules) == 4 and rules[0] == ["local", "all", "all", "reject"] and
                rules[1] == ["hostnossl", "all", "all", "all", "reject"] and
                rules[3] == ["host", "all", "all", "all", "reject"], "TLS only")
        require(rules[2][:2] == ["hostssl", "rsim"] and set(rules[2][2].split(",")) == roles and
                rules[2][3:] == ["all", "scram-sha-256"], "SQL roles")


def storage():
    target = "/fixture/data/live/postgres"
    line = f"28 24 253:0 / {target} rw,nosuid,nodev,noexec - ext4 /dev/mapper/site rw"
    require(mount_fields(target, line) == (28, "253:0", "ext4", True), "mount shape")
    refused("dedicated mount", lambda: mount_fields(target, ""))
    refused("dedicated mount", lambda: mount_fields(target, line + "\n" + line))
    refused("filesystem root", lambda: mount_fields(target, line.replace(" / ", " /subdir ")))
    refused("nested mount", lambda: mount_fields(target, line+"\n"+line.replace(target, target+"/data")))
    good = Mount("11111111-1111-4111-8111-111111111111", target, 28, "253:0", "8:2",
                 "22222222-2222-4222-8222-222222222222", "ext4", True, 999, 999, 0o700)
    dm = "CRYPT-LUKS2-" + good.luks_uuid.replace("-", "") + "-site"
    match_mount(good, good)
    check_mapping(dm, good.luks_uuid, "0", "  type: LUKS2")
    for field, value in (("device", "8:2"), ("mount_id", 40), ("boot", "new"), ("backing", "8:3")):
        refused("mount identity", lambda: match_mount(good, replace(good, **{field: value})))
    refused("mapping suspended", lambda: check_mapping(dm, good.luks_uuid, "1", "type: LUKS2"))
    refused("mapping identity", lambda: check_mapping("plain", good.luks_uuid, "0", "type: LUKS2"))
    refused("mapping type", lambda: check_mapping(dm, good.luks_uuid, "0", "type: PLAIN"))


def fences():
    holder = Writer("install-a", "primary-a", "boot-a", "collector", "collector-a", 1)
    good = Stamp(holder, 10, 60_010, True, True, True, "collector-only")
    check_writer(holder, "collector-only", good, 60_009)
    for reason, stamp, now in (
        ("writer deadline", good, 60_010),
        ("writer deadline", replace(good, expires_ms=60_011), 40),
        ("writer identity", replace(good, holder=replace(holder, epoch=2)), 40),
        ("writer identity", replace(good, holder=replace(holder, primary="primary-b")), 40),
        ("previous writer", replace(good, prior_isolated=False), 40),
        ("independent watchdog", replace(good, watchdog_armed=False), 40),
        ("exclusive attachment", replace(good, sole_attachment=False), 40),
        ("egress policy", replace(good, egress_policy="unrestricted"), 40),
    ):
        refused(reason, lambda: check_writer(holder, "collector-only", stamp, now))


def altered(doc):
    for field, value, reason in (("networks", ["db-collector"], "network isolation"),
                                 ("environment", {"PGPASSWORD": "forbidden"}, "credential scope"),
                                 ("user", "0:0", "root user")):
        invalid = copy.deepcopy(doc)
        invalid["services"]["api"][field] = value
        try:
            validate(invalid)
        except AssertionError as error:
            require(str(error) == reason, "unexpected policy failure")
        else:
            raise AssertionError(reason)


if __name__ == "__main__":
    if sys.argv[1:] == ["--rendered"]:
        validate(parse(sys.stdin.buffer.read()), True)
        print("E05 rendered_compose", CHECKS, "assertions")
    else:
        require(len(sys.argv) == 1, "unexpected options")
        source = parse((PROJECT / "compose.yaml").read_bytes())
        validate(source)
        postgres()
        altered(source)
        print("E05 compose_policy", CHECKS, "assertions")
        before = CHECKS
        storage()
        print("E14 mount_contract", CHECKS - before, "assertions")
        before = CHECKS
        fences()
        print("E01 writer_contract", CHECKS - before, "assertions")
