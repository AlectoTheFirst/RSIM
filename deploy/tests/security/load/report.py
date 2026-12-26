"""Reduce redacted measurements without granting release approval."""
from pathlib import Path
import argparse
from hashlib import sha256
import json
import math
import sys
from workload import DIGEST, KINDS, PHASES, require, write


def quantiles(data):
    ordered = sorted(data)
    require(ordered and all(type(n) is int and n >= 0 for n in ordered))
    return {"p" + str(p): ordered[math.ceil(p * len(ordered) / 100) - 1] for p in (50, 95, 99)}


def positive(*values):
    require(all(type(v) is int and v > 0 for v in values))


def queue(q):
    n = q["events"]
    positive(n, q["encoded_bytes"], q["append_us"], q["drain_us"], q["append_wal"], q["drain_wal"])
    require(q["version"] == 1 and n == 2 * len(q["commit_us"]) and n >= 1024
            and q["full_refused"] is True and q["unconfirmed"] == 0)
    require(all(0 <= decision <= both for decision, both in q["commit_us"]))
    require(len(q["tables"]) == len(q["indexes"]) == 3)
    positive(*q["tables"], *q["indexes"])
    heap = max(q["tables"]) - q["tables"][0]
    index = max(q["indexes"]) - q["indexes"][0]
    wal = q["append_wal"] + q["drain_wal"]
    positive(heap, index)
    return dict(events=n, postgres=q["postgres"], encoded_bytes=q["encoded_bytes"],
                heap_growth=heap, index_growth=index, wal=wal, event_bytes=math.ceil(q["encoded_bytes"] / n),
                physical_per_event=math.ceil((heap + index + wal) / n),
                append_eps=n * 1_000_000 // q["append_us"], drain_eps=n * 1_000_000 // q["drain_us"],
                reserve_us=quantiles(x[0] for x in q["commit_us"]),
                two_commits_us=quantiles(x[1] for x in q["commit_us"]))


def store(s):
    require((s["version"], s["routers"], s["endpoints"]) == (1, 10000, 50000))
    positive(s["full_us"], s["unchanged_us"], s["incremental_us"], s["cold_open_us"],
             s["files"], s["peak_process_bytes"], s["store_bytes"], s["allocated_bytes"])
    require(s["full_parts"] == 49 and s["changed_parts"] == 1 and len(s["sparse"]) == 24)
    require(all(0 < x["parts"] <= 2 and x["bytes"] > 0 for x in s["sparse"]))
    return {**{k: s[k] for k in ("routers", "endpoints", "files", "full_us", "unchanged_us",
                               "incremental_us", "cold_open_us", "request_limit_bytes",
                               "table_budget_bytes", "peak_process_bytes", "store_bytes", "allocated_bytes")},
            "sparse_us": quantiles(x["us"] for x in s["sparse"]),
            "sparse_bytes": quantiles(x["bytes"] for x in s["sparse"]),
            "sparse_parts": quantiles(x["parts"] for x in s["sparse"])}


def workload(t):
    positive(t["start_ns"], t["end_ns"], t["seconds"], t["rate"], t["workers"], t["elapsed_us"])
    require(t["end_ns"] > t["start_ns"] and t["version"] == 1)
    n = len(t["samples"])
    require(n == t["seconds"] * t["rate"])
    times = {key: [] for key in KINDS}
    for kind, us, size, status in t["samples"]:
        require(status == (403 if kind == "denial" else 200))
        positive(us, size)
        times[kind].append(us)
    return dict(count=n, latency_us=quantiles(item[1] for item in t["samples"]),
                by_kind_us={k: quantiles(v) for k, v in times.items()},
                completed_per_second=n * 1_000_000 / t["elapsed_us"])


def capacity(measured, observed):
    names = ("events_per_second", "bytes_per_second", "peak_outstanding", "retry_slots",
             "maintenance_delay_s", "dead_tuple_bytes", "observed_high_water_bytes",
             "dedicated_journal_bytes", "largest_drill_bytes", "allocated_queue_bytes", "allocated_slots")
    positive(*(observed[k] for k in names))
    seconds = 3600 + observed["maintenance_delay_s"]
    slots = observed["events_per_second"] * seconds + observed["retry_slots"] + observed["peak_outstanding"]
    physical = max(measured["physical_per_event"], measured["event_bytes"],
                   math.ceil(observed["bytes_per_second"] / observed["events_per_second"]))
    needed = max(observed["observed_high_water_bytes"], slots * physical + observed["dead_tuple_bytes"])
    emergency = observed["peak_outstanding"] * physical + observed["largest_drill_bytes"]
    return dict(minimum_queue_bytes=needed, minimum_slots=slots, minimum_separate_journal_bytes=emergency,
                fits=needed <= observed["allocated_queue_bytes"] and slots <= observed["allocated_slots"]
                and emergency <= observed["dedicated_journal_bytes"])


def profile(data, label):
    runs = {phase: data[phase] for phase in PHASES}
    base = runs["control"]
    require(all(r["phase"] == phase and r["profile"] == label for phase, r in runs.items()))
    for key in ("hardware", "fixture", "workload", "revision", "rate", "workers", "seconds", "control_build"):
        require(all(r[key] == base[key] for r in runs.values()))
    require(len({runs[k]["deployment"] for k in PHASES if k != "control"}) == 1)
    require(base["deployment"] != runs["durable"]["deployment"])
    for r in runs.values():
        require(all(DIGEST.fullmatch(r[k]) and int(r[k], 16)
                    for k in ("hardware", "fixture", "workload", "deployment", "control_build")))
    proof = data["observations"]
    require(proof["deployment"] == runs["durable"]["deployment"] and proof["revision"] == base["revision"])
    timing = {k: workload(r) for k, r in runs.items()}
    cost = {k: timing["durable"]["latency_us"][k] - timing["control"]["latency_us"][k] for k in ("p95", "p99")}
    queue_sample = queue(data["queue"])
    expected = capacity(queue_sample, proof)
    bounds = {"physical": expected["fits"], "audit_overhead": cost["p95"] <= 5000 and cost["p99"] <= 10000,
              "throughput": all(t["completed_per_second"] >= base["rate"] for t in timing.values())}
    for key in ("sink_disabled", "ordinary_restart", "capacity_refusal", "receipt_reconciliation",
                "sparse_matches_reference", "control_is_test_only", "independent_receiver"):
        bounds[key] = proof[key] is True
    bounds["durability"] = proof["lost_commits"] == proof["missing_outcomes"] == 0
    bounds["drain"] = proof["drain_events_per_second"] > proof["events_per_second"]
    positive(proof["incident_s"], proof["cut_s"], proof["observation_s"], proof["read_s"],
             proof["writer_s"], proof["verification_s"], proof["conversion_s"], proof["collection_s"],
             proof["provider_calls"], proof["peak_bytes"], proof["limit_bytes"], proof["headroom_bytes"],
             proof["plaintext_bytes"], proof["retained_bytes"], proof["full_build_us"], proof["incremental_build_us"])
    require(proof["observation_s"] <= proof["cut_s"] <= proof["incident_s"] <= proof["read_s"] <= proof["writer_s"])
    for key, phase in (("backup", "overlap"), ("restore", "overlap"), ("rotation", "overlap"),
                       ("disconnected", "outage")):
        start, end = proof[key + "_ns"]
        require(start < end)
        bounds[key] = max(start, runs[phase]["start_ns"]) < min(end, runs[phase]["end_ns"])
    bounds["memory"] = proof["peak_bytes"] + proof["headroom_bytes"] <= proof["limit_bytes"]
    cut_age = proof["incident_s"] - proof["cut_s"]
    read = proof["read_s"] - proof["incident_s"]
    publish = proof["writer_s"] - proof["incident_s"]
    bounds.update(cut_age=cut_age <= 7200, verification=proof["verification_s"] <= 2700,
                  reads=read <= 14400, exclusive=publish <= 28800)
    return dict(profile=label, revision=base["revision"], workload=timing, audit_overhead_us=cost,
                queue=queue_sample, capacity=expected, collection=store(data["store"]),
                cut_age_s=cut_age, alert_at_105_minutes=cut_age >= 6300, authenticated_read_s=read,
                observation_age_s=proof["incident_s"] - proof["observation_s"], exclusive_publication_s=publish,
                storage_factor=proof["retained_bytes"] / proof["plaintext_bytes"],
                measured={k: proof[k] for k in ("provider_calls", "peak_bytes", "conversion_s",
                                                "collection_s", "full_build_us", "incremental_build_us")},
                checks=bounds, failed=[k for k, ok in bounds.items() if not ok])


def reduce(root, component):
    names = ["queue", "store"] if component else ["queue", "store", "observations", *PHASES]
    out = {}
    refs = {}
    sources = {}
    for label in (["component"] if component else ["compose", "helm"]):
        data = {}
        for name in names:
            key = f"{label}/{name}.json"
            path = root / key
            require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 256 << 20)
            raw = path.read_bytes()
            refs[key] = sha256(raw).hexdigest()
            data[name] = json.loads(raw)
        if component:
            out[label] = dict(queue=queue(data["queue"]), store=store(data["store"]))
        else:
            out[label] = profile(data, label)
            sources[label] = (out[label]["revision"], data["durable"]["fixture"])
    if not component:
        require(sources["compose"] == sources["helm"] and refs["compose/durable.json"] != refs["helm/durable.json"])
    return dict(scope="component" if component else "profiles", evidence=refs, results=out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--component", action="store_true")
    args = parser.parse_args()
    try:
        result = reduce(args.input, args.component)
        write(args.output, result)
        if any(record.get("failed") for record in result["results"].values()):
            sys.exit("Measured bounds missed. Hold certification.")
    except Exception:
        sys.exit("Incomplete or inconsistent measurements. Hold certification.")
