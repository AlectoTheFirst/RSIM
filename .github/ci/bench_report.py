"""Compare one named measurement across two sets of isolated benchmark logs."""

import argparse
import json
from pathlib import Path
import statistics

METRICS = {"time": {"us"}, "heap": {"peak_bytes", "held_bytes", "peak_delta", "held_delta"}}


def fields(line):
    return dict(word.split("=", 1) for word in line.split() if "=" in word)


def compare(label, metric, before, after):
    reference = None
    arms = []
    for paths in (before, after):
        samples = []
        for path in paths:
            lines = Path(path).read_text().splitlines()
            headers = [fields(line) for line in lines if line.startswith("bench=")]
            if len(headers) != 1:
                raise ValueError(f"{path} must contain one benchmark process")
            meta = headers[0]
            mode = meta["mode"]
            if (metric not in METRICS.get(mode, ()) or meta["sampled"] != "false"
                    or meta["counted"] != str(mode == "heap").lower()):
                raise ValueError(f"{path} has incompatible instrumentation for {metric}")
            rows = [fields(line) for line in lines if line.startswith(label + " ")]
            if not rows:
                raise ValueError(f"{path} has no {label} measurements")
            for row in rows:
                # Match the workload and result counts as well as the instrumentation.
                control = {k: meta[k] for k in ("bench", "mode", "fixture", "profile",
                           "available_threads", "rayon_threads", "bgp_metrics")}
                control["workload"] = {k: v for k, v in row.items()
                                       if k not in METRICS[mode] and k != "heap_start"}
                if reference is not None and reference != control:
                    raise ValueError(f"{path} differs in workload or instrumentation")
                reference = control
                samples.append({"revision": meta["revision"], "order": int(meta["order"]),
                                "value": int(row[metric])})
        arms.append({"samples": samples, "median": statistics.median(s["value"] for s in samples)})
    return {"control": reference, "metric": metric, "before": arms[0], "after": arms[1]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("label")
    parser.add_argument("metric", choices=sorted(set.union(*METRICS.values())))
    parser.add_argument("--before", nargs="+", required=True)
    parser.add_argument("--after", nargs="+", required=True)
    args = parser.parse_args()
    print(json.dumps(compare(**vars(args)), indent=2))
