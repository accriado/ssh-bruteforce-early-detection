"""Labeling script for v6 multi-client flows -- FIXED matching.

Same inputs/outputs as label_v6_flows.py (flows.csv + manifest.jsonl + auth.log
-> flows_labeled.csv + dataset_ssh_v6_final.csv + labeling_report.json), but
fixes a mislabeling bug in the original: when a flow fell inside the padded
(+-2.5s) time window of MORE THAN ONE scenario (which happens whenever two
scenarios run less than 5s apart -- true for essentially every consecutive
pair in this dataset), the original picked the FIRST scenario in manifest
order, not the closest one. That silently mislabeled flows to an adjacent
scenario (observed concretely: a flow matching the SFTP scenario's window to
the millisecond was instead labeled brute_force_ncrack, because Ncrack's
padded window also reached it and Ncrack was listed first).

Fix: among all scenarios whose padded window contains the flow, pick the one
whose UNPADDED window is closest to the flow in time (by distance from the
flow's midpoint to the scenario's [start, end] interval). Exact port matches
(attempts with explicit ports, e.g. individual Paramiko attempts) still take
priority and are unchanged -- they were never ambiguous.
"""
import csv
import datetime
import json
import re
from pathlib import Path

def parse_utc(ts_str):
    return datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def _interval_distance(f_mid, s_start, s_end):
    if f_mid < s_start:
        return (s_start - f_mid).total_seconds()
    if f_mid > s_end:
        return (f_mid - s_end).total_seconds()
    return 0.0


def label_flows(evidence_dir, out_suffix="_fixed"):
    evidence_dir = Path(evidence_dir)
    flows_path = evidence_dir / "flows.csv"
    manifest_path = evidence_dir / "manifest.jsonl"
    out_labeled = evidence_dir / f"flows_labeled{out_suffix}.csv"
    out_report = evidence_dir / f"labeling_report{out_suffix}.json"

    with open(flows_path, "r", encoding="utf-8") as f:
        flows = list(csv.DictReader(f))

    manifest_lines = [json.loads(line) for line in manifest_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    scenarios = [l for l in manifest_lines if "scenario" in l]
    for sc in scenarios:
        sc["_start"] = parse_utc(sc["start_utc"])
        sc["_end"] = parse_utc(sc["end_utc"])

    labeled_rows = []
    unmatched_flows = []
    changed_vs_firstmatch = 0
    tol = datetime.timedelta(seconds=2.5)

    for flow in flows:
        f_start = parse_utc(flow["start_utc"])
        f_end = parse_utc(flow["end_utc"])
        f_mid = f_start + (f_end - f_start) / 2
        f_sport = int(flow["src_port"])

        matched_scenario = None

        # 1) Exact port match on individual attempts -- unambiguous, unchanged.
        for sc in scenarios:
            for att in sc.get("attempts", []):
                if "source" in att and len(att["source"]) == 2 and att["source"][1] == f_sport:
                    matched_scenario = sc
                    break
            if matched_scenario:
                break

        # 2) Fallback: among ALL scenarios whose padded window contains the
        #    flow, pick the one closest in time (not the first in list order).
        first_match_for_comparison = None
        if matched_scenario is None:
            candidates = []
            for sc in scenarios:
                if (sc["_start"] - tol) <= f_start and f_end <= (sc["_end"] + tol):
                    if first_match_for_comparison is None:
                        first_match_for_comparison = sc
                    dist = _interval_distance(f_mid, sc["_start"], sc["_end"])
                    candidates.append((dist, sc))
            if candidates:
                candidates.sort(key=lambda x: x[0])
                matched_scenario = candidates[0][1]
                if matched_scenario is not first_match_for_comparison:
                    changed_vs_firstmatch += 1

        if matched_scenario:
            target_class = matched_scenario.get("target_class", "unknown")
            is_attack = 1 if target_class == "positive" else 0
            row = dict(flow)
            row["campaign_id"] = matched_scenario.get("campaign_id", "camp_001")
            row["scenario"] = matched_scenario["scenario"]
            row["tool"] = matched_scenario["tool"]
            row["cadence"] = matched_scenario.get("cadence", "normal")
            row["label_class"] = target_class
            row["label_binary"] = is_attack
            labeled_rows.append(row)
        else:
            row = dict(flow)
            row["campaign_id"] = "control_unassigned"
            row["scenario"] = "unassigned_or_probe"
            row["tool"] = "unknown"
            row["cadence"] = "unknown"
            row["label_class"] = "unassigned"
            row["label_binary"] = 0
            unmatched_flows.append(row)
            labeled_rows.append(row)

    priority_cols = ["flow_id", "campaign_id", "scenario", "tool", "cadence", "label_binary", "label_class"]
    other_cols = [c for c in labeled_rows[0].keys() if c not in priority_cols]
    fieldnames = priority_cols + other_cols

    with open(out_labeled, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(labeled_rows)

    project_root = evidence_dir.parents[2] if len(evidence_dir.parents) >= 3 else evidence_dir.parent
    data_dir = project_root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    out_master_csv = data_dir / "dataset_ssh_v6_final_corregido.csv"
    with open(out_master_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(labeled_rows)

    summary = {
        "total_flows": len(flows),
        "labeled_flows": len(labeled_rows),
        "unmatched_flows": len(unmatched_flows),
        "attack_flows": sum(1 for r in labeled_rows if r["label_binary"] == 1),
        "benign_flows": sum(1 for r in labeled_rows if r["label_binary"] == 0),
        "total_campaigns": len(set(r["campaign_id"] for r in labeled_rows)),
        "flows_reasigned_vs_primer_match": changed_vs_firstmatch,
        "flows_by_scenario": {},
        "flows_by_tool": {},
    }
    for r in labeled_rows:
        sc = r["scenario"]
        summary["flows_by_scenario"][sc] = summary["flows_by_scenario"].get(sc, 0) + 1
        tool = r["tool"]
        summary["flows_by_tool"][tool] = summary["flows_by_tool"].get(tool, 0) + 1

    out_report.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "lab/local/evidence_v6"
    label_flows(path)
