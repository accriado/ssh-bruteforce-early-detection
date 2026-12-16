"""Extract flows from the REAL Cowrie honeypot campaigns (development + adaptation +
calibration splits only -- the sealed 120-campaign test split is never touched here)
using the thesis's own extractor (src/extract_ssh_pcap.py, ssh-payload-flow-v0.2),
and tags each flow with campaign_id / split / label so the v6 detector (trained
entirely on the synthetic multi-tool lab, never on Cowrie) can be evaluated against
genuine honeypot traffic as an external test.
"""
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, "src")
from extract_ssh_pcap import extract, FEATURES  # noqa: E402

ROOT = Path(".")
GROUPS = [
    ("development", ROOT / "lab/cowrie_docker/development_runs_stage36"),
    ("adaptation", ROOT / "lab/cowrie_docker/partition_runs_stage37/adaptation"),
    ("calibration", ROOT / "lab/cowrie_docker/partition_runs_stage37/calibration"),
]
PORT = 2222  # Cowrie's SSH listener in this lab (confirmed from reference_audit.json)

OUT_CSV = ROOT / "data/cowrie_real_external_dev_adapt_calib.csv"
OUT_REPORT = ROOT / "reports/cowrie_real_external_extraction_report.json"


def main():
    all_rows = []
    campaign_summaries = []

    for split_name, split_dir in GROUPS:
        if not split_dir.exists():
            print(f"AVISO: no existe {split_dir}, se omite")
            continue
        run_dirs = sorted([d for d in split_dir.iterdir() if d.is_dir() and (d / "reference_audit.json").exists()])
        for run_dir in run_dirs:
            audit = json.loads((run_dir / "reference_audit.json").read_text(encoding="utf-8"))
            pcap_path = run_dir / "evidence" / "traffic.pcap"
            if not pcap_path.exists():
                print(f"AVISO: sin pcap en {run_dir}, se omite")
                continue

            tmp_csv = run_dir / "_tmp_flows.csv"
            tmp_audit = run_dir / "_tmp_extract_audit.json"
            try:
                ext_report = extract(str(pcap_path), str(tmp_csv), ports=(PORT,))
            except Exception as e:
                print(f"ERROR extrayendo {run_dir}: {e}")
                continue
            tmp_audit.write_text(json.dumps(ext_report, indent=2), encoding="utf-8")

            label_binary = int(audit.get("scenario_class", 0))
            cid = audit.get("run_id", run_dir.name)
            n_flows_this = 0
            if tmp_csv.exists():
                with open(tmp_csv, newline="", encoding="utf-8") as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        out_row = {k: row.get(k, "") for k in ["flow_id", "start_utc", "end_utc", "src_ip", "src_port", "dst_ip", "dst_port"]}
                        out_row.update({k: row[k] for k in FEATURES})
                        out_row["campaign_id"] = cid
                        out_row["split"] = split_name
                        out_row["role"] = audit.get("role", "")
                        out_row["family"] = audit.get("family", "")
                        out_row["label_binary"] = label_binary
                        all_rows.append(out_row)
                        n_flows_this += 1
                tmp_csv.unlink()
            tmp_audit.unlink(missing_ok=True)

            campaign_summaries.append({
                "campaign_id": cid, "split": split_name, "label_binary": label_binary,
                "role": audit.get("role", ""), "family": audit.get("family", ""),
                "flows_extracted": n_flows_this,
                "pcap_sha256": ext_report.get("pcap_sha256"),
            })
            print(f"[{split_name}] {cid}: {n_flows_this} flujos, label={label_binary}")

    if not all_rows:
        print("No se extrajo ningún flujo.")
        return

    fieldnames = list(all_rows[0].keys())
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_rows)

    report = {
        "total_flows": len(all_rows),
        "total_campaigns": len(campaign_summaries),
        "campaigns_by_split": {s: sum(1 for c in campaign_summaries if c["split"] == s) for s, _ in GROUPS},
        "label_distribution": {
            "attack_flows": sum(1 for r in all_rows if r["label_binary"] == 1),
            "benign_flows": sum(1 for r in all_rows if r["label_binary"] == 0),
        },
        "campaigns": campaign_summaries,
        "note": "Extraído con src/extract_ssh_pcap.py (ssh-payload-flow-v0.2), puerto 2222. "
                "Solo development+adaptation+calibration; la particion de prueba (120 campañas) NO fue abierta.",
    }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nGuardado: {OUT_CSV} ({len(all_rows)} flujos, {len(campaign_summaries)} campañas)")
    print(f"Reporte: {OUT_REPORT}")


if __name__ == "__main__":
    main()
