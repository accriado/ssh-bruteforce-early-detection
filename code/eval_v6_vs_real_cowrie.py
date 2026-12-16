"""External validation: the v6 detector (trained ONLY on the synthetic multi-tool
lab) evaluated against REAL Cowrie honeypot traffic (development+adaptation+
calibration splits, 72 campaigns -- the sealed 120-campaign test split is not used).

No training happens here on the Cowrie data: this is a pure out-of-domain test of
the models already fit on data/dataset_ssh_v6_final.csv.
"""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                              precision_score, recall_score, roc_auc_score)

FEATURES_FLOW = [
    'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts',
    'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
    'Fwd Pkt Len Mean', 'Fwd Pkt Len Std',
    'Bwd Pkt Len Mean', 'Bwd Pkt Len Std',
    'Flow IAT Mean', 'Flow IAT Std',
    'Flow IAT Max', 'Flow IAT Min'
]


def metrics(y_true, y_pred, y_prob=None):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    out = {
        "Accuracy": accuracy_score(y_true, y_pred),
        "Precision": precision_score(y_true, y_pred, zero_division=0),
        "Recall": recall_score(y_true, y_pred, zero_division=0),
        "F1-Score": f1_score(y_true, y_pred, zero_division=0),
        "FPR": fp / (fp + tn) if (fp + tn) > 0 else 0.0,
        "TP": int(tp), "FP": int(fp), "TN": int(tn), "FN": int(fn),
    }
    if y_prob is not None and len(set(y_true)) > 1:
        out["ROC-AUC"] = roc_auc_score(y_true, y_prob)
    return out


def main():
    df = pd.read_csv("data/cowrie_real_external_dev_adapt_calib.csv")
    print(f"Flujos reales Cowrie (dev+adapt+calib): {len(df)} sobre {df['campaign_id'].nunique()} campañas")
    print(f"Distribución: {df['label_binary'].value_counts().to_dict()}")

    X = df[FEATURES_FLOW].fillna(0)
    y = df["label_binary"]

    # --- Baseline: detector trained on the ORIGINAL public 2018 dataset, if available ---
    results = {}

    # --- v6 flow-level model (trained on the synthetic multi-tool lab, label-fixed) ---
    rf_v6 = joblib.load("models/rf_detector_v6.joblib")
    prob_v6 = rf_v6.predict_proba(X)[:, 1]
    pred_v6 = (prob_v6 >= 0.5).astype(int)
    results["v6_flujo"] = metrics(y, pred_v6, prob_v6)

    # --- Episode-level: aggregate the 72 real campaigns the same way as v6 episodes ---
    df = df.copy()
    df["flow_prob_v6"] = prob_v6
    df["flow_pred_v6"] = pred_v6

    ep_rows = []
    for cid, g in df.groupby("campaign_id"):
        t_start = pd.to_datetime(g["start_utc"])
        t_end = pd.to_datetime(g["end_utc"])
        span_sec = max(0.001, (t_end.max() - t_start.min()).total_seconds())
        ep_rows.append({
            "campaign_id": cid,
            "split": g["split"].iloc[0],
            "label_binary": int(g["label_binary"].iloc[0]),
            "flow_count": len(g),
            "span_sec": span_sec,
            "mean_flow_duration": g["Flow Duration"].mean(),
            "mean_fwd_pkts": g["Tot Fwd Pkts"].mean(),
            "mean_bwd_pkts": g["Tot Bwd Pkts"].mean(),
            "total_fwd_bytes": g["TotLen Fwd Pkts"].sum(),
            "total_bwd_bytes": g["TotLen Bwd Pkts"].sum(),
            "bwd_bytes_per_flow": g["TotLen Bwd Pkts"].mean(),
            "mean_iat": g["Flow IAT Mean"].mean(),
            "max_bwd_bytes_single_flow": g["TotLen Bwd Pkts"].max(),
            "rf_flow_prob_mean": g["flow_prob_v6"].mean(),
            "rf_flow_alarm_ratio": g["flow_pred_v6"].mean(),
            "rf_flow_prob_max": g["flow_prob_v6"].max(),
        })
    ep_df = pd.DataFrame(ep_rows)

    FEATURES_EPISODE = [
        'flow_count', 'span_sec', 'mean_flow_duration',
        'mean_fwd_pkts', 'mean_bwd_pkts', 'total_fwd_bytes',
        'total_bwd_bytes', 'bwd_bytes_per_flow', 'mean_iat',
        'max_bwd_bytes_single_flow',
        'rf_flow_prob_mean', 'rf_flow_alarm_ratio', 'rf_flow_prob_max'
    ]
    rf_ep = joblib.load("models/rf_detector_episode_v6_deploy.joblib")
    Xe = ep_df[FEATURES_EPISODE].fillna(0)
    ye = ep_df["label_binary"]
    prob_ep = rf_ep.predict_proba(Xe)[:, 1]
    pred_ep = (prob_ep >= 0.5).astype(int)
    results["v6_episodio"] = metrics(ye, pred_ep, prob_ep)

    ep_df["pred"] = pred_ep
    breakdown = {}
    for split, g in ep_df.groupby("split"):
        pos = g[g.label_binary == 1]
        neg = g[g.label_binary == 0]
        breakdown[split] = {
            "n_ataque": len(pos), "detectados": int((pos.pred == 1).sum()) if len(pos) else 0,
            "n_legitimo": len(neg), "falsas_alarmas": int((neg.pred == 1).sum()) if len(neg) else 0,
        }

    print("\n=== Resultados vs. Cowrie real (dev+adapt+calib, 72 campañas) ===")
    for name, r in results.items():
        auc = r.get("ROC-AUC", float("nan"))
        print(f"{name}: F1={r['F1-Score']:.4f} FPR={r['FPR']:.4f} Recall={r['Recall']:.4f} AUC={auc}")

    print("\nDesglose por partición (nivel episodio):")
    for split, b in breakdown.items():
        print(f"  {split}: ataque {b['detectados']}/{b['n_ataque']} detectados, "
              f"legítimo {b['falsas_alarmas']}/{b['n_legitimo']} falsas alarmas")

    out = {
        "n_flows": len(df), "n_campaigns": int(df["campaign_id"].nunique()),
        "results": results, "breakdown_by_split": breakdown,
    }
    Path("reports/evaluacion_v6_vs_cowrie_real.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    ep_df.to_csv("data/cowrie_real_external_episodes.csv", index=False)
    print("\nGuardado: reports/evaluacion_v6_vs_cowrie_real.json y data/cowrie_real_external_episodes.csv")


if __name__ == "__main__":
    main()
