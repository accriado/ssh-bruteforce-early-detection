"""Extends eval_normalized_transfer.py to the episode/campaign level, and also
reports the ROC-AUC-optimal threshold (via Youden's J) alongside the default
0.5, since the first run showed AUC improved but the default 0.5 threshold
produced too many false alarms to be usable as-is.
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, recall_score, roc_auc_score, roc_curve
from sklearn.model_selection import GroupKFold

RAW_COUNT_BYTE_FEATURES = [
    'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
    'Fwd Pkt Len Mean', 'Fwd Pkt Len Std', 'Bwd Pkt Len Mean', 'Bwd Pkt Len Std',
]
NORM_FEATURES = ['dur_ratio', 'iat_mean_frac', 'iat_std_frac', 'iat_max_frac', 'iat_min_frac']
ALL_FEATURES = RAW_COUNT_BYTE_FEATURES + NORM_FEATURES

FEATURES_EPISODE = [
    'flow_count', 'span_sec', 'mean_dur_ratio',
    'mean_fwd_pkts', 'mean_bwd_pkts', 'total_fwd_bytes',
    'total_bwd_bytes', 'bwd_bytes_per_flow', 'mean_iat_mean_frac',
    'max_bwd_bytes_single_flow',
    'rf_flow_prob_mean', 'rf_flow_alarm_ratio', 'rf_flow_prob_max'
]


def add_normalized_features(df, campaign_col="campaign_id"):
    df = df.copy()
    eps = 1.0
    campaign_median = df.groupby(campaign_col)["Flow Duration"].transform("median")
    campaign_median = campaign_median.replace(0, np.nan)
    df["dur_ratio"] = (df["Flow Duration"] / campaign_median).fillna(1.0)
    denom = df["Flow Duration"].clip(lower=eps)
    df["iat_mean_frac"] = df["Flow IAT Mean"] / denom
    df["iat_std_frac"] = df["Flow IAT Std"] / denom
    df["iat_max_frac"] = df["Flow IAT Max"] / denom
    df["iat_min_frac"] = df["Flow IAT Min"] / denom
    return df


def metrics(y_true, y_pred, y_prob=None):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    out = {
        "F1-Score": f1_score(y_true, y_pred, zero_division=0),
        "Recall": recall_score(y_true, y_pred, zero_division=0),
        "FPR": fp / (fp + tn) if (fp + tn) > 0 else 0.0,
        "TP": int(tp), "FP": int(fp), "TN": int(tn), "FN": int(fn),
    }
    if y_prob is not None and len(set(y_true)) > 1:
        out["ROC-AUC"] = roc_auc_score(y_true, y_prob)
    return out


def youden_threshold(y_true, y_prob):
    fpr, tpr, thr = roc_curve(y_true, y_prob)
    j = tpr - fpr
    return thr[np.argmax(j)]


def build_episodes(df, prob_col="flow_prob", pred_col="flow_pred"):
    rows = []
    for cid, g in df.groupby("campaign_id"):
        t_start = pd.to_datetime(g["start_utc"])
        t_end = pd.to_datetime(g["end_utc"])
        span_sec = max(0.001, (t_end.max() - t_start.min()).total_seconds())
        rows.append({
            "campaign_id": cid,
            "label_binary": int(g["label_binary"].iloc[0]),
            "flow_count": len(g),
            "span_sec": span_sec,
            "mean_dur_ratio": g["dur_ratio"].mean(),
            "mean_fwd_pkts": g["Tot Fwd Pkts"].mean(),
            "mean_bwd_pkts": g["Tot Bwd Pkts"].mean(),
            "total_fwd_bytes": g["TotLen Fwd Pkts"].sum(),
            "total_bwd_bytes": g["TotLen Bwd Pkts"].sum(),
            "bwd_bytes_per_flow": g["TotLen Bwd Pkts"].mean(),
            "mean_iat_mean_frac": g["iat_mean_frac"].mean(),
            "max_bwd_bytes_single_flow": g["TotLen Bwd Pkts"].max(),
            "rf_flow_prob_mean": g[prob_col].mean(),
            "rf_flow_alarm_ratio": g[pred_col].mean(),
            "rf_flow_prob_max": g[prob_col].max(),
        })
    return pd.DataFrame(rows)


def main():
    v6 = add_normalized_features(pd.read_csv("data/dataset_ssh_v6_final.csv"))
    cw = add_normalized_features(pd.read_csv("data/cowrie_real_external_dev_adapt_calib.csv"))

    X = v6[ALL_FEATURES].fillna(0)
    y = v6["label_binary"]
    groups = v6["campaign_id"]

    # --- Flow level, in-domain nested OOF (for honest episode features too) ---
    gkf = GroupKFold(n_splits=5)
    v6 = v6.copy()
    v6["flow_prob"] = 0.0
    v6["flow_pred"] = 0
    for tr, va in gkf.split(X, y, groups):
        m = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
        m.fit(X.iloc[tr], y.iloc[tr])
        v6.loc[v6.index[va], "flow_prob"] = m.predict_proba(X.iloc[va])[:, 1]
        v6.loc[v6.index[va], "flow_pred"] = m.predict(X.iloc[va])

    flow_in_domain = metrics(y, v6["flow_pred"], v6["flow_prob"])
    print("=== FLUJO - v6 propio dominio (normalizado, nested GroupKFold) ===")
    print(flow_in_domain)

    # --- Final flow model on ALL v6, zero-shot flow-level on Cowrie ---
    rf_final = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    rf_final.fit(X, y)
    Xc = cw[ALL_FEATURES].fillna(0)
    yc = cw["label_binary"]
    probc = rf_final.predict_proba(Xc)[:, 1]
    predc_05 = (probc >= 0.5).astype(int)
    flow_cross = metrics(yc, predc_05, probc)
    print("\n=== FLUJO - transferencia a Cowrie real (umbral 0.5) ===")
    print(flow_cross)

    thr_j = youden_threshold(yc, probc)
    predc_j = (probc >= thr_j).astype(int)
    flow_cross_j = metrics(yc, predc_j, probc)
    print(f"\n=== FLUJO - transferencia a Cowrie real (umbral óptimo Youden={thr_j:.3f}, solo para referencia -- usa etiquetas de Cowrie, NO es un umbral que se pueda fijar sin verlas) ===")
    print(flow_cross_j)

    # --- Episode level ---
    ep_v6 = build_episodes(v6)
    Xe = ep_v6[FEATURES_EPISODE].fillna(0)
    ye = ep_v6["label_binary"]
    ge = ep_v6["campaign_id"]
    ep_v6["pred"] = 0
    ep_v6["prob"] = 0.0
    for tr, va in gkf.split(Xe, ye, ge):
        m = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
        m.fit(Xe.iloc[tr], ye.iloc[tr])
        ep_v6.loc[ep_v6.index[va], "prob"] = m.predict_proba(Xe.iloc[va])[:, 1]
        ep_v6.loc[ep_v6.index[va], "pred"] = m.predict(Xe.iloc[va])
    ep_in_domain = metrics(ye, ep_v6["pred"], ep_v6["prob"])
    print("\n=== EPISODIO - v6 propio dominio (normalizado, GroupKFold) ===")
    print(ep_in_domain)

    rf_ep_final = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    rf_ep_final.fit(Xe, ye)

    cw_full = cw.copy()
    cw_full["flow_prob"] = probc
    cw_full["flow_pred"] = predc_05
    ep_cw = build_episodes(cw_full)
    Xec = ep_cw[FEATURES_EPISODE].fillna(0)
    yec = ep_cw["label_binary"]
    probec = rf_ep_final.predict_proba(Xec)[:, 1]
    predec = (probec >= 0.5).astype(int)
    ep_cross = metrics(yec, predec, probec)
    print("\n=== EPISODIO - transferencia a Cowrie real (umbral 0.5) ===")
    print(ep_cross)
    print(f"(sobre {len(ep_cw)} campañas)")

    print("\n=== Comparación con features ABSOLUTAS (resultado anterior conocido) ===")
    print("flujo:    Recall=1.4%  FPR=0.7%  AUC=0.62")
    print("episodio: Recall=0.0%  FPR=0.0%  AUC=0.59")


if __name__ == "__main__":
    main()
