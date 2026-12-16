"""Test whether normalizing time-based features relative to each flow's own
duration / each campaign's own scale helps the v6 detector transfer to real
Cowrie traffic, instead of relying on absolute microsecond values that differ
~7x between the synthetic lab and Cowrie (full-OS emulation adds latency).

New features (replace the 5 absolute time features):
  dur_ratio      = Flow Duration / campaign's own median Flow Duration
  iat_mean_frac  = Flow IAT Mean / Flow Duration
  iat_std_frac   = Flow IAT Std  / Flow Duration
  iat_max_frac   = Flow IAT Max  / Flow Duration
  iat_min_frac   = Flow IAT Min  / Flow Duration
Packet-count and byte-length features are kept as-is (not time-scale-dependent
the same way). Trained with GroupKFold by campaign on v6 (fair, in-domain
check), then evaluated zero-shot on the 72 real Cowrie campaigns (dev+adapt+
calib only; the normalization uses each domain's OWN campaign medians, never
labels, so this stays a fair unsupervised transform).
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                              precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupKFold

RAW_COUNT_BYTE_FEATURES = [
    'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
    'Fwd Pkt Len Mean', 'Fwd Pkt Len Std', 'Bwd Pkt Len Mean', 'Bwd Pkt Len Std',
]
NORM_FEATURES = ['dur_ratio', 'iat_mean_frac', 'iat_std_frac', 'iat_max_frac', 'iat_min_frac']
ALL_FEATURES = RAW_COUNT_BYTE_FEATURES + NORM_FEATURES


def add_normalized_features(df, campaign_col="campaign_id"):
    df = df.copy()
    eps = 1.0  # microseconds; avoids div-by-zero on ~0-duration flows
    campaign_median = df.groupby(campaign_col)["Flow Duration"].transform("median")
    campaign_median = campaign_median.replace(0, np.nan)
    df["dur_ratio"] = df["Flow Duration"] / campaign_median
    df["dur_ratio"] = df["dur_ratio"].fillna(1.0)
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


def main():
    v6 = pd.read_csv("data/dataset_ssh_v6_final.csv")
    cw = pd.read_csv("data/cowrie_real_external_dev_adapt_calib.csv")

    v6 = add_normalized_features(v6)
    cw = add_normalized_features(cw)

    X = v6[ALL_FEATURES].fillna(0)
    y = v6["label_binary"]
    groups = v6["campaign_id"]

    # 1) In-domain check: GroupKFold on v6 with the NEW normalized features.
    gkf = GroupKFold(n_splits=5)
    y_preds = np.zeros(len(v6))
    y_probs = np.zeros(len(v6))
    for tr, va in gkf.split(X, y, groups):
        m = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
        m.fit(X.iloc[tr], y.iloc[tr])
        y_preds[va] = m.predict(X.iloc[va])
        y_probs[va] = m.predict_proba(X.iloc[va])[:, 1]
    in_domain = metrics(y, y_preds, y_probs)
    print("=== v6 en su propio dominio (features normalizadas, GroupKFold) ===")
    print(in_domain)

    # 2) Final model fit on ALL of v6 (normalized features), zero-shot on Cowrie real.
    rf_final = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    rf_final.fit(X, y)

    Xc = cw[ALL_FEATURES].fillna(0)
    yc = cw["label_binary"]
    probc = rf_final.predict_proba(Xc)[:, 1]
    predc = (probc >= 0.5).astype(int)
    cross_domain = metrics(yc, predc, probc)
    print("\n=== Transferencia a Cowrie real (features normalizadas, zero-shot) ===")
    print(cross_domain)

    print("\n=== Para comparar: resultado anterior con features ABSOLUTAS (ya conocido) ===")
    print("flujo: Recall=1.4% FPR=0.7% AUC=0.62 | episodio: Recall=0% FPR=0% AUC=0.59")


if __name__ == "__main__":
    main()
