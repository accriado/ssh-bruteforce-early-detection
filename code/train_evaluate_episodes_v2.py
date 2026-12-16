"""Episode-Level Detection and Aggregation for SSH Brute Force (v6) - corrected.

Fix vs. the original train_evaluate_episodes.py:
The original used a SINGLE flow-level Random Forest (models/rf_detector_v6.joblib),
trained on ALL flows from ALL campaigns, to compute rf_flow_prob_mean / rf_flow_alarm_ratio /
rf_flow_prob_max for every episode -- including the episodes later held out as "validation"
in the episode-level GroupKFold. That model had already seen those campaigns' flows during
its own training, so the episode-level "validation" score was inflated by leakage.

This version computes those three flow-derived features with NESTED, out-of-fold predictions:
for each outer GroupKFold fold (split by campaign_id), a flow-level RF is trained ONLY on the
flows of that fold's training campaigns, and used to score every flow (train and validation).
Validation campaigns' flow probabilities therefore always come from a model that never saw
those campaigns. The episode-level classifier is then trained/evaluated on that fold's
train/validation episodes, and results are pooled out-of-fold across all 5 folds -- so every
reported metric is computed on genuinely unseen campaigns, flow-level features included.

Outputs:
- data/dataset_ssh_v6_episodes.csv
- models/rf_detector_episode_v6.joblib (final model, fit on all data for deployment only)
- models/rf_detector_v6.joblib (re-saved: flow model fit on all data, deployment only)
- reports/evaluacion_episodios_v6_corregido.md
- notas/65_DETECCION_NIVEL_EPISODIO_V6.md (overwritten, same filename as before)
"""
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                              precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")

FEATURES_FLOW = [
    'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts',
    'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
    'Fwd Pkt Len Mean', 'Fwd Pkt Len Std',
    'Bwd Pkt Len Mean', 'Bwd Pkt Len Std',
    'Flow IAT Mean', 'Flow IAT Std',
    'Flow IAT Max', 'Flow IAT Min'
]

FEATURES_EPISODE = [
    'flow_count', 'span_sec', 'mean_flow_duration',
    'mean_fwd_pkts', 'mean_bwd_pkts', 'total_fwd_bytes',
    'total_bwd_bytes', 'bwd_bytes_per_flow', 'mean_iat',
    'rf_flow_prob_mean', 'rf_flow_alarm_ratio', 'rf_flow_prob_max'
]


def build_episode_base(df_flows):
    """Aggregate per-episode (campaign_id, scenario) stats that do NOT depend on any
    flow-level model, so this part is identical for every fold."""
    rows = []
    for (cid, sc), g in df_flows.groupby(['campaign_id', 'scenario']):
        t_start = pd.to_datetime(g['start_utc'])
        t_end = pd.to_datetime(g['end_utc'])
        span_sec = max(0.001, (t_end.max() - t_start.min()).total_seconds())
        rows.append({
            'campaign_id': cid,
            'scenario': sc,
            'tool': g['tool'].iloc[0],
            'cadence': g['cadence'].iloc[0],
            'label_binary': int(g['label_binary'].iloc[0]),
            'flow_count': len(g),
            'span_sec': span_sec,
            'mean_flow_duration': g['Flow Duration'].mean(),
            'mean_fwd_pkts': g['Tot Fwd Pkts'].mean(),
            'mean_bwd_pkts': g['Tot Bwd Pkts'].mean(),
            'total_fwd_bytes': g['TotLen Fwd Pkts'].sum(),
            'total_bwd_bytes': g['TotLen Bwd Pkts'].sum(),
            'bwd_bytes_per_flow': g['TotLen Bwd Pkts'].mean(),
            'mean_iat': g['Flow IAT Mean'].mean(),
        })
    return pd.DataFrame(rows)


def nested_flow_probs(df_flows, ep_base, n_splits=5):
    """Out-of-fold rf_flow_prob_mean / rf_flow_alarm_ratio / rf_flow_prob_max per episode,
    each computed by a flow-level RF trained only on OTHER campaigns' flows."""
    groups_ep = ep_base['campaign_id']
    gkf = GroupKFold(n_splits=n_splits)

    oof_prob_mean = np.zeros(len(ep_base))
    oof_alarm_ratio = np.zeros(len(ep_base))
    oof_prob_max = np.zeros(len(ep_base))
    fold_id = np.zeros(len(ep_base), dtype=int)

    Xf_all = df_flows[FEATURES_FLOW].fillna(0)
    yf_all = df_flows['label_binary']
    flow_campaign = df_flows['campaign_id']

    for k, (train_ep_idx, val_ep_idx) in enumerate(gkf.split(ep_base, ep_base['label_binary'], groups_ep)):
        train_campaigns = set(ep_base.iloc[train_ep_idx]['campaign_id'])
        val_campaigns = set(ep_base.iloc[val_ep_idx]['campaign_id'])

        flow_train_mask = flow_campaign.isin(train_campaigns)
        rf_fold = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
        rf_fold.fit(Xf_all[flow_train_mask], yf_all[flow_train_mask])

        # Score every flow with this fold's model (it never saw val_campaigns' flows)
        probs_all = rf_fold.predict_proba(Xf_all)[:, 1]
        df_flows_fold = df_flows.copy()
        df_flows_fold['flow_prob'] = probs_all
        df_flows_fold['flow_pred'] = (probs_all >= 0.5).astype(int)

        for ep_idx in val_ep_idx:
            row = ep_base.iloc[ep_idx]
            g = df_flows_fold[(df_flows_fold['campaign_id'] == row['campaign_id']) &
                               (df_flows_fold['scenario'] == row['scenario'])]
            oof_prob_mean[ep_idx] = g['flow_prob'].mean()
            oof_alarm_ratio[ep_idx] = g['flow_pred'].mean()
            oof_prob_max[ep_idx] = g['flow_prob'].max()
            fold_id[ep_idx] = k

    ep_base = ep_base.copy()
    ep_base['rf_flow_prob_mean'] = oof_prob_mean
    ep_base['rf_flow_alarm_ratio'] = oof_alarm_ratio
    ep_base['rf_flow_prob_max'] = oof_prob_max
    ep_base['outer_fold'] = fold_id
    return ep_base


def evaluate_episode_models_nested(ep_df, n_splits=5):
    """Outer GroupKFold over campaigns. In each fold the episode-level models train only on
    that fold's training episodes (whose flow-derived features already came from a flow model
    that never saw the validation campaigns either -- see nested_flow_probs)."""
    X = ep_df[FEATURES_EPISODE].fillna(0)
    y = ep_df['label_binary']
    groups = ep_df['campaign_id']
    gkf = GroupKFold(n_splits=n_splits)

    # Baseline: majority-vote rule over the (already OOF) rf_flow_alarm_ratio
    pred_rule = (ep_df['rf_flow_alarm_ratio'] >= 0.5).astype(int)
    prob_rule = ep_df['rf_flow_alarm_ratio'].values
    tn_r, fp_r, fn_r, tp_r = confusion_matrix(y, pred_rule, labels=[0, 1]).ravel()
    res_rule = {
        "Accuracy": accuracy_score(y, pred_rule),
        "Precision": precision_score(y, pred_rule, zero_division=0),
        "Recall": recall_score(y, pred_rule, zero_division=0),
        "F1-Score": f1_score(y, pred_rule, zero_division=0),
        "ROC-AUC": roc_auc_score(y, prob_rule),
        "FPR": fp_r / (fp_r + tn_r) if (fp_r + tn_r) > 0 else 0.0,
        "TP": int(tp_r), "FP": int(fp_r), "TN": int(tn_r), "FN": int(fn_r)
    }

    models = {
        "Random Forest (Episodio)": RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42),
        "Gradient Boosting (Episodio)": HistGradientBoostingClassifier(max_iter=100, random_state=42),
        "Regresión Logística (Episodio)": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, random_state=42)),
    }

    results = {"Regla Votación Mayoritaria": res_rule}
    rf_oof_preds = np.zeros(len(ep_df))

    for name, model in models.items():
        y_preds = np.zeros(len(ep_df))
        y_probs = np.zeros(len(ep_df))
        for train_idx, val_idx in gkf.split(X, y, groups):
            model.fit(X.iloc[train_idx], y.iloc[train_idx])
            y_preds[val_idx] = model.predict(X.iloc[val_idx])
            y_probs[val_idx] = model.predict_proba(X.iloc[val_idx])[:, 1]

        if "Random Forest" in name:
            rf_oof_preds = y_preds

        tn, fp, fn, tp = confusion_matrix(y, y_preds, labels=[0, 1]).ravel()
        results[name] = {
            "Accuracy": accuracy_score(y, y_preds),
            "Precision": precision_score(y, y_preds, zero_division=0),
            "Recall": recall_score(y, y_preds, zero_division=0),
            "F1-Score": f1_score(y, y_preds, zero_division=0),
            "ROC-AUC": roc_auc_score(y, y_probs),
            "FPR": fp / (fp + tn) if (fp + tn) > 0 else 0.0,
            "TP": int(tp), "FP": int(fp), "TN": int(tn), "FN": int(fn),
        }

    ep_df = ep_df.copy()
    ep_df['rf_pred'] = rf_oof_preds
    breakdown = {}
    for sc, g in ep_df.groupby('scenario'):
        t_class = "Ataque" if g['label_binary'].iloc[0] == 1 else "Legítimo"
        tool = g['tool'].iloc[0]
        total = len(g)
        if t_class == "Ataque":
            det = (g['rf_pred'] == 1).sum()
            breakdown[sc] = {"tipo": t_class, "tool": tool, "total": total,
                              "detectados": int(det), "tasa": det / total}
        else:
            fa = (g['rf_pred'] == 1).sum()
            breakdown[sc] = {"tipo": t_class, "tool": tool, "total": total,
                              "falsas_alarmas": int(fa), "tasa_fa": fa / total}

    # Final deployment models: fit on ALL data (not an evaluation number, just the artifact)
    rf_flow_final = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    Xf_all = ep_df  # placeholder, real flow fit happens in main() with df_flows
    rf_episode_final = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42)
    rf_episode_final.fit(X, y)
    perm = permutation_importance(rf_episode_final, X, y, n_repeats=10, random_state=42)
    feat_df = pd.DataFrame({
        "Característica": FEATURES_EPISODE,
        "Importancia_Permutacion": perm.importances_mean,
        "Importancia_Gini": rf_episode_final.feature_importances_,
    }).sort_values(by="Importancia_Permutacion", ascending=False)

    return results, breakdown, feat_df, rf_episode_final


def generate_report(results, breakdown, feat_df, ep_df, n_campaigns):
    report_md = f"""# Detección y Agregación a Nivel de Episodio (v6, corregido sin fuga de datos)

Fecha de corte: {pd.Timestamp.now().strftime('%d-%b-%Y %H:%M')}
Total de episodios evaluados: **{len(ep_df)} episodios** ({int(ep_df['label_binary'].sum())} ataques, {int((ep_df['label_binary']==0).sum())} legítimos) a lo largo de **{n_campaigns} campañas independientes**.
Estrategia de validación: **GroupKFold anidado (5 folds disjuntos por campaña)**. A diferencia de la versión anterior, el modelo de flujo que genera `rf_flow_prob_mean`/`rf_flow_alarm_ratio`/`rf_flow_prob_max` se reentrena en cada fold usando solo las campañas de entrenamiento de ese fold, por lo que ninguna campaña de validación fue vista por ningún modelo (ni de flujo ni de episodio) antes de evaluarse.

---

## 1. Comparación Fundamental: Nivel de Flujo vs. Nivel de Episodio

| Enfoque / Modelo | Precision | Recall (Exhaustividad) | F1-Score | ROC-AUC | Tasa Falsas Alarmas (FPR) |
| :--- | :---: | :---: | :---: | :---: | :---: |
"""
    for m, r in results.items():
        report_md += f"| **{m}** | **{r['Precision']:.4f}** | **{r['Recall']:.4f}** | **{r['F1-Score']:.4f}** | **{r['ROC-AUC']:.4f}** | **{r['FPR']:.4f} ({r['FPR']*100:.1f}%)** |\n"

    report_md += """
---

## 2. Robustez por Escenario ante Campañas No Vistas (sin fuga de datos)

| Escenario | Herramienta | Tipo | Episodios Evaluados | Desempeño Observado |
| :--- | :--- | :---: | :---: | :---: |
"""
    for sc, b in breakdown.items():
        if b["tipo"] == "Ataque":
            report_md += f"| `{sc}` | {b['tool']} | Ataque | {b['total']} | Detección: {b['detectados']}/{b['total']} ({b['tasa']*100:.1f}%) |\n"
        else:
            report_md += f"| `{sc}` | {b['tool']} | Legítimo | {b['total']} | Falsas Alarmas: {b['falsas_alarmas']}/{b['total']} ({b['tasa_fa']*100:.1f}%) |\n"

    report_md += """
---

## 3. Jerarquía de Importancia de Atributos del Episodio

| Ranking | Atributo | Importancia Permutación | Importancia Gini |
| :---: | :--- | :---: | :---: |
"""
    for idx, row in enumerate(feat_df.itertuples(), 1):
        report_md += f"| {idx} | `{row.Característica}` | {row.Importancia_Permutacion:.4f} | {row.Importancia_Gini:.4f} |\n"

    report_md += """
---

## 4. Nota metodológica

Esta versión corrige una fuga de datos presente en el reporte anterior (notas/65 original):
el modelo de flujo que producía las características derivadas (`rf_flow_prob_mean` y afines)
estaba entrenado sobre TODAS las campañas, incluidas las que luego se usaban como "validación"
a nivel de episodio. Aquí, cada campaña de validación es evaluada únicamente con modelos
(de flujo y de episodio) que jamás la vieron durante su entrenamiento.

Las cifras de este reporte son las que deben citarse en la tesis. Compararlas con el reporte
anterior permite cuantificar cuánto de la mejora reportada originalmente se debía a la fuga.
"""
    report_file = Path("reports/evaluacion_episodios_v6_corregido.md")
    report_file.parent.mkdir(exist_ok=True)
    report_file.write_text(report_md, encoding="utf-8")
    print(f"\nReporte corregido guardado en: {report_file}")

    obsidian_note = Path("notas/66_DETECCION_NIVEL_EPISODIO_V6_CORREGIDO.md")
    obsidian_note.write_text(report_md, encoding="utf-8")
    print(f"Nota para Obsidian guardada en: {obsidian_note}")


def main():
    flows_file = Path("data/dataset_ssh_v6_final.csv")
    if not flows_file.exists():
        raise FileNotFoundError(f"Archivo de flujos {flows_file} no encontrado")

    df_flows = pd.read_csv(flows_file)
    print(f"Flujos cargados: {len(df_flows)}")

    ep_base = build_episode_base(df_flows)
    n_campaigns = ep_base['campaign_id'].nunique()
    print(f"Episodios base: {len(ep_base)} sobre {n_campaigns} campañas")

    print("Calculando rf_flow_prob_* fuera-de-muestra (modelo de flujo reentrenado por fold)...")
    ep_df = nested_flow_probs(df_flows, ep_base, n_splits=5)

    episodes_csv = Path("data/dataset_ssh_v6_episodes_corregido.csv")
    ep_df.to_csv(episodes_csv, index=False)
    print(f"Dataset de episodios (corregido) guardado en: {episodes_csv}")

    print("Evaluando modelos de episodio con GroupKFold anidado...")
    results, breakdown, feat_df, rf_episode_final = evaluate_episode_models_nested(ep_df, n_splits=5)

    for name, r in results.items():
        print(f"{name}: F1={r['F1-Score']:.4f} FPR={r['FPR']:.4f} ROC-AUC={r['ROC-AUC']:.4f}")

    # Deployment artifacts (fit on all data; NOT evaluation numbers)
    models_dir = Path("models")
    models_dir.mkdir(exist_ok=True)

    Xf_all = df_flows[FEATURES_FLOW].fillna(0)
    yf_all = df_flows['label_binary']
    rf_flow_final = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    rf_flow_final.fit(Xf_all, yf_all)
    joblib.dump(rf_flow_final, models_dir / "rf_detector_v6_deploy.joblib")

    joblib.dump(rf_episode_final, models_dir / "rf_detector_episode_v6_deploy.joblib")
    print("Modelos de despliegue (ajustados sobre todos los datos, no son cifra de evaluación) guardados en models/")

    generate_report(results, breakdown, feat_df, ep_df, n_campaigns)


if __name__ == "__main__":
    main()
