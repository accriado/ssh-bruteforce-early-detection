# Código

Scripts del laboratorio y de la evaluación, tal como se usaron en la tesis. Esperan la estructura de carpetas del proyecto original (`data/`, `src/`, `reports/`), que no se publica completa; sirven para inspeccionar el procedimiento.

| Archivo | Qué hace |
|---|---|
| `extract_ssh_pcap.py` | Extractor propio de atributos de flujo TCP/22 (`ssh-payload-flow-v0.2`, 13 atributos) |
| `label_v6_flows_fixed.py` | Etiqueta los flujos del conjunto multi-herramienta con el escenario más cercano en el tiempo |
| `train_evaluate_episodes_v2.py` | Detección por episodio, con modelo de flujo anidado para evitar fuga |
| `extract_cowrie_real_external.py` | Extrae flujos de las campañas reales de Cowrie (desarrollo, adaptación y calibración; **nunca** la prueba sellada) |
| `eval_v6_vs_real_cowrie.py` | Evalúa el detector multi-herramienta en Cowrie sin reentrenar |
| `eval_normalized_transfer.py`, `eval_normalized_transfer_episode.py` | Prueba de atributos de tiempo normalizados (exploratoria) |

Dependencias: Python 3, pandas, numpy, scikit-learn, joblib.

## Conjunto derivado (`dataset_v2/`)
| Archivo | Qué hace |
|---|---|
| `zenodo_sessions.py` | Resume el archivo de sesiones de Zenodo en una tabla por par IP–honeypot |
| `zenodo_temprana_v2.py` | Para los 160 honeypots, guarda las primeras sesiones y los fallos totales de cada par (`pares_v2.csv`) |
| `build_dataset_v2.py` | Construye `ssh_early_pairs_v2.csv.gz` a partir de `pares_v2.csv` |
| `validate_dataset_v2.py` | Valida esquema, cifras de la tesis y AUC de referencia |
| `zenodo_confirmacion.py` | Prueba de confirmación: entrena en 36 honeypots y evalúa en 124 |
| `ic_ventaja_zenodo.py` | Intervalo de la ventaja sobre la línea base (bootstrap pareado por honeypot) |

Orden: descargar `session_aggregation.jsonl.gz` de Zenodo, ejecutar `zenodo_temprana_v2.py`, luego `build_dataset_v2.py`, `validate_dataset_v2.py` y `zenodo_confirmacion.py`. Dependencias: `requirements.txt`.
