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
