# Resultado de la confirmación (protocolo fijado antes) — 2026-11-12

Datos: 38.126.048 sesiones, 160 honeypots, 788.240 pares IP-honeypot con ≥ 2 sesiones.
Entrenamiento: 36 honeypots de desarrollo. Evaluación: 124 honeypots nunca usados. 3 primeras sesiones; etiqueta ≥ 20 fallos posteriores.

| Prueba | Pares | AUC | Detecta | Alertas en negativos |
|---|---|---|---|---|
| Mismo lugar (dentro de desarrollo) | 37.707 | 0,965 | 86 % | 6,0 % |
| (a) 124 honeypots nuevos, todos los pares | 506.990 | 0,961 [0,958–0,963] | 87 % | 7,4 % |
| **(b) 124 honeypots nuevos, solo IP nunca vistas (cifra que decide)** | 25.745 | **0,892 [0,879–0,904]** | 74 % [70–77] | 14,4 % [13,1–15,9] |

**Hipótesis (AUC (b) ≥ 0,90 y pérdida < 0,05): NO confirmada.** AUC 0,892 y pérdida 0,073.

- AUC por honeypot en (b): mínimo 0,705, percentil 10 0,803, mediana 0,906, máximo 0,996 (124).
- Referencia (contar fallos en las 3 primeras sesiones) en (b): 0,691.
- La cifra (a) es alta porque el 95 % de los pares de confirmación son de IP que también atacaron a honeypots de entrenamiento.

## Secundarios (descriptivos; IP nuevas en honeypots nuevos)
| Variante | AUC | Detecta | Alertas en negativos |
|---|---|---|---|
| 3 sesiones, ≥ 10 fallos | 0,904 | 77 % | 14,3 % |
| 3 sesiones, ≥ 50 fallos | 0,835 | 42 % | 1,2 % |
| 2 sesiones, ≥ 20 fallos | 0,905 | 70 % | 9,9 % |
| 5 sesiones, ≥ 20 fallos | 0,856 | 85 % | 31,7 % |
| Temporal: 1.ª mitad → 2.ª mitad del periodo, IP nuevas | 0,915 | 87 % | 21,1 % |

Límites: sin tráfico legítimo real; todos los lugares son Cowrie; "alertas en negativos" son IP que no siguieron atacando, no usuarios.
Scripts: `zenodo_temprana_v2.py`, `zenodo_confirmacion.py`. Protocolo: `PROTOCOLO_confirmacion_zenodo.md`.
