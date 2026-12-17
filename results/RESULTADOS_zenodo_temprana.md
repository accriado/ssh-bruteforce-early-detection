# Detección temprana de fuerza bruta SSH al cambiar de honeypot (Zenodo COW160x4)

Fecha: 2026-11-12. Estado: **exploratorio, fuera de la tesis** (no reemplaza los resultados de la tesis).

## Datos
- Fuente: "Deployment of 160 Cowrie SSH honeypot instances across four distinct configurations", Zenodo 21260400 (CC BY 4.0), archivo `session_aggregation.jsonl.gz`.
- Corrida: `python zenodo_temprana.py session_aggregation.jsonl.gz --hp-frac 0.25` → 8.410.731 sesiones de 36 honeypots; 150.830 pares IP-honeypot con ≥ 3 sesiones; 32.353 IP.

## Método
- Atributos: solo las 3 primeras sesiones de cada IP en cada honeypot (duración, n.º de eventos, saludo/kex, pausas entre sesiones). No se usan los resultados de login.
- Etiqueta: la IP acumula ≥ 20 intentos fallidos **después** de esas 3 sesiones (37,1 % de los pares).
- Cambio de lugar: 5 grupos de honeypots; se entrena con 4 y se prueba en el otro, quitando del entrenamiento toda IP presente en la prueba. RandomForest (100 árboles, prof. 8). IC 95 % por bootstrap de honeypots.

## Resultados
| Prueba | AUC | Detecta | "Falsas alertas" |
|---|---|---|---|
| Mismo lugar (mezclado) | 0,965 | 86 % | 5,8 % |
| Otro honeypot, IP distintas | 0,952 [0,942–0,961] | 82 % [80–84] | 5,0 % [3,8–6,6] |

- AUC por honeypot (36): mínimo 0,849, mediana 0,932, máximo 0,991.
- Referencia trivial (contar fallos en las 3 primeras sesiones): AUC 0,787.
- Sensibilidad: umbral 10 fallos → AUC 0,947; umbral 50 → AUC 0,816 y detección 14 % con corte 0,5.

## Reservas
1. No hay tráfico legítimo: las "falsas alertas" son IP que no siguieron atacando, no usuarios reales.
2. Todos los lugares son honeypots Cowrie (cambia país, red y configuración, no el tipo de servidor).
3. Mismo periodo y posibles mismas redes de bots en entrenamiento y prueba, aun con IP separadas.
4. Identificadores anonimizados: no se sabe la configuración de cada honeypot.
5. Umbrales (3 sesiones, 20 fallos) elegidos por el analista; solo 25 % de los honeypots.
6. Descartado: una prueba previa con etiqueta "≥ 5 fallos totales" (AUC 0,998) era circular y no se debe citar.

## Otros intentos de esta etapa
- Banco de pruebas emulado (8 entornos): detecta en entornos no vistos; Dropbear necesita adaptación. Es emulación.
- PANDAcap (real): casi no contiene fuerza bruta (acepta cualquier contraseña); no sirve como prueba.

## Archivos
`zenodo_temprana.py`, `zenodo_eval_temprana.py`, `zenodo_out_temprana\pares_tempranos.csv`.
