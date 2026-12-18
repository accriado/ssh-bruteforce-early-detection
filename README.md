# Detección temprana de fuerza bruta SSH entre entornos honeypot

Tesis de maestría de **Anthony Campodónico Criado** (Maestría en Inteligencia Artificial, Universidad Nacional Mayor de San Marcos, FISI). Asesor: Dr. Luis Antonio Bravo Roldán.

> **Resumen en inglés.** This repository documents a master's thesis on early detection of SSH brute-force attacks across honeypot environments. It presents a labelled dataset derived from 38.1 million sessions of 160 real Cowrie honeypots (`ssh_early_pairs_v2`: 657,820 IP address–honeypot pairs labelled by future behaviour), a controlled Cowrie laboratory, the evaluation protocol, and the results, including the adverse ones. Documentation is in Spanish.

## Qué problema aborda, en palabras sencillas
Los detectores de fuerza bruta SSH suelen entrenarse con un conjunto público donde hay **un solo atacante con una sola herramienta**. Funcionan bien ahí, pero ¿qué pasa cuando se usan en otro entorno, como un honeypot? Este trabajo mide esa pérdida y luego propone una alternativa: aprovechar los registros reales de 160 honeypots, que son abundantes pero vienen sin etiquetas, y **etiquetarlos por el comportamiento futuro** de cada dirección IP para entrenar un detector temprano.

## Resultados principales
| Pregunta | Resultado |
|---|---|
| ¿Qué pierde un detector entrenado en un solo entorno? (H1) | En 120 campañas de prueba en Cowrie detecta **0 de 60** ataques y alerta en 30 de 60 campañas legítimas (AUC 0,34). **Respaldada.** |
| ¿Mejora entrenar con varias herramientas y decidir por episodio? (H2) | En su propio dominio, F1 0,990 por flujo y 0,997 por episodio, pero al transferir a Cowrie sin reentrenar solo detecta 1,4 % de los flujos y 0 de 36 campañas. **No confirmada en su formulación completa.** |
| ¿Un detector temprano entrenado con el conjunto derivado conserva su efectividad en honeypots e IP no vistos? (H3) | **AUC 0,892** (IC 95 % 0,879–0,904), detección 74 %, alertas en negativos 14,4 %; la línea base de conteo de fallos obtiene 0,691. Supera a la línea base por 0,201, pero **no alcanza** el umbral fijado antes del análisis (AUC ≥ 0,90 y pérdida < 0,05). |

Detalle, tablas y figuras en [`docs/RESULTADOS.md`](docs/RESULTADOS.md). Los resultados adversos se reportan con la misma extensión que los favorables.

## El conjunto de datos
`ssh_early_pairs_v2`: cada fila es un par **dirección IP–honeypot** con al menos tres sesiones; los atributos describen sus tres primeras sesiones y la etiqueta indica si acumuló 20 o más intentos fallidos después. El archivo está en [`dataset/`](dataset/README.md). Ficha completa, diccionario de columnas y limitaciones: [`docs/FICHA_DE_DATOS_ssh_early_pairs_v2.md`](docs/FICHA_DE_DATOS_ssh_early_pairs_v2.md).

## Contenido del repositorio
| Carpeta | Qué hay |
|---|---|
| `docs/` | Resultados, metodología, ficha de datos y figuras |
| `dataset/` | El conjunto derivado `ssh_early_pairs_v2.csv.gz` (33 MB), su suma de verificación y su validación |
| `results/` | Protocolo y resultados de la confirmación entre honeypots (salidas originales) |
| `lab/data/` | Conjunto multi-herramienta del laboratorio (flujos y episodios) y flujos de Cowrie usados como prueba externa |
| `code/` | Scripts del conjunto derivado (`code/dataset_v2/`) y del laboratorio (extractor, etiquetado, evaluación) |

## Qué no incluye
Capturas de red (PCAP), credenciales, los registros originales de los honeypots (públicos, 38 millones de sesiones, de Mikuláš et al., 2026) ni los datos crudos de CSE-CIC-IDS2018 (públicos, de CIC). Para reconstruir el conjunto derivado desde cero hay que descargar el archivo de sesiones de Zenodo y seguir `code/dataset_v2/`. Los scripts del laboratorio en `code/` necesitan además la estructura de carpetas del proyecto original; se publican para inspeccionar el procedimiento.

## Cómo citar
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25362903.svg)](https://doi.org/10.5281/zenodo.25362903)

Consulte `CITATION.cff`. Si usa el conjunto de datos, cite también la fuente:
Mikuláš, M., Krajčík, P., Helebrandt, P., & Kotuliak, I. (2026). *Deployment of 160 Cowrie SSH honeypot instances across four distinct configurations* [Conjunto de datos]. Zenodo. https://doi.org/10.5281/zenodo.21260400

## Licencias
Código: MIT (`LICENSE`). Documentación y ficha de datos: CC BY 4.0. El conjunto derivado hereda CC BY 4.0 de su fuente.

## Uso responsable
El laboratorio generó tráfico de ataque solo con acciones programadas y autorizadas contra infraestructura propia, en una red Docker interna sin puertos publicados ni salida a Internet. Los identificadores de IP y de honeypot del conjunto derivado vienen anonimizados por la fuente y no deben usarse para reidentificar.
