# Ficha de datos: ssh_early_pairs_v2 (detección temprana de fuerza bruta SSH)

**Versión:** 2 · **Fecha:** 28 de noviembre de 2026 · **Autor:** Anthony Campodónico Criado (Maestría en IA, UNMSM)
**Archivo:** `ssh_early_pairs_v2.csv.gz` · 657.820 filas × 30 columnas · 33 MB · SHA-256 `31ffa443dcc3033febe2664884b10c79c4dcb748e8bb5405b8fee6a9501cc6e8`
**Licencia:** CC BY 4.0, igual que la fuente. Debe citarse a la fuente (abajo) y a esta tesis.

## 1. Qué es, en lenguaje sencillo
Cada fila es una pareja "dirección IP + honeypot" (una IP que visitó un honeypot al menos tres veces). Las columnas describen **cómo se portó la IP en sus tres primeras visitas** y, aparte, **qué hizo después** (cuántos intentos fallidos de contraseña acumuló). Con eso se puede entrenar un modelo que, al ver solo el comienzo, adivine si la IP va a seguir insistiendo.

## 2. Origen
Se deriva del resumen por sesión del despliegue público de 160 honeypots Cowrie en 14 países (38.126.048 sesiones, cerca de 50 días entre junio y agosto de 2025):
Mikuláš, M., Krajčík, P., Helebrandt, P., & Kotuliak, I. (2026). *Deployment of 160 Cowrie SSH honeypot instances across four distinct configurations* [Conjunto de datos]. Zenodo. https://zenodo.org/records/21260400 (artículo descriptor en prensa en *Scientific Data*, https://doi.org/10.1038/s41597-026-08668-0). Los identificadores de IP y de honeypot vienen anonimizados por la fuente y se conservan tal cual.

## 3. Qué cambió respecto a la v1 (`pares_v2.csv`)
| Cambio | Motivo |
|---|---|
| Solo pares con al menos 3 sesiones (657.820) | Es la población que evalúa el detector |
| Se retiran las sesiones 4 y 5 | Son posteriores al momento de decisión: usarlas sería fuga de información |
| Columnas `future_*` separadas de los atributos | Evitan usar el futuro por accidente |
| Etiquetas graduadas `y_f10`, `y_f20`, `y_f50`, `y_f100` | Permiten elegir la gravedad y medir la sensibilidad |
| Particiones y banderas ya calculadas | Reproducir el protocolo sin reescribir código |
| `pair_id`, hora UTC, tiempo hasta la 3.ª sesión | Trazabilidad y análisis de precocidad |
| Validación automática (`validate_dataset_v2.py`) | Detecta duplicados, faltantes, fugas de partición y cifras que no coinciden con la tesis |

## 4. Diccionario de columnas
| Columna | Tipo | Significado |
|---|---|---|
| `pair_id` | texto | Identificador único del par (sha1 de honeypot y IP, 12 caracteres) |
| `honeypot_id`, `src_id` | texto | Honeypot e IP anonimizados por la fuente |
| `dur1..3` | segundos | Duración de cada una de las 3 primeras sesiones |
| `ev1..3` | entero | Número de eventos de cada sesión |
| `kex1..3` | 0, 1 o 2 | Conteo de intercambios de claves del cliente en cada sesión |
| `gap2`, `gap3` | segundos | Pausa entre la sesión 1 y 2, y entre la 2 y 3 |
| `opt_fail1..3` | entero | **Opcional.** Intentos fallidos en cada una de las 3 primeras sesiones; el protocolo principal **no** los usa |
| `t_first_session_utc` | fecha | Inicio de la primera sesión |
| `time_to_3rd_session_s` | segundos | Tiempo entre la 1.ª y la 3.ª sesión (mediana: 5 minutos) |
| `future_fails_after3` | entero | **Futuro.** Intentos fallidos acumulados después de la 3.ª sesión |
| `future_sessions_after3` | entero | **Futuro.** Sesiones posteriores a la 3.ª |
| `y_f10`, `y_f20`, `y_f50`, `y_f100` | 0/1 | 1 si `future_fails_after3` ≥ 10, 20, 50 o 100 (etiquetas anidadas) |
| `y_main` | 0/1 | Etiqueta del estudio: igual a `y_f20` |
| `partition` | texto | `dev` (36 honeypots), `confirm_seen_ip` o `confirm_unseen_ip` (124 honeypots) |
| `ip_seen_in_dev` | 0/1 | La IP aparece en algún honeypot de desarrollo |
| `fold5_by_honeypot` | 0 a 4 | Pliegue para validación cruzada separando por honeypot |
| `period_half` | texto | Mitad del periodo en que ocurrió la primera sesión (`first` o `second`) |

**Regla de oro:** los atributos son `dur`, `ev`, `kex`, `gap` (y, si se quiere, `opt_fail`). Todo lo que empieza con `future_` o `y_` es etiqueta y nunca debe entrar como atributo.

## 5. Composición
| Partición | Pares | Positivos (`y_main`) |
|---|---|---|
| Todos | 657.820 | 40,8 % |
| `dev` (36 honeypots) | 150.830 | 37,1 % |
| Confirmación (124 honeypots) | 506.990 | 42,0 % |
| `confirm_unseen_ip` (cifra que decide) | 25.745 | 27,2 % |

## 6. Uso de referencia y resultados
Modelo del protocolo: Random Forest (100 árboles, profundidad 8, mínimo 10 por hoja, semilla 0, corte 0,5) sobre los 11 atributos con logaritmo con signo, entrenado en `dev`, evaluado en `confirm_unseen_ip`: **AUC 0,892**, detección 74 %, alertas en negativos 14,4 %. Línea base de conteo de fallos: 0,691.

Gravedad de la etiqueta (IP no vistas, mismo modelo):
| Etiqueta | Positivos | AUC | Detección | Alertas |
|---|---|---|---|---|
| ≥ 10 fallos | 35,1 % | 0,904 | 76,9 % | 14,3 % |
| ≥ 20 fallos (principal) | 27,2 % | 0,892 | 73,6 % | 14,4 % |
| ≥ 50 fallos | 8,7 % | 0,835 | 42,1 % | 1,1 % |
| ≥ 100 fallos | 7,2 % | 0,933 | 48,2 % | 1,4 % |

## 7. Limitaciones que debe conocer quien lo use
- **No hay tráfico legítimo.** Los "negativos" son IPs que no siguieron insistiendo, no usuarios autorizados.
- Todo proviene de honeypots Cowrie y de un solo periodo de unos 50 días; una misma botnet puede aparecer con IPs distintas en entrenamiento y evaluación.
- **La etiqueta es una regla del autor.** Con 20 intentos fallidos posteriores, la mediana de intentos totales de los positivos es solo 32: son IPs que insisten un poco, no ataques masivos (solo 1,3 % supera los 1.000 posteriores).
- La gravedad importa: con 50 fallos el resultado empeora (0,835) y con 100 mejora (0,933), lo que sugiere una zona intermedia ambigua. Reporte siempre qué etiqueta usó.
- Se excluyen 130.420 pares con exactamente 2 sesiones, y no se incluyen IPs con una sola sesión.
- No se conoce la configuración de cada honeypot, aunque la fuente declara cuatro configuraciones.
- Los datos son de terceros; los identificadores están anonimizados y no deben usarse para reidentificar.

## 8. Usos recomendados y desaconsejados
Recomendado: comparar detectores tempranos entre honeypots, estudiar sensibilidad al umbral de etiqueta, ensayar métodos que generalicen a atacantes no vistos. Desaconsejado: medir falsas alarmas sobre usuarios reales, afirmar eficacia en servidores en producción o usar `future_*` como atributo.

## 9. Reproducción
```
python build_dataset_v2.py            # genera ssh_early_pairs_v2.csv.gz desde zenodo_out_v2/pares_v2.csv
python validate_dataset_v2.py         # verifica esquema, cifras de la tesis y AUC 0,8919
```
Los scripts fallan con un mensaje claro si cualquier cifra deja de coincidir con la tesis.

## 10. Cómo citarlo
Campodónico Criado, A. (2026). *ssh_early_pairs_v2: pares IP-honeypot etiquetados por comportamiento futuro para la detección temprana de fuerza bruta SSH* [Conjunto de datos derivado]. Universidad Nacional Mayor de San Marcos. Derivado de Mikuláš et al. (2026), CC BY 4.0.
