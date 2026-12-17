# Protocolo de confirmación — fijado ANTES de ver los datos de los 124 honeypots restantes

Fijado el 2026-11-12 (hora de Lima/Bogotá), antes de ejecutar `zenodo_temprana_v2.py`.

## Partición
- Desarrollo: los 36 honeypots ya usados (crc32(id) % 10000 < 2500). Todo lo decidido hasta hoy se decidió con ellos.
- Confirmación: los otros 124 honeypots, nunca procesados.

## Prueba principal (única que confirma o rechaza la hipótesis)
- Unidad: par IP-honeypot con ≥ 3 sesiones. Atributos: duración, n.º de eventos y kex de las 3 primeras sesiones, y pausas 2 y 3 (signo·log1p). Sin resultados de login.
- Etiqueta: ≥ 20 intentos fallidos después de la 3.ª sesión.
- Modelo: RandomForest(100 árboles, max_depth=8, min_samples_leaf=10, random_state=0), corte 0,5.
- Entrenamiento: pares de los 36 honeypots de desarrollo. Evaluación: pares de los 124 de confirmación.
- Se reportan dos cifras: (a) todos los pares de confirmación; (b) solo los pares cuya IP nunca aparece en el entrenamiento. La cifra que decide es (b).
- IC 95 % por bootstrap de honeypots (500 réplicas).

## Hipótesis
H: AUC (b) ≥ 0,90 y pérdida < 0,05 frente al AUC en el mismo lugar (validación mezclada dentro de desarrollo, 0,965).
Si no se cumple, se reporta como no confirmada. No se cambia nada de lo anterior después de ver el resultado.

## Análisis secundarios (descriptivos, no deciden la hipótesis)
- Sensibilidad: 2 y 5 primeras sesiones; etiqueta en 10 y 50 fallos.
- Separación temporal: entrenar con pares cuya primera sesión cae en la primera mitad del periodo y probar con los de la segunda mitad, en honeypots de confirmación.
- AUC por honeypot (mínimo, mediana, máximo).
