# Metodología

La investigación se enmarca en la **ciencia aplicada**: no formula una teoría nueva, sino que aplica técnicas ya establecidas de aprendizaje automático a un problema práctico, la detección de fuerza bruta SSH ante tráfico de honeypots. Sigue el proceso experimental de Wohlin et al. (2024) en sus cinco fases: alcance, planificación, operación, análisis e interpretación, y presentación. Es cuantitativa, de nivel descriptivo-comparativo y de diseño cuasi-experimental: las condiciones se controlan y las particiones se fijan antes de evaluar, pero no hay asignación aleatoria, y no se busca inferir causalidad.

## Cuatro capas
![Diseño experimental en cuatro capas](figuras/fig1_diseno_experimental.png)

1. **Línea base:** el detector entrenado con CSE-CIC-IDS2018 se mide en su origen y en un origen independiente (CIC-IDS2017).
2. **Transferencia:** se evalúa en un honeypot Cowrie 3.1.4 de laboratorio con una prueba de 120 campañas abierta una sola vez.
3. **Conjunto multi-herramienta:** se construye con Hydra, Medusa, Ncrack y Paramiko, dos cadencias y tráfico legítimo variado, y se evalúa en su dominio y en transferencia a 72 campañas de Cowrie.
4. **Conjunto derivado:** se construye a partir de los registros de 160 honeypots y se valida entre honeypots no usados, con un protocolo fijado antes de procesar los datos de confirmación.

## Conjunto derivado
![Construcción del conjunto derivado](figuras/fig2_conjunto_derivado.png)

- **Unidad:** par dirección IP–honeypot con al menos tres sesiones.
- **Atributos:** de cada una de las tres primeras sesiones, duración, número de eventos, intercambio de claves e intervalo respecto de la sesión anterior (11 atributos con logaritmo con signo). No se usan resultados de autenticación.
- **Etiqueta:** positivo si acumula 20 o más intentos fallidos **después** de la tercera sesión. Los atributos miran el pasado y la etiqueta el futuro, para evitar circularidad.
- **Partición por honeypot:** 36 de desarrollo y 124 de confirmación; ningún honeypot aparece en ambos.
- **Modelo:** Random Forest (100 árboles, profundidad 8, mínimo 10 por hoja, semilla 0, corte 0,5).
- **Línea base:** conteo de fallos.

## Principios contra la fuga de información
1. Verdad de referencia conocida: cada conexión del laboratorio se corrobora con tres fuentes independientes.
2. Particiones selladas antes de capturar; la prueba se abre una sola vez.
3. Sin predictores de identidad: IP, puertos, identificador de campaña, herramienta, tiempo absoluto y resultado de autenticación no son atributos.
4. Agrupación por campaña en toda validación.
5. Aislamiento: red Docker interna, sin puertos publicados ni salida a Internet, con acciones programadas y autorizadas.
6. Reporte según REFORMS (Kapoor et al., 2024).

## Dos errores propios, documentados
Un etiquetado por ventana de tiempo asignaba cada flujo al primer escenario cuya ventana lo contenía; la corrección (escenario más cercano, `code/label_v6_flows_fixed.py`) reasignó 300 de 1.120 flujos (26,8 %). Una fuga en la evaluación por episodio se corrigió reentrenando el modelo de flujo en cada pliegue (`code/train_evaluate_episodes_v2.py`).

## Referencias
Kapoor, S., et al. (2024). REFORMS: Consensus-based recommendations for machine-learning-based science. *Science Advances, 10*(18), eadk3452. https://doi.org/10.1126/sciadv.adk3452
Wohlin, C., Runeson, P., Höst, M., Ohlsson, M. C., Regnell, B., & Wesslén, A. (2024). *Experimentation in software engineering* (3.ª ed.). Springer.
