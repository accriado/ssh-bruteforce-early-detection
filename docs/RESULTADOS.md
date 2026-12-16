# Resultados

Todas las cifras provienen de la tesis y del paper. Los intervalos son exactos (Clopper-Pearson) o de bootstrap por honeypot, según la unidad. Las pruebas no son paramétricas porque las unidades son conteos de campañas y flujos.

## 1. Pérdida de efectividad del detector de origen (H1)
| Configuración (origen → destino) | Detección | Falsas alertas | AUC |
|---|---|---|---|
| 2018 → Cowrie, prueba reservada (60 de ataque, 60 legítimas) | 0 de 60 (IC 95 %: 0 a 0,06) | 30 de 60 (IC 95 %: 0,37 a 0,63) | 0,34 |
| 2018 → 2018, bloques de tiempo (cota superior) | 1,000 | 0,000 | 1,000 |
| 2018 con 52 benignos → CIC-IDS2017 | 0,000 | 0,997 | 0,001 |
| 2018 con 7.199 benignos → CIC-IDS2017 | 0,000 | 0,003 | 0,002 |

La prueba de 120 campañas se abrió **una sola vez**. En su propio origen el detector parece perfecto, pero el origen documenta una sola ventana de ataque de unos 90 minutos con un único atacante, por lo que ese desempeño es una cota superior.

![Exhaustividad en su dominio y en Cowrie](figuras/fig3_exhaustividad.png)

## 2. Conjunto multi-herramienta del laboratorio (H2)
Conjunto propio (v6): 25 campañas, 10 escenarios, 1.120 flujos (795 de ataque, 325 no ataque) y 249 episodios (150 de ataque, 99 legítimos), verificado con tres fuentes independientes.

| Unidad | Modelo | F1 | Exhaustividad | Falsas alertas |
|---|---|---|---|---|
| Flujo | Random Forest | 0,990 | 0,990 | 0,025 |
| Episodio | Random Forest | 0,997 | 0,993 | 0,000 |

Transferencia a 72 campañas de Cowrie **sin reentrenar**: exhaustividad 0,014 por flujo (4 de 280) y 0 de 36 campañas por episodio. Decidir por episodio reduce las falsas alertas, pero la diversidad de herramientas por sí sola no cierra la brecha entre entornos.

## 3. Conjunto derivado de 160 honeypots (H3)
| Elemento | Valor |
|---|---|
| Sesiones procesadas | 38.126.048 |
| Pares IP–honeypot | 1.194.152 (788.240 con al menos dos sesiones) |
| Pares con al menos tres sesiones | 657.820 (40,8 % positivos) |
| Desarrollo (36 honeypots) | 150.830 pares |
| Confirmación (124 honeypots) | 506.990 pares |
| Confirmación, direcciones IP no vistas | 25.745 pares (27,2 % positivos) |

| Prueba | AUC (IC 95 %) | Detección y alertas en negativos |
|---|---|---|
| Mismo lugar (dentro de desarrollo) | 0,965 | 86 % y 6,0 % |
| Confirmación, todas las direcciones IP | 0,961 (0,958 a 0,963) | 87 % y 7,4 % |
| **Confirmación, direcciones IP no vistas** | **0,892 (0,879 a 0,904)** | 74 % (70 a 77) y 14,4 % (13,1 a 15,9) |
| Línea base: conteo de fallos, IP no vistas | 0,691 | No aplica |

![AUC del detector temprano](figuras/fig4_auc_temprano.png)

**Dos criterios, reportados por separado.** El criterio del protocolo se fijó por escrito antes de procesar los honeypots de confirmación: AUC ≥ 0,90 con IP no vistas y pérdida < 0,05 frente al mismo lugar. **No se alcanzó** (AUC 0,892; pérdida 0,073). El criterio de efectividad frente a la línea base (límite inferior del IC 95 % por encima del AUC de la línea base) **sí se cumplió**: ventaja de 0,201 (IC 95 %: 0,180 a 0,225). Este segundo criterio se añadió después, no estaba fijado como regla de decisión, y se declara así.

### Sensibilidad
| Variante | AUC | Detección y alertas en negativos |
|---|---|---|
| 3 sesiones, 10 o más fallos | 0,904 | 77 % y 14,3 % |
| 3 sesiones, 50 o más fallos | 0,835 | 42 % y 1,2 % |
| 2 sesiones, 20 o más fallos | 0,905 | 70 % y 9,9 % |
| 5 sesiones, 20 o más fallos | 0,856 | 85 % y 31,7 % |
| Primera mitad del periodo a segunda mitad | 0,915 | 87 % y 21,1 % |

## 4. Síntesis de las hipótesis
| Hipótesis | Veredicto |
|---|---|
| H1 | Respaldada |
| H2 | No confirmada en su formulación completa |
| H3 | Supera a la línea base; no alcanza el umbral numérico del protocolo |
| General | Respaldada de forma parcial |

## 5. Limitaciones principales
- Los "negativos" del conjunto derivado son IP que no siguieron insistiendo, no usuarios autorizados: **no sirve para medir falsas alarmas sobre usuarios reales**.
- Todo proviene de honeypots Cowrie y de un solo periodo de unos 50 días; una misma botnet puede aparecer con IP distintas en entrenamiento y evaluación.
- La etiqueta (≥ 20 fallos posteriores) es una regla del autor; la mediana de intentos totales de los positivos es 32. Con 50 fallos el AUC baja a 0,835.
- El laboratorio usó un solo cliente guionado y campañas legítimas diseñadas para parecerse a los ataques; no es tráfico natural de Internet.
- No se afirma eficacia en servidores en producción.
