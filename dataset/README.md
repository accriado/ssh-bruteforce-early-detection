# Dataset: ssh_early_pairs_v2

| | |
|---|---|
| Archivo | `ssh_early_pairs_v2.csv.gz` |
| Contenido | 657.820 filas × 30 columnas, 33 MB |
| SHA-256 | `31ffa443dcc3033febe2664884b10c79c4dcb748e8bb5405b8fee6a9501cc6e8` |
| Licencia | CC BY 4.0 (igual que la fuente) |
| Fuente | Mikuláš et al. (2026), https://doi.org/10.5281/zenodo.21260400 |
| DOI propio | Pendiente: se archivará en Zenodo y este archivo se actualizará |

Cada fila es un par dirección IP–honeypot con al menos tres sesiones. Los identificadores (`pair_id`, `honeypot_id`, `src_id`) son valores anonimizados; no deben usarse para reidentificar. Las particiones están en la columna `partition`: `dev` (150.830 pares), `confirm_seen_ip` (481.245) y `confirm_unseen_ip` (25.745).

Para comprobar el archivo:

```bash
sha256sum ssh_early_pairs_v2.csv.gz
python ../code/dataset_v2/validate_dataset_v2.py ssh_early_pairs_v2.csv.gz
```

`validacion_v2.json` guarda la salida de esa validación (esquema, cifras de la tesis y AUC de referencia 0,892 con IP no vistas). La descripción completa está en [`../docs/FICHA_DE_DATOS_ssh_early_pairs_v2.md`](../docs/FICHA_DE_DATOS_ssh_early_pairs_v2.md).
