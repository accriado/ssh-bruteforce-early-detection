r"""Detección temprana v2 sobre session_aggregation.jsonl.gz (Zenodo COW160x4): los 160 honeypots.
Guarda, por cada (IP, honeypot) con >= 2 sesiones, sus 5 primeras sesiones y los fallos totales.
Lee el archivo en 4 pasadas para no llenar la memoria. Solo lee; no ejecuta nada del contenido.
Uso (PowerShell, carpeta tesis_ssh):   python zenodo_temprana_v2.py session_aggregation.jsonl.gz
Salida: zenodo_out_v2\pares_v2.csv y resumen.json (tarda aprox. 15-25 min; muestra el avance)."""
import argparse, gzip, json, os, zlib, csv, bisect, time
from datetime import datetime
K = 5
def tsec(s): return datetime.fromisoformat(s.replace("Z", "")).timestamp()
def main():
    ap = argparse.ArgumentParser(); ap.add_argument("path"); ap.add_argument("--parts", type=int, default=4)
    ap.add_argument("--max-lines", type=int, default=0); ap.add_argument("--out", default="zenodo_out_v2")
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    cols = ["hp", "src", "n_total", "failed_total", "t_primera"]
    for i in range(1, K + 1): cols += [f"dur{i}", f"ev{i}", f"fail{i}", f"kex{i}", f"gap{i}"]
    marker = '"honeypot_ip":"'; tot = {"lineas": 0, "sesiones": 0, "malas": 0, "pares": 0, "pares_escritos": 0}; hps = set(); t00 = time.time()
    op = gzip.open if a.path.endswith(".gz") else open
    with open(os.path.join(a.out, "pares_v2.csv"), "w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo); w.writerow(cols)
        for part in range(a.parts):
            P = {}; n = 0
            with op(a.path, "rt", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    n += 1
                    if a.max_lines and n > a.max_lines: break
                    if n % 2000000 == 0: print(f"  pasada {part+1}/{a.parts}: {n:,} lineas, {len(P):,} pares, {int(time.time()-t00)} s", flush=True)
                    i = line.find(marker)
                    if i < 0:
                        if part == 0: tot["malas"] += 1
                        continue
                    hp = line[i + 15:line.find('"', i + 15)]
                    if zlib.crc32(hp.encode()) % a.parts != part: continue
                    try:
                        r = json.loads(line); t0 = tsec(r["first_seen"]); t1 = tsec(r["last_seen"]); src = r["src_ip"]
                    except Exception:
                        tot["malas"] += 1; continue
                    f = r.get("cnt_login_failed", 0) or 0
                    rec = (t0, max(t1 - t0, 0.0), r.get("total_events", 0) or 0, f, r.get("cnt_client_kex", 0) or 0)
                    e = P.get((hp, src))
                    if e is None: e = P[(hp, src)] = [0, 0, []]
                    e[0] += 1; e[1] += f; L = e[2]
                    if len(L) < K or t0 < L[-1][0]:
                        bisect.insort(L, rec)
                        if len(L) > K: L.pop()
                    tot["sesiones"] += 1; hps.add(hp)
            if part == 0: tot["lineas"] = n
            tot["pares"] += len(P)
            for (hp, src), (cnt, ft, L) in P.items():
                if cnt < 2: continue
                row = [hp, src, cnt, ft, L[0][0]]
                for i in range(K):
                    if i < len(L):
                        x = L[i]; row += [round(x[1], 4), x[2], x[3], x[4], round(x[0] - L[i - 1][0], 4) if i else 0]
                    else: row += ["", "", "", "", ""]
                w.writerow(row); tot["pares_escritos"] += 1
            del P
    tot["honeypots"] = len(hps); tot["segundos"] = int(time.time() - t00)
    json.dump(tot, open(os.path.join(a.out, "resumen.json"), "w"))
    print("LISTO:", tot)
if __name__ == "__main__": main()
