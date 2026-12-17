r"""Resume session_aggregation.jsonl.gz (Zenodo COW160x4) en una tabla por (IP atacante, honeypot).
Uso (Windows, PowerShell, desde la carpeta tesis_ssh):
  python zenodo_sessions.py session_aggregation.jsonl.gz --inspect          # solo muestra los campos y las primeras filas
  python zenodo_sessions.py session_aggregation.jsonl.gz --hp-frac 0.1      # procesa ~10 % de los honeypots (reproducible)
  python zenodo_sessions.py session_aggregation.jsonl.gz --max-lines 2000000 --hp-frac 1   # prueba rapida
Salida (carpeta zenodo_out\): pares.csv (una fila por IP+honeypot) y honeypots.csv (resumen por honeypot).
Solo lee el archivo; no ejecuta nada del contenido. Si autodetecta mal un campo, usa --map campo=nombre_real
(ej: --map hp=honeypot_ip --map src=src_ip)."""
import argparse, gzip, json, os, re, sys, zlib, math
from collections import defaultdict
from datetime import datetime, timezone
import csv

def flat(d, pre="", depth=0):
    out = {}
    for k, v in d.items():
        key = f"{pre}{k}"
        if isinstance(v, dict) and depth < 2:
            out.update(flat(v, key + ".", depth + 1))
        else:
            out[key] = v
    return out

RULES = {  # nombre logico -> lista de patrones (en orden de preferencia) sobre la clave en minusculas
    "src": [r"^src_ip$", r"source_ip", r"^src$", r"attacker", r"src.*ip", r"^ip$"],
    "hp": [r"honeypot", r"^dst_ip$", r"sensor", r"dst.*ip", r"^hp"],
    "start": [r"first_seen", r"^start", r"first", r"^ts$", r"begin"],
    "end": [r"last_seen", r"^end", r"last", r"close"],
    "failed": [r"login.*fail", r"fail.*login", r"fail"],
    "success": [r"login.*succ", r"succ"],
    "cmds": [r"command", r"input"],
}

def detect(sample, overrides):
    f = flat(sample); keys = list(f)
    low = {k: k.lower() for k in keys}; m = {}
    for name, pats in RULES.items():
        if name in overrides:
            m[name] = overrides[name]; continue
        for p in pats:
            hit = [k for k in keys if re.search(p, low[k])]
            if hit:
                m[name] = hit[0]; break
    return m

def tsec(v):
    if v is None: return None
    if isinstance(v, (int, float)):
        return float(v) / (1000.0 if v > 1e11 else 1.0)
    try: return float(v)
    except Exception: pass
    s = str(v).replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
        if d.tzinfo is None: d = d.replace(tzinfo=timezone.utc)
        return d.timestamp()
    except Exception:
        return None

def num(v):
    try: return float(v)
    except Exception: return 0.0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path"); ap.add_argument("--inspect", action="store_true")
    ap.add_argument("--hp-frac", type=float, default=0.1); ap.add_argument("--max-lines", type=int, default=0)
    ap.add_argument("--cap", type=int, default=3000, help="max sesiones guardadas por IP+honeypot")
    ap.add_argument("--map", action="append", default=[]); ap.add_argument("--out", default="zenodo_out")
    a = ap.parse_args()
    ov = dict(x.split("=", 1) for x in a.map)
    op = gzip.open if a.path.endswith(".gz") else open
    with op(a.path, "rt", encoding="utf-8", errors="replace") as fh:
        first = None
        for line in fh:
            line = line.strip()
            if line: first = json.loads(line); break
    m = detect(first, ov)
    print("CAMPOS DEL ARCHIVO:", json.dumps(flat(first), ensure_ascii=False, default=str)[:1500])
    print("AUTODETECCION:", m)
    if a.inspect:
        with op(a.path, "rt", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= 3: break
                print(line[:700])
        return
    for need in ("src", "hp", "start"):
        if need not in m: sys.exit(f"No pude detectar el campo '{need}'. Usa --map {need}=<nombre real>.")
    pairs = defaultdict(lambda: {"t": [], "d": [], "fail": 0.0, "succ": 0.0, "cmd": 0.0, "n": 0})
    hp_seen = {}; n = bad = 0
    keep_cut = int(a.hp_frac * 10000)
    with op(a.path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            n += 1
            if a.max_lines and n > a.max_lines: break
            if n % 1000000 == 0: print(f"  {n:,} lineas, {len(pairs):,} pares", flush=True)
            try:
                r = flat(json.loads(line))
            except Exception:
                bad += 1; continue
            hp = str(r.get(m["hp"]))
            if zlib.crc32(hp.encode()) % 10000 >= keep_cut and a.hp_frac < 1: continue
            t0 = tsec(r.get(m["start"]))
            if t0 is None: bad += 1; continue
            t1 = tsec(r.get(m["end"])) if "end" in m else None
            P = pairs[(hp, str(r.get(m["src"])))]; P["n"] += 1
            if len(P["t"]) < a.cap:
                P["t"].append(t0); P["d"].append(max((t1 - t0), 0.0) if t1 is not None else 0.0)
            for nm, key in (("fail", "failed"), ("succ", "success"), ("cmd", "cmds")):
                if key in m: P[nm] += num(r.get(m[key]))
            hp_seen[hp] = hp_seen.get(hp, 0) + 1
    os.makedirs(a.out, exist_ok=True)
    import statistics as st
    cols = ["hp", "src", "n_sesiones", "span_s", "sesiones_por_min", "gap_med_s", "gap_std_s", "gap_cv", "dur_med_s", "dur_media_s",
            "fallos_login", "fallos_por_sesion", "exitos_login", "comandos", "t_inicio"]
    with open(os.path.join(a.out, "pares.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(cols)
        for (hp, src), P in pairs.items():
            t = sorted(P["t"]); gaps = [y - x for x, y in zip(t, t[1:])]
            span = (t[-1] - t[0]) if t else 0.0
            gm = st.mean(gaps) if gaps else 0.0; gs = st.pstdev(gaps) if len(gaps) > 1 else 0.0
            w.writerow([hp, src, P["n"], round(span, 3), round(P["n"] / (span / 60 + 1 / 60), 4), round(st.median(gaps), 4) if gaps else 0,
                        round(gs, 4), round(gs / gm, 4) if gm else 0, round(st.median(P["d"]), 4) if P["d"] else 0,
                        round(st.mean(P["d"]), 4) if P["d"] else 0, P["fail"], round(P["fail"] / max(P["n"], 1), 3), P["succ"], P["cmd"], t[0] if t else ""])
    with open(os.path.join(a.out, "honeypots.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["hp", "sesiones"]); [w.writerow([k, v]) for k, v in sorted(hp_seen.items())]
    print(f"LISTO: {n:,} lineas leidas ({bad} con problemas), {len(pairs):,} pares IP+honeypot, {len(hp_seen)} honeypots -> {a.out}\\")

if __name__ == "__main__":
    main()
