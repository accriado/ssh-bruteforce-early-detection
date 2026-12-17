"""Construye ssh_early_pairs_v2.csv.gz a partir de zenodo_out_v2/pares_v2.csv (salida de zenodo_temprana_v2.py).
Cambios respecto a v1 (pares_v2.csv): solo pares con >=3 sesiones; solo atributos de las 3 primeras sesiones (las sesiones 4 y 5
se retiran porque son posteriores al momento de decision y permitirian fuga); etiquetas graduadas; particiones y banderas
listas; identificador de par. No se altera ninguna cifra de la tesis: la validacion reproduce las mismas."""
import zlib, hashlib, numpy as np, pandas as pd, sys, os
src=sys.argv[1] if len(sys.argv)>1 else 'zenodo_out_v2/pares_v2.csv'
out=sys.argv[2] if len(sys.argv)>2 else 'dataset_release_v2/ssh_early_pairs_v2.csv.gz'
d=pd.read_csv(src)
s=d[d.n_total>=3].copy().reset_index(drop=True)
r=pd.DataFrame()
r['pair_id']=[hashlib.sha1(f'{h}|{x}'.encode()).hexdigest()[:12] for h,x in zip(s.hp,s.src)]
r['honeypot_id']=s.hp; r['src_id']=s.src
# --- atributos de las 3 primeras sesiones (lo unico que ve el detector)
for i in (1,2,3):
    r[f'dur{i}']=s[f'dur{i}'].round(4); r[f'ev{i}']=s[f'ev{i}'].astype(int); r[f'kex{i}']=s[f'kex{i}'].astype(int)
r['gap2']=s.gap2.round(4); r['gap3']=s.gap3.round(4)
# --- atributos opcionales (resultado de autenticacion de las 3 primeras sesiones; NO usados en el protocolo principal)
for i in (1,2,3): r[f'opt_fail{i}']=s[f'fail{i}'].astype(int)
r['t_first_session_utc']=pd.to_datetime(s.t_primera,unit='s',utc=True).dt.strftime('%Y-%m-%d %H:%M:%S')
r['time_to_3rd_session_s']=(s.gap2+s.gap3).round(3)
# --- columnas del FUTURO (solo para etiquetar; no usar como atributos)
fails_before=s[['fail1','fail2','fail3']].sum(1)
r['future_fails_after3']=(s.failed_total-fails_before).astype(int)
r['future_sessions_after3']=(s.n_total-3).astype(int)
for k in (10,20,50,100): r[f'y_f{k}']=(r.future_fails_after3>=k).astype(np.int8)
r['y_main']=r['y_f20']
# --- particiones (protocolo del 12-nov-2026)
dev=s.hp.map(lambda h: zlib.crc32(str(h).encode())%10000<2500).values
seen=set(s.src[dev]); ip_seen=s.src.isin(seen).values
r['partition']=np.where(dev,'dev',np.where(ip_seen,'confirm_seen_ip','confirm_unseen_ip'))
r['ip_seen_in_dev']=ip_seen.astype(np.int8)
r['fold5_by_honeypot']=s.hp.map(lambda h: zlib.crc32((str(h)+'|cv5').encode())%5).values.astype(np.int8)
med=np.median(s.t_primera.values); r['period_half']=np.where(s.t_primera.values<med,'first','second')
r.to_csv(out,index=False,compression='gzip')
print(out,r.shape,os.path.getsize(out)//1024//1024,'MB')
