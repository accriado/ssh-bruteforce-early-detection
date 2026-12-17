# IC 95% de la ventaja del detector sobre la linea base (conteo de fallos), bootstrap pareado por honeypot, 1000 replicas, semilla 1.
# Ejecutar desde esta carpeta: python ic_ventaja_zenodo.py
import zlib, json, numpy as np, pandas as pd, warnings; warnings.filterwarnings('ignore')
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
d=pd.read_csv('zenodo_out_v2/pares_v2.csv')
d['dev']=d.hp.map(lambda h: zlib.crc32(str(h).encode())%10000<2500)
L=lambda X:np.sign(X)*np.log1p(np.abs(X))
K,THR=3,20
s=d[d.n_total>=K].copy()
cols=[f'{c}{i}' for i in range(1,K+1) for c in ('dur','ev','kex')]+[f'gap{i}' for i in range(2,K+1)]
s['y']=((s.failed_total-s[[f'fail{i}' for i in range(1,K+1)]].sum(1))>=THR).astype(int)
X=L(s[cols].values.astype(float)); y=s.y.values; dev=s.dev.values; conf=~dev
m=RandomForestClassifier(100,max_depth=8,min_samples_leaf=10,n_jobs=-1,random_state=0).fit(X[dev],y[dev])
p=np.zeros(len(s)); p[conf]=m.predict_proba(X[conf])[:,1]
seen=set(s.src[dev]); new=conf&(~s.src.isin(seen).values)
base=(s.fail1+s.fail2+s.fail3).values.astype(float)
a_rf=roc_auc_score(y[new],p[new]); a_b=roc_auc_score(y[new],base[new])
print('AUC RF',round(a_rf,4),'base',round(a_b,4),'ventaja',round(a_rf-a_b,4),'n',int(new.sum()),flush=True)
hp=s.hp.values[new]; yy=y[new]; pp=p[new]; bb=base[new]
idx={h:np.where(hp==h)[0] for h in np.unique(hp)}; hs=list(idx)
rng=np.random.RandomState(1); out=[]
for _ in range(1000):
    mm=np.concatenate([idx[h] for h in rng.choice(hs,len(hs))])
    if yy[mm].min()==yy[mm].max(): continue
    ra=roc_auc_score(yy[mm],pp[mm]); rb=roc_auc_score(yy[mm],bb[mm]); out.append((ra,rb,ra-rb))
o=np.array(out)
res={'n_pares':int(new.sum()),'n_honeypots':len(hs),'B':len(o),'auc_rf':round(a_rf,4),'auc_base':round(a_b,4),'ventaja':round(a_rf-a_b,4),
 'ic_rf':np.round(np.percentile(o[:,0],[2.5,97.5]),4).tolist(),'ic_base':np.round(np.percentile(o[:,1],[2.5,97.5]),4).tolist(),'ic_ventaja':np.round(np.percentile(o[:,2],[2.5,97.5]),4).tolist(),'prop_ventaja_positiva':float((o[:,2]>0).mean())}
print(json.dumps(res),flush=True)
json.dump(res,open('RESULTADOS_ic_ventaja_zenodo.json','w'),indent=1)
