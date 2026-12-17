import sys, zlib, json, numpy as np, pandas as pd, warnings; warnings.filterwarnings('ignore')
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
d=pd.read_csv(sys.argv[1] if len(sys.argv)>1 else 'zenodo_out_v2/pares_v2.csv')
d['dev']=d.hp.map(lambda h: zlib.crc32(str(h).encode())%10000<2500)
print('pares',len(d),'honeypots dev',d[d.dev].hp.nunique(),'conf',d[~d.dev].hp.nunique(),flush=True)
L=lambda X:np.sign(X)*np.log1p(np.abs(X))
rf=lambda:RandomForestClassifier(100,max_depth=8,min_samples_leaf=10,n_jobs=-1,random_state=0)
def prep(K,THR):
    s=d[d.n_total>=K].copy()
    cols=[f'{c}{i}' for i in range(1,K+1) for c in ('dur','ev','kex')]+[f'gap{i}' for i in range(2,K+1)]
    s['y']=((s.failed_total-s[[f'fail{i}' for i in range(1,K+1)]].sum(1))>=THR).astype(int)
    return s,L(s[cols].values.astype(float)),s.y.values,cols
def met(y,p): a=p>=.5; return dict(auc=round(roc_auc_score(y,p),4),detecta=round(a[y==1].mean(),4),alertas_neg=round(a[y==0].mean(),4),precision=round(y[a].mean(),4) if a.any() else None,n=int(len(y)),pos=round(y.mean(),4))
def boot(s,y,p,mask,B=500):
    rng=np.random.RandomState(1); hp=s.hp.values[mask]; yy=y[mask]; pp=p[mask]; idx={h:np.where(hp==h)[0] for h in np.unique(hp)}; hs=list(idx); out=[]
    for _ in range(B):
        m=np.concatenate([idx[h] for h in rng.choice(hs,len(hs))]); a=pp[m]>=.5; out.append((roc_auc_score(yy[m],pp[m]),a[yy[m]==1].mean(),a[yy[m]==0].mean()))
    return np.round(np.percentile(out,[2.5,97.5],axis=0),4).tolist()
R={}
# ---- PRUEBA PRINCIPAL (protocolo): K=3, THR=20
s,X,y,_=prep(3,20); dev=s.dev.values; conf=~dev
rng=np.random.RandomState(0); di=np.where(dev)[0]; perm=rng.permutation(di); te=perm[:len(di)//4]; tr=perm[len(di)//4:]
R['mismo_lugar_dev']=met(y[te],rf().fit(X[tr],y[tr]).predict_proba(X[te])[:,1])
m=rf().fit(X[dev],y[dev]); p=np.zeros(len(s)); p[conf]=m.predict_proba(X[conf])[:,1]
seen=set(s.src[dev]); new=conf&(~s.src.isin(seen).values)
R['a_conf_todos']=met(y[conf],p[conf]); R['a_ic']=boot(s,y,p,conf)
R['b_conf_ip_nuevas']=met(y[new],p[new]); R['b_ic']=boot(s,y,p,new)
per=[roc_auc_score(y[new&(s.hp.values==h)],p[new&(s.hp.values==h)]) for h in s.hp[conf].unique() if 0<y[new&(s.hp.values==h)].sum()<(new&(s.hp.values==h)).sum()]
R['b_auc_por_honeypot']=dict(n=len(per),min=round(min(per),4),p10=round(np.percentile(per,10),4),mediana=round(np.median(per),4),max=round(max(per),4))
R['referencia_contar_fallos_b']=round(roc_auc_score(y[new],(s.fail1+s.fail2+s.fail3).values[new]),4)
print(json.dumps(R,indent=1),flush=True)
# ---- SECUNDARIOS
S={}
for K,THR in [(3,10),(3,50),(2,20),(5,20)]:
    s2,X2,y2,_=prep(K,THR); dv=s2.dev.values; nw=(~dv)&(~s2.src.isin(set(s2.src[dv])).values)
    S[f'K{K}_THR{THR}']=met(y2[nw],rf().fit(X2[dv],y2[dv]).predict_proba(X2[nw])[:,1])
# temporal: dentro de confirmación, primera mitad -> segunda mitad, IP separadas
c=np.where(conf)[0]; t=s.t_primera.values; med=np.median(t[c]); a=c[t[c]<med]; b=c[t[c]>=med]; b=b[~s.src.values[b].astype(str).__class__(s.src.values[b]).__ne__(None)==False] if False else b
b=b[~pd.Series(s.src.values[b]).isin(set(s.src.values[a])).values]
S['temporal_conf_1a_mitad_a_2a_mitad_ip_nuevas']=met(y[b],rf().fit(X[a],y[a]).predict_proba(X[b])[:,1])
print(json.dumps(S,indent=1),flush=True)
json.dump({'principal':R,'secundarios':S},open('confirm_result.json','w'),indent=1)
