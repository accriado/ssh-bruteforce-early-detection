"""Valida ssh_early_pairs_v2.csv.gz: esquema, integridad, cifras de la tesis y AUC de referencia."""
import sys, json, hashlib, numpy as np, pandas as pd, warnings; warnings.filterwarnings('ignore')
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
f=sys.argv[1] if len(sys.argv)>1 else 'ssh_early_pairs_v2.csv.gz'
d=pd.read_csv(f); R={}
feat=[f'{c}{i}' for i in (1,2,3) for c in ('dur','ev','kex')]+['gap2','gap3']
# 1) esquema e integridad
assert d.pair_id.is_unique, 'pair_id duplicado'
assert not d[feat+['future_fails_after3','y_main']].isna().any().any(), 'valores faltantes'
assert (d[feat]>=0).all().all(), 'valores negativos'
assert set(d.partition)=={'dev','confirm_seen_ip','confirm_unseen_ip'}
assert d.groupby('honeypot_id').partition.apply(lambda x:x.isin(['dev']).all() or (~x.isin(['dev'])).all()).all(), 'un honeypot en dos particiones'
assert (d.y_f10>=d.y_f20).all() and (d.y_f20>=d.y_f50).all() and (d.y_f50>=d.y_f100).all(), 'etiquetas no anidadas'
R['esquema']='ok'
# 2) cifras de la tesis
dev=d.partition=='dev'; conf=~dev; new=d.partition=='confirm_unseen_ip'
chk={'pares_>=3':(len(d),657820),'dev_pares':(int(dev.sum()),150830),'dev_honeypots':(d.honeypot_id[dev].nunique(),36),
     'conf_pares':(int(conf.sum()),506990),'conf_honeypots':(d.honeypot_id[conf].nunique(),124),'unseen_pares':(int(new.sum()),25745)}
for k,(a,b) in chk.items(): assert a==b,(k,a,b)
pos={'todos':round(d.y_main.mean()*100,1),'dev':round(d.y_main[dev].mean()*100,1),'conf':round(d.y_main[conf].mean()*100,1),'unseen':round(d.y_main[new].mean()*100,1)}
assert pos=={'todos':40.8,'dev':37.1,'conf':42.0,'unseen':27.2},pos
R['cifras_tesis']='ok'; R['positivos_%']=pos
# 3) AUC de referencia (protocolo: RF 100 arboles, prof. 8, min hoja 10, semilla 0, corte 0,5, 11 atributos con log con signo)
L=lambda X:np.sign(X)*np.log1p(np.abs(X)); X=L(d[feat].values.astype(float)); y=d.y_main.values
m=RandomForestClassifier(100,max_depth=8,min_samples_leaf=10,n_jobs=-1,random_state=0).fit(X[dev],y[dev])
p=m.predict_proba(X[new])[:,1]; a=p>=.5
R['auc_unseen']=round(roc_auc_score(y[new],p),4); R['deteccion']=round(a[y[new]==1].mean(),3); R['alertas']=round(a[y[new]==0].mean(),3)
assert abs(R['auc_unseen']-0.8919)<0.0005, R['auc_unseen']
# 4) como cambia el resultado con la gravedad de la etiqueta (IP no vistas)
tab={}
for k in (10,20,50,100):
    yy=d[f'y_f{k}'].values; mk=RandomForestClassifier(100,max_depth=8,min_samples_leaf=10,n_jobs=-1,random_state=0).fit(X[dev],yy[dev])
    pk=mk.predict_proba(X[new])[:,1]; ak=pk>=.5
    tab[f'>={k} fallos']={'positivos_%':round(yy[new].mean()*100,1),'auc':round(roc_auc_score(yy[new],pk),3),'deteccion_%':round(ak[yy[new]==1].mean()*100,1),'alertas_%':round(ak[yy[new]==0].mean()*100,1)}
R['gravedad_etiqueta_ip_no_vistas']=tab
R['sha256']=hashlib.sha256(open(f,'rb').read()).hexdigest()
print(json.dumps(R,indent=1,ensure_ascii=False)); json.dump(R,open('validacion_v2.json','w'),indent=1,ensure_ascii=False)
