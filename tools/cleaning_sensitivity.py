"""Offline matched-fold sensitivity study using the pinned upstream ZIP."""
import hashlib,json,math,platform,zipfile,sys,tempfile
from pathlib import Path
from collections import Counter
import pandas as pd,numpy as np,sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import confusion_matrix,roc_auc_score
F=['uniq_dport','ent_dport','payload','probe_strict']
NAMES=['bertoli_lan_attack_dataset.csv','bertoli_lan_bonafide_dataset_20191121.csv.gz','bertoli_lan_attack_labels.csv']
HASH=['79b0ad8d23d49c875699dcfe0c0d6eb8f79fea6d8a57726bc49566144595b6a5','d165cfff10129bbaf33c2c427ba7c949b2186b6c443b98d468a7774b95d3367f','fcad2f3bcbca0aa1a22ffff12c1c346c10d026c2f4f32da7228389fd9ebc654c']
def load(path):
    c={'frame_info.time_epoch':'t','ip.src':'src','tcp.dstport':'port','tcp.len':'length','tcp.flags':'flags'}
    d=pd.read_csv(path,usecols=list(c),low_memory=False,dtype={'tcp.flags':str}).rename(columns=c).dropna(subset=['t','src','port','flags']).copy();d['length']=d.length.fillna(0);d['flags']=d['flags'].map(lambda x:int(x,16));return d.sort_values('t',kind='stable')
def feature(rows):
    c=Counter(r[1] for r in rows);n=20
    return [len(c)/n,-sum((x/n)*math.log2(x/n) for x in c.values())/math.log2(n),sum(r[2]>0 for r in rows)/n,sum(bool((r[3]&2) and not(r[3]&16)) or r[3] in (0,1,41) for r in rows)/n]
def build(a,b,labels):
    orig,aug=[],[];rng=np.random.RandomState(11)
    for data,y in ((a,1),(b,0)):
        for source,g in data.groupby('src',sort=True):
            if y and source not in labels:continue
            tool=labels[source] if y else 'benign';stream=list(g[['t','port','length','flags']].itertuples(index=False,name=None))
            def add(dst,rows):
                for i in range(0,len(rows)-19,20):dst.append(feature(rows[i:i+20])+[y,source,tool])
            add(orig,stream)
            if y:
                for rate in (.1,.2,.3):add(aug,[p for r,rep in zip(stream,rng.rand(len(stream))<rate) for p in ([r,r] if rep else [r])])
    cols=F+['y','group','tool'];return pd.DataFrame(orig,columns=cols),pd.DataFrame(aug,columns=cols)
def splits(d,n):
    for tr,te in StratifiedGroupKFold(n_splits=n,shuffle=True,random_state=42).split(d[F],d.y,d.group):
        assert not set(d.iloc[tr].group)&set(d.iloc[te].group);assert set(d.iloc[tr].y)==set(d.iloc[te].y)=={0,1};yield tr,te
def fit(d,a,ex):
    d=d[~((d.y==0)&d.group.isin(ex))];assert set(d.y)=={0,1};a=a.merge(d[['group','tool']].drop_duplicates(),on=['group','tool'],how='inner');x=pd.concat([d,a],ignore_index=True);return RandomForestClassifier(n_estimators=300,max_depth=8,class_weight='balanced',random_state=42,n_jobs=4).fit(x[F],x.y)
def metric(c):
    tp,tn,fp,fn=[c[k] for k in ('tp','tn','fp','fn')];return dict(precision=tp/(tp+fp) if tp+fp else 0.,recall=tp/(tp+fn),f1=2*tp/(2*tp+fp+fn),fpr=fp/(fp+tn))
def counts(y,p):
    tn,fp,fn,tp=map(int,confusion_matrix(y,p,labels=[0,1]).ravel());return dict(tp=tp,tn=tn,fp=fp,fn=fn)
def cal(d,a,ex):
    oof=np.full(len(d),np.nan)
    for tr,te in splits(d,4):oof[te]=fit(d.iloc[tr],a,ex).predict_proba(d.iloc[te][F])[:,1]
    assert np.isfinite(oof).all(); candidates=[]
    for th in np.arange(5,96)/100:
        m=metric(counts(d.y,oof>=th))
        if m['fpr']<=.05:candidates.append((m['recall'],-m['fpr'],float(th)))
    return (max(candidates)[2],True) if candidates else (float(np.nextafter(1.,2.)),False)
def run(zip_path,output):
    with tempfile.TemporaryDirectory() as tmp,zipfile.ZipFile(zip_path) as z:
        paths=[]
        for name,sha in zip(NAMES,HASH):
            members=[p for p in z.namelist() if p.endswith('/data/'+name)];assert len(members)==1;raw=z.read(members[0]);assert hashlib.sha256(raw).hexdigest()==sha;p=Path(tmp)/name;p.write_bytes(raw);paths.append(p)
        a,b=load(paths[0]),load(paths[1]);lab=pd.read_csv(paths[2]);d,aug=build(a,b,dict(zip(lab.ip,lab.label.str.split('_').str[0])))
    assert len(d)==5404 and len(aug)==6633 and d.groupby('group').y.nunique().max()==1
    b=b.assign(pure_syn=((b['flags']&2)!=0)&((b['flags']&16)==0)&(b.length==0));s=b.groupby('src').agg(ports=('port','nunique'),pure_syn=('pure_syn','mean'));ex=set(s[(s.ports>=100)&(s.pure_syn>=.8)].index)
    result=dict(protocol='Matched outer and inner source-disjoint folds. Exclusions affect training fits only, never evaluation or calibration labels. No Round 3 inputs.',versions=dict(python=platform.python_version(),numpy=np.__version__,pandas=pd.__version__,sklearn=sklearn.__version__),input_sha256=dict(zip(NAMES,HASH)),original_blocks=len(d),augmented_blocks=len(aug),excluded_sources_with_blocks=int(d[(d.y==0)&d.group.isin(ex)].group.nunique()),excluded_blocks=int(((d.y==0)&d.group.isin(ex)).sum()),folds=[])
    for i,(tr,te) in enumerate(splits(d,5),1):
        train,test=d.iloc[tr],d.iloc[te];fold=dict(fold=i,test_blocks=len(test))
        for mode,excluded in [('unfiltered',set()),('filtered_training_only',ex)]:
            th,ok=cal(train,aug,excluded);p=fit(train,aug,excluded).predict_proba(test[F])[:,1];c=counts(test.y,p>=th);fold[mode]=dict(threshold=th,calibration_grid_feasible=ok,roc_auc=float(roc_auc_score(test.y,p)),**c,**metric(c));print(i,mode,fold[mode],flush=True)
        result['folds'].append(fold);Path(output).write_text(json.dumps(result,indent=2,allow_nan=False)+'\n')
    for mode in ('unfiltered','filtered_training_only'):
        c={k:sum(f[mode][k] for f in result['folds']) for k in ('tp','tn','fp','fn')};result[mode]=dict(**c,**metric(c),mean_roc_auc=float(np.mean([f[mode]['roc_auc'] for f in result['folds']])))
    Path(output).write_text(json.dumps(result,indent=2,allow_nan=False)+'\n');print(result['unfiltered'],result['filtered_training_only'],flush=True)
if __name__=='__main__':run(sys.argv[1],sys.argv[2])
