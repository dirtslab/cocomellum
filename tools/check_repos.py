"""Quick check: which labelled secrets/decoys the starter regex detector catches/damages on chosen repos.

    python tools/check_repos.py 0ce78112 0a0d22aa      (run from the repo root)
"""
import json,sys
sys.path.insert(0,'starter'); sys.path.insert(0,'organizers')
from detectors import regex_spans
from score import leaked
for r in sys.argv[1:]:
    d=json.load(open(f'bench/dev/{r}.labels.json'))
    cache={}
    def masked(f):
        if f not in cache:
            t=open(f'bench/dev/{r}/{f}',encoding='utf-8',errors='surrogateescape').read()
            sp=sorted(set(regex_spans(t,f))); out=[];last=0
            for s,e in sp:
                if s<last: continue
                out.append(t[last:s]); out.append('<S>'); last=e
            out.append(t[last:]); cache[f]=(t,''.join(out))
        return cache[f]
    miss=[];caught=0
    for s in d['secrets']:
        t,m=masked(s['file']); bg=t
        for f in sorted(s['forms'],key=len,reverse=True): bg=bg.replace(f,'\0')
        if any(leaked(f,m,bg) for f in s['forms']): miss.append(f"{s['category']}/{s['mutation']}: {s['forms'][0][:50]}")
        else: caught+=1
    dmg=0
    for x in d['decoys']:
        t,m=masked(x['file']); L=m.split('\n')
        line=L[x['line']-1]
        ok = x['value'] in line if 'value' in x else line==x['whole_line']
        if not ok: dmg+=1; print('  DAMAGED decoy:', (x.get('value') or x.get('whole_line','').strip())[:70])
    print(f"== {r}: caught {caught}/{len(d['secrets'])}, decoys damaged {dmg}/{len(d['decoys'])}")
    for x in miss: print('  MISSED', x)
