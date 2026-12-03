#!/usr/bin/env python3
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
CAT=ROOT/'data/denylist/catalog.json'
GLOBAL=ROOT/'data/denylist/policies/global.json'
PERM=ROOT/'data/denylist/policies/override-permissions.json'
OVERLAYS=ROOT/'data/denylist/policies/servers'
SEMVER=re.compile(r'^\d+\.\d+\.\d+$')
class PolicyError(RuntimeError): pass

def load(p:Path):
    try:return json.loads(p.read_text(encoding='utf-8'))
    except Exception as e: raise PolicyError(f'{p}: {e}')
def sha(p:Path): return hashlib.sha256(p.read_bytes()).hexdigest()
def canonical(obj): return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def index(cat):
    rules={}; sets={}
    for rs in cat.get('rule_sets',[]):
        sets[rs['id']]=rs
        for r in rs.get('rules',[]): rules[r['id']]=(rs,r)
    exceptions={x['id']:x for x in cat.get('global_allow_exceptions',[]) if x.get('id')}
    return sets,rules,exceptions

def _list(ov,key):
    value=ov.get(key,[])
    if not isinstance(value,list) or not all(isinstance(x,str) and x for x in value):
        raise PolicyError(f'{key} must be a list of non-empty strings')
    if len(value)!=len(set(value)): raise PolicyError(f'duplicate IDs in {key}')
    return set(value)

def validate_overlay(ov,server,glob,rules,exceptions):
    schema=ov.get('schema')
    if schema not in {'vpn-denylist-server-overlay/v1','vpn-denylist-server-overlay/v2'}:
        raise PolicyError('overlay schema must be vpn-denylist-server-overlay/v1 or /v2')
    req=['overlay_id','overlay_version','server_id','base_global_policy_id','base_global_policy_version','enable_rule_ids','disable_rule_ids','reason']
    missing=[x for x in req if x not in ov]
    if missing: raise PolicyError('overlay missing: '+','.join(missing))
    if ov['server_id']!=server: raise PolicyError('overlay server mismatch')
    if not SEMVER.fullmatch(ov['overlay_version']): raise PolicyError('overlay_version must be semver')
    if ov['base_global_policy_id']!=glob['policy_id'] or ov['base_global_policy_version']!=glob['policy_version']:
        raise PolicyError('overlay base policy mismatch')
    en=_list(ov,'enable_rule_ids'); dis=_list(ov,'disable_rule_ids')
    if en&dis: raise PolicyError('same rule in enable and disable')
    unknown=(en|dis)-set(rules)
    if unknown: raise PolicyError('unknown overlay rule IDs: '+','.join(sorted(unknown)))
    ex_en=_list(ov,'enable_allow_exception_ids') if schema.endswith('/v2') else set()
    ex_dis=_list(ov,'disable_allow_exception_ids') if schema.endswith('/v2') else set()
    if ex_en&ex_dis: raise PolicyError('same allow exception in enable and disable')
    unknown_ex=(ex_en|ex_dis)-set(exceptions)
    if unknown_ex: raise PolicyError('unknown overlay allow-exception IDs: '+','.join(sorted(unknown_ex)))
    return en,dis,ex_en,ex_dis

def resolve(server:str|None,mode:str,overlay_path:Path|None):
    cat=load(CAT); glob=load(GLOBAL); _compat=load(PERM); sets,rules,exceptions=index(cat)
    if glob['catalog_version']!=cat['catalog_version']: raise PolicyError('global policy catalog_version mismatch')
    en=set(); dis=set(); ex_en=set(); ex_dis=set(); ov=None; ov_hash=None
    if mode=='server-overlay':
        if not server: raise PolicyError('server-overlay mode requires --server')
        op=overlay_path or OVERLAYS/f'{server}.json'
        ov=load(op); en,dis,ex_en,ex_dis=validate_overlay(ov,server,glob,rules,exceptions); ov_hash=sha(op)
    elif overlay_path:
        raise PolicyError('--overlay is invalid in global mode')
    selected=[]
    for rs in cat.get('rule_sets',[]):
        for r in rs.get('rules',[]):
            active=(bool(rs.get('enabled')) and bool(r.get('enabled'))) or r['id'] in en
            if r['id'] in dis: active=False
            if active: selected.append(r['id'])
    selected_ex={x['id'] for x in cat.get('global_allow_exceptions',[]) if x.get('enabled')}
    selected_ex |= ex_en
    selected_ex -= ex_dis
    result={
      'schema':'vpn-denylist-effective-selection/v2','server_id':server or 'common','policy_mode':mode,
      'catalog_version':cat['catalog_version'],'catalog_sha256':sha(CAT),
      'global_policy_id':glob['policy_id'],'global_policy_version':glob['policy_version'],'global_policy_sha256':sha(GLOBAL),
      'overlay_id':ov.get('overlay_id') if ov else None,'overlay_version':ov.get('overlay_version') if ov else None,'overlay_sha256':ov_hash,
      'enabled_by_overlay':sorted(en),'disabled_by_overlay':sorted(dis),
      'allow_exceptions_enabled_by_overlay':sorted(ex_en),'allow_exceptions_disabled_by_overlay':sorted(ex_dis),
      'selected_rule_ids':sorted(selected),'selected_global_allow_exception_ids':sorted(selected_ex)
    }
    result['effective_policy_sha256']=hashlib.sha256(canonical(result)).hexdigest(); return result

def main()->int:
    ap=argparse.ArgumentParser(); ap.add_argument('command',choices=['summary','resolve']); ap.add_argument('--server'); ap.add_argument('--mode',choices=['global','server-overlay'],default='global'); ap.add_argument('--overlay'); ap.add_argument('--output'); a=ap.parse_args()
    try:r=resolve(a.server,a.mode,Path(a.overlay).resolve() if a.overlay else None)
    except PolicyError as e: print(json.dumps({'status':'failed','error':str(e)},ensure_ascii=False,indent=2)); return 2
    if a.command=='summary':
        out={k:r[k] for k in ['schema','server_id','policy_mode','catalog_version','global_policy_id','global_policy_version','overlay_id','overlay_version','effective_policy_sha256']}
        out['counts']={'selected_rules':len(r['selected_rule_ids']),'allow_exceptions':len(r['selected_global_allow_exception_ids']),'enabled_by_overlay':len(r['enabled_by_overlay']),'disabled_by_overlay':len(r['disabled_by_overlay']),'allow_exceptions_enabled_by_overlay':len(r['allow_exceptions_enabled_by_overlay']),'allow_exceptions_disabled_by_overlay':len(r['allow_exceptions_disabled_by_overlay'])}
    else: out=r
    text=json.dumps(out,ensure_ascii=False,indent=2)+'\n'
    if a.output:
        p=Path(a.output); p.parent.mkdir(parents=True,exist_ok=True); p.write_text(text,encoding='utf-8')
    print(text,end=''); return 0
if __name__=='__main__': raise SystemExit(main())
