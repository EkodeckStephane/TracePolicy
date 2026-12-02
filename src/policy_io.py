from __future__ import annotations
from pathlib import Path
import pandas as pd
from trace_policy_engine import Rule,Selector,Guard,PolicyVersion

_COLUMNS = ('pid','version','rid','priority','effect','action','resource_class',
            'subject_class','fallback_nonstutter')
_FALLBACK_RID = 'D_DARPA_UNSEEN_SELECTOR'
_FALLBACK_GUARD = Guard(comparisons=(('action','!=','__STUTTER__'),))


def save_policy_csv(policy: PolicyVersion, path: Path):
    if not isinstance(policy, PolicyVersion):
        raise TypeError('policy must be a PolicyVersion')
    if not policy.rules:
        raise ValueError('CSV policy format requires at least one rule')
    if type(policy.created_at) is not float or policy.created_at != 0.0:
        raise ValueError('CSV policy format can represent only the default created_at value 0.0')
    rows=[]
    for r in policy.rules:
        if r.rid == _FALLBACK_RID:
            if r.guard != _FALLBACK_GUARD:
                raise ValueError(f'{_FALLBACK_RID} must use the non-stutter fallback guard')
            fallback = 1
        else:
            if r.guard != Guard():
                raise ValueError(f'CSV policy format cannot represent guard on rule {r.rid!r}')
            fallback = 0
        rows.append({
            'pid':policy.pid,'version':policy.version,'rid':r.rid,'priority':r.priority,'effect':r.effect,
            'action':r.selector.action,'resource_class':r.selector.resource_class,'subject_class':r.selector.subject_class,
            'fallback_nonstutter':fallback
        })
    Path(path).parent.mkdir(parents=True,exist_ok=True)
    pd.DataFrame(rows,columns=_COLUMNS).to_csv(path,index=False)

def load_policy_csv(path: Path) -> PolicyVersion:
    df=pd.read_csv(path,dtype=str,keep_default_na=False)
    if tuple(df.columns) != _COLUMNS:
        raise ValueError(f'CSV policy columns must be exactly {_COLUMNS!r}')
    if df.empty:
        raise ValueError('CSV policy must contain at least one rule')
    pids=set(df['pid'])
    versions=set(df['version'])
    if len(pids)!=1 or not next(iter(pids)):
        raise ValueError('all CSV rows must share one nonempty policy id')
    if len(versions)!=1:
        raise ValueError('all CSV rows must share one policy version')
    try:
        version=int(df['version'].iloc[0])
    except (TypeError,ValueError) as exc:
        raise ValueError('CSV policy version must be an integer') from exc
    rules=[]
    for x in df.itertuples(index=False):
        if x.fallback_nonstutter not in ('0','1'):
            raise ValueError('fallback_nonstutter must be exactly 0 or 1')
        if x.fallback_nonstutter == '1':
            if x.rid != _FALLBACK_RID:
                raise ValueError('non-stutter fallback marker is reserved for the DARPA fallback rule')
            guard=_FALLBACK_GUARD
        else:
            if x.rid == _FALLBACK_RID:
                raise ValueError('DARPA fallback rule must retain its non-stutter marker')
            guard=Guard()
        try:
            priority=int(x.priority)
        except (TypeError,ValueError) as exc:
            raise ValueError(f'priority for rule {x.rid!r} must be an integer') from exc
        rules.append(Rule(x.rid,priority,x.effect,
                          Selector(x.action,x.resource_class,x.subject_class),guard))
    return PolicyVersion(next(iter(pids)),version,tuple(rules))
