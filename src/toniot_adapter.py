from __future__ import annotations
import pandas as pd, numpy as np
from trace_policy_engine import *
FC=['FC1_Read_Input_Register','FC2_Read_Discrete_Value','FC3_Read_Holding_Register','FC4_Read_Coil']

def _integer_values(series, name, binary=False):
    if series.map(lambda value: isinstance(value,(bool,np.bool_))).any():
        raise ValueError(f'{name} must contain finite integer values, not booleans')
    try:
        values=pd.to_numeric(series,errors='raise').to_numpy(dtype=float)
    except (TypeError,ValueError,OverflowError) as exc:
        raise ValueError(f'{name} must contain finite integer values') from exc
    if not np.isfinite(values).all() or not np.equal(values,np.floor(values)).all():
        raise ValueError(f'{name} must contain finite integer values')
    if binary and not np.isin(values,[0,1]).all():
        raise ValueError(f'{name} must contain only 0 or 1')
    return values.astype(np.int64).tolist()

def load(path):
    df=pd.read_csv(path)
    missing={'date','time'}-set(df.columns)
    if missing: raise ValueError(f'TonIoT input is missing columns: {sorted(missing)}')
    df['date']=df['date'].astype(str).str.strip(); df['time']=df['time'].astype(str).str.strip()
    df['dt']=pd.to_datetime(df['date']+' '+df['time'],format='%d-%b-%y %H:%M:%S',errors='coerce')
    if df['dt'].isna().any():
        rows=(df.index[df['dt'].isna()]+2).tolist()
        raise ValueError(f'invalid or missing TonIoT date/time at CSV rows: {rows[:10]}')
    return df

def to_events(df):
    required={'dt',*FC,'label','type'}
    missing=required-set(df.columns)
    if missing: raise ValueError(f'TonIoT frame is missing columns: {sorted(missing)}')
    if not pd.api.types.is_datetime64_any_dtype(df['dt'].dtype):
        raise TypeError('TonIoT dt column must contain parsed datetime values')
    if df['dt'].isna().any(): raise ValueError('TonIoT timestamps must be present and parseable')
    registers={c:_integer_values(df[c],c) for c in FC}
    labels=_integer_values(df['label'],'label',binary=True)
    types=df['type'].astype(str).tolist()
    ev=[]
    base=df['dt'].min()
    for pos,(i,row) in enumerate(df.iterrows()):
        ts=(row['dt']-base).total_seconds()
        attrs={c:registers[c][pos] for c in FC}
        ev.append(Event(f'TON{i}',float(ts),'modbus_read','modbus','device',attrs,labels[pos],types[pos]))
    return ev

def derive_policy_from_training_normal(train_df,version=1):
    required={*FC,'label'}
    missing=required-set(train_df.columns)
    if missing: raise ValueError(f'TonIoT training frame is missing columns: {sorted(missing)}')
    labels=_integer_values(train_df['label'],'label',binary=True)
    for c in FC: _integer_values(train_df[c],c)
    normal=train_df.loc[np.asarray(labels)==0]
    if len(normal)==0: raise ValueError('no normal records in training')
    rules=[]
    # Conservative signature: each register outside observed normal range is a deny indicator.
    # We use extrema rather than test-derived thresholds; they are computed only from training-normal.
    for j,c in enumerate(FC,1):
        lo=int(normal[c].min()); hi=int(normal[c].max())
        rules.append(Rule(f'D_{c}_LOW',100,DENY,Selector('modbus_read','modbus','device'),Guard(((c,'<',lo),))))
        rules.append(Rule(f'D_{c}_HIGH',100,DENY,Selector('modbus_read','modbus','device'),Guard(((c,'>',hi),))))
    # Explicit allow for in-range Modbus reads, lower priority.
    comps=[]
    for c in FC:
        lo=int(normal[c].min()); hi=int(normal[c].max()); comps.extend([(c,'>=',lo),(c,'<=',hi)])
    rules.append(Rule('A_MODBUS_NORMAL_RANGE',10,ALLOW,Selector('modbus_read','modbus','device'),Guard(tuple(comps))))
    return PolicyVersion('TON_MODBUS',version,tuple(rules))
