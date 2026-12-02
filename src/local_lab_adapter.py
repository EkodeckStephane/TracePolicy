from __future__ import annotations
import json
import math
from collections.abc import Mapping
from pathlib import Path
from trace_policy_engine import *

def classify_resource(path,status):
    p=(path or '').lower()
    if p.startswith('/admin'): return 'admin_sensitive'
    if 'etc/passwd' in p or '..' in p: return 'path_traversal'
    if p.startswith('/cmd'): return 'command_probe'
    if p.startswith('/login') and int(status)==401: return 'auth_fail'
    if p.startswith('/login'): return 'auth'
    if p.startswith('/public'): return 'public'
    if p.startswith('/status'): return 'status'
    return 'other'

def load_gateway_events(path:Path, truth:dict):
    if not isinstance(path, Path):
        raise TypeError('path must be a pathlib.Path')
    if not isinstance(truth, Mapping) or any(
            not isinstance(sid, str) or not isinstance(item, Mapping)
            for sid, item in truth.items()):
        raise TypeError('truth must map string session IDs to mapping records')
    out=[]
    for i,line in enumerate(path.read_text(errors='strict').splitlines(), 1):
        if not line.strip(): continue
        try:
            r=json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f'invalid gateway JSON at {path}:{i}') from exc
        if not isinstance(r, Mapping):
            raise TypeError(f'gateway record at {path}:{i} must be an object')
        sid=r.get('sid','')
        if not isinstance(sid, str):
            raise TypeError(f'sid at {path}:{i} must be a string')
        raw_ts=r.get('ts',i)
        if isinstance(raw_ts, bool):
            raise ValueError(f'timestamp at {path}:{i} must be a finite number')
        try:
            ts=float(raw_ts)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f'timestamp at {path}:{i} must be a finite number') from exc
        if not math.isfinite(ts):
            raise ValueError(f'timestamp at {path}:{i} must be a finite number')
        raw_path=r.get('path','')
        if not isinstance(raw_path, str):
            raise TypeError(f'path at {path}:{i} must be a string')
        raw_status=r.get('status',0)
        if isinstance(raw_status, bool):
            raise ValueError(f'HTTP status at {path}:{i} must be an integer')
        try:
            status=int(raw_status)
            if float(raw_status) != status:
                raise ValueError
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f'HTTP status at {path}:{i} must be an integer') from exc
        label_record=truth.get(sid,{})
        raw_label=label_record.get('label',0)
        if isinstance(raw_label, bool):
            raise ValueError(f'truth label for session {sid!r} must be 0 or 1')
        try:
            label=int(raw_label)
            if float(raw_label) != label or label not in (0,1):
                raise ValueError
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f'truth label for session {sid!r} must be 0 or 1') from exc
        typ=label_record.get('scenario','unknown')
        if not isinstance(typ, str):
            raise TypeError(f'truth scenario for session {sid!r} must be a string')
        rc=classify_resource(raw_path,status)
        out.append(Event(sid or f'lab{i}',ts,'http_request',rc,'remote_client',
                         {'path':raw_path,'status':status,'sid':sid},label,typ))
    return out

def lab_policy(version=1):
    return PolicyVersion('LOCAL_HTTP_GATEWAY',version,(
        Rule('D_ADMIN',100,DENY,Selector('http_request','admin_sensitive','remote_client')),
        Rule('D_TRAVERSAL',100,DENY,Selector('http_request','path_traversal','remote_client')),
        Rule('D_COMMAND',100,DENY,Selector('http_request','command_probe','remote_client')),
        Rule('D_BRUTEFORCE',100,DENY,Selector('http_request','auth_fail','remote_client'),
             Guard(count_action='http_request',count_resource='auth_fail',count_horizon=5,count_op='>=',count_threshold=4)),
        Rule('A_AUTH_FAIL_SINGLE',10,ALLOW,Selector('http_request','auth_fail','remote_client')),
        Rule('A_AUTH',10,ALLOW,Selector('http_request','auth','remote_client')),
        Rule('A_PUBLIC',10,ALLOW,Selector('http_request','public','remote_client')),
        Rule('A_STATUS',10,ALLOW,Selector('http_request','status','remote_client')),
    ))
