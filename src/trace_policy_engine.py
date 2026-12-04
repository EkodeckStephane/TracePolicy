from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple, Optional, Sequence, Set
from collections import defaultdict
from itertools import product
from collections.abc import Mapping, Sequence, Set as AbstractSet
import hashlib
import json
import math

ALLOW='ALLOW'; DENY='DENY'
NOALERT='NoAlert'; VIOLATION='Violation'; CONFLICT='Conflict'; GAP='Gap'
_COMPARISON_OPERATORS=frozenset({'==','!=','>','>=','<','<=','in','notin',
                                 'startswith','endswith','contains'})
_COUNT_COMPARISON_OPERATORS=frozenset({'==','!=','>','>=','<','<='})
MAX_EXPLANATION_UNITS=18


def _validate_max_units(max_units: int) -> int:
    if isinstance(max_units, bool) or not isinstance(max_units, int):
        raise TypeError('max_units must be a positive integer')
    if max_units < 1:
        raise ValueError('max_units must be positive')
    if max_units > MAX_EXPLANATION_UNITS:
        raise ValueError(f'max_units must not exceed the hard prototype limit of {MAX_EXPLANATION_UNITS}')
    return max_units


class _FrozenList(Sequence):
    """Immutable sequence snapshot without inheriting mutable list storage."""
    __slots__ = ('_items',)
    def __init__(self, values=()):
        object.__setattr__(self, '_items', tuple(values))
    def __setattr__(self, name, value):
        raise TypeError('frozen policy/event/state values are immutable')
    def __getitem__(self, index): return self._items[index]
    def __iter__(self): return iter(self._items)
    def __len__(self): return len(self._items)
    def __eq__(self, other):
        if isinstance(other, (list, tuple, _FrozenList)):
            return tuple(self) == tuple(other)
        return NotImplemented
    def __repr__(self): return repr(list(self._items))
    def _immutable(self, *args, **kwargs):
        raise TypeError('frozen policy/event/state values are immutable')
    __setitem__ = __delitem__ = append = clear = extend = insert = pop = remove = reverse = sort = _immutable
    __iadd__ = __imul__ = _immutable
    def __deepcopy__(self, memo):
        import copy
        return [copy.deepcopy(value, memo) for value in self._items]


class _FrozenDict(Mapping):
    """Immutable mapping snapshot without inheriting mutable dict storage."""
    __slots__ = ('_data',)
    def __init__(self, values=()):
        from types import MappingProxyType
        object.__setattr__(self, '_data', MappingProxyType(dict(values)))
    def __setattr__(self, name, value):
        raise TypeError('frozen policy/event/state values are immutable')
    def __getitem__(self, key): return self._data[key]
    def __iter__(self): return iter(self._data)
    def __len__(self): return len(self._data)
    def __eq__(self, other):
        if isinstance(other, Mapping): return dict(self.items()) == dict(other.items())
        return NotImplemented
    def __repr__(self): return repr(dict(self._data))
    def _immutable(self, *args, **kwargs):
        raise TypeError('frozen policy/event/state values are immutable')
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = _immutable
    __ior__ = _immutable
    def __deepcopy__(self, memo):
        import copy
        return {copy.deepcopy(key, memo): copy.deepcopy(value, memo) for key, value in self._data.items()}


class _FrozenSet(AbstractSet):
    """Immutable set snapshot without inheriting mutable set storage."""
    __slots__ = ('_items', '_kind')
    def __init__(self, values=(), kind='set'):
        object.__setattr__(self, '_items', frozenset(values))
        object.__setattr__(self, '_kind', kind)
    def __setattr__(self, name, value):
        raise TypeError('frozen policy/event/state values are immutable')
    def __contains__(self, value): return value in self._items
    def __iter__(self): return iter(self._items)
    def __len__(self): return len(self._items)
    def __eq__(self, other):
        if isinstance(other, AbstractSet): return self._items == frozenset(other)
        return NotImplemented
    def __repr__(self): return repr(set(self._items))
    def _immutable(self, *args, **kwargs):
        raise TypeError('frozen policy/event/state values are immutable')
    add = clear = difference_update = discard = intersection_update = pop = remove = symmetric_difference_update = update = _immutable
    __ior__ = __iand__ = __ixor__ = __isub__ = _immutable
    def __deepcopy__(self, memo):
        import copy
        return {copy.deepcopy(value, memo) for value in self._items}


def _freeze_value(value):
    """Copy supported built-in values and containers into immutable snapshots."""
    if isinstance(value, _FrozenDict | _FrozenList | _FrozenSet):
        return value
    if isinstance(value, Mapping):
        return _FrozenDict((_freeze_value(k), _freeze_value(v)) for k, v in value.items())
    if isinstance(value, list):
        return _FrozenList(_freeze_value(v) for v in value)
    if isinstance(value, tuple):
        return tuple(_freeze_value(v) for v in value)
    if isinstance(value, set):
        return _FrozenSet((_freeze_value(v) for v in value), 'set')
    if isinstance(value, frozenset):
        return _FrozenSet((_freeze_value(v) for v in value), 'frozenset')
    if value is None or isinstance(value, (str, bytes, bool, int, float, complex)):
        return value
    raise TypeError(f'unsupported mutable or non-built-in value type: {type(value).__name__}')


def _canonical_value(value):
    """Type-tagged JSON form used only for stable content fingerprints."""
    if value is None: return {'type': 'none'}
    if isinstance(value, bool): return {'type': 'bool', 'value': value}
    if isinstance(value, int): return {'type': 'int', 'value': str(value)}
    if isinstance(value, float): return {'type': 'float', 'value': value.hex()}
    if isinstance(value, complex): return {'type': 'complex', 'real': value.real.hex(), 'imag': value.imag.hex()}
    if isinstance(value, str): return {'type': 'str', 'value': value}
    if isinstance(value, bytes): return {'type': 'bytes', 'hex': value.hex()}
    if isinstance(value, Mapping):
        pairs=[(_canonical_value(k),_canonical_value(v)) for k,v in value.items()]
        pairs.sort(key=lambda pair: json.dumps(pair[0],sort_keys=True,separators=(',',':')))
        return {'type': 'mapping', 'items': pairs}
    if isinstance(value, (_FrozenList, list)): return {'type': 'list', 'items': [_canonical_value(v) for v in value]}
    if isinstance(value, tuple): return {'type': 'tuple', 'items': [_canonical_value(v) for v in value]}
    if isinstance(value, (_FrozenSet, set, frozenset)):
        items=[_canonical_value(v) for v in value]
        items.sort(key=lambda item: json.dumps(item,sort_keys=True,separators=(',',':')))
        kind = value._kind if isinstance(value, _FrozenSet) else ('frozenset' if isinstance(value,frozenset) else 'set')
        return {'type': kind, 'items': items}
    raise TypeError(f'unsupported value in canonical fingerprint: {type(value).__name__}')


def _guard_content(guard: Guard):
    return {
        'comparisons': _canonical_value(guard.comparisons),
        'state_comparisons': _canonical_value(guard.state_comparisons),
        'seen_action': _canonical_value(guard.seen_action),
        'seen_resource': _canonical_value(guard.seen_resource),
        'seen_horizon': guard.seen_horizon,
        'count_action': _canonical_value(guard.count_action),
        'count_resource': _canonical_value(guard.count_resource),
        'count_horizon': guard.count_horizon,
        'count_op': _canonical_value(guard.count_op),
        'count_threshold': _canonical_value(guard.count_threshold),
        'seq_actions': _canonical_value(guard.seq_actions),
        'seq_horizon': guard.seq_horizon,
        'all_of': [_guard_content(child) for child in guard.all_of],
        'any_of': [_guard_content(child) for child in guard.any_of],
        'none_of': [_guard_content(child) for child in guard.none_of],
    }


def policy_content_sha256(policy: PolicyVersion) -> str:
    """Return a canonical SHA-256 fingerprint for the complete policy version."""
    payload={
        'pid': policy.pid, 'version': policy.version,
        'created_at': _canonical_value(policy.created_at),
        'rules': [{
            'rid': rule.rid, 'priority': rule.priority, 'effect': rule.effect,
            'selector': {'action': rule.selector.action,
                         'resource_class': rule.selector.resource_class,
                         'subject_class': rule.selector.subject_class},
            'guard': _guard_content(rule.guard),
        } for rule in policy.rules],
    }
    encoded=json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _explanation_context_sha256(trace: Sequence[Event], horizon: int, relevant_only: bool) -> str:
    payload={
        'explanation_schema_version': 1,
        'initial_state_contract': 'empty-state/default-transition',
        'horizon': int(horizon), 'relevant_only': bool(relevant_only),
        'trace': [{
            'eid': event.eid, 'ts': _canonical_value(event.ts),
            'action': event.action, 'resource_class': event.resource_class,
            'subject_class': event.subject_class, 'attrs': _canonical_value(event.attrs),
            'malicious': _canonical_value(event.malicious),
            'attack_type': _canonical_value(event.attack_type),
        } for event in trace],
    }
    encoded=json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()

@dataclass(frozen=True)
class Event:
    eid: str
    ts: float
    action: str
    resource_class: str
    subject_class: str
    attrs: Mapping[str, Any] = field(default_factory=dict, compare=False, hash=False)
    malicious: Optional[int] = None
    attack_type: Optional[str] = None

    def __post_init__(self):
        if not isinstance(self.eid, str) or not all(isinstance(value, str) for value in
                (self.action, self.resource_class, self.subject_class)):
            raise TypeError('event id, action, resource class, and subject class must be strings')
        if isinstance(self.ts, bool) or not isinstance(self.ts, (int, float)):
            raise TypeError('event timestamp must be an integer or float')
        if isinstance(self.ts, float) and not math.isfinite(self.ts):
            raise ValueError('event timestamp must be finite')
        if self.malicious is not None and type(self.malicious) is not int:
            raise TypeError('event malicious label must be an integer or None')
        if self.attack_type is not None and not isinstance(self.attack_type, str):
            raise TypeError('event attack type must be a string or None')
        if not isinstance(self.attrs, Mapping):
            raise TypeError('event attrs must be a mapping of JSON-like values')
        object.__setattr__(self, 'attrs', _freeze_value(self.attrs))

    @staticmethod
    def stutter_like(e: 'Event') -> 'Event':
        return Event(eid=f'stutter:{e.eid}', ts=e.ts, action='__STUTTER__',
                     resource_class='__STUTTER__', subject_class='__STUTTER__', attrs={})

@dataclass(frozen=True)
class SystemState:
    """Finite deterministic state used by state atoms in the Phase-4 semantics."""
    values: Mapping[str, Any] = field(default_factory=dict, compare=False, hash=False)

    def __post_init__(self):
        if not isinstance(self.values, Mapping):
            raise TypeError('state values must be a mapping of JSON-like values')
        object.__setattr__(self, 'values', _freeze_value(self.values))


def transition(state: SystemState, event: Event) -> SystemState:
    """Deterministic default transition Î´.

    The state intentionally exposes only generic monitor counters. Dataset adapters may
    add state values before evaluation, but they must do so deterministically and record
    that transition function in their protocol.
    """
    if not isinstance(state, SystemState):
        raise TypeError('state must be a SystemState')
    if not isinstance(event, Event):
        raise TypeError('event must be an Event')
    if event.action == '__STUTTER__':
        return state
    v = dict(state.values)
    v['event_count'] = int(v.get('event_count', 0)) + 1
    v[f'action_count:{event.action}'] = int(v.get(f'action_count:{event.action}', 0)) + 1
    v[f'resource_count:{event.resource_class}'] = int(v.get(f'resource_count:{event.resource_class}', 0)) + 1
    v['last_action'] = event.action
    v['last_resource_class'] = event.resource_class
    return SystemState(v)


def derive_state(trace: Sequence[Event], initial: Optional[SystemState]=None) -> SystemState:
    if isinstance(trace, (str, bytes)) or not isinstance(trace, Sequence):
        raise TypeError('trace must be a sequence of Event instances')
    if not all(isinstance(event, Event) for event in trace):
        raise TypeError('trace must contain only Event instances')
    if initial is not None and not isinstance(initial, SystemState):
        raise TypeError('initial must be a SystemState or None')
    s = initial if initial is not None else SystemState()
    for e in trace:
        s = transition(s, e)
    return s

@dataclass(frozen=True)
class Selector:
    action: str='*'
    resource_class: str='*'
    subject_class: str='*'

    def __post_init__(self):
        if not all(isinstance(value, str) for value in
                   (self.action, self.resource_class, self.subject_class)):
            raise TypeError('selector fields must be strings')

    def matches(self, e: Event) -> bool:
        if e.action == '__STUTTER__':
            return False
        return ((self.action=='*' or self.action==e.action) and
                (self.resource_class=='*' or self.resource_class==e.resource_class) and
                (self.subject_class=='*' or self.subject_class==e.subject_class))

@dataclass(frozen=True)
class Guard:
    """Decidable monitorable guard.

    This implements a concrete subset/realisation of L5 Â§Rule language:
    current-event atoms, state atoms, Seen, Count, Seq, and recursive Boolean
    combinations. String operators are finite/decidable.
    """
    comparisons: Tuple[Tuple[str,str,Any], ...] = ()
    state_comparisons: Tuple[Tuple[str,str,Any], ...] = ()

    seen_action: Optional[str] = None
    seen_resource: Optional[str] = None
    seen_horizon: int = 0

    count_action: Optional[str] = None
    count_resource: Optional[str] = None
    count_horizon: int = 0
    count_op: Optional[str] = None
    count_threshold: Optional[int] = None

    seq_actions: Tuple[str, ...] = ()
    seq_horizon: int = 0

    all_of: Tuple['Guard', ...] = ()
    any_of: Tuple['Guard', ...] = ()
    none_of: Tuple['Guard', ...] = ()

    def __post_init__(self):
        def freeze_comparisons(rows):
            frozen = []
            for key, op, value in rows:
                if not isinstance(key, str) or not isinstance(op, str):
                    raise TypeError('guard comparison keys and operators must be strings')
                if op not in _COMPARISON_OPERATORS:
                    raise ValueError(f'unsupported decidable comparison operator: {op}')
                frozen.append((key, op, _freeze_value(value)))
            return tuple(frozen)
        object.__setattr__(self, 'comparisons', freeze_comparisons(self.comparisons))
        object.__setattr__(self, 'state_comparisons', freeze_comparisons(self.state_comparisons))
        for name in ('seen_action', 'seen_resource', 'count_action', 'count_resource'):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise TypeError(f'{name} must be a string or None')
        if self.count_op is not None and not isinstance(self.count_op, str):
            raise TypeError('count_op must be a string or None')
        if self.count_op is not None and self.count_op not in _COUNT_COMPARISON_OPERATORS:
            raise ValueError(f'unsupported count comparison operator: {self.count_op}')
        if self.count_threshold is not None and (isinstance(self.count_threshold, bool)
                or not isinstance(self.count_threshold, int)):
            raise TypeError('count_threshold must be an integer or None')
        for name in ('seen_horizon', 'count_horizon', 'seq_horizon'):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f'{name} must be an integer')
            if value < 0:
                raise ValueError(f'{name} must be nonnegative')
        if isinstance(self.seq_actions, (str, bytes)) or not isinstance(self.seq_actions, Sequence):
            raise TypeError('seq_actions must be a sequence of action strings, not a string')
        seq_actions = tuple(self.seq_actions)
        if not all(isinstance(action, str) for action in seq_actions):
            raise TypeError('seq_actions must contain strings')
        object.__setattr__(self, 'seq_actions', seq_actions)
        for field_name in ('all_of', 'any_of', 'none_of'):
            children = tuple(getattr(self, field_name))
            if not all(isinstance(child, Guard) for child in children):
                raise TypeError(f'{field_name} must contain Guard instances')
            object.__setattr__(self, field_name, children)

    def _cmp(self, x, op, y) -> bool:
        if op=='==': return x==y
        if op=='!=': return x!=y
        if op=='>': return x>y
        if op=='>=': return x>=y
        if op=='<': return x<y
        if op=='<=': return x<=y
        if op=='in': return x in y
        if op=='notin': return x not in y
        if op=='startswith': return isinstance(x,str) and x.startswith(str(y))
        if op=='endswith': return isinstance(x,str) and x.endswith(str(y))
        if op=='contains': return y in x
        raise ValueError(f'unsupported decidable comparison operator: {op}')

    def _event_value(self, e: Event, key: str):
        if key=='action': return e.action
        if key=='resource_class': return e.resource_class
        if key=='subject_class': return e.subject_class
        if key=='ts': return e.ts
        return e.attrs.get(key)

    def eval(self, trace: Sequence[Event], state: Optional[SystemState]=None) -> bool:
        if not trace:
            return False
        e = trace[-1]
        if e.action == '__STUTTER__':
            return False
        state = state or derive_state(trace)

        for key,op,val in self.comparisons:
            try:
                if not self._cmp(self._event_value(e,key),op,val): return False
            except (TypeError, KeyError):
                return False

        for key,op,val in self.state_comparisons:
            try:
                if not self._cmp(state.values.get(key),op,val): return False
            except (TypeError, KeyError):
                return False

        if self.seen_action is not None:
            h=max(1,int(self.seen_horizon))
            window=trace[-h:]
            if not any(z.action!='__STUTTER__' and (self.seen_action=='*' or z.action==self.seen_action) and
                       (self.seen_resource is None or self.seen_resource=='*' or z.resource_class==self.seen_resource)
                       for z in window):
                return False

        if self.count_action is not None:
            h=max(1,int(self.count_horizon))
            window=trace[-h:]
            c=sum(1 for z in window
                  if z.action!='__STUTTER__' and (self.count_action=='*' or z.action==self.count_action)
                  and (self.count_resource is None or self.count_resource=='*' or z.resource_class==self.count_resource))
            if not self._cmp(c, self.count_op or '>=', self.count_threshold if self.count_threshold is not None else 0):
                return False

        if self.seq_actions:
            h=max(len(self.seq_actions), int(self.seq_horizon or len(self.seq_actions)))
            acts=[z.action for z in trace[-h:] if z.action!='__STUTTER__']
            pos=0
            for a in acts:
                want=self.seq_actions[pos]
                if want=='*' or a==want:
                    pos += 1
                    if pos==len(self.seq_actions): break
            if pos!=len(self.seq_actions):
                return False

        if any(not g.eval(trace,state) for g in self.all_of): return False
        if self.any_of and not any(g.eval(trace,state) for g in self.any_of): return False
        if any(g.eval(trace,state) for g in self.none_of): return False
        return True

@dataclass(frozen=True)
class Rule:
    rid: str
    priority: int
    effect: str
    selector: Selector
    guard: Guard=Guard()

    def __post_init__(self):
        if not isinstance(self.rid, str) or not self.rid or isinstance(self.priority, bool) or not isinstance(self.priority, int):
            raise TypeError('rule id must be a nonempty string and priority must be an integer')
        if not isinstance(self.selector, Selector) or not isinstance(self.guard, Guard):
            raise TypeError('rule selector and guard must use supported model objects')
        if not isinstance(self.effect, str) or self.effect not in (ALLOW,DENY):
            raise ValueError(f'invalid effect: {self.effect}')

@dataclass(frozen=True)
class PolicyVersion:
    pid: str
    version: int
    rules: Tuple[Rule,...]
    created_at: float = 0.0

    def __post_init__(self):
        object.__setattr__(self, 'rules', tuple(self.rules))
        if not isinstance(self.pid, str) or not self.pid or not isinstance(self.version, int):
            raise TypeError('policy id must be a nonempty string and version must be an integer')
        if isinstance(self.version, bool):
            raise TypeError('policy version must be an integer, not a boolean')
        if self.version < 0:
            raise ValueError('policy version must be nonnegative')
        if isinstance(self.created_at, bool) or not isinstance(self.created_at, (int, float)):
            raise TypeError('policy creation time must be an integer or float')
        if isinstance(self.created_at, float) and not math.isfinite(self.created_at):
            raise ValueError('policy creation time must be finite')
        if not all(isinstance(rule, Rule) for rule in self.rules):
            raise TypeError('policy rules must contain Rule instances')
        ids=[r.rid for r in self.rules]
        if len(ids)!=len(set(ids)):
            raise ValueError('rule identifiers must be unique within one policy version')

@dataclass
class EvalResult:
    decision: str
    alert_class: str
    applicable: Tuple[str,...]
    top: Tuple[str,...]
    checks: int
    candidates: int
    policy_version: int


def classify_from_rules(trace: Sequence[Event], rules: Sequence[Rule],
                        state: Optional[SystemState]=None, policy_version:int=0) -> EvalResult:
    if isinstance(trace, (str, bytes)) or not isinstance(trace, Sequence):
        raise TypeError('trace must be a sequence of Event instances')
    if not all(isinstance(event, Event) for event in trace):
        raise TypeError('trace must contain only Event instances')
    if isinstance(rules, (str, bytes)) or not isinstance(rules, Sequence):
        raise TypeError('rules must be a sequence of Rule instances')
    if not all(isinstance(rule, Rule) for rule in rules):
        raise TypeError('rules must contain only Rule instances')
    if state is not None and not isinstance(state, SystemState):
        raise TypeError('state must be a SystemState or None')
    if isinstance(policy_version, bool) or not isinstance(policy_version, int) or policy_version < 0:
        raise TypeError('policy_version must be a nonnegative integer')
    app=[]; checks=0
    state=state if state is not None else derive_state(trace)
    for r in rules:
        checks += 1
        if trace and r.selector.matches(trace[-1]) and r.guard.eval(trace,state):
            app.append(r)
    if not app:
        return EvalResult(DENY,GAP,(),(),checks,len(rules),policy_version)
    p=max(r.priority for r in app)
    top=[r for r in app if r.priority==p]
    eff={r.effect for r in top}
    if eff=={ALLOW}: d,c=ALLOW,NOALERT
    elif eff=={DENY}: d,c=DENY,VIOLATION
    else: d,c=DENY,CONFLICT
    return EvalResult(d,c,tuple(r.rid for r in app),tuple(r.rid for r in top),checks,len(rules),policy_version)


def reference_eval(trace: Sequence[Event], policy: PolicyVersion, enabled: Optional[Set[str]]=None,
                   state: Optional[SystemState]=None) -> EvalResult:
    if not isinstance(policy, PolicyVersion):
        raise TypeError('policy must be a PolicyVersion')
    if enabled is not None and (not isinstance(enabled, AbstractSet)
                                or not all(isinstance(rid, str) for rid in enabled)):
        raise TypeError('enabled must be a set of rule-id strings or None')
    if state is not None and not isinstance(state, SystemState):
        raise TypeError('state must be a SystemState or None')
    rules=policy.rules if enabled is None else tuple(r for r in policy.rules if r.rid in enabled)
    return classify_from_rules(trace,rules,state=state,policy_version=policy.version)

class StaticIndex:
    """Sound superset selector index. Every candidate's full guard is re-evaluated."""
    def __init__(self, policy: PolicyVersion):
        if not isinstance(policy, PolicyVersion):
            raise TypeError('policy must be a PolicyVersion')
        self.policy=policy
        self.buckets=defaultdict(list)
        for r in policy.rules:
            key=(r.selector.action,r.selector.resource_class,r.selector.subject_class)
            self.buckets[key].append(r)

    def candidates(self,e: Event, enabled: Optional[Set[str]]=None) -> List[Rule]:
        if not isinstance(e, Event):
            raise TypeError('event must be an Event')
        if enabled is not None and (not isinstance(enabled, AbstractSet)
                                    or not all(isinstance(rid, str) for rid in enabled)):
            raise TypeError('enabled must be a set of rule-id strings or None')
        vals=[(e.action,'*'),(e.resource_class,'*'),(e.subject_class,'*')]
        out=[]; seen=set()
        for a,r,s in product(*vals):
            for rule in self.buckets.get((a,r,s),()):
                if rule.rid not in seen and (enabled is None or rule.rid in enabled):
                    seen.add(rule.rid); out.append(rule)
        return out

    def eval(self,trace: Sequence[Event], enabled: Optional[Set[str]]=None,
             state: Optional[SystemState]=None) -> EvalResult:
        if isinstance(trace, (str, bytes)) or not isinstance(trace, Sequence):
            raise TypeError('trace must be a sequence of Event instances')
        if not all(isinstance(event, Event) for event in trace):
            raise TypeError('trace must contain only Event instances')
        if state is not None and not isinstance(state, SystemState):
            raise TypeError('state must be a SystemState or None')
        if enabled is not None and (not isinstance(enabled, AbstractSet)
                                    or not all(isinstance(rid, str) for rid in enabled)):
            raise TypeError('enabled must be a set of rule-id strings or None')
        if not trace:
            return EvalResult(DENY,GAP,(),(),0,0,self.policy.version)
        cand=self.candidates(trace[-1],enabled)
        res=classify_from_rules(trace,cand,state=state,policy_version=self.policy.version)
        res.candidates=len(cand)
        return res

def _guard_horizon(g: Guard) -> int:
    h=1
    if g.seen_action is not None: h=max(h,int(g.seen_horizon or 1))
    if g.count_action is not None: h=max(h,int(g.count_horizon or 1))
    if g.seq_actions: h=max(h,int(g.seq_horizon or len(g.seq_actions)),len(g.seq_actions))
    for z in g.all_of+g.any_of+g.none_of: h=max(h,_guard_horizon(z))
    return h

def policy_monitor_horizon(policy: PolicyVersion) -> int:
    return max([1]+[_guard_horizon(r.guard) for r in policy.rules])

class IncrementalEvaluator:
    """Version-bound streaming evaluator with deterministic state and finite monitor history."""
    def __init__(self, policy: PolicyVersion, initial_state: Optional[SystemState]=None, retention_horizon: Optional[int]=None):
        if not isinstance(policy, PolicyVersion):
            raise TypeError('policy must be a PolicyVersion')
        if initial_state is not None and not isinstance(initial_state, SystemState):
            raise TypeError('initial_state must be a SystemState or None')
        self.policy=policy
        self.index=StaticIndex(policy)
        required_horizon=policy_monitor_horizon(policy)
        if retention_horizon is not None:
            if isinstance(retention_horizon, bool) or not isinstance(retention_horizon, int):
                raise TypeError('retention_horizon must be a nonnegative integer or None')
            if retention_horizon < 0:
                raise ValueError('retention_horizon must be nonnegative')
        requested_horizon=required_horizon if retention_horizon is None else retention_horizon
        self.retention_horizon=max(requested_horizon, required_horizon)
        self.trace: List[Event]=[]
        self.state=initial_state or SystemState()
        self.version_history=[policy.version]
        self.discarded_positions=0

    def update_policy(self, policy: PolicyVersion):
        if not isinstance(policy, PolicyVersion):
            raise TypeError('policy must be a PolicyVersion')
        if policy.pid != self.policy.pid:
            raise ValueError('policy updates must preserve the policy identifier')
        if policy.version <= self.policy.version:
            raise ValueError('policy updates must create a strictly newer immutable version')
        required_horizon=policy_monitor_horizon(policy)
        if required_horizon>self.retention_horizon and self.discarded_positions:
            raise ValueError('cannot enlarge monitor horizon after history was discarded; '
                             'preconfigure sufficient retention or replay a full archived prefix')
        new_index=StaticIndex(policy)
        self.policy=policy
        self.index=new_index
        self.retention_horizon=max(self.retention_horizon, required_horizon)
        self.version_history.append(policy.version)

    def push(self,e:Event)->EvalResult:
        if not isinstance(e, Event):
            raise TypeError('stream entries must be Event instances')
        candidate_trace=[*self.trace,e]
        discarded=max(0,len(candidate_trace)-self.retention_horizon)
        if discarded:
            candidate_trace=candidate_trace[discarded:]
        candidate_state=transition(self.state,e)
        result=self.index.eval(candidate_trace,state=candidate_state)
        self.trace=candidate_trace
        self.state=candidate_state
        self.discarded_positions+=discarded
        return result

@dataclass
class Explanation:
    target_class: str
    event_positions: Tuple[int,...]
    rule_ids: Tuple[str,...]
    witnesses: Dict[str, Dict[str,int]]
    unit_count: int
    checks: int
    policy_version: int
    policy_content_sha256: str
    context_sha256: str

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> 'Explanation':
        required={'target_class','event_positions','rule_ids','witnesses','unit_count','checks',
                  'policy_version','policy_content_sha256','context_sha256'}
        if not isinstance(payload,dict) or set(payload)!=required:
            raise ValueError('serialized explanation fields do not match the certificate schema')
        if not isinstance(payload['target_class'],str) or not payload['target_class']:
            raise ValueError('serialized explanation target_class must be a nonempty string')
        event_positions=payload['event_positions']
        rule_ids=payload['rule_ids']
        witnesses=payload['witnesses']
        if not isinstance(event_positions,(list,tuple)) or any(type(i) is not int or i<0 for i in event_positions):
            raise ValueError('serialized explanation event_positions must be nonnegative integers')
        if len(set(event_positions))!=len(event_positions):
            raise ValueError('serialized explanation event_positions must be unique')
        if not isinstance(rule_ids,(list,tuple)) or any(not isinstance(rid,str) or not rid for rid in rule_ids):
            raise ValueError('serialized explanation rule_ids must be nonempty strings')
        if len(set(rule_ids))!=len(rule_ids):
            raise ValueError('serialized explanation rule_ids must be unique')
        if not isinstance(witnesses,dict) or any(not isinstance(unit,str) or not isinstance(assignment,dict)
                                                 for unit,assignment in witnesses.items()):
            raise ValueError('serialized explanation witnesses must map unit strings to assignments')
        if any(not isinstance(name,str) or type(bit) is not int or bit not in (0,1)
               for assignment in witnesses.values() for name,bit in assignment.items()):
            raise ValueError('serialized explanation witness coordinates and bits are malformed')
        for name in ('unit_count','checks','policy_version'):
            if type(payload[name]) is not int or payload[name]<0:
                raise ValueError(f'serialized explanation {name} must be a nonnegative integer')
        if any(not isinstance(payload[name],str) for name in ('policy_content_sha256','context_sha256')):
            raise ValueError('serialized explanation fingerprints must be strings')
        explanation=cls(
            target_class=payload['target_class'], event_positions=tuple(event_positions),
            rule_ids=tuple(rule_ids), witnesses={unit:dict(assignment) for unit,assignment in witnesses.items()},
            unit_count=payload['unit_count'], checks=payload['checks'],
            policy_version=payload['policy_version'], policy_content_sha256=payload['policy_content_sha256'],
            context_sha256=payload['context_sha256'],
        )
        for digest in (explanation.policy_content_sha256, explanation.context_sha256):
            if len(digest)!=64 or any(ch not in '0123456789abcdef' for ch in digest):
                raise ValueError('serialized explanation contains an invalid SHA-256 fingerprint')
        return explanation


def _validated_explanation(explanation: Any) -> Optional[Explanation]:
    """Return a schema-validated certificate, including directly built instances.

    ``Explanation`` is a public dataclass, so callers can bypass ``from_dict``.
    Route both decoded and directly constructed objects through the same strict
    field checks before any set operations or semantic replay.
    """
    if not isinstance(explanation, Explanation):
        return None
    try:
        payload={
            'target_class': explanation.target_class,
            'event_positions': explanation.event_positions,
            'rule_ids': explanation.rule_ids,
            'witnesses': explanation.witnesses,
            'unit_count': explanation.unit_count,
            'checks': explanation.checks,
            'policy_version': explanation.policy_version,
            'policy_content_sha256': explanation.policy_content_sha256,
            'context_sha256': explanation.context_sha256,
        }
        return Explanation.from_dict(payload)
    except (TypeError, ValueError, AttributeError):
        return None


def verify_explanation_binding(explanation: Explanation, trace: Sequence[Event], policy: PolicyVersion,
                               horizon: int=4, relevant_only: bool=False) -> bool:
    """Check a reloaded certificate against the exact trace, domain, and policy content."""
    explanation=_validated_explanation(explanation)
    if explanation is None or not isinstance(policy, PolicyVersion):
        return False
    if explanation.policy_version != policy.version:
        return False
    try:
        event_positions,rule_ids,_=explanation_unit_info(trace,policy,horizon,relevant_only)
    except (TypeError,ValueError,AttributeError,IndexError):
        return False
    if not set(explanation.event_positions).issubset(event_positions):
        return False
    if not set(explanation.rule_ids).issubset(rule_ids):
        return False
    return (explanation.policy_content_sha256==policy_content_sha256(policy)
            and explanation.context_sha256==_explanation_context_sha256(trace,horizon,relevant_only))


def verify_explanation_certificate(explanation: Explanation, trace: Sequence[Event], policy: PolicyVersion,
                                   horizon: int=4, relevant_only: bool=False,
                                   max_units: int=18) -> bool:
    """Validate binding, exact sufficiency, and every minimality witness.

    This validator checks semantics using the reference evaluator. Independent
    implementation evidence is supplied separately by the model checker.
    """
    explanation=_validated_explanation(explanation)
    if explanation is None or not isinstance(policy, PolicyVersion):
        return False
    if not verify_explanation_binding(explanation,trace,policy,horizon,relevant_only):
        return False
    try:
        event_positions,rule_ids,units=explanation_unit_info(trace,policy,horizon,relevant_only)
    except (TypeError,ValueError,AttributeError,IndexError):
        return False
    if (len(set(explanation.event_positions))!=len(explanation.event_positions)
            or len(set(explanation.rule_ids))!=len(explanation.rule_ids)
            or explanation.unit_count!=len(units)
            or explanation.checks<0):
        return False
    try:
        if explanation.target_class!=reference_eval(trace,policy).alert_class or explanation.target_class==NOALERT:
            return False
        core={f'e:{i}' for i in explanation.event_positions}
        core.update(f'r:{rid}' for rid in explanation.rule_ids)
        if not exact_sufficiency_of_selected(trace,policy,core,horizon,max_units,relevant_only):
            return False
        if set(explanation.witnesses)!=core:
            return False
        for released,assignment in explanation.witnesses.items():
            if set(assignment)!=set(units) or any(type(bit) is not int or bit not in (0,1)
                                                   for bit in assignment.values()):
                return False
            if assignment[released]!=0 or any(assignment[unit]!=1 for unit in core-{released}):
                return False
            bits=tuple(assignment[unit] for unit in units)
            if _class_under_mask(trace,policy,event_positions,rule_ids,bits)==explanation.target_class:
                return False
        return True
    except (TypeError,ValueError,KeyError,AttributeError,IndexError,OverflowError):
        return False


def _neutralized_trace(trace: Sequence[Event], keep_event_positions:Set[int]) -> List[Event]:
    return [e if i in keep_event_positions else Event.stutter_like(e) for i,e in enumerate(trace)]


def _class_under_mask(trace: Sequence[Event], policy: PolicyVersion, event_positions: Sequence[int],
                      rule_ids: Sequence[str], bits: Sequence[int]) -> str:
    ne=len(event_positions)
    if len(bits) != ne + len(rule_ids):
        raise ValueError('mask length does not match explanatory domain')
    # Context outside the declared intervention horizon is fixed factual context.
    keep_e=set(range(len(trace))) - set(event_positions)
    keep_e.update(event_positions[i] for i in range(ne) if bits[i])
    keep_r={r.rid for r in policy.rules} - set(rule_ids)
    keep_r.update(rule_ids[j] for j in range(len(rule_ids)) if bits[ne+j])
    t=_neutralized_trace(trace,keep_e)
    return reference_eval(t,policy,enabled=keep_r,state=derive_state(t)).alert_class


def explanation_unit_info(trace, policy, horizon=4, relevant_only=False):
    """Declared retention domain: horizon events, policy rules, fixed prior context.

    Selector reduction is safe only because current-event neutralization matches
    no selector. It changes the universe; report this explicitly if used.
    """
    if isinstance(trace, (str, bytes)) or not isinstance(trace, Sequence):
        raise TypeError('trace must be a sequence of Event instances')
    if not isinstance(policy, PolicyVersion):
        raise TypeError('policy must be a PolicyVersion')
    if not trace:
        raise ValueError('nonempty trace and positive horizon required')
    if not all(isinstance(event, Event) for event in trace):
        raise TypeError('trace must contain only Event instances')
    if isinstance(horizon, bool) or not isinstance(horizon, int):
        raise TypeError('horizon must be a positive integer')
    if horizon < 1:
        raise ValueError('nonempty trace and positive horizon required')
    if not isinstance(relevant_only, bool):
        raise TypeError('relevant_only must be a boolean')
    eps=list(range(max(0,len(trace)-horizon),len(trace)))
    rids=[r.rid for r in policy.rules if not relevant_only or r.selector.matches(trace[-1])]
    return eps,rids,[f'e:{i}' for i in eps]+[f'r:{r}' for r in rids]


def min_explain_bruteforce(trace: Sequence[Event], policy: PolicyVersion, horizon:int=4,
                          relevant_only:bool=False, max_units:int=18) -> Explanation:
    """Exact bounded retention-abductive explainer.

    Replay starts from an empty SystemState with the default transition. This
    API does not explain custom initial/evaluation states. Event, state, and
    policy inputs snapshot supported built-in containers; unsupported
    caller-defined value types are rejected during construction.

    Sufficiency/minimality checks enumerate every assignment of the currently
    free explanatory units. The extraction therefore has worst-case time
    O(m * 2**m * T_eval), where m is the explanatory-unit count and T_eval is
    one canonical policy evaluation. `max_units=18` is an explicit prototype
    safety bound; callers must use a different exact backend for larger universes.
    """
    _validate_max_units(max_units)
    event_positions,rule_ids,units=explanation_unit_info(trace,policy,horizon,relevant_only)
    factual=reference_eval(trace,policy)
    y=factual.alert_class
    if y==NOALERT: raise ValueError('Explanation requested for NoAlert')
    n=len(units); checks=0
    if n>max_units:
        raise RuntimeError(f'bounded brute-force explainer unit limit exceeded: {n}>{max_units}')

    def suff(core_idx:Set[int]):
        nonlocal checks
        free=[i for i in range(n) if i not in core_idx]
        for vals in product([0,1], repeat=len(free)):
            bits=[1 if i in core_idx else 0 for i in range(n)]
            for i,v in zip(free,vals): bits[i]=v
            checks += 1
            if _class_under_mask(trace,policy,event_positions,rule_ids,bits)!=y:
                return False,bits
        return True,None

    core=set(range(n))
    for i in range(n):
        if i not in core: continue
        ok,_=suff(core-{i})
        if ok: core.remove(i)
    witnesses={}
    for i in sorted(core):
        ok,bits=suff(core-{i})
        if ok: raise AssertionError('minimality failure')
        witnesses[units[i]]={units[j]:int(bits[j]) for j in range(n)}
    ok,_=suff(core)
    if not ok: raise AssertionError('soundness failure')
    ep=tuple(event_positions[i] for i in range(len(event_positions)) if i in core)
    off=len(event_positions)
    rr=tuple(rule_ids[j] for j in range(len(rule_ids)) if off+j in core)
    return Explanation(y,ep,rr,witnesses,n,checks,policy.version,
                       policy_content_sha256(policy),
                       _explanation_context_sha256(trace,horizon,relevant_only))


def exact_sufficiency_of_selected(trace: Sequence[Event], policy: PolicyVersion, selected_units:Set[str],
                                  horizon:int=4, max_units:int=18, relevant_only:bool=False):
    _validate_max_units(max_units)
    event_positions,rule_ids,units=explanation_unit_info(trace,policy,horizon,relevant_only)
    if not isinstance(selected_units, AbstractSet) or not all(isinstance(unit, str) for unit in selected_units):
        raise TypeError('selected_units must be a set of unit-name strings')
    if selected_units-set(units):
        raise ValueError('selected units outside explanatory domain')
    factual=reference_eval(trace,policy); y=factual.alert_class
    core={i for i,u in enumerate(units) if u in selected_units}
    n=len(units)
    if n>max_units: return None
    free=[i for i in range(n) if i not in core]
    for vals in product([0,1], repeat=len(free)):
        bits=[1 if i in core else 0 for i in range(n)]
        for i,v in zip(free,vals): bits[i]=v
        if _class_under_mask(trace,policy,event_positions,rule_ids,bits)!=y:
            return False
    return True

# ---------- Bounded policy diagnosis ----------
def runtime_diagnosis(res:EvalResult)->str:
    if res.alert_class in (CONFLICT,GAP): return 'PolicyDefectContribution'
    if res.alert_class==VIOLATION: return 'OperationalViolation'
    return 'NoAlert'


def bounded_structural_diagnosis(policy:PolicyVersion, domain_traces:Sequence[Sequence[Event]]):
    rules=list(policy.rules)
    shadowed=[]; redundant=[]
    for r in rules:
        applicable_cases=[]; ever_top=False
        for tr in domain_traces:
            if not tr: continue
            st=derive_state(tr)
            if r.selector.matches(tr[-1]) and r.guard.eval(tr,st):
                applicable_cases.append(tr)
                res=reference_eval(tr,policy,state=st)
                if r.rid in res.top: ever_top=True
        if applicable_cases and not ever_top: shadowed.append(r.rid)
        p2=PolicyVersion(policy.pid,policy.version,tuple(x for x in rules if x.rid!=r.rid),policy.created_at)
        if all(reference_eval(tr,policy).alert_class==reference_eval(tr,p2).alert_class for tr in domain_traces if tr):
            redundant.append(r.rid)
    return {'shadowed':tuple(sorted(shadowed)),'redundant':tuple(sorted(redundant))}

# ---------- Mutation operators ----------
def mutate_conflict(policy:PolicyVersion, target_rid:str, new_version:int)->PolicyVersion:
    r=next(x for x in policy.rules if x.rid==target_rid)
    opp=DENY if r.effect==ALLOW else ALLOW
    nr=Rule(rid=f'M_CONFLICT_{target_rid}',priority=r.priority,effect=opp,selector=r.selector,guard=r.guard)
    return PolicyVersion(policy.pid,new_version,policy.rules+(nr,))

def mutate_shadowing(policy:PolicyVersion,target_rid:str,new_version:int)->PolicyVersion:
    r=next(x for x in policy.rules if x.rid==target_rid)
    nr=Rule(rid=f'M_SHADOW_{target_rid}',priority=r.priority-100,effect=r.effect,selector=r.selector,guard=r.guard)
    return PolicyVersion(policy.pid,new_version,policy.rules+(nr,))

def mutate_redundancy(policy:PolicyVersion,target_rid:str,new_version:int)->PolicyVersion:
    r=next(x for x in policy.rules if x.rid==target_rid)
    nr=Rule(rid=f'M_REDUNDANT_{target_rid}',priority=r.priority,effect=r.effect,selector=r.selector,guard=r.guard)
    return PolicyVersion(policy.pid,new_version,policy.rules+(nr,))

def mutate_gap(policy:PolicyVersion,target_rids:Sequence[str],new_version:int)->PolicyVersion:
    rm=set(target_rids)
    return PolicyVersion(policy.pid,new_version,tuple(r for r in policy.rules if r.rid not in rm))

