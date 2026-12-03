import sys, random
import pytest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from trace_policy_engine import *


def ev(i,a='read',r='public',s='user',**attrs):
    return Event(str(i),float(i),a,r,s,attrs)


def test_allow_deny_conflict_gap_and_priority():
    e=ev(1)
    allow=Rule('A',10,ALLOW,Selector('read','public','user'))
    deny_low=Rule('DL',1,DENY,Selector('read','public','user'))
    deny_same=Rule('DS',10,DENY,Selector('read','public','user'))
    p=PolicyVersion('p',1,(allow,deny_low))
    result=reference_eval([e],p)
    assert result.alert_class==NOALERT
    assert result.decision==ALLOW
    p2=PolicyVersion('p',2,(allow,deny_same))
    result=reference_eval([e],p2)
    assert result.alert_class==CONFLICT
    assert result.decision==DENY
    p3=PolicyVersion('p',3,(deny_same,))
    result=reference_eval([e],p3)
    assert result.alert_class==VIOLATION
    assert result.decision==DENY
    p4=PolicyVersion('p',4,())
    result=reference_eval([e],p4)
    assert result.alert_class==GAP
    assert result.decision==DENY


def test_neutralized_event_keeps_its_temporal_position():
    first=ev(1,'read','public')
    middle=Event.stutter_like(ev(2,'exec','system'))
    current=ev(3,'connect','network')
    trace=[first,middle,current]
    seq=Guard(seq_actions=('read','connect'),seq_horizon=2)
    count=Guard(count_action='read',count_horizon=2,count_op='>=',count_threshold=1)
    assert not seq.eval(trace)
    assert not count.eval(trace)
    # Removing the neutralized position moves `read` into both windows.
    assert seq.eval([first,current])
    assert count.eval([first,current])


def test_state_seen_count_seq_and_boolean_guards():
    tr=[ev(1,'connect','network'),ev(2,'read','public'),ev(3,'connect','network')]
    st=derive_state(tr)
    g=Guard(
        state_comparisons=(('event_count','>=',3),),
        seen_action='read',seen_horizon=3,
        count_action='connect',count_resource='network',count_horizon=3,count_op='>=',count_threshold=2,
        seq_actions=('connect','read','connect'),seq_horizon=3,
        all_of=(Guard(comparisons=(('resource_class','==','network'),)),),
        none_of=(Guard(comparisons=(('subject_class','==','admin'),)),)
    )
    assert g.eval(tr,st)


def test_index_equivalence_randomized():
    rules=[]
    acts=['read','write','exec']; rs=['public','secret','system']; ss=['user','admin']
    k=0
    for a in acts:
        for r in rs:
            for s in ss:
                rules.append(Rule(f'R{k}',10 if k%3 else 20,DENY if k%4==0 else ALLOW,Selector(a,r,s)))
                k+=1
    rules.append(Rule('DEFAULT',0,DENY,Selector('*','*','*')))
    p=PolicyVersion('p',1,tuple(rules)); idx=StaticIndex(p)
    rng=random.Random(7); tr=[]
    for i in range(300):
        e=ev(i,rng.choice(acts),rng.choice(rs),rng.choice(ss)); tr.append(e)
        a=reference_eval(tr,p); b=idx.eval(tr)
        assert (a.decision,a.alert_class,set(a.applicable),set(a.top))==(b.decision,b.alert_class,set(b.applicable),set(b.top))


def test_incremental_equivalence_and_version_binding():
    p1=PolicyVersion('p',1,(Rule('A',10,ALLOW,Selector('read','public','user')),Rule('D',0,DENY,Selector('*','*','*'))))
    p2=PolicyVersion('p',2,p1.rules+(Rule('X',20,DENY,Selector('write','system','user')),))
    inc=IncrementalEvaluator(p1); tr=[]
    for i,e in enumerate([ev(1),ev(2,'write','public'),ev(3,'write','system')]):
        if i==2: inc.update_policy(p2); p=p2
        else: p=p1
        tr.append(e); a=reference_eval(tr,p); b=inc.push(e)
        assert (a.alert_class,a.top)==(b.alert_class,b.top)
        assert b.policy_version==p.version
    try:
        inc.update_policy(p1)
        assert False, 'rollback should fail'
    except ValueError:
        pass


def test_minimal_explanation_soundness_and_witnesses():
    p=PolicyVersion('p',1,(
        Rule('D',100,DENY,Selector('read','secret','user')),
        Rule('A',10,ALLOW,Selector('read','public','user')),
    ))
    tr=[ev(1,'read','public'),ev(2,'read','secret')]
    ex=min_explain_bruteforce(tr,p,horizon=2)
    selected={f'e:{i}' for i in ex.event_positions}|{f'r:{r}' for r in ex.rule_ids}
    assert exact_sufficiency_of_selected(tr,p,selected,horizon=2) is True
    assert ex.target_class==VIOLATION
    assert len(ex.witnesses)==len(selected)
    assert ex.policy_version==1


def test_policy_defect_diagnosis():
    base=PolicyVersion('p',1,(Rule('A',10,ALLOW,Selector('read','public','user')),))
    conflict=mutate_conflict(base,'A',2)
    assert reference_eval([ev(1)],conflict).alert_class==CONFLICT
    domain=[[ev(1)],[ev(2,'write','system')]]
    red=mutate_redundancy(base,'A',2)
    out=bounded_structural_diagnosis(red,domain)
    assert any(x.startswith('M_REDUNDANT_') for x in out['redundant'])


def test_nested_policy_event_and_state_values_are_immutable_snapshots():
    allowed=['sensitive']
    guard=Guard(comparisons=(('tag','in',allowed),))
    rules=[Rule('D',10,DENY,Selector('read','secret','user'),guard)]
    policy=PolicyVersion('p',1,rules)
    event_attrs={'tag':'sensitive','nested':{'values':['a','b']}}
    event=Event('e',1.0,'read','secret','user',event_attrs)
    state_values={'labels':['trusted']}
    state=SystemState(state_values)

    before=reference_eval([event],policy,state=state).alert_class
    allowed.clear()
    rules.clear()
    event_attrs['tag']='ordinary'
    event_attrs['nested']['values'].clear()
    state_values['labels'].clear()
    assert reference_eval([event],policy,state=state).alert_class==before==VIOLATION

    for mutation in (
        lambda: event.attrs.__setitem__('tag','ordinary'),
        lambda: guard.comparisons[0][2].append('ordinary'),
        lambda: event.attrs['nested']['values'].append('c'),
        lambda: state.values.__setitem__('labels',[]),
        lambda: state.values['labels'].append('untrusted'),
    ):
        try:
            mutation()
            assert False, 'nested frozen value accepted mutation'
        except TypeError:
            pass

    assert len(policy.rules)==1
    assert policy.rules[0].guard.comparisons[0][2]==['sensitive']
    sequence=['read']
    sequence_guard=Guard(seq_actions=sequence)
    sequence.append('write')
    assert sequence_guard.seq_actions==('read',)

    for build in (
        lambda: Guard(comparisons=(('tag','==',bytearray(b'sensitive')),)),
        lambda: Selector(action=['read']),
        lambda: Event('bad',4.0,'read','secret','user',attrs={'custom':object()}),
        lambda: Guard(seen_action=object()),
        lambda: Event('bad',4.0,object(),'secret','user'),
    ):
        try:
            build()
            assert False, 'unsupported mutable input accepted'
        except TypeError:
            pass


def test_frozen_container_base_class_mutators_cannot_change_bound_content():
    event=Event('immutable',0,'read','file','user',
                {'nested':{'items':['safe']},'tags':{'trusted'}})
    state=SystemState({'nested':{'items':['safe']},'tags':{'trusted'}})
    policy=PolicyVersion('immutable',1,(Rule('deny-read',1,DENY,
        Selector(action='read'),Guard(comparisons=(('nested','==',{'items':['safe']}),))),))
    trace=[event]
    explanation=min_explain_bruteforce(trace,policy,horizon=1)
    policy_hash=policy_content_sha256(policy)
    context_hash=explanation.context_sha256

    attempts=(
        lambda: dict.__setitem__(event.attrs,'new','value'),
        lambda: list.append(event.attrs['nested']['items'],'changed'),
        lambda: set.add(event.attrs['tags'],'changed'),
        lambda: dict.__setitem__(state.values['nested'],'new','value'),
        lambda: list.append(state.values['nested']['items'],'changed'),
        lambda: list.append(policy.rules[0].guard.comparisons[0][2]['items'],'changed'),
    )
    for attempt in attempts:
        try:
            attempt()
            assert False,'base-class mutator changed a supposedly frozen value'
        except TypeError:
            pass

    assert policy_content_sha256(policy)==policy_hash
    assert min_explain_bruteforce(trace,policy,horizon=1).context_sha256==context_hash
    assert verify_explanation_binding(explanation,trace,policy,1)


def test_unsupported_guard_operators_are_rejected_at_construction():
    for build in (
        lambda: Guard(comparisons=(('action','approximately','read'),)),
        lambda: Guard(state_comparisons=(('event_count','matches',1),)),
        lambda: Guard(count_action='read',count_op='same-as'),
        lambda: Guard(count_action='read',count_op='contains',count_threshold=1),
        lambda: Guard(count_action='read',count_op='in',count_threshold=1),
        lambda: Guard(count_action='read',count_op='startswith',count_threshold=1),
    ):
        try:
            build()
            assert False,'unsupported comparison operator accepted by public constructor'
        except ValueError:
            pass


def test_core_semantic_apis_reject_malformed_trace_policy_state_and_rule_inputs():
    event=Event('api',0,'read','file','process')
    policy=PolicyVersion('api',1,(Rule('allow',1,ALLOW,Selector()),))
    state=SystemState()
    with pytest.raises(TypeError,match='policy must be a PolicyVersion'):
        reference_eval([event],None)
    with pytest.raises(TypeError,match='trace must contain only Event'):
        reference_eval([None],policy)
    with pytest.raises(TypeError,match='state must be a SystemState'):
        reference_eval([event],policy,state={})
    with pytest.raises(TypeError,match='enabled must be a set'):
        reference_eval([event],policy,enabled=['allow'])
    with pytest.raises(TypeError,match='policy must be a PolicyVersion'):
        StaticIndex(None)
    index=StaticIndex(policy)
    with pytest.raises(TypeError,match='trace must contain only Event'):
        index.eval([None])
    with pytest.raises(TypeError,match='event must be an Event'):
        index.candidates(None)
    with pytest.raises(TypeError,match='state must be a SystemState'):
        classify_from_rules([event],policy.rules,state={})
    with pytest.raises(TypeError,match='rules must contain only Rule'):
        classify_from_rules([event],[None])
    with pytest.raises(TypeError,match='state must be a SystemState'):
        transition({},event)
    with pytest.raises(TypeError,match='event must be an Event'):
        transition(state,None)
    with pytest.raises(TypeError,match='trace must contain only Event'):
        derive_state([None])
    with pytest.raises(TypeError,match='initial must be a SystemState'):
        derive_state([event],initial={})
    assert reference_eval([event],policy).alert_class == StaticIndex(policy).eval([event]).alert_class
