import sys
import json
from dataclasses import asdict, replace
from pathlib import Path
import itertools
import pytest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'experiments')]
import trace_policy_engine as tpe
import policy_io as policy_io
from revision_explanation_benchmark import controlled_cases, independent_table, all_minimal_cores, sufficient
from revision_proof import certify_fixed_set

@pytest.mark.parametrize('name,tr,policy,horizon',controlled_cases())
def test_independent_interventions_and_all_valid_cores(name,tr,policy,horizon):
    eps,rids,units=tpe.explanation_unit_info(tr,policy,horizon)
    _,table=independent_table(tr,policy,eps,rids)
    target=tpe.reference_eval(tr,policy).alert_class
    assert table[(1,)*len(units)]==target
    for mask,y in table.items():
        assert tpe._class_under_mask(tr,policy,eps,rids,mask)==y
    cores=all_minimal_cores(units,table,target)
    ex=tpe.min_explain_bruteforce(tr,policy,horizon)
    selected={f'e:{i}' for i in ex.event_positions}|{f'r:{r}' for r in ex.rule_ids}
    assert selected in cores
    for u,witness in ex.witnesses.items():
        assert all(witness[v] for v in selected-{u})
        assert table[tuple(witness[v] for v in units)] != target
    if name.startswith('multiple_'): assert len(cores)>1

def test_stutter_identity_and_wildcard_neutralization():
    e=tpe.Event('e',0,'act','resource','user')
    s=tpe.derive_state([e]); neutral=tpe.Event.stutter_like(e)
    assert tpe.transition(s,neutral)==s
    assert tpe.transition(s,neutral).values==s.values
    assert not tpe.Selector().matches(neutral)
    assert not tpe.Guard(seen_action='*',seen_horizon=1).eval([neutral])
    assert not tpe.Guard(seq_actions=('*',),seq_horizon=1).eval([neutral])

def test_selector_reduced_domain_matches_full_for_every_mask():
    for _,tr,policy,horizon in controlled_cases():
        eps,rids,units=tpe.explanation_unit_info(tr,policy,horizon,True)
        for mask in itertools.product((0,1),repeat=len(units)):
            full_rids=[r.rid for r in policy.rules]
            full_mask=list(mask[:len(eps)])+[mask[len(eps)+rids.index(r)] if r in rids else 1 for r in full_rids]
            assert tpe._class_under_mask(tr,policy,eps,rids,mask)==tpe._class_under_mask(tr,policy,eps,full_rids,full_mask)

def test_unknown_selected_units_are_rejected():
    _,tr,p,h=controlled_cases()[0]
    with pytest.raises(ValueError): tpe.exact_sufficiency_of_selected(tr,p,{'r:nonexistent'},h)

def test_policy_versions_match_nonnegative_certificate_schema():
    with pytest.raises(ValueError, match='policy version must be nonnegative'):
        tpe.PolicyVersion('negative-version', -1, ())
    serialized=json.loads(json.dumps(asdict(tpe.min_explain_bruteforce(
        [tpe.Event('e0', 0.0, 'read', 'file', 'user')],
        tpe.PolicyVersion('zero-alert', 0, (tpe.Rule('deny', 1, tpe.DENY,
            tpe.Selector(action='read')),)), horizon=1)), sort_keys=True))
    assert tpe.Explanation.from_dict(serialized).policy_version == 0

def test_sufficient_prefix_can_be_nonminimal():
    name,tr,p,h=next(c for c in controlled_cases() if c[0]=='distractors')
    eps,rids,units=tpe.explanation_unit_info(tr,p,h)
    _,table=independent_table(tr,p,eps,rids); target=tpe.reference_eval(tr,p).alert_class
    selected={'e:0','e:2','r:D'}
    assert sufficient(selected,units,table,target)
    assert selected not in all_minimal_cores(units,table,target)
    proof=certify_fixed_set(tr,p,selected,h)
    assert proof['sufficient'] and not proof['minimal']
    assert proof['redundant_units']==['e:0']

@pytest.mark.parametrize('name,tr,policy,horizon',controlled_cases())
def test_fixed_set_proof_witnesses_independently(name,tr,policy,horizon):
    eps,rids,units=tpe.explanation_unit_info(tr,policy,horizon)
    _,table=independent_table(tr,policy,eps,rids);target=tpe.reference_eval(tr,policy).alert_class
    core=all_minimal_cores(units,table,target)[0];proof=certify_fixed_set(tr,policy,core,horizon)
    assert proof['sufficient'] and proof['minimal']
    assert set(proof['witnesses'])==core
    for unit,w in proof['witnesses'].items():
        assert all(w[u] for u in core-{unit})
        assert table[tuple(w[u] for u in units)]!=target

def test_reloaded_explanation_binds_context_and_replays_witnesses_independently():
    name,tr,policy,horizon=next(case for case in controlled_cases() if case[0]=='distractors')
    explanation=tpe.min_explain_bruteforce(tr,policy,horizon)
    serialized=json.loads(json.dumps(asdict(explanation),sort_keys=True))
    restored=tpe.Explanation.from_dict(serialized)
    assert tpe.verify_explanation_binding(restored,tr,policy,horizon)
    assert tpe.verify_explanation_certificate(restored,tr,policy,horizon)

    eps,rids,units=tpe.explanation_unit_info(tr,policy,horizon)
    _,table=independent_table(tr,policy,eps,rids)
    core={f'e:{i}' for i in restored.event_positions}|{f'r:{rid}' for rid in restored.rule_ids}
    assert set(restored.witnesses)==core
    for released,assignment in restored.witnesses.items():
        assert set(assignment)==set(units)
        assert assignment[released]==0
        assert all(assignment[u]==1 for u in core-{released})
        assert table[tuple(assignment[u] for u in units)]!=restored.target_class

    modified_trace=list(tr)
    current=modified_trace[-1]
    modified_trace[-1]=tpe.Event(current.eid,current.ts,'changed',current.resource_class,
                                 current.subject_class,current.attrs)
    assert not tpe.verify_explanation_binding(restored,modified_trace,policy,horizon)
    different_rules=list(policy.rules)
    rule=different_rules[0]
    different_rules[0]=tpe.Rule(rule.rid,rule.priority+1,rule.effect,rule.selector,rule.guard)
    same_version_changed_policy=tpe.PolicyVersion(policy.pid,policy.version,tuple(different_rules))
    assert not tpe.verify_explanation_binding(restored,tr,same_version_changed_policy,horizon)
    assert not tpe.verify_explanation_binding(restored,tr,policy,horizon+1)

    tampered=json.loads(json.dumps(serialized))
    released=next(iter(tampered['witnesses']))
    tampered['witnesses'][released][released]=1
    invalid_witness=tpe.Explanation.from_dict(tampered)
    assert not tpe.verify_explanation_certificate(invalid_witness,tr,policy,horizon)

    missing_witness=json.loads(json.dumps(serialized))
    missing_witness['witnesses'].pop(next(iter(missing_witness['witnesses'])))
    incomplete=tpe.Explanation.from_dict(missing_witness)
    assert not tpe.verify_explanation_certificate(incomplete,tr,policy,horizon)

    wrong_target=json.loads(json.dumps(serialized))
    wrong_target['target_class']=tpe.NOALERT
    invalid_target=tpe.Explanation.from_dict(wrong_target)
    assert not tpe.verify_explanation_certificate(invalid_target,tr,policy,horizon)

    fractional_bit=json.loads(json.dumps(serialized))
    first_witness=next(iter(fractional_bit['witnesses']))
    first_coordinate=next(iter(fractional_bit['witnesses'][first_witness]))
    fractional_bit['witnesses'][first_witness][first_coordinate]=0.5
    with pytest.raises(ValueError,match='coordinates and bits'):
        tpe.Explanation.from_dict(fractional_bit)

    string_position=json.loads(json.dumps(serialized))
    string_position['event_positions']=[str(i) for i in string_position['event_positions']]
    with pytest.raises(ValueError,match='event_positions'):
        tpe.Explanation.from_dict(string_position)

def test_public_verifiers_fail_closed_for_directly_constructed_malformed_certificates():
    _,tr,policy,horizon=next(case for case in controlled_cases() if case[0]=='distractors')
    valid=tpe.min_explain_bruteforce(tr,policy,horizon)
    malformed=(
        None,
        replace(valid,event_positions=({'not':'an index'},)),
        replace(valid,event_positions=(True,)),
        replace(valid,rule_ids=([],)),
        replace(valid,unit_count=True),
        replace(valid,witnesses={next(iter(valid.witnesses)):{'e:0':True}}),
    )
    for certificate in malformed:
        assert not tpe.verify_explanation_binding(certificate,tr,policy,horizon)
        assert not tpe.verify_explanation_certificate(certificate,tr,policy,horizon)

def test_policy_and_rule_identifiers_match_strict_certificate_schema():
    with pytest.raises(TypeError,match='nonempty string'):
        tpe.Rule('',0,tpe.ALLOW,tpe.Selector())
    with pytest.raises(TypeError,match='nonempty string'):
        tpe.PolicyVersion('',1,())

def update_fixture():
    old=tpe.PolicyVersion('update',1,(tpe.Rule('A',0,tpe.ALLOW,tpe.Selector()),))
    new=tpe.PolicyVersion('update',2,old.rules+(tpe.Rule('D',10,tpe.DENY,tpe.Selector('connect'),tpe.Guard(seq_actions=('read','exec','connect'),seq_horizon=3)),))
    trace=[tpe.Event(str(i),i,a,'resource','user') for i,a in enumerate(['read','exec','connect'])]
    return old,new,trace

def test_history_expanding_update_rejection_is_atomic():
    old,new,tr=update_fixture();inc=tpe.IncrementalEvaluator(old)
    inc.push(tr[0]);inc.push(tr[1])
    before=(inc.policy,inc.index,list(inc.trace),dict(inc.state.values),list(inc.version_history),inc.retention_horizon,inc.discarded_positions)
    assert inc.discarded_positions==1
    with pytest.raises(ValueError,match='history was discarded'):inc.update_policy(new)
    assert (inc.policy,inc.index,list(inc.trace),dict(inc.state.values),list(inc.version_history),inc.retention_horizon,inc.discarded_positions)==before
    assert inc.push(tr[2]).alert_class==tpe.reference_eval(tr,old).alert_class
    assert tpe.reference_eval(tr,new).alert_class==tpe.VIOLATION

@pytest.mark.parametrize('retention,push_before_update',[(3,2),(None,1)])
def test_history_expanding_update_with_sufficient_history(retention,push_before_update):
    old,new,tr=update_fixture();inc=tpe.IncrementalEvaluator(old,retention_horizon=retention)
    for e in tr[:push_before_update]:inc.push(e)
    inc.update_policy(new)
    for i in range(push_before_update,len(tr)):
        assert inc.push(tr[i]).alert_class==tpe.reference_eval(tr[:i+1],new).alert_class
    assert inc.version_history==[1,2]
    assert inc.discarded_positions==0

def test_incremental_update_rejects_policy_lineage_switch_atomically():
    old,new,_=update_fixture();inc=tpe.IncrementalEvaluator(old)
    inc.push(tpe.Event('prefix',0,'read','resource','user'))
    before=(inc.policy,inc.index,list(inc.trace),inc.state,list(inc.version_history),
            inc.retention_horizon,inc.discarded_positions)
    unrelated=tpe.PolicyVersion('other-policy',new.version,new.rules)
    with pytest.raises(ValueError,match='preserve the policy identifier'):
        inc.update_policy(unrelated)
    after=(inc.policy,inc.index,list(inc.trace),inc.state,list(inc.version_history),
           inc.retention_horizon,inc.discarded_positions)
    assert after==before

def test_incremental_push_rejects_bad_events_without_mutation():
    policy=tpe.PolicyVersion('stream',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    inc=tpe.IncrementalEvaluator(policy,retention_horizon=1)
    inc.push(tpe.Event('first',0,'read','resource','user'))
    before=(list(inc.trace),inc.state,inc.discarded_positions)
    with pytest.raises(TypeError,match='Event instances'):
        inc.push(None)
    assert (list(inc.trace),inc.state,inc.discarded_positions)==before

def test_incremental_push_evaluation_failure_is_atomic(monkeypatch):
    policy=tpe.PolicyVersion('stream',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    inc=tpe.IncrementalEvaluator(policy,retention_horizon=1)
    first=tpe.Event('first',0,'read','resource','user')
    inc.push(first)
    before=(list(inc.trace),inc.state,inc.discarded_positions)
    def fail(*args,**kwargs):
        raise RuntimeError('forced evaluation failure')
    monkeypatch.setattr(inc.index,'eval',fail)
    with pytest.raises(RuntimeError,match='forced evaluation failure'):
        inc.push(tpe.Event('second',1,'write','resource','user'))
    assert (list(inc.trace),inc.state,inc.discarded_positions)==before

@pytest.mark.parametrize('bad_actions',["read",b'read',{'read'},None])
def test_sequence_guard_rejects_non_sequence_or_string_action_domains(bad_actions):
    with pytest.raises(TypeError,match='seq_actions must be a sequence'):
        tpe.Guard(seq_actions=bad_actions)

@pytest.mark.parametrize('field',['seen_horizon','count_horizon','seq_horizon'])
def test_guard_horizons_reject_negative_values(field):
    with pytest.raises(ValueError,match=f'{field} must be nonnegative'):
        tpe.Guard(**{field:-1})

def test_sequence_guard_snapshots_an_ordered_sequence():
    actions=['read','connect']
    guard=tpe.Guard(seq_actions=actions)
    actions.reverse()
    assert guard.seq_actions==('read','connect')

def test_policy_csv_roundtrip_preserves_only_its_declared_guard_forms(tmp_path):
    policy=tpe.PolicyVersion('csv',3,(
        tpe.Rule('allow-read',10,tpe.ALLOW,tpe.Selector('read')),
        tpe.Rule('D_DARPA_UNSEEN_SELECTOR',0,tpe.DENY,tpe.Selector(),
                 tpe.Guard(comparisons=(('action','!=','__STUTTER__'),))),
    ))
    path=tmp_path/'policy.csv'
    policy_io.save_policy_csv(policy,path)
    loaded=policy_io.load_policy_csv(path)
    assert tpe.policy_content_sha256(loaded)==tpe.policy_content_sha256(policy)
    for actions in (('read',),('connect',),('read','connect')):
        trace=[tpe.Event(str(i),float(i),a,'resource','user') for i,a in enumerate(actions)]
        assert tpe.reference_eval(trace,loaded).alert_class==tpe.reference_eval(trace,policy).alert_class

def test_policy_csv_refuses_to_drop_unrepresentable_guards(tmp_path):
    policy=tpe.PolicyVersion('lossy',1,(
        tpe.Rule('sequence',1,tpe.DENY,tpe.Selector('connect'),
                 tpe.Guard(seq_actions=('read','connect'),seq_horizon=2)),
    ))
    with pytest.raises(ValueError,match='cannot represent guard'):
        policy_io.save_policy_csv(policy,tmp_path/'policy.csv')
    assert not (tmp_path/'policy.csv').exists()

def test_policy_csv_refuses_to_drop_nondefault_creation_time(tmp_path):
    policy=tpe.PolicyVersion('dated',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),),created_at=12.5)
    with pytest.raises(ValueError,match='default created_at value'):
        policy_io.save_policy_csv(policy,tmp_path/'policy.csv')
    assert not (tmp_path/'policy.csv').exists()

@pytest.mark.parametrize('csv_text,match',[
    ('pid,version,rid,priority,effect,action,resource_class,subject_class,fallback_nonstutter\np,1,A,1,DENY,read,resource,user,0\nq,1,B,1,DENY,write,resource,user,0\n','share one nonempty policy id'),
    ('pid,version,rid,priority,effect,action,resource_class,subject_class,fallback_nonstutter\np,1,A,1,DENY,read,resource,user,0.5\n','exactly 0 or 1'),
    ('pid,version,rid,priority,effect,action,resource_class,subject_class,fallback_nonstutter\np,1,A,1,DENY,read,resource,user,1\n','reserved for the DARPA fallback rule'),
])
def test_policy_csv_loader_rejects_inconsistent_or_unrepresentable_rows(tmp_path,csv_text,match):
    path=tmp_path/'bad.csv'
    path.write_text(csv_text,encoding='utf-8')
    with pytest.raises(ValueError,match=match):
        policy_io.load_policy_csv(path)

@pytest.mark.parametrize('timestamp',[float('nan'),float('inf'),float('-inf')])
def test_event_rejects_nonfinite_timestamps(timestamp):
    with pytest.raises(ValueError,match='timestamp must be finite'):
        tpe.Event('bad-time',timestamp,'read','file','user')

def test_event_rejects_boolean_malicious_label():
    with pytest.raises(TypeError,match='malicious label must be an integer'):
        tpe.Event('bad-label',0,'read','file','user',malicious=True)

@pytest.mark.parametrize('created_at',[float('nan'),float('inf'),float('-inf')])
def test_policy_rejects_nonfinite_creation_time(created_at):
    with pytest.raises(ValueError,match='creation time must be finite'):
        tpe.PolicyVersion('bad-time',1,(),created_at=created_at)

@pytest.mark.parametrize('retention',[True,1.5,'4'])
def test_incremental_evaluator_rejects_coerced_retention_horizon(retention):
    policy=tpe.PolicyVersion('retention',1,())
    with pytest.raises(TypeError,match='retention_horizon must be a nonnegative integer'):
        tpe.IncrementalEvaluator(policy,retention_horizon=retention)

@pytest.mark.parametrize('retention',[-1,-4])
def test_incremental_evaluator_rejects_negative_retention_horizon(retention):
    policy=tpe.PolicyVersion('retention',1,())
    with pytest.raises(ValueError,match='retention_horizon must be nonnegative'):
        tpe.IncrementalEvaluator(policy,retention_horizon=retention)

def test_zero_retention_horizon_uses_required_monitor_history():
    policy=tpe.PolicyVersion('retention',1,(
        tpe.Rule('D',1,tpe.DENY,tpe.Selector(),
                 tpe.Guard(seq_actions=('read','connect'),seq_horizon=3)),
    ))
    evaluator=tpe.IncrementalEvaluator(policy,retention_horizon=0)
    assert evaluator.retention_horizon==tpe.policy_monitor_horizon(policy)==3

@pytest.mark.parametrize('horizon',[True,1.5,'2'])
def test_explanation_domain_rejects_noninteger_horizon(horizon):
    trace=[tpe.Event('e',0,'read','file','user')]
    policy=tpe.PolicyVersion('domain',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    with pytest.raises(TypeError,match='horizon must be a positive integer'):
        tpe.explanation_unit_info(trace,policy,horizon=horizon)

@pytest.mark.parametrize('horizon',[0,-1])
def test_explanation_domain_rejects_nonpositive_horizon(horizon):
    trace=[tpe.Event('e',0,'read','file','user')]
    policy=tpe.PolicyVersion('domain',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    with pytest.raises(ValueError,match='positive horizon required'):
        tpe.explanation_unit_info(trace,policy,horizon=horizon)

@pytest.mark.parametrize('relevant_only',[1,0,None,'false'])
def test_explanation_domain_requires_boolean_relevance_option(relevant_only):
    trace=[tpe.Event('e',0,'read','file','user')]
    policy=tpe.PolicyVersion('domain',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    with pytest.raises(TypeError,match='relevant_only must be a boolean'):
        tpe.explanation_unit_info(trace,policy,relevant_only=relevant_only)

@pytest.mark.parametrize('trace',[None,'event',[None]])
def test_explanation_domain_rejects_non_event_sequences(trace):
    policy=tpe.PolicyVersion('domain',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    with pytest.raises(TypeError,match='trace must'):
        tpe.explanation_unit_info(trace,policy)

def test_explanation_domain_requires_policy_version():
    trace=[tpe.Event('e',0,'read','file','user')]
    with pytest.raises(TypeError,match='policy must be a PolicyVersion'):
        tpe.explanation_unit_info(trace,None)

@pytest.mark.parametrize('max_units',[True,1.5,'18'])
def test_explainers_reject_coerced_max_units(max_units):
    trace=[tpe.Event('e',0,'read','file','user')]
    policy=tpe.PolicyVersion('domain',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    with pytest.raises(TypeError,match='max_units must be a positive integer'):
        tpe.min_explain_bruteforce(trace,policy,max_units=max_units)
    with pytest.raises(TypeError,match='max_units must be a positive integer'):
        tpe.exact_sufficiency_of_selected(trace,policy,set(),max_units=max_units)

@pytest.mark.parametrize('max_units',[0,-1])
def test_explainers_reject_nonpositive_max_units(max_units):
    trace=[tpe.Event('e',0,'read','file','user')]
    policy=tpe.PolicyVersion('domain',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    with pytest.raises(ValueError,match='max_units must be positive'):
        tpe.min_explain_bruteforce(trace,policy,max_units=max_units)
    with pytest.raises(ValueError,match='max_units must be positive'):
        tpe.exact_sufficiency_of_selected(trace,policy,set(),max_units=max_units)

def test_explainers_enforce_hard_eighteen_unit_ceiling():
    trace=[tpe.Event('e',0,'read','file','user')]
    policy=tpe.PolicyVersion('domain',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    for explain in (
        lambda: tpe.min_explain_bruteforce(trace,policy,max_units=19),
        lambda: tpe.exact_sufficiency_of_selected(trace,policy,set(),max_units=19),
    ):
        with pytest.raises(ValueError,match='hard prototype limit of 18'):
            explain()

def test_sufficiency_rejects_nonset_unit_selection():
    trace=[tpe.Event('e',0,'read','file','user')]
    policy=tpe.PolicyVersion('domain',1,(tpe.Rule('D',1,tpe.DENY,tpe.Selector()),))
    with pytest.raises(TypeError,match='selected_units must be a set'):
        tpe.exact_sufficiency_of_selected(trace,policy,['r:D'])

