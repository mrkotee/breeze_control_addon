"""Explicit review of an old unknown-result latch at a settled durable boundary.

The old transport raised this reason only after matching an accepted request
and checking safe cleanup/no reboot. It did not save the result fields, so
this review proves current durable work, not which result name was received.
"""
import hashlib
import re
from pathlib import Path
from .legacy_runtime_review import _read, _counter, _generation, _acknowledge_runtime_fault

REASON = 'radio_unknown_tx_result'


def _guard(value):
    return isinstance(value,str) and re.fullmatch('[0-9a-f]{32}',value) is not None


def _cycle(slot, recovery, fc, generation, *, final):
    if (recovery.get('ctx') != slot or type(recovery.get('ctx')) is not int
            or recovery.get('initial_generation') != generation
            or type(recovery.get('initial_generation')) is not int
            or recovery.get('leave') or recovery.get('application_history')):
        raise ValueError('cycle binding or application work')
    intents=recovery.get('intents')
    if not isinstance(intents,dict):
        raise ValueError('intents invalid')
    # This migration admits no application reservation, even an unused one.
    if recovery.get('state') == 'PARENT_LINK_ACTIVE':
        names=('REJOIN','ANNOUNCE','TIMEOUT')
        if set(intents)!=set(names):
            raise ValueError('not a successful recovery boundary')
        generation+=1
    elif not final and recovery.get('state') == 'DISCOVERING':
        names=tuple(intents)
        if names not in ((),('REJOIN',)):
            raise ValueError('unknown failed recovery work')
    else:
        raise ValueError('current recovery not settled')
    for name in names:
        intent=intents[name]
        # A prior REJOIN may have completed locally without an authenticated
        # response. Its block stays spent; the later complete chain and exact
        # generation accounting prove the current boundary independently.
        allowed=('local_tx_ok',) if recovery['state']=='PARENT_LINK_ACTIVE' else ('local_tx_ok','no_ack','invalid_ack','cca_fail')
        if (type(intent.get('ctx')) is not int or intent['ctx']!=slot
                or intent.get('phase')!='SENT' or intent.get('result') not in allowed
                or type(intent.get('fc')) is not int or intent['fc']!=fc
                or type(intent.get('block_end')) is not int or intent['block_end']!=fc+31):
            raise ValueError('unsettled recovery block')
        fc+=32
    return fc,generation


def review_tx_abort_latch(state,paths,*,validate_store):
    try:
        state_raw,record=_read(state.path)
        if (record.get('state'),record.get('reason'))!=('BLOCKED',REASON):
            return dict(permitted=False,code='not_unknown_tx_latch')
        if (type(record.get('version')) is not int or record['version']!=1
                or type(record.get('cycles')) is not int or record['cycles']<1
                or not _guard(record.get('guard')) or set(paths)!={0,1}
                or set(record.get('stores',{}))!={'0','1'}
                or any(record.get(k) is not None for k in ('trace','late_join','runtime_fault','runtime_cleanup_fault'))):
            return dict(permitted=False,code='other_work_or_incomplete_service_record')
        evidence={};raws={}
        for slot in (0,1):
            raw,store=_read(paths[slot]);validate_store(slot,paths[slot]);raws[slot]=raw
            baseline=record['stores'][str(slot)]
            fc,generation=baseline['next_fc'],baseline['generation']
            if not (_counter(fc) and _counter(store.get('next_fc'))
                    and _generation(generation) and _generation(store.get('generation'))):
                raise ValueError('invalid counters')
            history=store.get('recovery_history',[])
            if not isinstance(history,list) or len(history)>64:
                raise ValueError('history not bounded')
            cycles=history+[store['recovery']]
            starts=[n for n,q in enumerate(cycles) if q.get('gate')==record['guard']]
            if len(starts)!=1:
                raise ValueError('service guard missing or repeated')
            cycles=cycles[starts[0]:]
            guards=set();previous=None
            for n,q in enumerate(cycles):
                guard=q.get('gate')
                if (not _guard(guard) or guard in guards
                        or (n and q.get('predecessor')!=previous)):
                    raise ValueError('cycle predecessor missing')
                fc,generation=_cycle(slot,q,fc,generation,final=n==len(cycles)-1)
                guards.add(guard);previous=guard
            if (fc,generation)!=(store['next_fc'],store['generation']):
                raise ValueError('unaccounted counter or generation')
            evidence[str(slot)]=dict(next_fc=fc,generation=generation,cycles_reviewed=len(cycles),
                sha256=hashlib.sha256(raw).hexdigest())
        if state.path.read_bytes()!=state_raw or any(Path(paths[s]).read_bytes()!=raws[s] for s in (0,1)):
            return dict(permitted=False,code='records_changed_during_review')
        return dict(permitted=True,code='unknown_tx_current_stores_settled',stores=evidence,
            state_sha256=hashlib.sha256(state_raw).hexdigest())
    except Exception:
        return dict(permitted=False,code='unknown_tx_store_history_not_settled')


def acknowledge_tx_abort_latch(state,reason,paths,*,validate_store):
    return _acknowledge_runtime_fault(state,reason,paths,validate_store=validate_store,
        reviewer=review_tx_abort_latch,basis='unknown_tx_store_history_review',expected_reason=REASON)
