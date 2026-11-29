"""Review a latch using its own complete refusal trace and current live stores."""
import hashlib
from pathlib import Path
import re
from types import SimpleNamespace
from .legacy_runtime_review import _read,_counter,_generation,_acknowledge_runtime_fault
from .recovery_refusal import rejoin_refusal_retry_safe

REASON='retained_recovery_failed_or_unknown'


def review_rejoin_refusal(state,paths,*,validate_store):
    try:
        state_raw,record=_read(state.path)
        if (record.get('state'),record.get('reason'))!=('BLOCKED',REASON):
            return dict(permitted=False,code='not_recovery_latch')
        name=record.get('trace')
        if (not isinstance(name,str) or re.fullmatch('recovery_failure_[0-9a-f]{32}\\.private\\.json',name) is None
                or record.get('late_join') is not None or record.get('runtime_fault') is not None
                or record.get('runtime_cleanup_fault') is not None or set(paths)!={0,1}):
            return dict(permitted=False,code='fault_trace_or_other_work_invalid')
        trace_path=state.path.parent/name
        trace_raw,trace=_read(trace_path)
        rows=trace.get('records');saved=trace.get('state') or {}
        if (not isinstance(rows,list) or type(trace.get('record_count')) is not int
                or type(trace.get('record_limit')) is not int
                or not 0<len(rows)<trace['record_limit'] or saved.get('guard')!=record.get('guard')
                or saved.get('cycles')!=record.get('cycles') or type(record.get('cycles')) is not int
                or trace.get('error')!='FIRMWARE_ERROR'):
            return dict(permitted=False,code='fault_trace_incomplete_or_unrelated')
        # Through 0.21.32 the frozen Wire replaced an empty supplied deque
        # with its own unbounded list. The writer counted the unused deque
        # (zero) while saving the real list. Admit that exact legacy shape;
        # the transcript proof still requires its opening INFO and <4096 rows.
        if trace['record_count']!=len(rows) and not (trace['record_count']==0 and trace['record_limit']==4096):
            return dict(permitted=False,code='fault_trace_count_invalid')
        stores={};raws={}
        for slot in (0,1):
            raw,store=_read(paths[slot]);validate_store(slot,paths[slot])
            previous=record['stores'][str(slot)]
            if (not all(_counter(x) for x in (store.get('next_fc'),previous.get('next_fc')))
                    or not all(_generation(x) for x in (store.get('generation'),previous.get('generation')))
                    or store['generation']!=previous['generation']):
                return dict(permitted=False,code='store_baseline_or_generation_invalid')
            current_guard=(store.get('recovery') or {}).get('gate')==record.get('guard')
            if store['next_fc']!=previous['next_fc']+(32 if current_guard and 'REJOIN' in store['recovery'].get('intents',{}) else 0):
                return dict(permitted=False,code='unaccounted_counter_reservation')
            stores[slot]=store;raws[slot]=raw
        ledgers={s:SimpleNamespace(read=lambda s=s:stores[s]) for s in (0,1)}
        if not rejoin_refusal_retry_safe(trace['error'],ledgers,record.get('guard'),rows):
            return dict(permitted=False,code='rejoin_refusal_not_proven')
        if (state.path.read_bytes()!=state_raw or trace_path.read_bytes()!=trace_raw
                or any(Path(paths[s]).read_bytes()!=raws[s] for s in (0,1))):
            return dict(permitted=False,code='records_changed_during_review')
        return dict(permitted=True,code='rejoin_refusal_trace_and_stores_settled',
            trace_sha256=hashlib.sha256(trace_raw).hexdigest(),state_sha256=hashlib.sha256(state_raw).hexdigest(),
            stores={str(s):dict(next_fc=stores[s]['next_fc'],generation=stores[s]['generation'],
                sha256=hashlib.sha256(raws[s]).hexdigest()) for s in (0,1)})
    except Exception:
        return dict(permitted=False,code='trace_or_store_validation_failed')


def acknowledge_rejoin_refusal(state,reason,paths,*,validate_store):
    return _acknowledge_runtime_fault(state,reason,paths,validate_store=validate_store,
        reviewer=review_rejoin_refusal,basis='rejoin_refusal_trace_store_review',expected_reason=REASON)
