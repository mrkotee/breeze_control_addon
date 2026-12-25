"""Operator review of the stopped, locally completed first late-join request.

No keys, radio access or store writes. The owner lock must be held. This
permits a new recovery cycle only; it cannot resume or retransmit an intent.
"""
import hashlib
import re
from pathlib import Path

from .legacy_runtime_review import _read, _counter, _generation, _denied

REASON = 'interrupted_late_join_requires_review'


def review_interrupted_join(state, paths, *, validate_store):
    try:
        state_raw, record = _read(state.path)
        if (record.get('state'), record.get('reason')) != ('STOPPED', 'operator_shutdown'):
            return _denied('not_stopped_late_join')
        if any(record.get(k) is not None for k in ('trace', 'runtime_fault', 'runtime_cleanup_fault')):
            return _denied('other_fault_requires_review')
        late = record.get('late_join')
        if (not isinstance(late, dict) or type(late.get('slot')) is not int
                or late['slot'] not in (0, 1) or late.get('phase') != 'REJOIN'
                or late.get('secured') is not True):
            return _denied('unmodelled_late_join_phase')
        guards = (record.get('guard'), late.get('guard'))
        if (any(not isinstance(g, str) or re.fullmatch('[0-9a-f]{32}', g) is None for g in guards)
                or guards[0] == guards[1] or type(record.get('version')) is not int or record['version'] != 1
                or type(record.get('cycles')) is not int or record['cycles'] < 1):
            return _denied('service_record_incomplete')
        baseline = record.get('stores')
        if not isinstance(baseline, dict) or set(baseline) != {'0', '1'} or set(paths) != {0, 1}:
            return _denied('counter_baseline_incomplete')
        evidence, originals = {}, {}
        for slot in (0, 1):
            raw, store = _read(paths[slot]); originals[slot] = raw
            validate_store(slot, paths[slot])
            previous = baseline[str(slot)]
            if (not isinstance(previous, dict)
                    or not all(_counter(x.get('next_fc')) and _generation(x.get('generation'))
                               for x in (previous, store))):
                return _denied('counter_values_invalid')
            joining = slot == late['slot']
            recovery = store.get('recovery') or {}
            if (recovery.get('leave') or recovery.get('gate') != guards[int(joining)]
                    or recovery.get('state') != ('DISCOVERING' if joining else 'PARENT_LINK_ACTIVE')
                    or store['generation'] != previous['generation'] + int(not joining)):
                return _denied('recovery_boundary_mismatch')
            names = ('REJOIN',) if joining else ('REJOIN', 'ANNOUNCE', 'TIMEOUT')
            intents = recovery.get('intents')
            if (not isinstance(intents, dict) or set(intents) != set(names)
                    or recovery.get('application_history')):
                return _denied('application_or_unknown_work')
            next_fc = previous['next_fc']
            for name in names:
                intent = intents[name]
                if (not isinstance(intent, dict) or intent.get('phase') != 'SENT'
                        or intent.get('result') != 'local_tx_ok'
                        or type(intent.get('ctx')) is not int or intent['ctx'] != slot
                        or type(intent.get('generation')) is not int
                        or intent['generation'] != previous['generation'] + int(name != 'REJOIN')
                        or not _counter(intent.get('fc')) or intent['fc'] != next_fc
                        or type(intent.get('block_end')) is not int or intent['block_end'] != next_fc + 31
                        or type(intent.get('radio_end_us')) is not int
                        or not 0 <= intent['radio_end_us'] <= 0xffffffff
                        or not isinstance(intent.get('sha256'), str)
                        or re.fullmatch('[0-9a-f]{64}', intent['sha256']) is None):
                    return _denied('request_not_locally_settled')
                next_fc += 32
            if next_fc != store['next_fc']:
                return _denied('unaccounted_counter_reservation')
            evidence[str(slot)] = dict(generation=store['generation'], next_fc=next_fc,
                                       sha256=hashlib.sha256(raw).hexdigest())
        if state.path.read_bytes() != state_raw or any(Path(paths[s]).read_bytes() != originals[s] for s in (0, 1)):
            return _denied('records_changed_during_review')
        return dict(permitted=True, code='stopped_first_late_join_request_settled',
                    state_sha256=hashlib.sha256(state_raw).hexdigest(), stores=evidence)
    except Exception:
        return _denied('store_or_state_validation_failed')


def acknowledge_interrupted_join(state, reason, paths, *, validate_store):
    if reason != REASON:
        return 'mismatch'
    proof = review_interrupted_join(state, paths, validate_store=validate_store)
    if not proof['permitted']:
        return 'not_clearable'
    if state.acknowledgement_spent(reason):
        return 'not_clearable'
    record = state.read()
    # Only the stopped service marker changes. All consumed counters, source
    # floors, request bytes and identities remain in their existing stores.
    state.write('WAITING', reason=None, late_join=None,
                consumed_acknowledgement={'reason': reason, 'cycles': record['cycles']},
                last_cleared={'reason': reason, 'basis': 'stopped_late_join_store_review', 'review': proof})
    return 'cleared'
