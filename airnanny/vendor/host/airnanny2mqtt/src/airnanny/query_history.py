"""Compact only adjacent, durably completed, non-mutating V36 requests."""
RANGE_FIELDS = {'phase', 'purpose', 'ctx', 'generation', 'fc', 'block_end', 'query_count'}


def query_range_blocks(intent, slot, generation, next_fc):
    if (type(intent) is not dict or set(intent) != RANGE_FIELDS
            or intent['phase'] != 'CONCLUDED_QUERY_RANGE' or intent['purpose'] != 'STATUS_REQUEST'
            or any(type(intent[k]) is not int for k in ('ctx', 'generation', 'fc', 'block_end', 'query_count'))
            or intent['ctx'] != slot or intent['generation'] != generation or intent['fc'] != next_fc
            or not 2 <= intent['query_count'] <= 0x7ffffff
            or intent['block_end'] != next_fc + 32 * intent['query_count'] - 1
            or intent['block_end'] > 0xfffffffe):
        raise ValueError('invalid completed status-request range')
    return intent['query_count']


def completed_query(intent):
    return (intent.get('purpose') == 'STATUS_REQUEST' and intent.get('phase') == 'CONCLUDED'
            and intent.get('application_result') == 'STATUS_REQUEST_LOCAL_ONLY'
            and (intent.get('result') == 'local_tx_ok'
                 or intent.get('retry_safe') is True and intent.get('result') in ('no_ack', 'invalid_ack', 'cca_fail')))


def append_application(history, previous):
    if history and completed_query(previous):
        last = history[-1]
        if last.get('phase') == 'CONCLUDED_QUERY_RANGE':
            count = query_range_blocks(last, previous['ctx'], previous['generation'], last.get('fc'))
        elif completed_query(last):
            count = 1
        else:
            count = 0
        if (count and last['ctx'] == previous['ctx'] and last['generation'] == previous['generation']
                and last['block_end'] + 1 == previous['fc']
                and previous['block_end'] == previous['fc'] + 31):
            history[-1] = dict(phase='CONCLUDED_QUERY_RANGE', purpose='STATUS_REQUEST',
                ctx=last['ctx'], generation=last['generation'], fc=last['fc'],
                block_end=previous['block_end'], query_count=count + 1)
            return
    history.append(previous)
