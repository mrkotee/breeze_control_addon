"""Recognize only an untouched reservation that never reached the radio hook."""
import re


def pristine_unused(intent,slot,generation,*,next_fc=None):
    return (type(slot) is int and slot in (0,1)
        and type(generation) is int and generation>=6 and isinstance(intent,dict)
        and set(intent)=={'ctx','generation','fc','block_end','token','phase'}
        and intent['phase']=='BURNED_BEFORE_CRYPTO'
        and type(intent['ctx']) is int and intent['ctx']==slot
        and type(intent['generation']) is int and intent['generation']==generation
        and type(intent['fc']) is int and 32<=intent['fc']<=0xffffffdf
        and type(intent['block_end']) is int and intent['block_end']==intent['fc']+31
        and isinstance(intent['token'],str) and re.fullmatch('[0-9a-f]{32}',intent['token']) is not None
        and (next_fc is None or type(next_fc) is int and next_fc==intent['block_end']+1))
