"""V36 status requests and revalidated, device-bound control templates.

Queries have no application payload and never count as a setter confirmation.
Only a previously authenticated template, matching a fresh authenticated A7
status in every known control field, can be restored. No default or TYPE06 to
TYPE07 synthesis is provided.
"""
from dataclasses import replace
import json
import os
from pathlib import Path
from uuid import uuid4

from .application import Type07
from .aps import APS
from .baseline import Baseline
from .commands import FRESH_MS
from .mac import MAC
from .nwk import NWK
from .security import SecurityHeader, encrypt
from .zcl import ZCL


def secured_status_request(config, counters):
    ctx = config.context
    counter = ctx.reserve_counter(counters)
    zcl = ZCL(0x11, None, ctx.advance('zcl_tsn'), 2, b'')
    aps = APS(12, None, 10, 6, 0x104, 8, ctx.advance('aps_counter'), zcl.serialize())
    nwk = NWK(0x2208, 0xfffd, ctx.local_short, 60, ctx.advance('nwk_sequence'), b'')
    header = SecurityHeader(0x28, counter, ctx.local_ieee, ctx.active_key_sequence)
    nwk = replace(nwk, payload=encrypt(nwk, header, aps.serialize(), ctx.keys))
    return MAC(0x8861, ctx.advance('mac_dsn'), ctx.pan, 0,
               ctx.pan, ctx.local_short, nwk.serialize()).serialize()


def known_match(frame, status):
    return (frame.known_match(status) and frame.target_tenths == status.target_tenths
            and frame.humidifier_raw == status.humidifier_raw)


class PersistentTemplate:
    def __init__(self, path, context, remote_ieee):
        self.path = Path(path)
        self.identity = dict(context=context.identity, pan=context.pan,
            coordinator=f'{context.coordinator_ieee:016x}', local=f'{context.local_ieee:016x}',
            remote=f'{remote_ieee:016x}', key_sequence=context.active_key_sequence,
            epoch=context.key_epochs[context.active_key_sequence])
        self.saved = None
        self.candidate = None
        try:
            with self.path.open('rb') as stream:
                raw = stream.read(4097)
            if len(raw) > 4096:
                return
            record = json.loads(raw)
            if (type(record) is not dict or set(record) != {'version', 'identity', 'source', 'frame'}
                    or type(record['version']) is not int or record['version'] != 1
                    or json.dumps(record['identity'], sort_keys=True) != json.dumps(self.identity, sort_keys=True)
                    or type(record['source']) is not int
                    or record['source'] in (0, 0xfffd, 0xffff, context.local_short)
                    or not 0 < record['source'] < 0xffff
                    or not isinstance(record['frame'], str) or len(record['frame']) != 42):
                return
            frame = Type07(bytes.fromhex(record['frame']))
            if frame.fan_raw > 6 or frame.mode_raw > 2 or frame.humidifier_raw > 3:
                return
            self.saved = record
            self.candidate = (frame, record['source'])
        except (OSError, ValueError, TypeError, KeyError):
            pass  # Missing, corrupt, or foreign templates never enable control.

    def update(self, device, *, authenticated_source=None):
        b, s = device.baseline, device.status
        if (device.busy or s is None or device.age_ms is None
                or not 0 <= device.age_ms <= FRESH_MS):
            return False
        if not b.valid and b.frame is None and self.candidate is not None:
            frame, source = self.candidate
            if not known_match(frame, s):
                return False
            if authenticated_source is not None:
                source = authenticated_source
            # Current coordinator traffic authorizes state only; the opaque
            # bytes and source come exclusively from the saved stock command.
            device.config = replace(device.config, controller_short=source)
            device.baseline = Baseline(frame=frame, valid=True, live=False,
                source=source, generation=b.generation + 1, restored=True)
            device.baseline.observe(s, device.rx_revision)
            b = device.baseline
            changed = True
        else:
            changed = False
        if (not b.valid or not (b.live or b.restored) or b.remote_pending
                or b.frame is None or not known_match(b.frame, s)):
            return changed
        record = dict(version=1, identity=self.identity, source=b.source, frame=b.frame.raw.hex())
        if record == self.saved:
            return changed
        # The service owns the directory and lock. Readback precedes accepting
        # the new cache; write failures propagate instead of claiming durability.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix('.tmp')
        encoded = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
        with temporary.open('wb') as stream:
            os.chmod(temporary, 0o600)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.path)
        if os.name != 'nt':
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        if self.path.read_bytes() != encoded:
            raise OSError('control template readback failed')
        self.saved, self.candidate = record, (b.frame, b.source)
        return changed


class IndependentControl:
    INTERVAL_MS = 10000

    def __init__(self, daemon, radio, counters, directory, remotes, *, announce=None, controller_short=None):
        if radio.firmware_version < 36:
            raise ValueError('V36 status-request capability required')
        self.daemon, self.radio, self.counters = daemon, radio, counters
        self.announce = announce or (lambda line: None)
        self.controller_short = controller_short or (lambda identity: None)
        self.templates = {identity: PersistentTemplate(Path(directory) / (device.config.name + '.json'),
            device.config.context, remotes[identity])
            for identity, device in daemon.collection.by_context.items()}
        self.due = {identity: 0 for identity in self.templates}
        self.pending = set()
        self.template_failures = set()
        self.nonce = uuid4().hex
        self.sequence = 0

    def _complete(self, identity, token, status):
        if status in (0, -2):
            ledger = self.counters.ledgers[identity]
            intent = ledger.read()['recovery']['intents']['TYPE07']
            if (intent.get('purpose') != 'STATUS_REQUEST' or intent.get('host_tx_id') != token
                    or intent.get('phase') != 'SENT'
                    or not (intent.get('result') == 'local_tx_ok' or intent.get('retry_safe') is True)):
                raise ValueError('status request completion identity mismatch')
            ledger.application('SENT', phase='CONCLUDED', application_result='STATUS_REQUEST_LOCAL_ONLY')
        self.pending.discard(identity)
        self.due[identity] = self.radio.clock.now_ms() + self.INTERVAL_MS

    def pump(self):
        now = self.radio.clock.now_ms()
        for identity, device in self.daemon.collection.by_context.items():
            if identity in self.pending:
                continue
            if identity not in self.template_failures:
                try:
                    if self.templates[identity].update(device, authenticated_source=self.controller_short(identity)):
                        self.announce('CONTROL_TEMPLATE ' + device.config.name + ' restored from saved authenticated command')
                        self.daemon.tick()
                except OSError:
                    self.template_failures.add(identity)
                    self.announce('CONTROL_TEMPLATE ' + device.config.name + ' save failed; persistence disabled for this cycle')
            # Never overlap a physical setter TX. Once its local completion is
            # durable, a query may solicit the additional genuine status sample
            # required by POWER/NIGHT. A query ACK cannot confirm the setter.
            c = device.confirmation
            if (device.busy and (device.intent is not None or c is None or c.local_status is None)
                    or now < self.due[identity]
                    or not self.radio.application_prepare_ready(identity)):
                continue
            if device.age_ms is not None and device.age_ms < self.INTERVAL_MS:
                continue
            if device.busy and not self.counters.prepare_status_request(device):
                continue
            self.sequence += 1
            token = f'status-request:{self.nonce}:{self.sequence}'
            raw = secured_status_request(device.config, device.counters)
            self.pending.add(identity)
            self.due[identity] = now + self.INTERVAL_MS
            if not self.radio.send_status_request(identity, raw, token,
                    lambda tx_id, status, context=identity: self._complete(context, tx_id, status)):
                self.pending.discard(identity)
