"""V36 end-to-end checks: actual C dispatcher, disposable keys/stores only."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_late_join_offline as base
from airnanny.application import Type07
from airnanny.aps import APS
from airnanny.mac import MAC
from airnanny.nwk import NWK
from airnanny.security import KeyStore, decrypt
from airnanny.zcl import ZCL
from airnanny.mqtt_runtime import MqttRuntimeConfig
from airnanny.config_loader import MqttConfig
from airnanny.commands import CommandRequest
from control_support import baseline, status

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT.parents[1]/'firmware/airnanny_dual_pan/dual_pan_runtime_v36'


class IndependentTests(unittest.TestCase):
    def setUp(self):
        base.dual_ledger.SIMULATION_ROOT.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='v36-independent-', dir=base.dual_ledger.SIMULATION_ROOT)
        self.root = Path(self.temp.name).resolve()
        self.addCleanup(self.temp.cleanup)
        self.fc = {0: 3000000, 1: 3000000}
        self.reports = {i: status(seq=10, fan=4) for i in (0, 1)}
        self.boots = 0
        self.answer_queries = True
        self.original_port = base.ParentPort
        owner = self

        class Port(owner.original_port):
            def __init__(self, clock, parents):
                super().__init__(clock, parents)
                self.fc = owner.fc
                owner.boots += 1
                self.feed('@BOOT ' + f'{owner.boots:032x}')
                self.setter = None

            def write(self, data):
                tokens = data.decode().split(); verb = tokens[1]
                fields = dict(token.split('=', 1) for token in tokens[2:]); slot = int(fields.get('ctx', 0))
                if verb in ('TYPE07_FAN', 'STATUS_REQUEST'):
                    nwk = NWK.parse(MAC.parse(bytes.fromhex(fields['mac'])).payload)
                    keys = KeyStore(); keys.put(0, base.vectors.KEYS[slot].value)
                    _, plain = decrypt(nwk, keys)
                    zcl = ZCL.parse(APS.parse(plain).payload)
                    if verb == 'STATUS_REQUEST':
                        owner.assertEqual((zcl.command, zcl.payload), (2, b''))
                    else:
                        target = Type07(zcl.payload)
                        owner.reports[slot] = status(seq=target.sequence,
                            fan=1 if target.night else target.fan_raw+1, mode=target.mode_raw,
                            temp=target.target_tenths, hum=target.humidifier_raw, flags=target.flags & 0x11)
                        self.setter = slot
                result = super().write(data)
                self.setter = None
                if verb == 'STATUS_REQUEST' and self.parents[slot] and owner.answer_queries:
                    self.application(slot, owner.reports[slot])
                return result

            def application(self, slot, app):
                if self.setter == slot:
                    app = owner.reports[slot]
                return super().application(slot, app)

        self.addCleanup(patch.stopall)
        patch.object(base, 'FW', FW).start()
        patch.object(base, 'ParentPort', Port).start()
        real_parser = base.launcher.argument_parser

        class Parser:
            def parse_args(self, args):
                return real_parser().parse_args(['--firmware-version', '36'])
        patch.object(base.launcher, 'argument_parser', lambda: Parser()).start()

    def rig(self, healthy=0):
        r = base.Rig(self.root, healthy)
        self.addCleanup(r.close)
        return r

    def fresh(self, r, slot):
        r.wait(lambda: r.loop.daemon.collection.by_context[f'dual-ctx{slot}'].snapshot().status_fresh)
        return r.loop.daemon.collection.by_context[f'dual-ctx{slot}']

    def learn(self, r, slot):
        d = self.fresh(r, slot)
        r.port.application(slot, baseline())
        r.port.application(slot, self.reports[slot])
        r.wait(lambda: d.baseline.valid and not d.baseline.remote_pending)
        r.loop.pump()
        self.assertTrue(r.loop.independent.templates[f'dual-ctx{slot}'].path.exists())
        return d

    def command(self, r, d, kind, value):
        previous = d.result
        topic_kind = 'temperature' if kind == 'temp' else kind
        r.broker.inject(r.loop.daemon.adapters[d.config.name].topics.command(topic_kind), value)
        r.wait(lambda: d.result is not None and d.result is not previous)
        self.assertEqual(type(d.result).__name__, 'CommandCompleted')

    def test_no_remote_traffic_queries_both_parents_without_changing_settings(self):
        r = self.rig(); d0 = self.fresh(r, 0)
        self.assertEqual(d0.status.raw, self.reports[0].raw)
        self.assertFalse(d0.baseline.valid)
        self.assertFalse(any(v == 'TYPE07_FAN' for v, f in r.port.commands))
        r.parents[1] = True
        d1 = self.fresh(r, 1)
        self.assertEqual(d1.status.raw, self.reports[1].raw)
        self.assertEqual(self.boots, 2)  # Initial CDC close and runtime open only.
        self.assertEqual({int(f['ctx']) for v, f in r.port.commands if v == 'STATUS_REQUEST'}, {0, 1})
        self.assertIsNone(d0.result); self.assertIsNone(d1.result)

    def exercise_restart(self, slot):
        r = self.rig(slot); original = self.learn(r, slot)
        opaque = original.baseline.frame.raw[14:19]
        before = {i: r.ledgers[i].read()['next_fc'] for i in (0, 1)}
        boots_before = self.boots
        r.loop.close()
        args = base.launcher.argument_parser().parse_args([])
        r.loop = base.launcher.establish(args, MqttRuntimeConfig(MqttConfig(host='127.0.0.1')), r.state)
        r.port = r.ports[-1]
        d = self.fresh(r, slot)
        r.wait(lambda: d.baseline.restored)
        self.assertEqual(d.snapshot().baseline_source, 'restored')
        self.assertEqual(d.baseline.frame.raw[14:19], opaque)
        self.assertGreater(r.ledgers[slot].read()['next_fc'], before[slot])
        self.assertEqual(r.ledgers[1-slot].read()['next_fc'], before[1-slot])
        self.assertGreater(self.boots, boots_before)
        for kind, target in [('fan', b'3'), ('fan', b'4'), ('temp', b'20.5'), ('temp', b'20'),
                             ('humidifier', b'1'), ('humidifier', b'off'),
                             ('mode', b'mixed'), ('mode', b'intake'),
                             ('night', b'on'), ('night', b'off'), ('power', b'off'), ('power', b'on')]:
            self.command(r, d, kind, target)
        self.assertEqual((d.status.power, d.status.fan, d.status.mode_raw, d.status.target_tenths,
                          d.status.humidifier_raw, d.status.night), (1, 1, 0, 200, 0, 0))

    def test_ctx0_restart_without_remote_all_six_setters_confirm(self):
        self.exercise_restart(0)

    def test_ctx1_restart_without_remote_all_six_setters_confirm(self):
        self.exercise_restart(1)

    def test_missing_query_response_does_not_claim_online_or_command_success(self):
        self.answer_queries = False
        r = self.rig(); d = r.loop.daemon.collection.by_context['dual-ctx0']
        r.wait(lambda: any(v == 'STATUS_REQUEST' for v, f in r.port.commands))
        r.wait(lambda: not r.loop.independent.pending)
        self.assertIsNone(d.status); self.assertIsNone(d.result)
        self.assertEqual(d.snapshot().baseline_source, 'none')

    def test_setter_confirmation_never_shares_its_durable_intent_with_query(self):
        r = self.rig(); d = self.learn(r, 0)
        # No coordinator response: the setter remains in its confirmation window.
        original = r.port.application
        r.port.application = lambda slot, app: None
        topic = r.loop.daemon.adapters[d.config.name].topics.command('fan')
        r.broker.inject(topic, b'3')
        r.wait(lambda: d.confirmation is not None)
        token = d.attempt_tx_id
        start = r.clock.ms
        r.wait(lambda: r.clock.ms >= start + 12000)
        self.assertIsNone(d.result)
        recovery = r.ledgers[0].read()['recovery']
        attempts = [entry for entry in recovery['application_history'] if entry.get('host_tx_id') == token]
        self.assertEqual(len(attempts), 1)
        self.assertEqual(attempts[0]['application_result'], 'UNCONFIRMED_BEFORE_STATUS_REQUEST')
        self.assertEqual(recovery['intents']['TYPE07']['purpose'], 'STATUS_REQUEST')
        r.port.application = original


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(IndependentTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = dict(status='OFFLINE_INDEPENDENT_PASS' if result.wasSuccessful() else 'FAILED',
        tests=result.testsRun, failures=len(result.failures), errors=len(result.errors), hardware_performed=False,
        real_C_dispatcher=True, real_crypto_synthetic_keys=True, real_disposable_ledgers=True,
        firmware_cli_sha256=hashlib.sha256((FW/'build/firmware_cli.exe').read_bytes()).hexdigest())
    (ROOT/'evidence/independent_control_v36_offline.json').write_text(json.dumps(report, indent=2)+'\n')
    raise SystemExit(not result.wasSuccessful())
