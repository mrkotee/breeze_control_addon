"""Missed inbound ACK: actual C dispatcher with disposable test authority."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_late_join_offline as base
from airnanny.late_join_review import REASON, review_interrupted_join, acknowledge_interrupted_join

FW = base.FW.parent/'dual_pan_runtime_v36'


class LateJoinAckTests(unittest.TestCase):
    def setUp(self):
        base.dual_ledger.SIMULATION_ROOT.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='late-ack-', dir=base.dual_ledger.SIMULATION_ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.addCleanup(patch.stopall)
        patch.object(base, 'FW', FW).start()
        parser = base.launcher.argument_parser
        class Parser:
            def parse_args(self, args):
                return parser().parse_args(['--firmware-version', '36'])
        patch.object(base.launcher, 'argument_parser', lambda: Parser()).start()
        original = base.ParentPort
        self.fc = {0: 3000000, 1: 3000000}; self.boots = 0
        owner = self
        class Port(original):
            missed = None
            def __init__(self, clock, parents):
                super().__init__(clock, parents)
                self.fc = owner.fc
                owner.boots += 1
                self.feed('@BOOT '+f'{owner.boots:032x}')
            def respond(self, slot):
                if self.parents[slot] and self.phase.get(slot) == self.missed:
                    self.missed = None
                    self.feed('@RXACKOFF')
                    super().respond(slot)
                    self.feed('@RXACKON')
                else:
                    super().respond(slot)
        patch.object(base, 'ParentPort', Port).start()
        from airnanny.independent_control import IndependentControl
        patch.object(IndependentControl, 'pump', lambda self: None).start()

    def rig(self, healthy):
        r = base.Rig(self.root, healthy)
        self.addCleanup(r.close)
        # Exercise the same late-join path used by V35, without the optional
        # V36 query feature changing this scenario's durable records.
        del r.loop.independent
        return r

    def exercise(self, healthy, kind):
        r = self.rig(healthy); missing = 1-healthy
        boot = r.loop.radio.boot
        peer = r.loop.daemon.adapters[('second_bedroom', 'bedroom')[healthy]].device
        generation = r.ledgers[healthy].read()['generation']
        before = r.ledgers[missing].read()['next_fc']
        r.port.missed = kind; r.parents[missing] = True
        r.wait(lambda: r.port.missed is None)
        r.wait(lambda: r.loop.late_join.phase == 'BACKOFF')
        q = r.ledgers[missing].read()
        self.assertEqual(q['recovery']['state'], 'DISCOVERING' if kind == 'REJOIN' else 'REJOINED')
        self.assertTrue(q['nwk_source_floors'])
        old_guard = q['recovery']['gate']
        self.assertTrue(r.loop.radio.connected)
        self.assertEqual(r.loop.radio.active_slots, {healthy})
        r.wait(lambda: r.loop.radio.active_slots == {0, 1}, ms=350000)
        self.assertEqual(r.loop.radio.boot, boot)
        self.assertIs(r.loop.daemon.adapters[peer.config.name].device, peer)
        self.assertEqual(r.ledgers[healthy].read()['generation'], generation)
        after = r.ledgers[missing].read()
        self.assertNotEqual(after['recovery']['gate'], old_guard)
        self.assertEqual(after['next_fc'], before + (128 if kind == 'REJOIN' else 192))

    def test_rejoin_ctx0(self): self.exercise(1, 'REJOIN')
    def test_rejoin_ctx1(self): self.exercise(0, 'REJOIN')
    def test_timeout_ctx0(self): self.exercise(1, 'TIMEOUT')
    def test_timeout_ctx1(self): self.exercise(0, 'TIMEOUT')

    def test_old_crash_boundary_can_only_open_a_fresh_cycle(self):
        r = self.rig(0); r.parents[1] = True; r.port.missed = 'REJOIN'
        original = r.loop.late_join._responses
        def old_responses(kind):
            if r.loop.late_join.rx:
                raise base.ServiceBlocked('late_join_parent_answer:MAC_ACK_NOT_CLEAN')
            return original(kind)
        r.loop.late_join._responses = old_responses
        with self.assertRaisesRegex(base.ServiceBlocked, 'MAC_ACK_NOT_CLEAN'):
            r.wait(lambda: r.loop.radio.active_slots == {0, 1})
        from airnanny.radio_service import PersistentRadioService
        service = PersistentRadioService(r.state, r.clock, lambda s: None)
        service.session = r.loop
        service.close()
        paths = {s: r.ledgers[s].path for s in (0, 1)}
        before = {s: p.read_bytes() for s, p in paths.items()}
        validate = lambda s, p: base.dual_store.read(s, path=p)
        proof = review_interrupted_join(r.state, paths, validate_store=validate)
        self.assertTrue(proof['permitted'], proof)
        self.assertEqual(acknowledge_interrupted_join(r.state, REASON, paths,
                         validate_store=validate), 'cleared')
        self.assertEqual({s: p.read_bytes() for s, p in paths.items()}, before)
        self.assertIsNone(r.state.read()['late_join'])
        self.assertEqual(acknowledge_interrupted_join(r.state, REASON, paths,
                         validate_store=validate), 'not_clearable')
        old_fc = r.ledgers[1].read()['next_fc']
        old_guard = r.ledgers[1].read()['recovery']['gate']
        from airnanny.config_loader import MqttConfig
        from airnanny.mqtt_runtime import MqttRuntimeConfig
        r.loop = base.launcher.establish(base.launcher.argument_parser().parse_args([]),
            MqttRuntimeConfig(MqttConfig(host='127.0.0.1')), r.state)
        r.port = r.ports[-1]
        r.wait(lambda: r.loop.radio.connected)
        after = r.ledgers[1].read()
        self.assertNotEqual(after['recovery']['gate'], old_guard)
        self.assertEqual(after['recovery']['intents']['REJOIN']['fc'], old_fc)


if __name__ == '__main__':
    unittest.main()
