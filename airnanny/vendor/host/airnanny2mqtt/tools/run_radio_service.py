"""Continuous V30/V31/V32 service, retained-key recovery after transport loss.

No physical USB reset and no manual --recover per run. Protocol/security faults
latch in .local/radio_service/state.json. --preflight never opens the dongle.
"""
import argparse
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'.deps'),str(ROOT/'src'),str(ROOT/'.tmp/mqtt-python')]
sys.dont_write_bytecode=True
from run_radio_daemon import firmware_modules, preflight as prior_preflight, Clock
import explain_fault
from airnanny import addon_keys, discovery_patience
from airnanny.config_loader import MqttConfig
from airnanny.daemon import AirNannyDaemon
from airnanny.mqtt_runtime import MqttRuntimeConfig, TlsConfig
from airnanny.paho_mqtt import PahoMqttTransport
from airnanny.radio_daemon import DurableApplicationIngress, RadioDaemonLoop
from airnanny.radio_runtime import restore_devices
from airnanny.real_radio import RealRadioTransport, bootstrap_port_factory, serial_port_factory
from airnanny.serial_trace import WatchedPort
from airnanny.recovery_guard import guard_recovery_reads
from airnanny.recovery_application import handoff_recovery_stock
from airnanny.recovery_refusal import control_refusal_retry_safe, rejoin_refusal_retry_safe
from airnanny.rejoin_refusal_review import review_rejoin_refusal, acknowledge_rejoin_refusal
from airnanny.service_profile import service_profile, CONTINUOUS_VERSIONS
from airnanny.service_faults import runtime_fault_lines
from airnanny.legacy_runtime_review import review_legacy_runtime_fault, acknowledge_legacy_runtime_fault
from airnanny.mqtt_runtime_review import review_mqtt_runtime_fault, acknowledge_mqtt_runtime_fault
from airnanny.context_stop_review import review_context_stop, acknowledge_context_stop
from airnanny.tx_abort_review import review_tx_abort_latch, acknowledge_tx_abort_latch
from airnanny.radio_service import (ServiceState, ServiceLock, BoundedLedger, ServiceBlocked,
                                   OPERATOR_CLEARABLE, EVIDENCE_CLEARABLE,
                                   PersistentRadioService, StartupUnavailable, ReadinessPolls,
                                   ServiceDaemon, RadioServiceSession,
                                   discovery_retry_safe, RecoveryDiscoveryUnavailable,
                                   clean_recovery_loss_safe, RecoveryCleanTxLoss, response_timeout_retry_safe,
                                   discovery_slot_absent_safe, settle_recovery_poll,
                                   unacknowledged_answer_safe, AnnouncingEventLog,
                                   handshake_retry_safe,
                                   poll_interval_ms, POLL_INTERVAL_MS)

# The add-on keeps service state on its own persistent volume, which is not
# inside this tree. Absent that variable the path is unchanged, so existing
# runs, proof tools and tests keep reading and writing the same directory.
LOCAL=Path(os.environ.get('AIRNANNY_STATE_DIR') or ROOT/'.local/radio_service')


def preflight(firmware_version=32):
    if firmware_version not in CONTINUOUS_VERSIONS:
        raise ValueError('continuous firmware profile required')
    image_root=ROOT.parents[1]/f'firmware/airnanny_dual_pan/dual_pan_runtime_v{firmware_version}'
    prior=prior_preflight(29)
    manifest=json.loads((image_root/'evidence/build_manifest.json').read_text())
    image=image_root/f'releases/airnanny_dual_pan_runtime_v{firmware_version}.hex'
    digest=hashlib.sha256(image.read_bytes()).hexdigest()
    if (manifest['identity']!=f'airnanny_dual_pan_runtime_v{firmware_version}'
            or digest!=manifest['hex_sha256'].lower()):
        raise RuntimeError(f'V{firmware_version} firmware binding mismatch')
    native=json.loads((image_root/'evidence/persistent_offline.json').read_text())
    if native['status']!='OFFLINE_NATIVE_PASS' or native['hardware_performed'] is not False:
        raise RuntimeError(f'V{firmware_version} native proof missing')
    # Bind the build to current local source, including timing headers.
    for label,digest_at_build in manifest['input_sha256'].items():
        if label.startswith('nrf sdk/'):
            continue
        if hashlib.sha256((image_root/label).read_bytes()).hexdigest().upper()!=digest_at_build.upper():
            raise RuntimeError(f'V{firmware_version} source changed after build')
    return dict(firmware=f'V{firmware_version}',hex_sha256=digest,wire=10,contexts=prior['contexts'],
                mode='continuous',hardware_proven=False)


def context_ledgers(frozen):
    """Both contexts' writers, keyed from DPAPI or from supplied options.

    The frozen Gate B launcher unwraps DPAPI, which answers only on the
    machine that commissioned the units. Where a deployment supplies its own
    keys instead, the same construction is repeated here rather than edited
    into that file: the one component allowed to move a live store stays
    exactly as it was reviewed, and this wrapper carries the difference.

    The store still decides which key it wants. Its secret reference is read
    from the store itself and the supplied key is verified against that
    reference before a ledger exists, so a key meant for the other context
    cannot key this one.
    """
    if not addon_keys.configured():
        return frozen.ledgers()
    import dual_ledger
    import dual_store
    import gate_a_authority as authority
    from key_announce import Secret

    out = {}
    for ctx in (0, 1):
        record = authority.load(dual_store.STORE_PATHS[ctx])
        ref = record.get('secret_ref')
        if not ref:
            raise authority.AuthorityFault('no_secret_ref_in_ctx%d_store' % ctx)
        out[ctx] = dual_ledger.ContextLedger(
            ctx, Secret(addon_keys.resolve_key(ctx, ref)), hardware=True)
    if out[0].root == out[1].root:
        raise authority.AuthorityFault('the two contexts share a store root')
    return out


def in_bootloader(port):
    """Is this CDC the DFU bootloader rather than the runtime?

    The two share a vendor id and a serial -- the serial comes from the chip
    -- but not a product id: the runtime answers to the pinned 0x1337 and
    the bootloader does not. So a dongle sitting in DFU never matches the
    pin, and without this it is indistinguishable from no dongle at all,
    which sends an operator looking for a cable instead of a flash.

    Matched on the descriptor strings rather than on a second product id,
    because which id a bootloader claims is the bootloader's business and
    differs between the stock Nordic one and anything built in its place.
    """
    text = ' '.join(str(getattr(port, name, '') or '')
                    for name in ('product', 'description', 'manufacturer')).lower()
    return 'bootloader' in text or 'dfu' in text


def pinned_port(ports, pin):
    """The port to use, or the reason there is none.

    Returns the matching ports, or raises with the reason. A dongle sitting
    in DFU keeps the chip's serial and the vendor but not the product id, so
    the pin cannot see it, and without naming it the operator is told the
    dongle is absent and goes looking for a cable instead of a flash.
    """
    matches=[p for p in ports
             if (p.vid,p.pid,p.serial_number)==(pin['vid'],pin['pid'],pin['serial'])]
    if not matches:
        if any(p.serial_number==pin['serial'] and in_bootloader(p) for p in ports):
            raise StartupUnavailable('dongle_in_bootloader')
        raise StartupUnavailable('dongle_absent')
    if all(in_bootloader(p) for p in matches):
        raise StartupUnavailable('dongle_in_bootloader')
    return matches


def apply_dongle_override(frozen):
    """Lets the operator name a different dongle than the pinned one.

    gate_a_authority pins vid/pid/serial, and the serial comes from the chip --
    so replacing the physical dongle, as the move to the amplified Holyiot board
    does, makes the pin stop matching and the service report dongle_absent. The
    pin itself lives in a frozen milestone whose review evidence records its
    hash, so it is not edited; the override is applied here, in the live host,
    where it is visible and where rollback to the original dongle is a matter of
    clearing one option rather than editing anything.

    The module global is reassigned because select_device() reads it directly,
    so overriding only this caller's copy would leave the two disagreeing about
    which device was chosen -- the one way this could pick the wrong dongle.

    Empty means keep the pin, which is the existing behaviour exactly.
    """
    serial=os.environ.get('AIRNANNY_DONGLE_SERIAL','').strip()
    if not serial:
        return frozen.authority.DONGLE
    if len(serial)!=12 or any(c not in '0123456789ABCDEF' for c in serial):
        raise RuntimeError('AIRNANNY_DONGLE_SERIAL must be 12 uppercase hex characters')
    frozen.authority.DONGLE=dict(frozen.authority.DONGLE,serial=serial)
    return frozen.authority.DONGLE


def establish(args, mqtt_options, state):
    firmware_version=getattr(args,'firmware_version',32)
    profile=service_profile(firmware_version,
        rollover_successor=getattr(args,'rollover_successor',None),
        recovery_stock_handoff=getattr(args,'recovery_stock_handoff',None),
        partial_startup=getattr(args,'partial_startup',None))
    partial_startup=profile.partial_startup
    stock_handoff=profile.recovery_stock_handoff
    rollover_successor=profile.rollover_successor
    frozen=firmware_modules()
    apply_dongle_override(frozen)
    ledgers={slot:BoundedLedger.install(ledger) for slot,ledger in context_ledgers(frozen).items()}
    state.require_recovery(ledgers)
    state.require_monotonic_stores(ledgers)
    serial,list_ports=frozen.serial_modules()
    def selected_port():
        ports=list(list_ports.comports())
        pin=frozen.authority.DONGLE
        pinned_port(ports,pin)
        selected=frozen.authority.select_device(ports)
        if args.port and selected['port']!=args.port:
            raise RuntimeError('requested_port_does_not_match_pinned_dongle')
        return selected['port']
    # Closing CDC requests V30's safe software reboot, even after host process
    # death. No guessed INFO id is sent to an old boot. Re-select by USB serial
    # after enumeration because Windows can change the COM number.
    try:
        port=serial_port_factory(selected_port())
        port.close()
        time.sleep(2)
        name=selected_port()
        # Wrapped so a line the reviewed reader cannot parse still leaves
        # evidence of itself. It refuses such a line without recording it,
        # which on an appliance means the failure arrives with nothing to
        # look at and no shell to look with.
        port=WatchedPort(serial_port_factory(name))
    except (serial.SerialException, OSError):
        raise StartupUnavailable('serial_open_failed') from None
    loop=None
    runner=None
    guard=None
    records=deque(maxlen=4096)
    try:
        import gate_b_runner
        patience=os.environ.get('AIRNANNY_DISCOVERY_LISTEN_S')
        if patience:
            settle,scans=discovery_patience.apply(gate_b_runner,float(patience))
            print('discovery patience: %g s per scan, %d scans (%g s of listening)'
                  %(settle,scans,settle*scans),flush=True)
        from gate_b_runner import GateBRunner
        class Recovery(GateBRunner):
            def __init__(self,*args,**kwargs):
                super().__init__(*args,**kwargs)
                from management import decode_nwk, InvalidTag
                guard_recovery_reads(self.w,self.ledgers,decode_nwk,error_type=ServiceBlocked,
                                     authentication_errors=(ValueError,AssertionError,InvalidTag))
            def check_identity(self):
                self.info=self.command('INFO')
                expected=dict(identity=f'airnanny_dual_pan_runtime_v{firmware_version}',version=str(firmware_version),wire='10',contexts='2',
                              channel='21',crypto='host_only',application_tx=('typed_type07_repeat_late_join_query' if firmware_version>=36 else 'typed_type07_repeat_late_join' if firmware_version>=33 else 'typed_type07_repeat'),pending_tx='0',
                              max_run_seconds='0',max_total_polls_per_context='4294967295')
                if any(self.info.get(k)!=v for k,v in expected.items()):
                    raise RuntimeError('recovery_firmware_mismatch')
                return self.info
            def command(self,verb,ctx=None,fields='',raw=None,kind=None):
                if verb in ('CURRENT_SHORT_COMMIT','PARENT_LINK_ACTIVE'):
                    settle_recovery_poll(self,ctx)
                reply=super().command(verb,ctx,fields,raw,kind)
                if firmware_version>=31 and ctx is not None:
                    parent_tx=verb in ('REJOIN_REQUEST','DEVICE_ANNOUNCE','END_DEVICE_TIMEOUT','TYPE07_FAN')
                    parent_commit=verb in ('CURRENT_SHORT_COMMIT','PARENT_LINK_ACTIVE')
                    if parent_tx and reply.get('result')=='local_tx_ok' or parent_commit and reply.get('state')=='RECOVERY':
                        self.readiness_polls.misses[ctx]=0
                return reply
            def on_auto(self,row):
                super().on_auto(row)
                if row['kind']=='AUTO_DONE':
                    slot=int(row['fields']['ctx']);result=row['fields']['result']
                    if result=='local_tx_ok':self.readiness_polls.misses[slot]=0
                    elif result in ('no_ack','invalid_ack','cca_fail'):self.readiness_polls.misses[slot]+=1
                    else:raise RuntimeError('automatic_poll_failed_or_unknown')
            def idle_poll(self, ctx, generation, dsn):
                fields=super().idle_poll(ctx,generation,dsn)
                self.readiness_polls.completed(ctx,fields)
                return fields
            def keep_alive(self, seconds):
                end=self.clock()+seconds
                due={slot:self.clock()+1.25+.5*slot for slot in self.active_slots}
                dsn={slot:self.ledgers[slot].read()['sequences']['dsn'] for slot in self.active_slots}
                while self.clock()<end:
                    for slot in sorted(self.active_slots):
                        if self.clock()>=due[slot]:
                            dsn[slot]=(dsn[slot]+1)&255
                            self.idle_poll(slot,self.ledgers[slot].read()['generation'],dsn[slot])
                            due[slot]=self.clock()+1.25
                    self.w.read()
        guard=uuid4().hex
        port.timeout=.05
        runner=Recovery(port,time.monotonic,ledgers,guard=guard)
        runner.readiness_polls=ReadinessPolls(ledgers,guard,tolerate_active_loss=firmware_version>=32)
        # Bound runner transcript in long-lived process. It exists only for
        # one bounded recovery, then is released when the runtime takes over.
        runner.check_identity()
        runner.require_a_fresh_boot()
        state.begin(runner.info['boot'],guard)
        print('RECOVERING ctx0+ctx1; shared readiness 60s',flush=True)
        runner.active_slots=set()
        for slot in (0,1):
            try:
                runner.commission(slot)
                runner.active_slots.add(slot)
            except Exception as exc:
                if not (partial_startup and discovery_slot_absent_safe(exc,slot,ledgers[slot],guard,runner.records)):
                    raise
                print('STARTUP_OFFLINE ctx='+str(slot)+'; no secured request submitted',flush=True)
        if not runner.active_slots:
            raise RecoveryDiscoveryUnavailable('both_startup_parents_absent')
        runner.keep_alive(60)
        while runner.w.available():runner.w.read()
        initial_bytes,initial_id=runner.w.buf,runner.w.id
        port.timeout=0
        config,bindings,counters,remotes=restore_devices(ledgers,mqtt_options.connection,repeat_commands=True,retry_commands=firmware_version>=32,
                                                       active_slots=runner.active_slots)
        transport_type=RealRadioTransport
        if firmware_version>=33:
            from airnanny.late_join_radio import LateJoinRadioTransport
            transport_type=LateJoinRadioTransport
        radio=transport_type(Clock(),bindings,port_factory=bootstrap_port_factory(port),port_name=name,
                                 firmware_version=firmware_version,initial_command_id=initial_id,initial_bytes=initial_bytes,
                                 active_slots=runner.active_slots,
                                 initial_poll_misses=runner.readiness_polls.misses,
                                 intent_hook=counters.intent,completion_hook=counters.local_complete)
        def credentials(ref):
            if ref not in ('env:AIRNANNY_MQTT_USERNAME','env:AIRNANNY_MQTT_PASSWORD'):
                raise ValueError('unsupported credential reference')
            return os.environ[ref[4:]]
        mqtt=PahoMqttTransport(mqtt_options,credential_resolver=credentials)
        announce=lambda line:print(line,flush=True)
        from airnanny.service_report import NotableRecords,command_block_reason
        # The trace holds all of this, but a trace is only written when a
        # recovery attempt fails. A fault that stops an already-running
        # service writes none, and the firmware's own complaint was the one
        # thing that would have said which fault it was.
        notable=NotableRecords(announce)
        def observe(kind,fields):
            records.append(dict(kind=kind,fields=fields))
            # The verb is read here because here is where it still exists:
            # the observer runs before the record is dispatched, while the
            # request is pending. Afterwards only the id survives.
            verb=None
            if kind in ('ERROR','TXDONE') and 'id' in fields:
                try:verb=radio.verb_for(int(fields['id']))
                except Exception:verb=None
            notable(kind,fields,verb)
        radio.record_observer=observe
        # `internal` is what the frozen device reports when the durable
        # authority refuses to reserve a counter block, and it names nothing.
        # The refusal is re-derived from the same ledger and said in words.
        by_slot_ledger={f'dual-ctx{slot}':ledger for slot,ledger in ledgers.items()}
        reserve=counters.reserve
        said_block={}
        def block_reason(context):
            try:
                return command_block_reason(by_slot_ledger[context])
            except Exception:
                return None
        def reporting_reserve(context,epoch,key_sequence,count):
            try:
                return reserve(context,epoch,key_sequence,count)
            except Exception:
                # Once per distinct reason per context: Home Assistant
                # retries a failed command, and a line per retry would bury
                # the one that changed.
                reason=(block_reason(context)
                        or 'the durable authority refused to reserve a counter block')
                if said_block.get(context)!=reason:
                    said_block[context]=reason
                    announce('COMMAND BLOCKED on '+context+': '+reason)
                raise
        counters.reserve=reporting_reserve
        # `COMMAND <device> <command> failed: tx_error` is the reviewed
        # retry layer reporting that the transport would not carry the
        # frame, and it names which of six conditions refused it nowhere.
        from airnanny.service_report import submission_block_reason
        device_context={d.core.name:d.core.context.identity for d in config.devices}
        said_submission={}
        def command_announce(line):
            if line.endswith(': tx_error'):
                device=line.split(' ')[1] if line.startswith('COMMAND ') else None
                context=device_context.get(device)
                reason=None if context is None else submission_block_reason(radio,context)
                # Once per distinct reason per device: Home Assistant
                # retries, and a line per retry buries the one that changed.
                if reason and said_submission.get(device)!=reason:
                    said_submission[device]=reason
                    line+=' -- '+reason
            announce(line)
        daemon=ServiceDaemon(config,radio.clock,radio,mqtt,counters,command_retries=firmware_version>=32,
                             rollover_successor=rollover_successor,log=AnnouncingEventLog(command_announce))
        by_context={f'dual-ctx{slot}':ledger for slot,ledger in ledgers.items()}
        ingress=DurableApplicationIngress(daemon,by_context,remotes)
        loop=RadioServiceSession(daemon,radio,ingress,
                                 verdict_hook=counters.application_result,announce=announce)
        loop.records=records
        if firmware_version>=36:
            from airnanny.independent_control import IndependentControl
            loop.independent=IndependentControl(daemon,radio,counters,
                state.path.parent/'control_templates',remotes,announce=announce,
                controller_short=ingress.controller_short)
        # Why the bridge is degraded, which no per-device topic can say.
        # Attached before start, so the first broker connection announces it
        # alongside the documents the reviewed daemon re-establishes.
        from airnanny.service_report import ServiceDiagnostics
        # One line whenever a device leaves Home Assistant or comes back,
        # with the ages that say why. There is no shell on the appliance, so
        # a transition nobody can see is a transition nobody can diagnose.
        from airnanny.status_observations import StatusObservations
        status_observer=(StatusObservations(announce) if os.environ.get('AIRNANNY_LOG_LEVEL')=='debug' else None)
        daemon.diagnostics=loop.diagnostics=ServiceDiagnostics(daemon,radio,ledgers,state,
            firmware_identity=runner.info.get('identity'),firmware_version=firmware_version,
            health_observer=announce,status_observer=status_observer)
        if stock_handoff:
            loop.recovery_stock_handoff=handoff_recovery_stock(
                radio.receiver, runner.records, boot=runner.info['boot'],
                now=runner.clock(), active_contexts={f'dual-ctx{slot}' for slot in runner.active_slots})
        if firmware_version>=33:
            from airnanny.late_join import LateJoinRecovery
            from airnanny.recovery_guard import recovery_leave
            from discovery import validate
            from management import decode_nwk,InvalidTag
            def bind_fields(ledger):
                record=ledger.read();identity=ledger.identity
                return dict(generation=record['generation'],epoch=record['key_epoch_id'],
                    attempt=identity['attempt'],guard=record['recovery']['gate'],short=identity['short'])
            loop.late_join=LateJoinRecovery(loop,ledgers,state,
                validate_beacon=validate,bind_fields=bind_fields,
                leave_check=lambda row,subset:recovery_leave(row,subset,decode_nwk,
                    authentication_errors=(ValueError,AssertionError,InvalidTag)))
        loop.start()
        state.write('WAITING',reason='runtime_handshake',active_slots=sorted(runner.active_slots))
        return loop
    except BaseException as exc:
        diagnostic=dict(error_type=type(exc).__name__,error=str(exc),
                        records=runner.records if runner else [],
                        recent_serial=port.tail() if isinstance(port,WatchedPort) else None,
                        # An absence inside a truncated record proves nothing,
                        # so whether the buffer filled is part of the evidence.
                        record_count=len(runner.records if runner else []),record_limit=records.maxlen,
                        state=state.read())
        LOCAL.mkdir(parents=True,exist_ok=True)
        trace_name='recovery_failure_'+uuid4().hex+'.private.json'
        (LOCAL/trace_name).write_text(json.dumps(diagnostic,indent=2)+'\n')
        # Named in the service state so a latch raised later, while the
        # service was already running, can say whether the newest trace is
        # its own or an earlier failure's leftovers.
        try:
            state.write(state.read()['state'],trace=trace_name)
        except Exception:
            pass
        # A retryable failure used to write this trace and nothing ever read
        # it: the operator saw a reason and no detail, while the one fact that
        # separates a busy channel from an unanswered frame sat in a file with
        # no shell to open it. Printed here, where the trace just written is
        # known to be the newest one.
        try:
            for line in explain_fault.lines(LOCAL,expected_trace=trace_name):
                print(line,flush=True)
        except Exception as report_error:
            print('  the retained trace could not be summarised: %r'%(report_error,),flush=True)
        if loop:loop.close()
        else:port.close()
        if guard and discovery_retry_safe(exc,ledgers,guard):
            raise RecoveryDiscoveryUnavailable('target_beacon_unavailable') from None
        if guard and runner and clean_recovery_loss_safe(exc,ledgers,guard,runner.records):
            raise RecoveryCleanTxLoss('clean_recovery_RF_loss_new_cycle_required') from None
        if firmware_version>=32 and guard and runner and response_timeout_retry_safe(exc,ledgers,guard,runner.records):
            raise RecoveryCleanTxLoss('recovery_response_timeout_new_cycle_required') from None
        if guard and runner and unacknowledged_answer_safe(exc,ledgers,guard,runner.records):
            raise RecoveryCleanTxLoss('recovery_answer_unacknowledged_new_cycle_required') from None
        if guard and runner and rejoin_refusal_retry_safe(exc,ledgers,guard,runner.records):
            raise RecoveryCleanTxLoss('recovery_rejoin_refused_new_cycle_required') from None
        if guard and runner and control_refusal_retry_safe(exc,ledgers,guard,runner.records):
            raise RecoveryCleanTxLoss('recovery_control_refused_new_cycle_required') from None
        if guard and runner and handshake_retry_safe(exc,ledgers,guard,runner.records):
            raise RecoveryCleanTxLoss('recovery_handshake_interrupted_new_cycle_required') from None
        raise


def runtime_store_review(state, *, acknowledge=None):
    # Called under ServiceLock, before serial opens. The frozen reader checks
    # identities/epochs without resolving secrets or constructing a ledger.
    try:
        store=firmware_modules().dual_store
        validate=lambda slot,path:store.read(slot,path=path)
        record = state.read()
        if record.get('reason') == 'radio_unknown_tx_result':
            if acknowledge is not None:
                return acknowledge_tx_abort_latch(state,acknowledge,store.STORE_PATHS,validate_store=validate)
            return review_tx_abort_latch(state,store.STORE_PATHS,validate_store=validate)
        if record.get('reason') == 'radio_context_not_active':
            if acknowledge is not None:
                return acknowledge_context_stop(state,acknowledge,store.STORE_PATHS,validate_store=validate)
            return review_context_stop(state,store.STORE_PATHS,validate_store=validate)
        diagnosed = record.get('runtime_fault') is not None
        if acknowledge is not None:
            acknowledge_fault = acknowledge_mqtt_runtime_fault if diagnosed else acknowledge_legacy_runtime_fault
            return acknowledge_fault(state,acknowledge,store.STORE_PATHS,validate_store=validate)
        reviewer = review_mqtt_runtime_fault if diagnosed else review_legacy_runtime_fault
        return reviewer(state,store.STORE_PATHS,validate_store=validate)
    except Exception:
        return 'not_clearable' if acknowledge is not None else dict(permitted=False,code='store_or_state_validation_failed')


def rejoin_store_review(state, *, acknowledge=None):
    # Owner lock is held; only the named fault's complete trace is eligible.
    try:
        store=firmware_modules().dual_store
        validate=lambda slot,path:store.read(slot,path=path)
        if acknowledge is not None:
            return acknowledge_rejoin_refusal(state,acknowledge,store.STORE_PATHS,validate_store=validate)
        return review_rejoin_refusal(state,store.STORE_PATHS,validate_store=validate)
    except Exception:
        return 'not_clearable' if acknowledge is not None else dict(permitted=False,code='trace_or_store_validation_failed')


def argument_parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--preflight',action='store_true')
    p.add_argument('--firmware-version',type=int,choices=CONTINUOUS_VERSIONS,default=32)
    p.add_argument('--port',help='optional fixed COM; otherwise identify by pinned USB serial')
    p.add_argument('--partial-startup',action=argparse.BooleanOptionalAction,default=None,help='serve recovered slots when another has no beacon; default on for V33 with automatic late join')
    p.add_argument('--recovery-stock-handoff',action=argparse.BooleanOptionalAction,default=None,help='retain current-session recovery stock templates; default on for V32; new live status still required')
    p.add_argument('--rollover-successor',type=int,choices=(0,2),default=None,help='application number after 255: default 2 for V32, 0 for older profiles')
    p.add_argument('--mqtt-host',default='127.0.0.1')
    p.add_argument('--mqtt-port',type=int,default=1883)
    p.add_argument('--mqtt-tls',action='store_true')
    p.add_argument('--mqtt-ca')
    p.add_argument('--duration',type=int,default=0,help='0 runs until stopped; positive seconds bound a hardware soak')
    return p


def main():
    p=argument_parser()
    args=p.parse_args()
    if args.duration<0:p.error('duration must be nonnegative')
    try:
        profile=service_profile(args.firmware_version,rollover_successor=args.rollover_successor,
            recovery_stock_handoff=args.recovery_stock_handoff,partial_startup=args.partial_startup)
    except ValueError as exc:
        p.error(str(exc))
    report=preflight(args.firmware_version)
    report['service_profile']=dict(firmware_version=profile.firmware_version,
        rollover_successor=profile.rollover_successor,recovery_stock_handoff=profile.recovery_stock_handoff,
        partial_startup=profile.partial_startup,captured_fan_checkpoint=False,
        late_join=profile.firmware_version>=33,normal_startup_hardware_verified=False)
    print(json.dumps(report,indent=2),flush=True)
    if args.preflight:return
    mqtt=MqttConfig(host=args.mqtt_host,port=args.mqtt_port,
                    username_ref='env:AIRNANNY_MQTT_USERNAME' if 'AIRNANNY_MQTT_USERNAME' in os.environ else None,
                    password_ref='env:AIRNANNY_MQTT_PASSWORD' if 'AIRNANNY_MQTT_PASSWORD' in os.environ else None)
    options=MqttRuntimeConfig(mqtt,tls=TlsConfig(enabled=args.mqtt_tls,ca_file=args.mqtt_ca),allow_non_loopback=args.mqtt_tls)
    with ServiceLock(LOCAL/'owner.lock'):
        state=ServiceState(LOCAL/'state.json')
        from airnanny.late_join_review import REASON as join_review_reason, acknowledge_interrupted_join
        requested=(os.environ.get('AIRNANNY_ACKNOWLEDGE_FAULT') or '').strip()
        if requested==join_review_reason:
            store=firmware_modules().dual_store
            outcome=acknowledge_interrupted_join(state,requested,store.STORE_PATHS,
                validate_store=lambda slot,path:store.read(slot,path=path))
            print('Stopped late-join review: '+outcome,flush=True)
            if outcome!='cleared':
                raise ServiceBlocked('interrupted_late_join_review_not_permitted')
        latched=state.read()
        if latched['state']=='BLOCKED':
            # Printed before anything is attempted, because an appliance gives
            # the operator nowhere else to read it, and the reason is the one
            # thing they need in order to act on it.
            reason=latched.get('reason') or 'unknown'
            print('LATCHED FAULT: '+reason,flush=True)
            if latched.get('review'): print('  review: '+json.dumps(latched['review'],ensure_ascii=False),flush=True)
            # Same test acknowledge() will apply. Without the membership
            # check this advertised "clear it by acknowledging" for a rolled
            # back store whenever some unrelated recent trace looked clean --
            # the one fault the runbook tells the operator not to touch.
            permitted=(reason in OPERATOR_CLEARABLE
                       or (reason in EVIDENCE_CLEARABLE
                           and explain_fault.evidence_permits_clearing(
                               LOCAL,expected_trace=latched.get('trace'))))
            if reason == 'retained_recovery_failed_or_unknown':
                refused_review=rejoin_store_review(state)
                permitted=permitted or refused_review['permitted']
                print('  refused recovery review: '+refused_review['code'],flush=True)
            if reason in ('service_runtime_fault','radio_context_not_active','radio_unknown_tx_result'):
                reviewed=runtime_store_review(state)
                permitted=reviewed['permitted']
                print('  durable store review: '+reviewed['code'],flush=True)
            print('  '+('clear it by acknowledging exactly this reason' if permitted
                        else 'this one needs review; acknowledging it will not clear it'),flush=True)
            if reason == 'service_runtime_fault':
                # The newest recovery trace belongs to an earlier run and
                # cannot diagnose an unhandled exception during service.
                for line in runtime_fault_lines(latched):
                    print(line, flush=True)
            elif reason in ('radio_context_not_active','radio_unknown_tx_result'):
                print('  original receipt fields were not retained; current durable boundary reviewed above',flush=True)
            else:
                if latched.get('trace') is None:
                    # A latch raised while the service was running records no
                    # trace, so the summary below belongs to something else and
                    # the fact that explains this one was printed live, in the
                    # log of the run that latched. Say where it is: on an
                    # appliance that log is the only place it exists.
                    print('  this fault recorded no trace; what explains it was printed',flush=True)
                    print('  live by the run that latched -- look there for a FIRMWARE line',flush=True)
                # The review this fault asks for needs the trace, and on an
                # appliance the trace is unreachable. Summarise it here.
                try:
                    for line in explain_fault.lines(LOCAL,expected_trace=latched.get('trace')):
                        print(line,flush=True)
                except Exception as exc:
                    print('  the retained trace could not be summarised: %r'%(exc,),flush=True)
        acknowledged=(os.environ.get('AIRNANNY_ACKNOWLEDGE_FAULT') or '').strip()
        if acknowledged and state.acknowledgement_spent(acknowledged):
            print('acknowledgement for '+acknowledged+' was already used on this run;',flush=True)
            print('  clear the field so a returning fault still stops for a person',flush=True)
        elif acknowledged and acknowledged!=join_review_reason:
            if acknowledged in ('service_runtime_fault','radio_context_not_active','radio_unknown_tx_result'):
                outcome=runtime_store_review(state,acknowledge=acknowledged)
            elif acknowledged == 'retained_recovery_failed_or_unknown' and rejoin_store_review(state)['permitted']:
                outcome=rejoin_store_review(state,acknowledge=acknowledged)
            else:
                outcome=state.acknowledge(acknowledged,
                    evidence_permits=explain_fault.evidence_permits_clearing(
                        LOCAL,expected_trace=latched.get('trace')))
            print({'cleared':'fault cleared by operator: '+acknowledged,
                   'mismatch':'not cleared: the latched fault is '+(latched.get('reason') or 'unknown')+', not '+acknowledged,
                   'not_clearable':'not cleared: '+acknowledged+' needs review, not acknowledgement',
                   'not_blocked':'nothing to clear; the service is not latched'}[outcome],flush=True)
        service=PersistentRadioService(state,Clock(),lambda s:establish(args,options,s),
                                       announce=lambda line:print(line,flush=True))
        deadline=time.monotonic()+args.duration if args.duration else None
        interval=poll_interval_ms(os.environ.get('AIRNANNY_POLL_INTERVAL_MS'))
        if interval!=POLL_INTERVAL_MS:
            print('poll interval: %d ms (default %d)'%(interval,POLL_INTERVAL_MS),flush=True)
        try:
            while deadline is None or time.monotonic()<deadline:
                service.pump()
                time.sleep(interval/1000)
        except KeyboardInterrupt:
            pass
        finally:
            service.close()


if __name__=='__main__':main()
