"""Route actual frozen V35 abort receipts through the production transport."""
import hashlib
import json
from pathlib import Path
import subprocess
from test_poll_submission_refusal import v35
from airnanny.radio_service import recoverable

ROOT=Path(__file__).resolve().parents[1]
FW=ROOT.parents[1]/'firmware/airnanny_dual_pan/dual_pan_runtime_v35'
BOOT='1'*32
POLL=bytes.fromhex('6388017a0b0000556c04')


def main():
    exe=FW/'build/firmware_cli.exe'
    assert exe.is_file(),'build the frozen V35 native fixture first'
    cases=[]
    for name,trigger,expected in (
        ('watchdog_safe',['@TIME 2600001'],'radio_tx_lifecycle_aborted'),
        ('watchdog_unproven',['@SLEEPFAIL','@TIME 2600001'],'radio_tx_cleanup_or_acceptance'),
        ('end_safe',[f'RADIOV10 END id=99 boot={BOOT} session=1'],'radio_tx_lifecycle_aborted'),
        ('usb_safe',['@CLOSE'],'radio_tx_lifecycle_aborted'),
    ):
        radio,port=v35()
        identifier=radio._send('MANAGEMENT_POLL',1,raw=POLL,session=1,generation=6,dsn=1)
        radio.pump()
        commands=[f'RADIOV10 BIND id=1 boot={BOOT} ctx=1 session=1 generation=6 short=27733 epoch=9985b15dcb574c59b87dc2fb379f317f attempt=cbef428849da4e87b48867ac616247d1 guard='+ 'a'*32,
            '@TIME 1100000','@ACTIVE','@HOLD',
            f'RADIOV10 MANAGEMENT_POLL id={identifier} boot={BOOT} ctx=1 session=1 generation=6 dsn=1',
            *trigger,
            f'RADIOV10 STATUS id=100 boot={BOOT} ctx=1 session=1']
        result=subprocess.run([str(exe)],input='\n'.join(commands)+'\n',text=True,capture_output=True,check=True)
        rows=[]
        for line in result.stdout.splitlines():
            if line.startswith('RADIOV10 '):
                tokens=line.split();rows.append(dict(kind=tokens[1],raw=line,
                    fields=dict(t.split('=',1) for t in tokens[2:])))
        assert not any(r['kind']=='ERROR' for r in rows),rows
        terminal=[r for r in rows if r['kind']=='TXDONE']
        assert len(terminal)==1,rows
        done=terminal[0]['fields']
        assert done['result'].startswith('tx_') and done['result'].endswith('_abort'),done
        radio.boot=BOOT
        for row in rows:
            if row['kind'] in ('TXACCEPT','TXDONE'):
                port.feed((row['raw']+'\n').encode())
        for _ in range(4):radio.pump()
        assert radio.reason==expected,(name,radio.reason)
        assert recoverable(radio.reason)==(expected=='radio_tx_lifecycle_aborted')
        assert len([verb for verb,_ in port.commands if verb=='MANAGEMENT_POLL'])==1
        cases.append(dict(name=name,terminal={k:done[k] for k in ('result','cleanup','reboot_required')},
            host_reason=radio.reason,recoverable=recoverable(radio.reason)))
    report=dict(status='V35_TX_ABORT_HOST_RECOVERY_PASS',hardware_used=False,cases=cases,
        firmware_cli_sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
    (ROOT/'evidence/tx_abort_native_20261129.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':main()
