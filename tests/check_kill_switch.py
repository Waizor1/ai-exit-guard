"""Exercise the exact hosts transaction used by the system helper in a private directory."""
import concurrent.futures
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile

root = pathlib.Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as directory:
    folder = pathlib.Path(directory)
    driver = folder/'main.swift'
    driver.write_text(r"""
import Foundation
let args = DirectRouteLock.editorArguments("upgrade", directory: CommandLine.arguments[1])
precondition(DirectRouteLock.state(DirectRouteLock.block) == .on)
for previous in DirectRouteLock.previousBlocks {
    precondition(DirectRouteLock.state("# custom\n" + previous) == .needsUpgrade)
    precondition(DirectRouteLock.state(previous + previous) == .conflict)
    precondition(DirectRouteLock.state(previous.replacingOccurrences(of: "claude.ai", with: "changed.test")) == .conflict)
}
FileHandle.standardOutput.write(try! JSONEncoder().encode(args))
""")
    subprocess.run(['xcrun','swiftc',root/'GuardRules.swift',driver,'-o',folder/'rules'],check=True)
    args = json.loads(subprocess.check_output([folder/'rules',directory]))
    assert args[2:5] == ['--', directory, 'upgrade']
    block, flow_api, flow_com, pre_flow, legacy = args[5:]
    # Exact output of ef167b3, before the two redirect hosts were added.
    assert hashlib.sha256(flow_api.encode()).hexdigest() == '377043983261f764de54497ecf66837d8a7254ee67c088ad5cfc454bc051db1c'
    # Exact output of ae3515c, with only flow.google.com added.
    assert hashlib.sha256(flow_com.encode()).hexdigest() == 'b6a2a1489595d53413fbfa56c7522b6e7c3d2cfd1e6d536c8421d36b7e95c058'
    # Exact output of DirectRouteLock.block from 582f833, before Flow was introduced.
    assert hashlib.sha256(pre_flow.encode()).hexdigest() == 'c092af287772be3da1ac0175f46a7f57c6d7bd8799b508ca0defcdc6a36bc9d7'
    begin = block.splitlines()[0]
    for ip in ('127.0.0.2', '::ffff:127.0.0.2'):
        for name in ('flow.google.com', 'flow.google', 'aisandbox-pa.googleapis.com',
                     'enterprise-aisandbox-pa.googleapis.com', 'labs.google', 'labs.google.com'):
            assert block.splitlines().count(ip+' '+name) == 1
        assert ip+' mail.google.com' not in block.splitlines()
    assert '::1 claude.ai' in legacy
    hosts = pathlib.Path(directory)/'hosts'
    original = b'127.0.0.1 localhost\n# custom\n192.0.2.17 example.test\n'
    hosts.write_bytes(original)
    hosts.chmod(0o640)
    def change(mode):
        return subprocess.run(['/usr/bin/perl',*args[:4],mode,*args[5:]],capture_output=True)
    def applied(mode):
        result = change(mode)
        assert result.returncode == 0, result.stderr
        return result.stdout
    assert applied('upgrade') == b''
    with concurrent.futures.ThreadPoolExecutor() as pool:
        assert sorted(pool.map(applied,['on']*4)) == [b'', b'', b'', b'changed\n']
    assert hosts.read_bytes() == original+block.encode()
    assert hosts.stat().st_mode & 0o777 == 0o640
    assert applied('upgrade') == b''
    assert applied('off') == b'changed\n' and applied('off') == b''
    assert hosts.read_bytes() == original
    for previous in (flow_api, flow_com, pre_flow, legacy):
        hosts.write_bytes(original + previous.encode())
        assert applied('upgrade') == b'changed\n' and hosts.read_bytes() == original + block.encode()
        assert applied('upgrade') == b''
        hosts.write_bytes(original + previous.encode())
        assert applied('on') == b'changed\n' and hosts.read_bytes() == original + block.encode()
        hosts.write_bytes(original + previous.encode())
        assert applied('off') == b'changed\n' and hosts.read_bytes() == original
    for damaged in (original+begin.encode()+b'\n', original+b'10.0.0.3 Api.Anthropic.Com\n',
                    original + pre_flow.replace('claude.ai','changed.test').encode(),
                    original + flow_com.replace('flow.google.com','changed.test').encode(),
                    original + flow_api.replace('aisandbox-pa.googleapis.com','changed.test').encode(),
                    original + b'10.0.0.3 Labs.Google.Com\n' + flow_api.encode(),
                    original + b'10.0.0.3 AiSandbox-PA.googleapis.com\n' + flow_com.encode(),
                    original + pre_flow.encode()*2, original+b'10.0.0.3 Flow.Google.Com\n'+pre_flow.encode()):
        hosts.write_bytes(damaged)
        change('upgrade')
        assert hosts.read_bytes() == damaged
        result = change('on')
        assert result.returncode != 0 and result.stdout == b'' and hosts.read_bytes() == damaged
    # Exercise the installer's actual branching with private stand-ins for system tools.
    installer = (root/'packaging/installer/postinstall').read_text()
    log = folder/'refresh.log'
    pending = folder/'dns-refresh-pending'
    marker_path = '/private/var/db/local.aiexitguard.dns-refresh-pending'
    assert marker_path in installer
    installer = installer.replace(marker_path, str(pending))
    replacements = {
        '/bin/launchctl': 'exit 0',
        '/bin/sleep': 'exit 0',
        '/Library/PrivilegedHelperTools/local.aiexitguard.rules': 'printf "%s" "$REPORT"; exit "$CODE"',
        '/usr/bin/dscacheutil': 'echo "dscacheutil $*" >> "$LOG"; test "$FAIL" != flush',
        '/usr/bin/killall': 'echo "killall $*" >> "$LOG"; test "$FAIL" != hup',
        '/usr/bin/pkill': 'exit 0',
        '/usr/bin/open': 'exit 0',
    }
    for command, script in replacements.items():
        stub = folder/pathlib.Path(command).name
        stub.write_text('#!/bin/sh\n' + script + '\n')
        stub.chmod(0o700)
        assert command in installer
        installer = installer.replace(command, str(stub))
    flush = ['dscacheutil -flushcache']
    both = flush + ['killall -HUP mDNSResponder']
    for report, code, fail, success, refreshes, still_pending in [
        ('', 0, '', True, [], False),
        ('changed\n', 0, 'flush', False, flush, True),
        ('', 0, 'hup', False, both, True),
        ('', 0, '', True, both, False),
        ('', 0, '', True, [], False),
        ('changed\n', 0, '', True, both, False),
        ('', 1, '', False, [], False),
        ('unexpected', 0, '', False, [], False),
    ]:
        log.write_text('')
        env = dict(os.environ, LOG=str(log), REPORT=report, CODE=str(code), FAIL=fail)
        result = subprocess.run(['/bin/sh','-c',installer], env=env)
        assert (result.returncode == 0) == success and log.read_text().splitlines() == refreshes
        assert pending.exists() == still_pending
        if still_pending:
            assert pending.is_dir() and pending.stat().st_mode & 0o777 == 0o700
print('Passed hosts transactions, concurrent no-ops, upgrade refresh and conflict checks.')
