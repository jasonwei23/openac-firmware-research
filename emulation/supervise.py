"""Container-only supervisor. Raw traces stay in the private output directory."""
import argparse
import json
import os
import pathlib
import resource
import signal
import socket
import subprocess
import threading
import time

from evidence import summarize_trace
from guest_stream import exchange


def network_preflight(role, address):
    """Check UDP both ways on a separate, explicitly synthetic test port."""
    peer = address.rsplit('.', 1)[0] + ('.3' if role == 'ac' else '.2')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((address, 11546))
        sock.settimeout(15)
        if role == 'ac':
            data, sender = sock.recvfrom(128)
            if data != b'openac-preflight' or sender != (peer, 11546):
                raise RuntimeError('Unexpected synthetic preflight request')
            sock.sendto(b'openac-preflight-ack', sender)
        else:
            sock.sendto(b'openac-preflight', (peer, 11546))
            data, sender = sock.recvfrom(128)
            if data != b'openac-preflight-ack' or sender != (peer, 11546):
                raise RuntimeError('Unexpected synthetic preflight response')
    return dict(success=True, source='native harness, not vendor firmware', port=11546)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=('ac', 'ap'), required=True)
    parser.add_argument('--address', required=True)
    parser.add_argument('--seconds', type=int, default=20)
    parser.add_argument('--mips-alignment', choices=('linux', 'strict'), default='linux')
    args = parser.parse_args()
    if not 5 <= args.seconds <= 120:
        parser.error('Duration must be 5..120 seconds')
    root = pathlib.Path('/firmware')
    logs = pathlib.Path('/logs')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    modifications = []
    for name in ('stat', 'cpuinfo', 'meminfo', 'uptime', 'sys/vm/overcommit_memory'):
        target = root / 'proc' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((pathlib.Path('/proc') / name).read_bytes())
        modifications.append('container kernel snapshot: /proc/' + name)
    # The lab interface name is explicit; no board driver or ioctl is faked.
    for command in (['ip', 'link', 'add', 'br-lan', 'type', 'bridge'],
                    ['ip', 'link', 'set', 'eth0', 'master', 'br-lan'],
                    ['ip', 'addr', 'flush', 'dev', 'eth0'],
                    ['ip', 'addr', 'add', args.address + '/24', 'dev', 'br-lan'],
                    ['ip', 'link', 'set', 'br-lan', 'up']):
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
    modifications.append('eth0 moved into br-lan with isolated lab IPv4 address')
    target = '/usr/sbin/uac' if args.role == 'ac' else '/bin/dms'
    qemu_version = subprocess.check_output(
        ['/usr/bin/qemu-' + ('mips' if args.role == 'ac' else 'arm') + '-static', '--version'],
        text=True).splitlines()[0]
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/tmp', 'LANG': 'C'}
    if args.role == 'ac' and args.mips_alignment == 'linux':
        if 'openac-unaligned-opt-in' not in qemu_version:
            raise RuntimeError('Expected the tested opt-in MIPS alignment emulator')
        env['QEMU_MIPS_UNALIGNED'] = '1'
        modifications.append('QEMU Linux-user ordinary MIPS unaligned memory accesses enabled')
    guest = ['/usr/sbin/chroot', str(root), '/qemu-static']
    if 'QEMU_MIPS_UNALIGNED' in env:
        guest += ['-U', 'QEMU_MIPS_UNALIGNED']
    peer = args.address.rsplit('.', 1)[0] + ('.3' if args.role == 'ac' else '.2')
    preflight, stream_test = exchange(args.role, args.address, peer, root, guest + ['/bin/busybox'],
                                      env, network_preflight)
    with (logs / 'capture.log').open('wb') as capture_log, (logs / 'vendor.log').open('wb') as vendor_log, (logs / 'console.log').open('wb') as console_log:
        capture = subprocess.Popen(['tcpdump', '-Z', 'root', '-i', 'br-lan', '-U', '-s', '0',
                                    '-w', str(logs / 'traffic.pcap'), 'udp port 5246 or udp port 5247'],
                                   stdout=capture_log, stderr=capture_log, env=env)
        time.sleep(0.3)
        if capture.poll() is not None:
            raise RuntimeError('Packet capture failed to start')
        # Firmware can dup2(/dev/console, 1/2), including QEMU's strace FD.
        # A separately drained FIFO preserves those logs without an unbounded
        # regular-file sink or a size limit that would signal the guest.
        console_fd = os.open(logs / 'console.pipe', os.O_RDWR | os.O_NONBLOCK)
        console_stop = threading.Event()
        console_counts = dict(saved=0, discarded=0)

        def drain_console():
            while True:
                try:
                    chunk = os.read(console_fd, 65536)
                except BlockingIOError:
                    if console_stop.is_set():
                        break
                    console_stop.wait(0.01)
                    continue
                keep = min(len(chunk), 32 * 1024 * 1024 - console_counts['saved'])
                console_log.write(chunk[:keep])
                console_counts['saved'] += keep
                console_counts['discarded'] += len(chunk) - keep

        console_reader = threading.Thread(target=drain_console, daemon=True)
        console_reader.start()
        command = ['/usr/sbin/chroot', str(root), '/qemu-static', '-strace']
        if args.role == 'ac' and args.mips_alignment == 'linux':
            command += ['-U', 'QEMU_MIPS_UNALIGNED']  # Emulator policy, not a guest configuration variable.
        command.append(target)
        vendor = subprocess.Popen(command,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  env=env, start_new_session=True)
        byte_counts = dict(saved=0, discarded=0)

        def drain():
            while True:
                chunk = vendor.stdout.read(65536)
                if not chunk:
                    break
                keep = min(len(chunk), 32 * 1024 * 1024 - byte_counts['saved'])
                vendor_log.write(chunk[:keep])
                byte_counts['saved'] += keep
                byte_counts['discarded'] += len(chunk) - keep

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        # Keep observing after a daemonizing parent exits. Container shutdown
        # ultimately kills all descendants, including processes that call setsid.
        time.sleep(args.seconds)
        parent_returncode = vendor.poll()
        live, vendor_pids = 0, []
        for proc in pathlib.Path('/proc').glob('[0-9]*'):
            try:
                pid = int(proc.name)
                if pid in (os.getpid(), capture.pid):
                    continue
                state = (proc / 'stat').read_text().rsplit(')', 1)[1].strip().split()[0]
                if state == 'Z':
                    continue
                vendor_pids.append(pid)
                if os.readlink(proc / 'exe').endswith('/qemu-static'):
                    live += 1
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                pass
        try:
            os.killpg(vendor.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            vendor.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(vendor.pid, signal.SIGKILL)
            vendor.wait()
        # A firmware daemon may call setsid; terminate its isolated-container
        # descendants by PID as well, without affecting host processes.
        for pid in vendor_pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        capture.send_signal(signal.SIGINT)
        capture.wait(timeout=3)
        reader.join(timeout=2)
        # Docker terminates any detached descendants when this supervisor exits.
        if reader.is_alive():
            raise RuntimeError('Detached vendor process kept the log pipe open')
        vendor.stdout.close()
        console_stop.set()
        console_reader.join(timeout=2)
        if console_reader.is_alive():
            raise RuntimeError('Console capture did not drain')
        os.close(console_fd)
    trace = summarize_trace((logs / 'vendor.log').read_text(errors='replace')
                            + '\n' + (logs / 'console.log').read_text(errors='replace'))
    result = dict(role=args.role, seconds=args.seconds, parent_returncode=parent_returncode,
                  parent_signal=signal.Signals(-parent_returncode).name
                      if parent_returncode is not None and parent_returncode < 0 else None,
                  qemu_version=qemu_version,
                  live_qemu_processes_at_deadline=live,
                  live_vendor_processes_at_deadline=len(vendor_pids), trace=trace,
                  network_preflight=preflight, guest_stream=stream_test,
                  environment_modifications=modifications,
                  standard_devices=['null', 'zero', 'random', 'urandom'],
                  mips_alignment_mode=args.mips_alignment if args.role == 'ac' else None,
                  console_substitute='bounded FIFO capture', binary_patches=[], hardware_stubs=[],
                  trace_bytes=byte_counts, console_bytes=console_counts,
                  root_isolation='Docker container plus chroot', network='Docker internal bridge')
    (logs / 'process.json').write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
