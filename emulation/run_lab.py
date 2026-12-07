"""Run a bounded AC/AP control-plane experiment on an internal Docker network."""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import uuid

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from emulation.evidence import summarize_captures
from emulation.prepare_root import prepare
from emulation.requirements import met
from openac_research.squashfs import AC_SHA256, KNOWN_IMAGES, SquashFS

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Docker:
    def __init__(self, socket):
        self.prefix = ['docker', '--host=unix://' + socket]
        self.env = os.environ.copy()
        for name in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH'):
            self.env.pop(name, None)

    def run(self, *args, **kwargs):
        return subprocess.run(self.prefix + list(args), env=self.env, check=True, **kwargs)

    def output(self, *args):
        return self.run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()

    def cleanup(self, *args):
        subprocess.run(self.prefix + list(args), env=self.env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stage_image(path, role, private):
    data = pathlib.Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    expected = AC_SHA256 if role == 'ac' else next(sha for sha in KNOWN_IMAGES if sha != AC_SHA256)
    if digest != expected:
        raise ValueError(role + ' firmware does not match the research SHA-256')
    destination = private / 'extracted' / role
    SquashFS(data[KNOWN_IMAGES[digest]:]).extract(destination)
    return digest, destination


def experiment(args):
    output = args.output.resolve()
    if output == ROOT or ROOT in output.parents:
        raise ValueError('Experiment output must be outside the Git checkout')
    output.mkdir(parents=True, exist_ok=False)
    private = output / 'private'
    private.mkdir(mode=0o700)
    docker = Docker(args.docker_socket)
    network = 'openac-lab-' + uuid.uuid4().hex[:12]
    image = 'openac-research-lab:local'
    containers, roots, preparation, hashes = [], {}, {}, {}
    try:
        if not args.skip_build:
            docker.run('build', '-t', image, str(ROOT / 'emulation'))
        image_id = docker.output('image', 'inspect', '--format', '{{.Id}}', image)
        helper = docker.output('create', '--network', 'none', image)
        try:
            (private / 'tools').mkdir()
            for role, arch in [('ac', 'mips'), ('ap', 'arm')]:
                hashes[role], extracted = stage_image(getattr(args, role + '_firmware'), role, private)
                qemu = private / 'tools' / ('qemu-' + arch)
                docker.run('cp', helper + ':/usr/bin/qemu-' + arch + '-static', str(qemu))
                roots[role] = private / 'runtime' / role
                preparation[role] = prepare(extracted / 'rootfs', extracted / 'inventory.json', roots[role], qemu)
        finally:
            docker.cleanup('rm', '-f', helper)
        docker.run('network', 'create', '--internal', '--subnet', args.subnet, network,
                   stdout=subprocess.DEVNULL)
        prefix = args.subnet.rsplit('.', 1)[0]
        addresses = dict(ac=prefix + '.2', ap=prefix + '.3')
        for role in ('ac', 'ap'):
            logs = private / 'raw' / role
            logs.mkdir(parents=True)
            os.mkfifo(logs / 'console.pipe', 0o600)
            name = network + '-' + role
            command = ['run', '-d', '--name', name, '--network', network, '--ip', addresses[role],
                       '--read-only', '--memory', '512m', '--pids-limit', '128',
                       '--cap-drop', 'ALL', '--cap-add', 'SYS_CHROOT', '--cap-add', 'DAC_OVERRIDE',
                       '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW', '--cap-add', 'SETGID',
                       '--security-opt', 'no-new-privileges',
                       '--tmpfs', '/tmp:rw,size=32m',
                       '--mount', 'type=bind,src=' + str(roots[role]) + ',dst=/firmware',
                       '--mount', 'type=bind,src=' + str(ROOT / 'emulation') + ',dst=/scripts,readonly',
                       '--mount', 'type=bind,src=' + str(logs) + ',dst=/logs']
            for device in ('null', 'zero', 'random', 'urandom'):
                command += ['--mount', 'type=bind,src=/dev/' + device + ',dst=/firmware/dev/' + device]
            command += ['--mount', 'type=bind,src=' + str(logs / 'console.pipe') + ',dst=/firmware/dev/console']
            command += [image, 'python3', '/scripts/supervise.py', '--role', role,
                        '--address', addresses[role], '--seconds', str(args.seconds),
                        '--mips-alignment', args.mips_alignment]
            containers.append((name, role))
            docker.run(*command, stdout=subprocess.DEVNULL)
        process_results, captures = {}, []
        for name, role in containers:
            code = docker.output('wait', name)
            with (private / 'raw' / role / 'supervisor.log').open('wb') as log:
                docker.run('logs', name, stdout=log, stderr=subprocess.STDOUT)
            if code != '0':
                raise RuntimeError(role + ' container failed; inspect private supervisor.log')
            logs = private / 'raw' / role
            process_results[role] = json.loads((logs / 'process.json').read_text())
            captures.append(logs / 'traffic.pcap')
        report = dict(firmware_sha256=hashes, preparation=preparation, processes=process_results,
                      emulator_image_id=image_id,
                      packets=summarize_captures(captures, addresses['ac'], addresses['ap']),
                      original_firmware_code_executed=True, firmware_binaries_modified=False,
                      complete_analysis=False)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        report = dict(stage='infrastructure_failed', error=str(exc), firmware_sha256=hashes,
                      complete_analysis=False)
    finally:
        for name, role in containers:
            docker.cleanup('rm', '-f', name)
            (private / 'raw' / role / 'console.pipe').unlink(missing_ok=True)
        docker.cleanup('network', 'rm', network)
    (private / 'summary.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print('Experiment finished; inspect the private output directory for evidence.')
    if report.get('stage') == 'infrastructure_failed':
        return 2
    return 0 if met(report, args.require) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ac-firmware', type=pathlib.Path, required=True)
    parser.add_argument('--ap-firmware', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--seconds', type=int, default=20)
    parser.add_argument('--docker-socket', default='/var/run/docker.sock')
    parser.add_argument('--subnet', default='172.30.251.0/24')
    parser.add_argument('--require', choices=('probe', 'guest-stream', 'ac-no-sigbus', 'discovery', 'dtls-hello'), default='discovery')
    parser.add_argument('--mips-alignment', choices=('linux', 'strict'), default='linux',
                        help='Opt in to ordinary MIPS Linux-user unaligned accesses, or retain strict alignment')
    parser.add_argument('--skip-build', action='store_true',
                        help='Reuse the locally built lab image; record its ID (CI always builds)')
    args = parser.parse_args()
    if not 5 <= args.seconds <= 120:
        parser.error('Duration must be 5..120 seconds')
    import ipaddress
    try:
        subnet = ipaddress.IPv4Network(args.subnet)
    except ValueError:
        parser.error('Invalid IPv4 subnet')
    if subnet.prefixlen != 24 or not subnet.is_private:
        parser.error('The isolated lab requires a private /24 IPv4 subnet')
    try:
        result = experiment(args)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    sys.exit(result)


if __name__ == '__main__':
    main()
