"""Container-only optional GDB probe for the first unmodified AC crash."""
import os
import pathlib
import resource
import signal
import subprocess
import time


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/tmp', 'LANG': 'C'}
    with pathlib.Path('/logs/ac-debug-qemu.log').open('wb') as qemu_log:
        process = subprocess.Popen(['/usr/sbin/chroot', '/firmware', '/qemu-static',
                                    '-g', '1234', '/usr/sbin/uac'], env=env,
                                   stdout=qemu_log, stderr=qemu_log, start_new_session=True)
        try:
            time.sleep(0.4)
            commands = ['set pagination off', 'set confirm off', 'set auto-load off',
                        'set architecture mips', 'set endian big',
                        'target remote 127.0.0.1:1234', 'continue',
                        'x/40i $pc-96', 'info registers pc a0 a1 a2 a3 s0 s1 s2 s3 t9 ra sp', 'bt 5', 'detach']
            command = ['gdb-multiarch', '-nx', '-batch']
            for item in commands:
                command += ['-ex', item]
            with pathlib.Path('/logs/ac-gdb.log').open('wb') as log:
                subprocess.run(command, env=env, timeout=30, check=False,
                               stdout=log, stderr=subprocess.STDOUT)
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


if __name__ == '__main__':
    main()
