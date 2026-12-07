"""Exercise the two firmware BusyBox builds over an isolated TCP stream."""
import hashlib
import os
import pathlib
import secrets
import select
import socket
import subprocess
import time


PORT = 11547


def read_challenge(stream, length, deadline):
    data = bytearray()
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            raise TimeoutError('Guest response timed out')
        chunk = os.read(stream.fileno(), length - len(data))
        if not chunk:
            raise EOFError('Guest response ended early')
        data.extend(chunk)
    return bytes(data)


def exchange(role, address, peer, root, command, env, preflight):
    marker = pathlib.Path(root) / 'tmp/openac-stream-received'
    size = 32
    network = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            if role == 'ac':
                listener.bind((address, PORT))
                listener.listen(1)
                listener.settimeout(10)
            network = preflight(role, address)
            if role == 'ac':
                with listener.accept()[0] as stream:
                    if stream.getpeername()[0] != peer:
                        raise ValueError('Unexpected guest peer')
                    subprocess.run(command + ['tee', '/tmp/openac-stream-received'],
                                   stdin=stream, stdout=stream, env=env, timeout=10, check=True)
                received = marker.read_bytes()
                if len(received) != size:
                    raise ValueError('Incomplete guest request')
            else:
                challenge = secrets.token_bytes(size)
                with subprocess.Popen(command + ['nc', peer, str(PORT)], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, env=env) as client:
                    try:
                        client.stdin.write(challenge)
                        client.stdin.flush()
                        received = read_challenge(client.stdout, size, time.monotonic() + 10)
                        if received != challenge:
                            raise ValueError('Guest echo mismatch')
                        client.stdin.close()
                    finally:
                        # Closing this one-shot connection also releases the peer's tee.
                        client.kill()
                        client.wait()
        return network, dict(success=True, sha256=hashlib.sha256(received).hexdigest(), bytes=size)
    except (OSError, EOFError, ValueError, subprocess.SubprocessError) as exc:
        if network is None:
            raise
        return network, dict(success=False, error=str(exc))
    finally:
        if role == 'ac':
            marker.unlink(missing_ok=True)
