"""UDP service that speaks CAPWAP to a real AP on one port.

Discovery Request/Response is clear text (RFC 5415 4.1). Every other control
message is expected inside the DTLS 1.0 channel, which shares the same UDP
port: a datagram carrying the CAPWAP DTLS header is decrypted, the control
messages inside it are answered, and the replies go back encrypted.

Events never include datagram payloads, so captures stay private.
"""
import socket
import time

from . import capwap, dtls

MAX_DATAGRAM = 65535

# Linux spells this SO_BINDTODEVICE (25); the constant is not exported on every
# platform Python supports, so keep a literal fallback.
_SO_BINDTODEVICE = getattr(socket, 'SO_BINDTODEVICE', 25)


def describe(peer):
    return '%s:%d' % (peer[0], peer[1])


def _handle_dtls(controller, send, data, peer, address):
    """Decrypt a DTLS datagram, answer the CAPWAP message inside it."""
    try:
        record = capwap.unwrap_dtls(data)
    except ValueError as exc:
        return dict(peer=address, bytes=len(data), event='malformed', reason=str(exc))
    session = controller.dtls_session(peer)
    replies = session.feed_datagram(record)
    if replies:
        # The AP's CyaSSL client advances its DTLS state machine only when a
        # server flight arrives as one datagram: sent as three separate
        # datagrams (ServerHello, Certificate, ServerHelloDone), the AP answers
        # with `01 00` (warning close_notify) and abandons the handshake.
        # Coalescing matches how CyaSSL's own server writes a flight.
        datagram = capwap.wrap_dtls(b''.join(replies))
        dtls.trace('sending', peer=address, bytes=len(datagram), records=len(replies))
        send(datagram)
    answered = 0
    pending = []
    for payload in list(session.application_data):
        try:
            pending.extend(capwap.split_control_messages(capwap.as_control(payload)))
        except ValueError as exc:
            session.application_data.clear()
            return dict(peer=address, bytes=len(data), event='dtls',
                        dtls_state=session.state, records=len(replies),
                        answered=0, wlan_pushed=False, reason=str(exc))
    for _message, raw in pending:
        try:
            answer = controller.handle(raw, peer, trusted=True)
        except ValueError as exc:
            # One bad control message must not end the whole service.
            reason = str(exc)
            answer = None
            session.application_data.clear()
            return dict(peer=address, bytes=len(data), event='dtls',
                        dtls_state=session.state, records=len(replies),
                        answered=0, reason=reason)
        if answer is not None:
            for record_out in session.send_application(answer):
                send(capwap.wrap_dtls(record_out))
            answered += 1
    session.application_data.clear()

    pushes = {}
    pushes = {}
    steps = (('system', lambda: controller.system_update(peer, 0)),
             ('radio', lambda: controller.radio_update(peer)),
             ('system', lambda: controller.system_update(peer, 1)),
             ('wlan', lambda: controller.wlan_update(peer)),
             ('system', lambda: controller.system_update(peer, 2)),
             ('portal', lambda: controller.portal_update(peer)),
             ('roam', lambda: controller.roam_update(peer)))
    for name, build in steps:
        update = build()
        if update is None:
            continue
        for record_out in session.send_application(update):
            send(capwap.wrap_dtls(record_out))
        pushes[name] = True

    return dict(peer=address, bytes=len(data), event='dtls',
                dtls_state=session.state, records=len(replies),
                answered=answered, wlan_pushed=pushes.get('wlan', False),
                portal_pushed=pushes.get('portal', False),
                system_pushed=pushes.get('system', False),
                radio_pushed=pushes.get('radio', False),
                roam_pushed=pushes.get('roam', False),
                clients=controller.clients.summary(),
                wlan_ack=(controller.peer(peer).get('wlan_acks') or [None])[-1],
                messages=[message['message'] for message, _raw in pending],
                reason=session.alert[1] if session.alert else None)


def handle_datagram(controller, send, data, peer):
    """Process one datagram; `send(reply)` delivers a reply if owed."""
    address = describe(peer)
    try:
        kind = capwap.classify(data)
    except ValueError as exc:
        return dict(peer=address, bytes=len(data), event='ignored', reason=str(exc))
    if kind == 'dtls':
        return _handle_dtls(controller, send, data, peer, address)
    try:
        message = capwap.decode_control(data)
        reply = controller.handle(data, peer)
    except ValueError as exc:
        return dict(peer=address, bytes=len(data), event='malformed', reason=str(exc))
    if reply is None:
        return dict(peer=address, bytes=len(data), event='dropped',
                    message=message['message'],
                    reason='clear text control other than Discovery is dropped')
    send(reply)
    return dict(peer=address, bytes=len(data), event='replied',
                message=message['message'], reply_bytes=len(reply),
                state=controller.peer(peer)['state'])


def serve(controller, bind='0.0.0.0', port=capwap.CONTROL_PORT, seconds=None,
          max_datagrams=None, stop_after_reply=False, on_event=None, sock=None,
          device=None):
    """Serve until a limit is reached; return the recorded events.

    A caller-owned `sock` is not closed here, which lets tests drive a bound
    socket directly. `device` pins the socket to one interface, so a stand-in
    AC answers with that interface's address and MAC.
    """
    owned = sock is None
    if owned:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if device is not None:
                sock.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE,
                                device.encode('ascii') + b'\0')
            sock.bind((bind, port))
        except OSError:
            sock.close()
            raise
    deadline = None if seconds is None else time.monotonic() + seconds
    events = []
    previous_timeout = sock.gettimeout()
    sock.settimeout(0.2)
    try:
        while True:
            if seconds is not None and time.monotonic() >= deadline:
                break
            if max_datagrams is not None and len(events) >= max_datagrams:
                break
            try:
                data, peer = sock.recvfrom(MAX_DATAGRAM)
            except socket.timeout:
                continue
            event = handle_datagram(controller, lambda reply: sock.sendto(reply, peer), data, peer)
            events.append(event)
            if on_event is not None:
                on_event(event)
            if stop_after_reply and event['event'] == 'replied':
                break
    finally:
        sock.settimeout(previous_timeout)
        if owned:
            sock.close()
    return events
