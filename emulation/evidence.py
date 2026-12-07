"""Extract metadata from lab captures without publishing payloads or secrets."""
import collections
import hashlib
import ipaddress
import pathlib
import re
import struct


def summarize_trace(text):
    missing = sorted(set(re.findall(r'(?:open|openat)\([^\n]*?"([^"\n]+)"[^\n]*= -1 errno=2\b', text)))
    return dict(
        missing_paths=missing,
        missing_vendor_devices=[p for p in missing if p.startswith('/dev/slp_')],
        sigbus='SIGBUS' in text or 'Bus error' in text,
        sigsegv='SIGSEGV' in text or 'Segmentation fault' in text,
        socket_calls=len(re.findall(r'\bsocket\(', text)),
        sendto_calls=len(re.findall(r'\bsendto\(', text)),
        recvfrom_calls=len(re.findall(r'\brecvfrom\(', text)),
        unknown_syscalls=dict(collections.Counter(re.findall(r'Unknown syscall (\d+)', text))),
        limits=['Missing paths are failed open attempts, including normal loader search probes; '
                'they do not independently prove an unavailable dependency.'])


def udp_packets(raw):
    """Read Ethernet/IPv4 UDP from classic PCAP; reject malformed captures."""
    raw = bytes(raw)
    if len(raw) < 24:
        raise ValueError('Truncated PCAP header')
    endians = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
               b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>'}
    if raw[:4] not in endians:
        raise ValueError('Unsupported capture format')
    endian = endians[raw[:4]]
    if struct.unpack_from(endian + 'I', raw, 20)[0] != 1:
        raise ValueError('Ethernet PCAP required')
    at = 24
    while at < len(raw):
        if len(raw) - at < 16:
            raise ValueError('Truncated PCAP record')
        sec, fraction, length, original = struct.unpack_from(endian + '4I', raw, at)
        at += 16
        if length > original or at + length > len(raw):
            raise ValueError('Invalid PCAP record length')
        frame = raw[at:at + length]
        at += length
        if len(frame) < 14:
            continue
        kind, start = struct.unpack_from('!H', frame, 12)[0], 14
        if kind == 0x8100 and len(frame) >= 18:
            kind, start = struct.unpack_from('!H', frame, 16)[0], 18
        if kind != 0x0800 or len(frame) < start + 20:
            continue
        ip = frame[start:]
        ihl, total = (ip[0] & 15) * 4, struct.unpack_from('!H', ip, 2)[0]
        if (ip[0] >> 4 != 4 or ihl < 20 or len(ip) < total or total < ihl + 8
                or ip[9] != 17 or struct.unpack_from('!H', ip, 6)[0] & 0x3fff):
            continue  # IP fragments are not treated as complete datagrams.
        source_port, dest_port, size, checksum = struct.unpack_from('!4H', ip, ihl)
        if size < 8 or ihl + size > total:
            continue
        yield dict(source=str(ipaddress.IPv4Address(ip[12:16])),
                   destination=str(ipaddress.IPv4Address(ip[16:20])),
                   source_port=source_port, destination_port=dest_port,
                   payload=ip[ihl + 8:ihl + size])


def packet_metadata(packet):
    data = packet['payload']
    result = {k: v for k, v in packet.items() if k != 'payload'}
    result.update(payload_bytes=len(data), payload_sha256=hashlib.sha256(data).hexdigest())
    if data.startswith(b'\x01\0\0\0') and len(data) >= 17:
        record = data[4:]
        length = struct.unpack_from('!H', record, 11)[0]
        if len(record) >= 13 + length and record[1:3] in (b'\xfe\xff', b'\xfe\xfd'):
            result.update(dtls_content_type=record[0], dtls_record_version=record[1:3].hex(),
                          dtls_epoch=struct.unpack_from('!H', record, 3)[0])
            if record[0] == 22 and result['dtls_epoch'] == 0 and length >= 12:
                kind = record[13]
                message_length = int.from_bytes(record[14:17], 'big')
                fragment_offset = int.from_bytes(record[19:22], 'big')
                fragment_length = int.from_bytes(record[22:25], 'big')
                minimum = {1: 42, 2: 38}.get(kind)
                if (minimum is not None and fragment_offset == 0 and fragment_length == message_length
                        and minimum <= message_length <= length - 12
                        and record[25:27] in (b'\xfe\xff', b'\xfe\xfd')):
                    result['dtls_handshake_type'] = kind
        return result
    if len(data) >= 16 and 5246 in (packet['source_port'], packet['destination_port']):
        word = struct.unpack_from('!I', data)[0]
        header = ((word >> 19) & 31) * 4
        if word >> 24 == 0 and not word & 0x80 and 8 <= header <= len(data) - 8:
            result['capwap_message_type'] = struct.unpack_from('!I', data, header)[0]
            result['capwap_sequence'] = data[header + 4]
    return result


def summarize_captures(paths, ac_ip, ap_ip):
    unique = {}
    for path in paths:
        for packet in udp_packets(pathlib.Path(path).read_bytes()):
            if not ({packet['source_port'], packet['destination_port']} & {5246, 5247}):
                continue
            item = packet_metadata(packet)
            key = (item['source'], item['destination'], item['source_port'],
                   item['destination_port'], item['payload_sha256'])
            unique[key] = item
    packets = list(unique.values())
    ap = [p for p in packets if p['source'] == ap_ip]
    ac = [p for p in packets if p['source'] == ac_ip]
    ap_to_ac = [p for p in ap if p['destination'] == ac_ip]
    ac_to_ap = [p for p in ac if p['destination'] == ap_ip]
    requests = {(p['capwap_sequence'], p['source_port']) for p in ap
                if p.get('capwap_message_type') == 1 and p['destination_port'] == 5246
                and p['destination'] in (ac_ip, '255.255.255.255', ac_ip.rsplit('.', 1)[0] + '.255')}
    discovery = any(p.get('capwap_message_type') == 2 and p['source_port'] == 5246
                    and (p['capwap_sequence'], p['destination_port']) in requests
                    for p in ac_to_ap)
    dtls = (any(p.get('dtls_handshake_type') == 1 for p in ap_to_ac)
            and any(p.get('dtls_handshake_type') == 2 for p in ac_to_ap))
    stage = ('dtls_hello_bidirectional' if dtls else 'discovery_bidirectional' if discovery
             else 'udp_bidirectional' if ap_to_ac and ac_to_ap else 'udp_one_way' if packets
             else 'no_capwap_packets')
    return dict(stage=stage, discovery_bidirectional=discovery, unique_datagrams=len(packets), ap_datagrams=len(ap), ac_datagrams=len(ac),
                message_types=dict(collections.Counter(str(p['capwap_message_type'])
                                  for p in packets if 'capwap_message_type' in p)),
                packets=packets, dtls_handshake_completed=False,
                wlan_applied=False, physical_radio_verified=False,
                limits=['Packet headers are observations, not proof of accepted state transitions.',
                        'Duplicate payloads across capture points are counted once.',
                        'DTLS Hello exchange does not establish a completed authenticated handshake.'])
