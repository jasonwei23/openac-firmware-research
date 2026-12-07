import json
import pathlib
import struct
import sys
import tempfile
import unittest

from emulation.evidence import packet_metadata, summarize_captures, summarize_trace, udp_packets
from emulation.prepare_root import prepare


AC, AP = '172.30.251.2', '172.30.251.3'


def control(kind):
    return bytes.fromhex('00100000 00000000') + struct.pack('!IBHB', kind, 1, 3, 0)


def hello(kind):
    body = b'\xfe\xff' + bytes(32) + b'\0'
    body += bytes.fromhex('00 0002 002f 01 00') if kind == 1 else bytes.fromhex('002f 00')
    length = len(body).to_bytes(3, 'big')
    handshake = bytes([kind]) + length + bytes(5) + length + body
    return (bytes.fromhex('01000000 16 feff 0000 000000000000')
            + len(handshake).to_bytes(2, 'big') + handshake)


def packet(source, destination, payload, port=5246):
    return dict(source=source, destination=destination, source_port=port,
                destination_port=5246, payload=payload)


def pcap(packets, endian='<', fragment=False):
    magic = b'\xd4\xc3\xb2\xa1' if endian == '<' else b'\xa1\xb2\xc3\xd4'
    data = magic + struct.pack(endian + 'HHIIII', 2, 4, 0, 0, 65535, 1)
    for item in packets:
        source = bytes(map(int, item['source'].split('.')))
        destination = bytes(map(int, item['destination'].split('.')))
        udp = struct.pack('!4H', item['source_port'], item['destination_port'], 8 + len(item['payload']), 0)
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp) + len(item['payload']),
                         1, 0x2000 if fragment else 0, 64, 17, 0, source, destination)
        frame = bytes(12) + b'\x08\0' + ip + udp + item['payload']
        data += struct.pack(endian + '4I', 1, 0, len(frame), len(frame)) + frame
    return data


class EvidenceTests(unittest.TestCase):
    def summarize(self, items):
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / 'capture'
            path.write_bytes(pcap(items))
            return summarize_captures([path, path], AC, AP)

    def test_empty_and_one_way_are_not_interoperability(self):
        self.assertEqual(self.summarize([])['stage'], 'no_capwap_packets')
        report = self.summarize([packet(AP, AC, control(1))])
        self.assertEqual(report['stage'], 'udp_one_way')
        self.assertFalse(report['dtls_handshake_completed'])
        self.assertFalse(report['wlan_applied'])

    def test_discovery_requires_both_original_peers(self):
        items = [packet(AP, '255.255.255.255', control(1)), packet(AC, AP, control(2))]
        report = self.summarize(items)
        self.assertEqual(report['stage'], 'discovery_bidirectional')
        self.assertEqual(report['unique_datagrams'], 2)
        unrelated = [items[0], packet('172.30.251.5', AP, control(2))]
        self.assertEqual(self.summarize(unrelated)['stage'], 'udp_one_way')

    def test_dtls_hellos_are_distinct_from_completed_handshake(self):
        report = self.summarize([packet(AP, AC, hello(1)), packet(AC, AP, hello(2))])
        self.assertEqual(report['stage'], 'dtls_hello_bidirectional')
        self.assertFalse(report['dtls_handshake_completed'])
        self.assertEqual(report['packets'][0]['dtls_record_version'], 'feff')
        from emulation.requirements import met
        self.assertFalse(met(dict(original_firmware_code_executed=True, packets=report), 'discovery'))

    def test_discovery_response_must_return_to_request_port(self):
        request = packet(AP, AC, control(1), port=40001)
        response = packet(AC, AP, control(2))
        self.assertFalse(self.summarize([request, response])['discovery_bidirectional'])
        response['destination_port'] = 40001
        self.assertTrue(self.summarize([request, response])['discovery_bidirectional'])

    def test_packet_payloads_are_never_in_public_report(self):
        secret = b'SyntheticSecretNotForLogs'
        report = self.summarize([packet(AP, AC, secret)])
        rendered = json.dumps(report)
        self.assertNotIn(secret.decode(), rendered)
        self.assertNotIn(secret.hex(), rendered)
        self.assertNotIn('payload"', rendered)

    def test_pcap_endianness_and_truncation(self):
        item = packet(AP, AC, control(1))
        for endian in ('<', '>'):
            raw = pcap([item], endian)
            self.assertEqual(list(udp_packets(raw)), [item])
            for size in list(range(24)) + list(range(25, len(raw))):
                with self.subTest(size=size), self.assertRaises(ValueError):
                    list(udp_packets(raw[:size]))

    def test_ip_fragments_and_unknown_link_types_are_not_decoded(self):
        raw = pcap([packet(AP, AC, control(1))], fragment=True)
        self.assertEqual(list(udp_packets(raw)), [])
        raw = bytearray(raw)
        struct.pack_into('<I', raw, 20, 113)
        with self.assertRaises(ValueError):
            list(udp_packets(raw))

    def test_truncated_dtls_and_capwap_fragments_do_not_establish_stage(self):
        self.assertNotIn('dtls_handshake_type', packet_metadata(packet(AP, AC, hello(1)[:-1])))
        data = bytearray(control(1))
        data[3] |= 0x80
        self.assertNotIn('capwap_message_type', packet_metadata(packet(AP, AC, data)))

    def test_invalid_hellos_and_unmatched_discovery_are_not_success(self):
        empty_hello = bytes.fromhex('01000000 16 feff 0000 000000000000 000c') + b'\1' + bytes(11)
        self.assertNotIn('dtls_handshake_type', packet_metadata(packet(AP, AC, empty_hello)))
        response = bytearray(control(2))
        response[12] = 99
        report = self.summarize([packet(AP, AC, control(1)), packet(AC, AP, response)])
        self.assertEqual(report['stage'], 'udp_bidirectional')

    def test_trace_summary_keeps_paths_and_counts_without_read_buffers(self):
        trace = ('7 open("/dev/slp_flash_chrdev",O_RDONLY) = -1 errno=2 (Not found)\n'
                 '7 read(4,"SyntheticSecret",10) = 10\n'
                 '7 socket(2,2,0) = 5\n7 sendto(5,0x123,2,0,0,0) = 2\n'
                 '--- SIGBUS {si_addr=0x1001} ---\n')
        result = summarize_trace(trace)
        self.assertEqual(result['missing_vendor_devices'], ['/dev/slp_flash_chrdev'])
        self.assertEqual(result['sendto_calls'], 1)
        self.assertTrue(result['sigbus'])
        self.assertNotIn('SyntheticSecret', json.dumps(result))


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux-only firmware root preparation')
class RootPreparationTests(unittest.TestCase):
    def test_modes_links_and_runtime_directories_restored_only_in_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = pathlib.Path(temporary)
            source = base / 'source'
            source.mkdir()
            (source / 'tmp').mkdir()
            (source / 'program').write_bytes(b'synthetic executable')
            rows = [dict(path='', type=1, mode=0o755), dict(path='tmp', type=1, mode=0o755),
                    dict(path='program', type=2, mode=0o4755),
                    dict(path='var', type=3, target='/tmp')]
            inventory = base / 'inventory.json'
            inventory.write_text(json.dumps(rows))
            qemu = base / 'qemu'
            qemu.write_bytes(b'synthetic emulator')
            output = base / 'result'
            result = prepare(source, inventory, output, qemu)
            self.assertEqual((output / 'var').readlink(), pathlib.Path('/tmp'))
            self.assertTrue((output / 'tmp/run').is_dir())
            self.assertEqual((output / 'program').stat().st_mode & 0o7777, 0o755)
            self.assertEqual(result['binary_patches'], [])
            self.assertFalse((source / 'var').exists())
            self.assertFalse((source / 'tmp/run').exists())

    def test_rejects_symlink_ancestors_and_path_traversal(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = pathlib.Path(temporary)
            source = base / 'source'
            source.mkdir()
            inventory = base / 'inventory.json'
            for rows in [[dict(path='../escape', type=2)],
                         [dict(path='var', type=3), dict(path='var/file', type=2)],
                         [dict(path='/absolute', type=2)],
                         [dict(path='same', type=2), dict(path='same', type=2)]]:
                inventory.write_text(json.dumps(rows))
                with self.assertRaises(ValueError):
                    prepare(source, inventory, base / 'output', base / 'qemu')
                self.assertFalse((base / 'output').exists())


class RequirementTests(unittest.TestCase):
    def report(self, code=0, signal_name=None):
        return dict(original_firmware_code_executed=True,
                    processes={'ac': dict(parent_returncode=code, parent_signal=signal_name,
                                          live_qemu_processes_at_deadline=0,
                                          trace=dict(sigbus=False, sigsegv=False))},
                    packets=dict(stage='no_capwap_packets'))

    def test_guest_stream_requires_matching_evidence_from_both_programs(self):
        from emulation.requirements import met
        report = self.report()
        result = dict(success=True, bytes=32, sha256='a' * 64)
        report['processes']['ac']['guest_stream'] = result.copy()
        self.assertFalse(met(report, 'guest-stream'))
        report['processes']['ap'] = dict(guest_stream=result.copy())
        self.assertTrue(met(report, 'guest-stream'))
        self.assertFalse(met(report, 'discovery'))
        for change in (dict(success=False), dict(bytes=31), dict(sha256='b' * 64)):
            report['processes']['ap']['guest_stream'] = dict(result, **change)
            self.assertFalse(met(report, 'guest-stream'))

    def test_no_sigbus_is_separate_from_discovery(self):
        from emulation.requirements import met
        report = self.report()
        self.assertTrue(met(report, 'ac-no-sigbus'))
        self.assertFalse(met(report, 'discovery'))
        self.assertFalse(met(report, 'dtls-hello'))

    def test_crashes_missing_evidence_and_infrastructure_cannot_pass(self):
        from emulation.requirements import met
        for report in (None, [], {}, {'stage': 'infrastructure_failed'}, self.report(-7, 'SIGBUS'),
                       self.report(-11, 'SIGSEGV'), self.report(1), self.report(None)):
            with self.subTest(report=report):
                self.assertFalse(met(report, 'ac-no-sigbus'))
        report = self.report()
        report['processes']['ac']['trace']['sigbus'] = True
        self.assertFalse(met(report, 'ac-no-sigbus'))
        report = self.report()
        report['processes']['ac']['console_bytes'] = {'discarded': 1}
        self.assertFalse(met(report, 'ac-no-sigbus'))

    def test_live_daemon_requires_an_actual_qemu_process(self):
        from emulation.requirements import met
        report = self.report(None)
        self.assertFalse(met(report, 'ac-no-sigbus'))
        report['processes']['ac']['live_qemu_processes_at_deadline'] = 1
        self.assertTrue(met(report, 'ac-no-sigbus'))
