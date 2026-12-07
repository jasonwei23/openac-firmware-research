"""Read firmware ELF metadata and verify selected AP static evidence.

No vendor program, loader, shell script or kernel module is executed. QEMU
availability is an inventory check only. Supports sectionless ELF32 AC uac.
"""
import argparse
import hashlib
import json
import pathlib
import platform
import shutil
import struct

EXPECTED_DMS = 'a4bbe07741ea0eaceb890466aba21bd0d74670e72388addd188c50c92ec08b71'


class ELF32:
    def __init__(self, path):
        self.data = pathlib.Path(path).read_bytes()
        b = self.data
        if b[:5] != b'\x7fELF\x01' or b[5] not in (1, 2):
            raise ValueError('ELF32 required')
        self.endian = '<' if b[5] == 1 else '>'
        self.machine = self.unpack('H', 18)[0]
        offset = self.unpack('I', 28)[0]
        stride, count = self.unpack('HH', 42)
        self.programs = [self.unpack('8I', offset + i * stride) for i in range(count)]

    def unpack(self, code, offset):
        return struct.unpack_from(self.endian + code, self.data, offset)

    def offset(self, address):
        for p in self.programs:
            if p[0] == 1 and p[2] <= address < p[2] + p[4]:
                return p[1] + address - p[2]
        raise ValueError('Address not backed by a LOAD segment: ' + hex(address))

    def read(self, address, count):
        at = self.offset(address)
        self.offset(address + count - 1)
        return self.data[at:at + count]

    def u32(self, address):
        return struct.unpack(self.endian + 'I', self.read(address, 4))[0]

    def relative_literal(self, add_pc, literal_address):
        return (add_pc + 8 + self.u32(literal_address)) & 0xffffffff

    def metadata(self):
        b = self.data
        def string(at):
            return b[at:b.index(0, at)].decode('utf-8', errors='replace')
        interpreter = [string(p[1]) for p in self.programs if p[0] == 3]
        tags = []
        for p in self.programs:
            if p[0] == 2:
                for at in range(p[1], p[1] + p[4], 8):
                    tag, value = self.unpack('II', at)
                    if tag == 0:
                        break
                    tags.append((tag, value))
        string_va = next((v for t, v in tags if t == 5), None)
        needed, search_paths = [], []
        if string_va is not None:
            st = self.offset(string_va)
            needed = [string(st + v) for t, v in tags if t == 1]
            search_paths = [string(st + v) for t, v in tags if t in (15, 29)]
        return dict(sha256=hashlib.sha256(b).hexdigest(), size=len(b),
                    machine=self.machine, endian=self.endian,
                    interpreter=interpreter, needed=needed,
                    rpath_or_runpath=search_paths)


def inspect_root(root, executable, inventory=None):
    root = pathlib.Path(root)
    e = ELF32(root / executable)
    result = e.metadata()
    result['executable'] = executable
    links = {}
    if inventory:
        links = {x['path']: x['target'] for x in json.loads(pathlib.Path(inventory).read_text())
                 if x.get('type') == 3}
    result['recorded_symlinks'] = len(links)
    result['direct_dependency_candidates'] = {}
    for name in result['needed'] + result['interpreter']:
        candidates = ([name.lstrip('/')] if name.startswith('/') else
                      ['lib/' + name, 'usr/lib/' + name])
        found = []
        for path in candidates:
            actual = root / path
            if actual.is_file():
                found.append(dict(path=path, status='file_present'))
            elif path in links:
                found.append(dict(path=path, status='symlink_record_only', target=links[path]))
        result['direct_dependency_candidates'][name] = found
    result['dependency_limit'] = 'Direct dependencies only; record-only symlinks are not loader-ready. No startup or transitive dependency success is implied.'
    return result


def verify_ap(root):
    e = ELF32(pathlib.Path(root) / 'bin/dms')
    if hashlib.sha256(e.data).hexdigest() != EXPECTED_DMS:
        raise ValueError('AP dms hash does not match the analyzed version')
    prefixes = {}
    for role, add_pc, lit in [('send', 0xb111c, 0xb1344), ('receive', 0xb15a8, 0xb1708)]:
        address = e.relative_literal(add_pc, lit)
        raw = e.read(address, 4)
        if raw != b'\x01\0\0\0':
            raise ValueError('Unexpected DTLS prefix')
        prefixes[role] = dict(address=hex(address), value=raw.hex())
    mode_at = e.relative_literal(0xc2b10, 0xc2b24)
    bw_at = e.relative_literal(0xc2b34, 0xc2b48)
    mode = list(e.read(mode_at, 14))
    bw = list(e.read(bw_at, 8))
    if mode != [5, 0, 1, 3, 6, 2, 4, 7, 12, 8, 9, 10, 11, 12]:
        raise ValueError('Unexpected radio mode table')
    if bw != [1, 2, 0, 3, 8, 5, 6, 7]:
        raise ValueError('Unexpected bandwidth table')
    lib = ELF32(pathlib.Path(root) / 'usr/lib/libcyassl.so.5.0.1')
    version_instruction = lib.u32(0x9aa0)
    if version_instruction != 0xe30f0ffe:
        raise ValueError('Expected movw r0, #0xfffe in version constructor')
    return dict(dtls_prefixes=prefixes,
                cyassl_sha256=hashlib.sha256(lib.data).hexdigest(),
                dtls_method_version_constructor=dict(address='0x9a9c',
                    instruction_address='0x9aa0', instruction=hex(version_instruction),
                    in_memory_version_bytes='feff', interpretation='DTLS 1.0 method default; negotiated version not observed'),
                mode_conversion=dict(address=hex(mode_at), values=mode, fallback=12),
                bandwidth_conversion=dict(address=hex(bw_at), values=bw, fallback=8))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ap-root', type=pathlib.Path, required=True)
    p.add_argument('--ac-root', type=pathlib.Path, required=True)
    p.add_argument('--ap-inventory', type=pathlib.Path)
    p.add_argument('--ac-inventory', type=pathlib.Path)
    p.add_argument('--output', type=pathlib.Path, required=True)
    a = p.parse_args()
    report = dict(
        host=dict(system=platform.system(), machine=platform.machine(),
                  tools={name: shutil.which(name) for name in
                         ['qemu-arm', 'qemu-mips', 'qemu-system-arm', 'qemu-system-mips', 'docker', 'podman']}),
        ap=inspect_root(a.ap_root, 'bin/dms', a.ap_inventory),
        ac=inspect_root(a.ac_root, 'usr/sbin/uac', a.ac_inventory),
        verified_static_evidence=verify_ap(a.ap_root),
        execution=dict(vendor_code_executed=False, firmware_pair_packets_observed=False,
                       real_radio_configuration_verified=False))
    a.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print('Wrote static evidence and dependency inventory:', a.output)


if __name__ == '__main__':
    main()
