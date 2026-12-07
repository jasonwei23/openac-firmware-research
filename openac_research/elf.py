"""Bounded ELF32 metadata reader for ARM and MIPS research inputs."""
import hashlib
import pathlib
import struct


class ELF32:
    def __init__(self, path):
        self._load(pathlib.Path(path).read_bytes())

    @classmethod
    def from_bytes(cls, data):
        obj = cls.__new__(cls)
        obj._load(bytes(data))
        return obj

    def _load(self, data):
        self.data = data
        if len(data) < 52 or data[:5] != b'\x7fELF\x01' or data[5] not in (1, 2):
            raise ValueError('Complete ELF32 header required')
        self.endian = '<' if data[5] == 1 else '>'
        if data[6] != 1 or self.unpack('I', 20)[0] != 1:
            raise ValueError('Unsupported ELF version')
        if self.unpack('H', 40)[0] != 52:
            raise ValueError('Invalid ELF32 header size')
        self.machine = self.unpack('H', 18)[0]
        offset = self.unpack('I', 28)[0]
        stride, count = self.unpack('HH', 42)
        self.programs = self._table(offset, stride, count, '8I')
        for p in self.programs:
            self.slice(p[1], p[4])
            if p[0] == 1 and p[4] > p[5]:
                raise ValueError('LOAD file size exceeds memory size')

    def slice(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise ValueError('ELF range outside input')
        return self.data[offset:offset + size]

    def unpack(self, code, offset):
        fmt = self.endian + code
        return struct.unpack(fmt, self.slice(offset, struct.calcsize(fmt)))

    def _table(self, offset, stride, count, code):
        if not count:
            return []
        if not offset or stride < struct.calcsize(self.endian + code):
            raise ValueError('Invalid ELF table offset or stride')
        self.slice(offset, stride * count)
        return [self.unpack(code, offset + i * stride) for i in range(count)]

    def sections(self):
        offset = self.unpack('I', 32)[0]
        stride, count = self.unpack('HH', 46)
        sections = self._table(offset, stride, count, '10I')
        for sec in sections:
            if sec[1] != 8:  # SHT_NOBITS has no bytes in the file.
                self.slice(sec[4], sec[5])
        return sections

    def offset(self, address, count=1):
        if address < 0 or count < 0 or address + count > 0x100000000:
            raise ValueError('Invalid ELF virtual range')
        for p in self.programs:
            if (p[0] == 1 and p[2] <= address < p[2] + p[4]
                    and address + count <= p[2] + p[4]):
                return p[1] + address - p[2]
        raise ValueError('Range not backed by one LOAD segment')

    def read(self, address, count):
        return self.slice(self.offset(address, count), count)

    def u32(self, address):
        return struct.unpack(self.endian + 'I', self.read(address, 4))[0]

    def relative_literal(self, add_pc, literal_address):
        return (add_pc + 8 + self.u32(literal_address)) & 0xffffffff

    @staticmethod
    def cstring(raw, offset):
        if not 0 <= offset < len(raw):
            raise ValueError('ELF string offset outside table')
        end = raw.find(b'\0', offset)
        if end < 0:
            raise ValueError('Unterminated ELF string')
        return raw[offset:end].decode('utf-8', errors='replace')

    def metadata(self):
        interpreter = [self.cstring(self.slice(p[1], p[4]), 0)
                       for p in self.programs if p[0] == 3]
        tags = []
        for p in self.programs:
            if p[0] != 2:
                continue
            if p[4] % 8:
                raise ValueError('Truncated ELF dynamic entry')
            for at in range(p[1], p[1] + p[4], 8):
                tag, value = self.unpack('II', at)
                if tag == 0:
                    break
                tags.append((tag, value))
            else:
                raise ValueError('Unterminated ELF dynamic table')
        string_va = next((v for t, v in tags if t == 5), None)
        string_size = next((v for t, v in tags if t == 10), None)
        needed, search_paths = [], []
        if any(t in (1, 15, 29) for t, _ in tags):
            if string_va is None or string_size is None:
                raise ValueError('Dynamic strings require DT_STRTAB and DT_STRSZ')
            strings = self.read(string_va, string_size)
            needed = [self.cstring(strings, v) for t, v in tags if t == 1]
            search_paths = [self.cstring(strings, v) for t, v in tags if t in (15, 29)]
        return dict(sha256=hashlib.sha256(self.data).hexdigest(), size=len(self.data),
                    machine=self.machine, endian=self.endian,
                    interpreter=interpreter, needed=needed,
                    rpath_or_runpath=search_paths)
