"""Read the XZ SquashFS 4 images identified in the research manifests.

Only regular files and directories are created. Links, devices, FIFOs and
sockets are inventory records. This is deliberately not a general unsquashfs.
"""
import argparse
import hashlib
import json
import lzma
import pathlib
import struct

KNOWN_IMAGES = {
    '7a05d71316f6ae3deda105415efea5680b90534ae1b529a2def5c221b6020793': 0x270200,
    '1da564e60eb3402a3e9cd5f67515c7de00890448a5373dc77fae9302e49ec92a': 0x980400,
}
AC_SHA256 = next(iter(KNOWN_IMAGES))
NO_FRAGMENT = 0xffffffff


def decompress(raw, limit):
    decoder = lzma.LZMADecompressor(memlimit=128 * 1024 * 1024)
    try:
        result = decoder.decompress(raw, max_length=limit + 1)
    except lzma.LZMAError as exc:
        raise ValueError('Invalid XZ block') from exc
    if len(result) > limit or not decoder.eof or decoder.unused_data:
        raise ValueError('Invalid or oversized XZ block')
    return result


class SquashFS:
    def __init__(self, data):
        self.data = bytes(data)
        self.cache = {}
        s = self.unpack('<5I6H8Q', 0)
        if s[0] != 0x73717368 or s[5] != 4 or s[9:11] != (4, 0):
            raise ValueError('XZ SquashFS 4.0 required')
        self.inode_count, self.blocksize = s[1], s[3]
        if not 4096 <= self.blocksize <= 1048576 or self.blocksize != 1 << s[6]:
            raise ValueError('Invalid SquashFS block size')
        self.fragments = s[4]
        self.root, self.bytes_used = s[11:13]
        if not 96 <= self.bytes_used <= len(self.data):
            raise ValueError('Truncated SquashFS image')
        self.data = self.data[:self.bytes_used]
        self.inodebase, self.dirbase, self.fragbase = s[15:18]
        self.read(self.inodebase, 2)
        self.read(self.dirbase, 2)
        if self.fragments:
            self.read(self.fragbase, ((self.fragments + 511) // 512) * 8)

    def read(self, at, size):
        if at < 0 or size < 0 or at + size > len(self.data):
            raise ValueError('SquashFS range outside image')
        return self.data[at:at + size]

    def unpack(self, fmt, at):
        return struct.unpack(fmt, self.read(at, struct.calcsize(fmt)))

    def meta(self, pos):
        if pos not in self.cache:
            n = self.unpack('<H', pos)[0]
            size = n & 0x7fff
            if not size or size > 8192:
                raise ValueError('Invalid metadata block size')
            raw = self.read(pos + 2, size)
            value = raw if n & 0x8000 else decompress(raw, 8192)
            if not value:
                raise ValueError('Empty metadata block')
            self.cache[pos] = (value, pos + 2 + size)
        return self.cache[pos]

    def readmeta(self, pos, offset, size):
        if offset < 0 or size < 0 or size > self.bytes_used * 1024:
            raise ValueError('Invalid metadata range')
        result = bytearray()
        while size:
            data, following = self.meta(pos)
            if offset >= len(data):
                offset -= len(data)
            else:
                chunk = data[offset:offset + size]
                result.extend(chunk)
                size -= len(chunk)
                offset = 0
            pos = following
        return bytes(result)

    def inode(self, ref):
        pos, off = self.inodebase + (ref >> 16), ref & 65535
        typ, mode, uid, gid, mtime, number = struct.unpack('<4H2I', self.readmeta(pos, off, 16))
        if not 1 <= typ <= 14:
            raise ValueError('Unsupported SquashFS inode type')
        obj = dict(type=typ, mode=mode, number=number)

        def r(fmt):
            return struct.unpack(fmt, self.readmeta(pos, off + 16, struct.calcsize(fmt)))

        if typ == 1:
            start, nlink, size, offset, parent = r('<IIHHI')
            obj.update(start=start, size=size - 3, offset=offset)
        elif typ == 8:
            nlink, size, start, parent, icount, offset, xattr = r('<4I2HI')
            obj.update(start=start, size=size - 3, offset=offset)
        elif typ in (2, 9):
            if typ == 2:
                start, frag, offset, size = r('<4I')
                extra = 16
            else:
                start, size, sparse, nlink, frag, offset, xattr = r('<3Q4I')
                extra = 40
            count = size // self.blocksize + bool(size % self.blocksize and frag == NO_FRAGMENT)
            # Blocks consume at least one 32-bit metadata word, including sparse blocks.
            if count > self.bytes_used * 1024 // 4:
                raise ValueError('File block list exceeds image bounds')
            blocks = self.readmeta(pos, off + 16 + extra, count * 4)
            obj.update(start=start, size=size, fragment=frag, offset=offset,
                       blocks=list(struct.unpack('<' + 'I' * count, blocks)))
        elif typ in (3, 10):
            nlink, size = r('<II')
            obj['target'] = self.readmeta(pos, off + 24, size).decode(errors='replace')
        elif typ in (4, 5, 11, 12):
            nlink, device = r('<II')
            obj['device'] = device
        else:
            r('<I')  # FIFO/socket link count; no filesystem object is created.
        if obj.get('size', 0) < 0:
            raise ValueError('Invalid inode size')
        return obj

    def block(self, start, size):
        if size & ~0x1ffffff:
            raise ValueError('Invalid data block flags')
        raw = self.read(start, size & 0xffffff)
        data = raw if size & 0x1000000 else decompress(raw, self.blocksize)
        if len(data) > self.blocksize:
            raise ValueError('Data block exceeds block size')
        return data

    def fragment(self, index):
        if not 0 <= index < self.fragments:
            raise ValueError('Fragment index outside table')
        ptr = self.unpack('<Q', self.fragbase + (index // 512) * 8)[0]
        start, size, unused = struct.unpack('<QII', self.readmeta(ptr, (index % 512) * 16, 16))
        return self.block(start, size)

    def write_file(self, obj, target):
        remaining, start = obj['size'], obj['start']
        with target.open('xb') as stream:
            for size in obj['blocks']:
                expected = min(self.blocksize, remaining)
                data = self.block(start, size) if size else bytes(expected)
                start += size & 0xffffff
                if len(data) != expected:
                    raise ValueError('File block length mismatch')
                stream.write(data)
                remaining -= expected
            if obj['fragment'] != NO_FRAGMENT and remaining:
                frag = self.fragment(obj['fragment'])
                data = frag[obj['offset']:obj['offset'] + remaining]
                if len(data) != remaining:
                    raise ValueError('Truncated file fragment')
                stream.write(data)
                remaining = 0
            if remaining:
                raise ValueError('File length mismatch')

    @staticmethod
    def valid_name(raw):
        name = raw.decode('utf-8')
        if name in ('', '.', '..') or any(c in name for c in ('/', '\\', '\0')):
            raise ValueError('Invalid directory entry name')
        return name

    def extract(self, output):
        output = pathlib.Path(output)
        output.mkdir(parents=True, exist_ok=False)
        rootfs = output / 'rootfs'
        rootfs.mkdir()
        records, paths = [], set()
        pending = [(self.root, '', frozenset())]
        while pending:
            ref, path, ancestors = pending.pop()
            if path in paths:
                raise ValueError('Duplicate extraction path')
            paths.add(path)
            obj = self.inode(ref)
            if not path and obj['type'] not in (1, 8):
                raise ValueError('SquashFS root must be a directory')
            records.append(dict(path=path, **obj))
            target = rootfs / path
            if obj['type'] in (1, 8):
                if ref in ancestors:
                    raise ValueError('Directory inode cycle')
                if path:
                    target.mkdir()
                data = self.readmeta(self.dirbase + obj['start'], obj['offset'], obj['size'])
                at, children = 0, []
                while at < len(data):
                    if len(data) - at < 12:
                        raise ValueError('Truncated directory header')
                    count, start, number = struct.unpack_from('<III', data, at)
                    at += 12
                    if count > 255:
                        raise ValueError('Invalid directory entry count')
                    for _ in range(count + 1):
                        if len(data) - at < 8:
                            raise ValueError('Truncated directory entry')
                        off, delta, typ, size = struct.unpack_from('<HhHH', data, at)
                        at += 8
                        if size > 255 or at + size + 1 > len(data):
                            raise ValueError('Invalid directory name length')
                        name = self.valid_name(data[at:at + size + 1])
                        at += size + 1
                        child = str(pathlib.PurePosixPath(path) / name)
                        children.append(((start << 16) | off, child, ancestors | {ref}))
                pending.extend(reversed(children))
            elif obj['type'] in (2, 9):
                self.write_file(obj, target)
        (output / 'inventory.json').write_text(json.dumps(records, indent=2) + '\n', encoding='utf-8')
        return records


def main(ac_only=False):
    parser = argparse.ArgumentParser(description='Extract known AC/AP images without executing firmware.')
    parser.add_argument('firmware', type=pathlib.Path)
    parser.add_argument('--output', type=pathlib.Path, required=True,
                        help='A new output directory; must not already exist')
    args = parser.parse_args()
    try:
        data = args.firmware.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        if sha not in KNOWN_IMAGES or (ac_only and sha != AC_SHA256):
            raise ValueError('Unrecognized firmware SHA-256 for this extractor')
        records = SquashFS(data[KNOWN_IMAGES[sha]:]).extract(args.output)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print('EXTRACTED', len(records), 'entries to', args.output / 'rootfs', 'symlinks recorded only')
