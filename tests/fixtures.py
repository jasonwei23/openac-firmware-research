"""Small synthetic images built from wire formats, never vendor firmware."""
import lzma
import struct


def elf32(endian='<', segments=()):
    image = bytearray(512)
    ident = b'\x7fELF\x01' + (b'\x01' if endian == '<' else b'\x02') + b'\x01' + bytes(9)
    struct.pack_into(endian + '16sHHIIIIIHHHHHH', image, 0,
                     ident, 2, 40 if endian == '<' else 8, 1, 0, 52 if segments else 0,
                     0, 0, 52, 32, len(segments), 0, 0, 0)
    for i, (kind, offset, address, data, memory_size) in enumerate(segments):
        end = offset + len(data)
        if end > len(image):
            image.extend(bytes(end - len(image)))
        image[offset:end] = data
        struct.pack_into(endian + '8I', image, 52 + i * 32,
                         kind, offset, address, address, len(data), memory_size, 4, 4)
    return bytes(image)


def squashfs(entries=(), *, compressed_meta=False, compressed_data=False,
             extended_root=False):
    # Entries: (name, inode_type, contents, storage='block'|'fragment'|'sparse').
    image = bytearray(96)
    nodes, directory = [], bytearray()
    inode_offset = 40 if extended_root else 32
    fragments = []

    def metadata(raw):
        raw = raw or b'\0'
        packed = lzma.compress(raw) if compressed_meta else raw
        return struct.pack('<H', len(packed) | (0 if compressed_meta else 0x8000)) + packed

    for number, (name, typ, contents, storage) in enumerate(entries, 2):
        header = struct.pack('<4H2I', typ, 0o755, 0, 0, 0, number)
        if typ in (2, 9):
            start, fragment, offset = len(image), 0xffffffff, 0
            if storage == 'fragment':
                raw = b'prefix!' + contents
                block = lzma.compress(raw) if compressed_data else raw
                fragments.append((start, len(block) | (0 if compressed_data else 0x1000000)))
                fragment, offset, blocks = len(fragments) - 1, 7, b''
            elif storage == 'sparse':
                block, blocks = b'', struct.pack('<I', 0)
            else:
                block = lzma.compress(contents) if compressed_data else contents
                blocks = struct.pack('<I', len(block) | (0 if compressed_data else 0x1000000)) if contents else b''
            image.extend(block)
            if typ == 2:
                body = struct.pack('<4I', start, fragment, offset, len(contents))
            else:
                body = struct.pack('<3Q4I', start, len(contents), 0, 1, fragment, offset, 0xffffffff)
            node = header + body + blocks
        elif typ in (3, 10):
            node = header + struct.pack('<II', 1, len(contents)) + contents
            if typ == 10:
                node += struct.pack('<I', 0xffffffff)
        elif typ in (4, 5, 11, 12):
            node = header + struct.pack('<II', 1, 0x1234)
            if typ in (11, 12):
                node += struct.pack('<I', 0xffffffff)
        else:
            node = header + struct.pack('<I', 1)
            if typ in (13, 14):
                node += struct.pack('<I', 0xffffffff)
        name = name.encode() if isinstance(name, str) else name
        directory.extend(struct.pack('<IIIHhHH', 0, 0, number, inode_offset, 0, typ, len(name) - 1))
        directory.extend(name)
        nodes.append(node)
        inode_offset += len(node)
    inodebase = len(image)
    root = struct.pack('<4H2I', 8 if extended_root else 1, 0o755, 0, 0, 0, 1)
    if extended_root:
        root += struct.pack('<4I2HI', 1, len(directory) + 3, 0, 1, 0, 0, 0xffffffff)
    else:
        root += struct.pack('<IIHHI', 0, 1, len(directory) + 3, 0, 1)
    image.extend(metadata(root + b''.join(nodes)))
    dirbase = len(image)
    image.extend(metadata(bytes(directory)))
    fragbase = 0xffffffffffffffff
    if fragments:
        fragment_metadata = len(image)
        image.extend(metadata(b''.join(struct.pack('<QII', start, size, 0) for start, size in fragments)))
        fragbase = len(image)
        image.extend(struct.pack('<Q', fragment_metadata))
    struct.pack_into('<5I6H8Q', image, 0, 0x73717368, len(nodes) + 1, 0, 4096, len(fragments),
                     4, 12, 0, 0, 4, 0, 0, len(image), 0xffffffffffffffff,
                     0xffffffffffffffff, inodebase, dirbase, fragbase, 0xffffffffffffffff)
    return bytes(image)
