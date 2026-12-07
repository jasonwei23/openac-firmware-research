"""Run synthetic MIPS ELF instructions against the built Linux-user emulator.

No vendor code or firmware is used. The probes check data, endian order,
branch delay slots, page crossing, memory permissions and atomic alignment.
"""
import argparse
import os
import pathlib
import resource
import signal
import struct
import subprocess
import tempfile
import unittest


def instruction(op, rt, rs, immediate):
    return op << 26 | rs << 21 | rt << 16 | (immediate & 0xffff)


def probe(kind, offset=1):
    code, checks = [], []

    def emit(op, rt, rs, immediate):
        code.append(instruction(op, rt, rs, immediate))

    def constant(register, value):
        emit(15, register, 0, value >> 16)
        emit(13, register, register, value)

    def equal(register, value):
        constant(11, value)
        checks.append(len(code))
        emit(5, register, 11, 0)  # BNE to failure, with a real delay slot.
        code.append(0)

    address = 0 if kind == 'unmapped' else 0x10800 if kind == 'readonly' else 0x20000
    constant(8, address)
    constant(9, 0x11223344)
    if kind == 'atomic':
        emit(48, 10, 8, offset)  # LL must remain naturally aligned.
    elif kind == 'half':
        constant(9, 0x89abcdef)
        emit(41, 9, 8, offset)
        emit(33, 10, 8, offset)
        equal(10, 0xffffcdef)
        emit(37, 10, 8, offset)
        equal(10, 0xcdef)
    else:
        if kind == 'delay':
            emit(9, 12, 0, 0)
            emit(4, 0, 0, 2)  # Branch over the instruction after the delay slot.
            emit(43, 9, 8, offset)
            emit(9, 12, 0, 1)  # Must not execute.
            equal(12, 0)
        else:
            emit(43, 9, 8, offset)
        emit(35, 10, 8, offset)
        equal(10, 0x11223344)
        for at, byte in enumerate((0x11, 0x22, 0x33, 0x44)):
            emit(36, 10, 8, offset + at)
            equal(10, byte)
    if kind not in ('unmapped', 'readonly', 'atomic'):
        if offset:
            emit(36, 10, 8, offset - 1)
            equal(10, 0x55)
        emit(36, 10, 8, offset + (2 if kind == 'half' else 4))
        equal(10, 0x55)
    emit(9, 4, 0, 0)
    emit(9, 2, 0, 4001)  # O32 exit(0)
    code.append(12)
    failure = len(code)
    emit(9, 4, 0, 1)
    emit(9, 2, 0, 4001)
    code.append(12)
    for index in checks:
        code[index] = (code[index] & 0xffff0000) | (failure - index - 1)
    image = bytearray(4096) + bytearray(b'\x55' * 8192)
    ident = b'\x7fELF\x01\x02\x01' + bytes(9)
    struct.pack_into('>16sHHIIIIIHHHHHH', image, 0, ident, 2, 8, 1,
                     0x10100, 52, 0, 0x50001001, 52, 32, 2, 0, 0, 0)
    for i, (file_at, va, length, flags) in enumerate([(0, 0x10000, 4096, 5),
                                                   (4096, 0x20000, 8192, 6)]):
        struct.pack_into('>8I', image, 52 + i * 32, 1, file_at, va, va, length, length, flags, 4096)
    struct.pack_into('>' + 'I' * len(code), image, 256, *code)
    return bytes(image)


class AlignmentTests(unittest.TestCase):
    def run_probe(self, kind, offset=1, mode='1'):
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / 'probe.elf'
            path.write_bytes(probe(kind, offset))
            path.chmod(0o755)
            env = os.environ.copy()
            env.pop('QEMU_MIPS_UNALIGNED', None)
            if mode is not None:
                env['QEMU_MIPS_UNALIGNED'] = mode
            return subprocess.run([QEMU, '-U', 'QEMU_MIPS_UNALIGNED', str(path)], env=env, timeout=5,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode

    def test_aligned_access_works_in_both_modes(self):
        for mode in (None, '1'):
            with self.subTest(mode=mode):
                self.assertEqual(self.run_probe('word', 0, mode), 0)

    def test_strict_and_unrecognized_values_still_signal(self):
        for mode in (None, '0', '2', 'yes'):
            with self.subTest(mode=mode):
                self.assertEqual(self.run_probe('word', mode=mode), -signal.SIGBUS)

    def test_unaligned_words_preserve_value_bytes_and_neighbours(self):
        for offset in (1, 2, 3, 4095):
            with self.subTest(offset=offset):
                self.assertEqual(self.run_probe('word', offset), 0)

    def test_unaligned_halfwords_preserve_signedness(self):
        for offset in (1, 3, 4095):
            with self.subTest(offset=offset):
                self.assertEqual(self.run_probe('half', offset), 0)

    def test_branch_delay_slot_is_executed_exactly_once(self):
        self.assertEqual(self.run_probe('delay'), 0)
        self.assertEqual(self.run_probe('delay', mode=None), -signal.SIGBUS)

    def test_unmapped_and_readonly_stores_still_fault(self):
        for kind in ('unmapped', 'readonly'):
            with self.subTest(kind=kind):
                self.assertEqual(self.run_probe(kind), -signal.SIGSEGV)

    def test_unaligned_atomic_load_still_faults(self):
        for mode in (None, '1'):
            with self.subTest(mode=mode):
                self.assertEqual(self.run_probe('atomic', mode=mode), -signal.SIGBUS)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', required=True)
    args = parser.parse_args()
    QEMU = args.qemu
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    unittest.main(argv=['check_alignment'], verbosity=2)
