"""Add opt-in Linux-user alignment handling to QEMU 7.2's MIPS translator.

The resulting QEMU binary retains its upstream GPL-2.0-or-later license.
This patch does not change target instruction decoding or atomic operations.
"""
import pathlib
import sys


def apply(source):
    path = pathlib.Path(source) / 'target/mips/tcg/translate.c'
    text = path.read_text()
    anchor = '''    ctx->default_tcg_memop_mask = (!(ctx->insn_flags & ISA_NANOMIPS32) &&
                                  (ctx->insn_flags & (ISA_MIPS_R6 |
                                  INSN_LOONGSON3A))) ? MO_UNALN : MO_ALIGN;
'''
    if text.count(anchor) != 1:
        raise ValueError('Unrecognized QEMU alignment setup; review before updating source')
    addition = '''
#ifdef CONFIG_USER_ONLY
    /* Opt in to ordinary unaligned memory operations, as provided by Linux
     * alignment fixups on some MIPS systems. Atomics keep their own alignment
     * requirements. TCG still checks mappings and access permissions, and
     * retains normal endian, branch-delay and register semantics.
     */
    const char *linux_unaligned = getenv("QEMU_MIPS_UNALIGNED");
    if (!(ctx->hflags & MIPS_HFLAG_M16) &&
        !(ctx->insn_flags & ISA_NANOMIPS32) &&
        linux_unaligned && strcmp(linux_unaligned, "1") == 0) {
        ctx->default_tcg_memop_mask = MO_UNALN;
    }
#endif
'''
    path.write_text(text.replace(anchor, anchor + addition))


if __name__ == '__main__':
    apply(sys.argv[1])
