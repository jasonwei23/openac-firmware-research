# Contributing analysis evidence

State the device model, hardware revision, firmware version and SHA-256, and
separate the evidence class: string clue, disassembly confirmation, emulator
observation, or real hardware verification.

For protocol fields, give the direction, outer element number, private type,
byte order, wire offset, the capability bits that gate them, and the function
virtual address. Never treat a memory-structure offset as a wire offset.

For dynamic verification, give reproducible steps, the environment, a log
summary, redacted packets, the before/after configuration difference, and the
full list of stand-ins or patches. Keep neutral names for unknown fields. Do
not commit vendor images, extracted programs, private keys, admin passwords,
Wi-Fi passwords or unredacted captures.

Run `python3 -W error run_tests.py` before committing a tool change. New cases
use synthetic data and must cover at least one explicit good vector and the
matching corrupted input. Protocol encoders must agree with the existing static
evidence; a round trip is not a substitute for an independent vector.

In `ap5100-analysis/deep/manifest.json`, `files` holds the SHA-256 of the files
in that directory and `shared_files` holds those of the shared implementation
under the repository root. After changing a tracked file, run
`python3 tools/update_manifest.py`. CI checks those hashes and the consistency
of the protocol mapping CSV/JSON. The original firmware hashes and historical
research conclusions must not be rewritten as a side effect of a tool update.
