# Vendor AC/AP control-plane laboratory

This laboratory runs the vendor `/usr/sbin/uac` (MIPS big-endian) and `/bin/dms`
(ARM little-endian) in two Docker containers and captures traffic on an internal
network. It is a user-mode rehosting experiment: it does not model an RTL8198D or
EN7523 board, nor the wireless driver, and a process staying alive is not
treated as protocol interoperability.

## Evidence scope

Conclusions live in the private report of each run; nothing here presumes that
vendor interoperability already works. Process survival, a daemonised parent,
one-way UDP, bidirectional Discovery, DTLS Hello and a completed handshake are
different evidence levels. A missing device and a failing system call have to be
checked item by item; a single failed attempt in a log never establishes a root
cause. The optional in-container `debug_ac.py` records the first crash through a
GDB stub, and the debug port is not published to the host. Raw logs, captures,
firmware hashes, concrete outcomes and address locations stay in local private
output or an unpublished draft.

## Running locally

Linux, a usable Docker Unix socket and Python 3.9+ are required. Building the
image downloads Debian packages. The vendor programs run on a Docker
`--internal` network: no published ports, no host Docker socket, and neither the
containers nor the vendor child processes receive a GitHub token or host
environment variables.

```bash
python3 emulation/run_lab.py \
  --ac-firmware /private/ac.bin --ap-firmware /private/ap.bin \
  --output /private/experiment-001 --seconds 20 --require discovery
```

### MIPS alignment handling

The AC uses `--mips-alignment linux` by default. The image builds a static
user-mode MIPS emulator from the QEMU source pinned by the Debian signed source
index, and enables unaligned support for ordinary memory access through
`QEMU_MIPS_UNALIGNED=1`. That option provides the Linux-style alignment handling
the experiment needs; it does not change the MIPS ISA, the alignment rules for
atomic instructions, or memory-mapping and access-permission checks. The
extension is not enabled for microMIPS or nanoMIPS. The variable only configures
the host emulator and is removed from the firmware process environment at
startup.

Use `--mips-alignment strict` to restore strict alignment for reproduction and
comparison. A local comparison run may add `--skip-build` to reuse an
already-tested image; the image ID is recorded in the private report, while CI
always rebuilds. Both modes use the original firmware files: no vendor program
byte is modified and no instruction is skipped through GDB. The build runs an
independent synthetic MIPS ELF that checks read and write values, byte order,
adjacent memory, page crossing and delay slots, and confirms that invalid or
read-only addresses and unaligned atomic access still fault. The
`MIPS alignment regressions` job in ordinary CI needs no vendor firmware. The
QEMU source version is pinned by `QEMU_SOURCE_VERSION` in the Dockerfile; an
upgrade requires re-checking the patch context and passing those regression
tests. The resulting QEMU keeps its upstream GPL-2.0-or-later licence.

The output directory must not exist and must sit outside any Git checkout.
Firmware is accepted only for the two SHA-256 values in the repository manifest.
The default Docker socket is `/var/run/docker.sock`, and `--docker-socket`
selects another local socket. The default internal subnet is `172.30.251.0/24`;
use `--subnet` for a different private `/24` when it collides.

| Argument | Success condition |
| --- | --- |
| `--require probe` | startup, observation and capture complete; no protocol success required, so this only collects blocking points |
| `--require ac-no-sigbus` | the AC exits normally or an emulator process is still alive, no SIGBUS or other crash was observed, and the AC log is not truncated; this does not mean initialisation finished |
| `--require discovery` | the AP sends a Discovery Request and the AC sends a Discovery Response to it |
| `--require dtls-hello` | an AP ClientHello and an AC ServerHello were observed; this still does not prove a completed handshake |

The experiment workflow also checks the AC SIGBUS regression separately and
keeps the original bidirectional Discovery threshold.

Exit code 0 means the selected condition was met, 1 means the experiment
finished without meeting it, and 2 means an infrastructure or input error.
Packet direction is decided by the experiment IPs; a CAPWAP header does not mean
the state machine accepted the request. Clear text CAPWAP, DTLS records and
Hello metadata are recorded separately, and a Hello never implies DTLS finished.

Every run writes its environment changes into the report: restoring original
symlinks, dropping setuid/setgid, preparing a `/tmp` runtime directory, mapping
the standard character devices, collecting the console separately through a
FIFO, copying a few `/proc` snapshots of the container kernel, and attaching
`eth0` to `br-lan`. Those `/proc` values belong to the experiment host, not to
the vendor SoC. The vendor init scripts are not executed, no dedicated
GPIO/Flash device is created, and no board-level ioctl return value is assumed.
Ordinary output and console are each capped at 32 MiB per side; the pipes are
then drained and dropped bytes are counted, so a log limit never terminates the
vendor program. QEMU strace is collected after the console redirection; the
temporary FIFOs are removed with the containers and never enter the evidence
archive. Before startup an independent native Python check runs over UDP 11546
to confirm the two containers can talk both ways. TCP 11547 is used by the
independent `guest-stream` programs: the AP firmware BusyBox nc sends 32 random
bytes, the AC supervisor accepts the connection and hands the socket to the AC
firmware BusyBox tee, which writes what it received to a temporary file and
echoes it back. The AP checks the reply byte by byte, and CI compares the length
and SHA-256 that both sides recorded independently. Every run uses fresh random
values. Discovery is still checked separately from the uac and dms CAPWAP
captures. `missing_paths` only lists failed open attempts, including the normal
path search of the dynamic loader, so it is not by itself evidence of a missing
dependency.

## Output and CI

- `private/summary.json`: process state, failed paths, traffic counts, message
  types and payload hashes. It contains no payloads, firmware or raw logs.
- `private/raw/`: raw QEMU logs, PCAPs and supervisor logs. These may contain
  vendor configuration or keys and must not be published.
- `private/extracted/`, `private/runtime/`: vendor files and the temporary
  runtime root. Never committed and never uploaded as a public artifact.

The `Firmware pair laboratory` workflow reads `ac.bin` and `ap.bin` from the
**unpublished draft release** `firmware-lab-fixtures`, verifies the draft state
and the firmware hashes, and then runs the experiment. The workflow has no pull
request trigger, so an untrusted PR can never read the draft. Today a push that
touches the emulation work on the experiment branch triggers it; after the merge
it can be started manually from Actions. Reading the draft needs
`contents: write`; that permission is used on the runner only to read the draft
and write raw evidence, and is never passed into the containers.

Actions uploads no public experiment artifact and prints no experiment report in
a public log. The summary and the raw logs or PCAPs are archived together and
returned to the same unpublished draft release under a per-run filename, and the
draft state is checked again before uploading. Extracted vendor files and the
runtime root are excluded from the evidence archive.
**Always keep that release as a draft; publishing it exposes the firmware and
the raw evidence.**

The current Cloud GitHub connection can create a draft, but uploading an asset
to `uploads.github.com` returns `401 Bad credentials`. Automatic upload of the
two firmware files is therefore not done, and `ac.bin` and `ap.bin` have to be
added on the draft page. When an asset is missing the experiment CI fails
explicitly instead of passing as interoperability. Ordinary offline CI does not
depend on those assets.

## What is needed to finish the analysis

First locate the unaligned accesses in the AC and the real MIPS kernel
behaviour, then check the AP GPIO/Flash ioctl structures, the factory area and
model initialisation, the configuration IPC, the kernel CAPWAP interface and the
background loop dependencies. Any stand-in, CPU change or binary patch has to be
recorded and compared against the unmodified version again. Only real packets
from both vendor sides allow further analysis of DTLS negotiation,
Join/Configure/Run and the configuration difference before and after a WLAN
change. The radio and an actual client connection still need real hardware.
