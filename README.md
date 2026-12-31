# E-MU 0202 USB — experimental playback pause fix

This project investigates a system-wide playback stall on Windows with the E-MU 0202 USB interface. Audio could disappear and video could stop advancing after a pause. The patch changes how the x64 `emusba10.sys` driver handles pending playback buffers.

**Scope** — offline research for one exact, previously modified driver build. The repository contains Python source and tests. The vendor driver, local signing material and installer are outside the project. The output is unsigned and intended for offline inspection.

## What changes

In the tested build, the state handler at RVA `0x2ff3c` calls a routine that deletes cloned AVStream stream pointers on entry to PAUSE. A pending render packet can lose its reference before playback resumes. The observed stall involved a discrepancy of 8,640 bytes, equivalent to three 10 ms packets at 48 kHz, stereo, 24-bit packed PCM. The exact fate of those three packets remains unconfirmed.

- At RVA `0x2ff90`, preserve the render queue across RUN → PAUSE and retain the existing capture cleanup.
- At RVA `0x30004`, redirect repeated PAUSE to the relocated state store.
- The existing cleanup on PAUSE → ACQUIRE remains in place.

## Reproduce the offline check

Use Python 3.12 and a local copy of the exact modified 6.0.1.2 x64 input. This predecessor already contains section alignment, NX and mutex changes. The stock Creative package has a different hash. The code checks the full input SHA-256, the expected bytes at both locations and the resulting SHA-256. It removes the obsolete embedded certificate, updates the PE checksum and creates a new file without overwriting an existing one.

| Image | SHA-256 |
| --- | --- |
| Modified 6.0.1.2 input | `237ddc1c9dacefb75c95e0da0390ec10cca238bba58e0c0464f5572176fc7559` |
| Unsigned output | `c060433daf497d673ea627883e72115c381fbd46054d02e9b1c60ed9e92e30c2` |

```sh
python -m pip install -r requirements.txt
python verify_pause.py /path/to/modified/emusba10.sys
python patch.py /path/to/modified/emusba10.sys candidate.sys
```

The test builds the candidate in memory. It runs the original and modified instructions under Unicorn with simulated AVStream calls. The 30 state sequences cover three load addresses, render and capture, and zero to four pending clones. Six additional checks compare the resumed copy of a 2,880-byte packet before and after the patch.

## Results on one E-MU 0202 USB

The locally signed package reported version 6.0.1.4 after reboot with Secure Boot and memory integrity enabled. On the 192 kHz shared-mode endpoint, six playback runs separated by five pauses of 1, 4, 8, 2 and 6 seconds all advanced the WASAPI clock by about 2.08 seconds per run. Kernel streaming continued during those pauses. The original 48 kHz driver-level transition still needs a controlled hardware test.

The owner reports no further audio dropouts since installation. This is a single-machine observation. The local signing setup was specific to that machine.
