"""Exercise the state handler and resume copy in Unicorn with stubbed AVStream calls."""
import argparse
from pathlib import Path
import struct

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import (
    UC_X86_REG_RAX as RAX, UC_X86_REG_RCX as RCX, UC_X86_REG_RDX as RDX,
    UC_X86_REG_R8 as R8, UC_X86_REG_RSP as RSP, UC_X86_REG_RIP as RIP,
)

from patch import patch, prepare_input

STACK, DATA, STUB, PROBE = 0x80000000, 0x90000000, 0xA0000000, 0xB0000000
STOP = STUB + 0xF00
STATE_HANDLER = 0x2ff3c
PAUSE, RUN, ACQUIRE = 2, 3, 1
PACKET_BYTES = 2880
PIN, RING, CLONE = DATA + 0x100, DATA + 0x1000, DATA + 0x8000


class Machine:
    def __init__(self, image, base):
        self.base = base
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.uc.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
        mapped = bytearray(image.get_memory_mapped_image())
        for block in image.DIRECTORY_ENTRY_BASERELOC:
            for entry in block.entries:
                if entry.type == 0:
                    continue
                assert entry.type == 10
                value, = struct.unpack_from("<Q", mapped, entry.rva)
                value += base - image.OPTIONAL_HEADER.ImageBase
                struct.pack_into("<Q", mapped, entry.rva, value & ((1 << 64) - 1))
        self.uc.mem_write(base, bytes(mapped))
        self.uc.mem_map(STACK, 0x20000)
        self.uc.mem_map(DATA, 0x20000)
        self.uc.mem_map(PROBE, 0x1000)
        self.uc.mem_map(STUB, 0x1000)
        self.uc.mem_write(STUB, b"\xc3" * 0x1000)
        self.imports = {}
        self.import_log = []
        for dll in image.DIRECTORY_ENTRY_IMPORT:
            for entry in dll.imports:
                stub = STUB + 16 * len(self.imports)
                assert stub < STOP
                self.imports[stub] = entry.name.decode()
                slot = base + entry.address - image.OPTIONAL_HEADER.ImageBase
                self.uc.mem_write(slot, struct.pack("<Q", stub))
        self.uc.hook_add(UC_HOOK_CODE, self.import_hook, begin=STUB, end=STUB + 0xFFF)
        self.rsp = STACK + 0x1F008

    def run_function(self, rva):
        self.uc.emu_start(self.base + rva, STOP, count=200000)
        assert self.uc.reg_read(RIP) == STOP
        assert self.uc.reg_read(RSP) == self.rsp + 8


class PinMachine(Machine):
    def __init__(self, image, base, capture, clone_count):
        super().__init__(image, base)
        self.acquired = False
        self.removed = []
        self.leading_packet = 0
        self.writes = []
        self.clones = [CLONE + i * 0x100 for i in range(clone_count)]
        self.put(PIN + 0x18, DATA + 0x600)
        self.put(PIN + 0x20, DATA + 0x2000)
        self.put(PIN + 0x2c, RUN, "<I")
        self.put(PIN + 0x30, int(capture), "B")
        self.put(PIN + 0x34, 1, "<I")
        self.put(PIN + 0x40, RING)
        self.put(PIN + 0x68, self.clones[0] if self.clones else 0)
        self.put(RING + 0x98, 0x800000)
        self.put(DATA + 0x2020, DATA + 0x2100)
        self.put(DATA + 0x2100, DATA + 0x2200)
        self.put(DATA + 0x2248, PROBE + 0x100)
        self.uc.mem_write(PROBE + 0x100, bytes.fromhex("b8 01 00 00 00 c3"))
        for clone in self.clones:
            self.put(clone + 0x10, clone + 0x60)
            self.put(clone + 0x84, PACKET_BYTES, "<I")

    def put(self, address, value, kind="<Q"):
        self.uc.mem_write(address, struct.pack(kind, value))

    def get(self, address, kind="<Q"):
        return struct.unpack(kind, self.uc.mem_read(address, struct.calcsize(kind)))[0]

    def import_hook(self, uc, address, size, data):
        if address == STOP:
            return
        name = self.imports[address].split("!")[-1]
        argument = uc.reg_read(RCX)
        self.import_log.append(name)
        result = 0
        if name == "KsPinAcquireProcessingMutex":
            assert not self.acquired
            self.acquired = True
        elif name == "KsPinReleaseProcessingMutex":
            assert self.acquired
            self.acquired = False
        elif name == "KsPinGetFirstCloneStreamPointer":
            assert self.acquired
            result = next(iter(self.clones), 0)
        elif name == "KsStreamPointerGetNextClone":
            assert self.acquired
            result = next(iter(self.clones[self.clones.index(argument) + 1:]), 0)
        elif name == "KsStreamPointerDelete":
            assert self.acquired
            self.clones.remove(argument)
            self.removed.append(self.get(argument + 0x84, "<I"))
        elif name == "KsPinGetLeadingEdgeStreamPointer":
            result = self.leading_packet
        elif name == "KsStreamPointerAdvanceOffsets":
            assert argument == self.leading_packet
            assert uc.reg_read(RDX) == PACKET_BYTES
            self.writes.append(self.get(RING + 0x98))
            self.clones.pop(0)
            self.leading_packet = 0
            result = 0xC00000A3
        elif name not in ("KeAcquireSpinLockRaiseToDpc", "KeReleaseSpinLock", "KfRaiseIrql",
                          "KfLowerIrql", "KeAcquireSpinLockAtDpcLevel", "KeReleaseSpinLockFromDpcLevel"):
            raise AssertionError(name)
        uc.reg_write(RAX, result)

    def set_state(self, state):
        self.uc.reg_write(RSP, self.rsp)
        self.put(self.rsp, STOP)
        self.uc.reg_write(RCX, PIN)
        self.uc.reg_write(RDX, state)
        self.uc.reg_write(R8, self.get(PIN + 0x2c, "<I"))
        self.run_function(STATE_HANDLER)
        actual = self.get(PIN + 0x2c, "<I")
        status = self.uc.reg_read(RAX)
        assert actual == state and status == 0, (state, actual, hex(status), self.import_log)
        assert not self.acquired

    def process_saved_packet(self):
        lead = DATA + 0x3000
        offset = DATA + 0x3600
        pcm_source = DATA + 0x4000
        pcm_ring = DATA + 0x5000
        pcm = bytes(range(96)) * 30
        self.leading_packet = lead if self.clones else 0
        self.put(lead + 0x08, DATA + 0x3500)
        self.put(lead + 0x18, offset)
        self.put(offset, pcm_source)
        self.put(offset + 0x0c, PACKET_BYTES, "<I")
        self.put(RING + 0x68, 1, "<I")
        self.put(RING + 0x70, pcm_ring)
        self.put(RING + 0x78, 4800, "<I")
        self.put(RING + 0x7c, 6, "<I")
        self.put(RING + 0x80, 6, "<I")
        self.uc.mem_write(pcm_source, pcm)
        self.uc.reg_write(RSP, self.rsp)
        self.put(self.rsp, STOP)
        self.uc.reg_write(RCX, PIN)
        self.run_function(0xc4d4)
        return bytes(self.uc.mem_read(pcm_ring + 6, PACKET_BYTES)) == pcm


def verify(old, new):
    cases = 0
    for base in (0x100000, 0x10000000, 0x70000000):
        for capture in (False, True):
            for count in range(5):
                original = PinMachine(old, base, capture, count)
                candidate = PinMachine(new, base, capture, count)
                for machine in (original, candidate):
                    machine.set_state(PAUSE)
                    machine.set_state(PAUSE)
                    assert machine.get(RING + 0x98) == 0x800000

                assert len(original.removed) == count
                assert len(candidate.removed) == (count if capture else 0)
                assert len(candidate.clones) == (0 if capture else count)
                if capture:
                    assert original.removed == candidate.removed == [0] * count
                    assert original.import_log == candidate.import_log
                else:
                    assert original.removed == [PACKET_BYTES] * count
                    assert candidate.get(PIN + 0x68) == (CLONE if count else 0)

                for machine in (original, candidate):
                    machine.set_state(RUN)
                    machine.set_state(PAUSE)
                    machine.set_state(ACQUIRE)
                    assert len(machine.clones) == 0
                    assert machine.get(PIN + 0x68) == 0
                    assert machine.get(RING + 0x98) == 0
                    assert len(machine.removed) == count
                cases += 1
    return cases


def verify_resumed_copy(old, new):
    results = []
    for base in (0x100000, 0x10000000, 0x70000000):
        for image, expect_copy in ((old, False), (new, True)):
            machine = PinMachine(image, base, capture=False, clone_count=1)
            machine.set_state(PAUSE)
            machine.set_state(RUN)
            assert machine.process_saved_packet() == expect_copy
            assert not machine.clones
            assert machine.writes == ([0x800000 + PACKET_BYTES] if expect_copy else [])
            results.append(expect_copy)
    return len(results)


def main():
    if not __debug__:
        raise SystemExit("Run without -O so assertions are enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    raw = parser.parse_args().source.read_bytes()
    candidate = patch(raw)
    old, new = pefile.PE(data=prepare_input(raw)), pefile.PE(data=candidate)
    cases = verify(old, new)
    copies = verify_resumed_copy(old, new)
    print(f"Passed: {cases} state sequences and {copies} resume-copy checks")


if __name__ == "__main__":
    main()
