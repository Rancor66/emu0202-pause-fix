"""Build the unsigned E-MU 0202 x64 pause fix from a supported input."""
import argparse
import hashlib
from pathlib import Path
import struct

import pefile

from stock import STOCK_HASH, prepare_stock

SOURCE_HASH = "237ddc1c9dacefb75c95e0da0390ec10cca238bba58e0c0464f5572176fc7559"
OUTPUT_HASH = "c060433daf497d673ea627883e72115c381fbd46054d02e9b1c60ed9e92e30c2"


def prepare_input(raw: bytes) -> bytes:
    digest = hashlib.sha256(raw).hexdigest()
    if digest == STOCK_HASH:
        return prepare_stock(raw)
    if digest == SOURCE_HASH:
        return raw
    raise ValueError("Unsupported input. Check the SHA-256 values in README.md.")


def patch(raw: bytes) -> bytes:
    raw = prepare_input(raw)
    image = pefile.PE(data=raw)
    edits = {
        0x2ff90: (
            "48 8b cf e8 24 08 00 00 c7 47 2c 02 00 00 00 e9 03 01 00 00",
            # Capture takes the existing cleanup. Render skips it on RUN -> PAUSE.
            # The function already restricts the old state here to 2 or 3.
            "80 7f 30 00 74 08 48 8b cf e8 1e 08 00 00 c6 47 2c 02 eb d9",
        ),
        0x30004: ("74 92", "74 98"),  # PAUSE -> PAUSE reaches the relocated state store.
    }
    data = bytearray(raw)
    for rva, (before, after) in edits.items():
        old_bytes, new_bytes = bytes.fromhex(before), bytes.fromhex(after)
        if len(old_bytes) != len(new_bytes):
            raise ValueError("Patch length mismatch")
        offset = image.get_offset_from_rva(rva)
        if data[offset:offset + len(old_bytes)] != old_bytes:
            raise ValueError(f"Unexpected instructions at RVA {rva:#x}")
        data[offset:offset + len(new_bytes)] = new_bytes
    security = image.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if security.Size:
        if security.VirtualAddress + security.Size != len(data):
            raise ValueError("Unexpected certificate table location")
        start = security.get_file_offset()
        data[start:start + 8] = bytes(8)
        del data[security.VirtualAddress:]
    checksum = pefile.PE(data=bytes(data)).generate_checksum()
    struct.pack_into("<I", data, image.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum"), checksum)
    if hashlib.sha256(data).hexdigest() != OUTPUT_HASH:
        raise ValueError("Output hash mismatch")
    return bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        data = patch(args.source.read_bytes())
        with args.output.open("xb") as output:
            output.write(data)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"Unsigned output SHA-256: {OUTPUT_HASH}")


if __name__ == "__main__":
    main()
