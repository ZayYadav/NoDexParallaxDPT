#!/usr/bin/env python3
"""Post-link seal for ParallaxLover: hash .text into .data.parallax_seal."""
import hashlib
import struct
import sys

MAGIC = b"PXHASH01"
TAIL = b"PXEND001"
OBFUSCATED_MAGIC = b"PXSEAL02"
OBFUSCATED_TAIL = b"PXEND002"
OBFUSCATED_MASK = bytes([
    0x5a, 0xc3, 0x17, 0x9e, 0x42, 0x6d, 0xd8, 0x0b,
    0xf1, 0x34, 0x8a, 0x27, 0xbe, 0x60, 0x95, 0x1c,
    0x73, 0xe2, 0x4f, 0xa8, 0x09, 0xcd, 0x56, 0xbb,
    0x28, 0x91, 0xfc, 0x3d, 0x84, 0x1a, 0xe7, 0x62,
])


def read_elf(data):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    elf_class = data[4]
    if data[5] != 1:
        raise ValueError("expected little-endian ELF")
    if elf_class == 2:
        phoff = struct.unpack_from("<Q", data, 32)[0]
        shoff = struct.unpack_from("<Q", data, 40)[0]
        phentsize = struct.unpack_from("<H", data, 54)[0]
        phnum = struct.unpack_from("<H", data, 56)[0]
        shentsize = struct.unpack_from("<H", data, 58)[0]
        shnum = struct.unpack_from("<H", data, 60)[0]
        shstrndx = struct.unpack_from("<H", data, 62)[0]
    elif elf_class == 1:
        phoff = struct.unpack_from("<I", data, 28)[0]
        shoff = struct.unpack_from("<I", data, 32)[0]
        phentsize = struct.unpack_from("<H", data, 42)[0]
        phnum = struct.unpack_from("<H", data, 44)[0]
        shentsize = struct.unpack_from("<H", data, 46)[0]
        shnum = struct.unpack_from("<H", data, 48)[0]
        shstrndx = struct.unpack_from("<H", data, 50)[0]
    else:
        raise ValueError("unsupported ELF class")
    if shoff == 0 or shentsize == 0 or shnum == 0 or shstrndx >= shnum:
        raise ValueError("missing section headers")
    return elf_class, phoff, phentsize, phnum, shoff, shentsize, shnum, shstrndx


def section_at(data, elf_class, shoff, shentsize, index):
    base = shoff + index * shentsize
    if elf_class == 2:
        name, stype = struct.unpack_from("<II", data, base)
        addr, offset, size = struct.unpack_from("<QQQ", data, base + 16)
    else:
        name, stype = struct.unpack_from("<II", data, base)
        addr, offset, size = struct.unpack_from("<III", data, base + 12)
    return name, stype, addr, offset, size


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: seal_native_hash.py <shared-library>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    with open(path, "rb") as handle:
        data = bytearray(handle.read())

    try:
        elf_class, _, _, _, shoff, shentsize, shnum, shstrndx = read_elf(data)
        _, _, _, str_offset, str_size = section_at(
            data, elf_class, shoff, shentsize, shstrndx
        )
        strings = data[str_offset:str_offset + str_size]
        text = None
        for index in range(shnum):
            name_off, stype, addr, offset, size = section_at(
                data, elf_class, shoff, shentsize, index
            )
            if name_off >= len(strings):
                continue
            name = strings[name_off:strings.find(b"\x00", name_off)]
            if name == b".text" and stype == 1:
                text = (addr, offset, size)
                break
        if text is None:
            raise ValueError(".text section not found")
        text_addr, text_offset, text_size = text
        if text_size == 0 or text_offset + text_size > len(data):
            raise ValueError("invalid .text range")
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1

    digest = hashlib.sha256(data[text_offset:text_offset + text_size]).digest()

    def find_records(magic, tail):
        records = []
        cursor = 0
        while True:
            marker = data.find(magic, cursor)
            if marker < 0:
                break
            if bytes(data[marker + 56:marker + 64]) == tail:
                records.append(marker)
            cursor = marker + 1
        return records

    candidates = find_records(MAGIC, TAIL)
    if not candidates:
        print("native hash marker/tail not found", file=sys.stderr)
        return 1
    obfuscated = find_records(OBFUSCATED_MAGIC, OBFUSCATED_TAIL)
    if not obfuscated:
        print("obfuscated native hash marker/tail not found", file=sys.stderr)
        return 1

    for marker in candidates:
        struct.pack_into("<Q", data, marker + 8, text_addr)
        struct.pack_into("<Q", data, marker + 16, text_size)
        data[marker + 24:marker + 56] = digest

    masked = bytes(value ^ mask for value, mask in zip(digest, OBFUSCATED_MASK))
    for marker in obfuscated:
        struct.pack_into("<Q", data, marker + 8, text_addr)
        struct.pack_into("<Q", data, marker + 16, text_size)
        data[marker + 24:marker + 56] = masked

    with open(path, "wb") as handle:
        handle.write(data)
    print("sealed %s (.text %d bytes @ 0x%x, %d plain / %d obfuscated seal(s))" % (
        path, text_size, text_addr, len(candidates), len(obfuscated)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
