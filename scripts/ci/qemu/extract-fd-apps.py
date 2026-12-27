#!/usr/bin/env python3
"""Extract the EFI applications embedded in the uke EDK2 firmware FD.

Recursively walks FVs -> FFS -> sections, handling:
  - EFI_SECTION_PE32 (0x10) / TE (0x12)          -> app image
  - EFI_SECTION_COMPRESSION (0x01), type 0        -> nested sections
  - EFI_SECTION_GUID_DEFINED (0x02) LZMA GUID     -> LZMA stream -> nested FV
  - EFI_SECTION_FIRMWARE_VOLUME_IMAGE (0x17)      -> nested FV

Writes <outdir>/<sha256[:8]>.efi for every app, prints size + sha256 + which
known app the sha matches.
Usage: extract-fd-apps.py FD OUTDIR
"""
import hashlib
import lzma
import struct
import sys
from pathlib import Path

LZMA_GUID = b'\x98\x58\x4e\xee\x14\x39\x59\x42\x9d\x6e\xdc\x7b\xd7\x94\x03\xcf'
KNOWN = {'69ca5460': 'UniXNU.efi', '4bfbcade': 'DarwinBoot.efi'}
apps = []


def decompress_lzma(payload):
    props = payload[0]
    lc, rem = props % 9, props // 9
    lp, pb = rem % 5, rem // 5
    dict_size, = struct.unpack_from('<I', payload, 1)
    usize, = struct.unpack_from('<Q', payload, 5)
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{
        'id': lzma.FILTER_LZMA1, 'lc': lc, 'lp': lp, 'pb': pb, 'dict_size': dict_size}])
    data = dec.decompress(payload[13:], max_length=usize)
    assert len(data) == usize, (len(data), usize)
    return data


def walk_fv(data, base, end, depth=0):
    hdrlen, = struct.unpack_from('<H', data, base + 0x30)
    p = base + hdrlen
    while p + 24 <= end:
        if data[p:p + 24] == b'\xff' * 24:
            break
        size = int.from_bytes(data[p + 20:p + 23], 'little')
        if size < 24 or p + size > end:
            break
        walk_sections(data, p + 24, p + size, depth + 1)
        p += (size + 7) & ~7


def walk_sections(data, start, end, depth):
    s = start
    while s + 4 <= end:
        ssize = int.from_bytes(data[s:s + 3], 'little')
        stype = data[s + 3]
        if ssize < 4 or s + ssize > end:
            break
        body = s + 4
        if stype in (0x10, 0x12):                       # PE32 / TE
            apps.append((data[body:s + ssize], 'PE32' if stype == 0x10 else 'TE'))
        elif stype == 0x01:                            # compression
            _, ctype = struct.unpack_from('<IB', data, body)
            if ctype == 0:
                walk_sections(data, body + 5, s + ssize, depth + 1)
        elif stype == 0x02:                            # GUID defined
            g = data[body:body + 16]
            doff, _ = struct.unpack_from('<HH', data, body + 16)
            if g == LZMA_GUID:
                out = decompress_lzma(data[s + doff:s + ssize])
                o = out.find(b'_FVH')
                if o >= 0:
                    walk_fv(out, o - 0x28, len(out), depth + 1)
                else:
                    walk_sections(out, 0, len(out), depth + 1)
        elif stype == 0x17:                            # FV image
            walk_fv(data, body, s + ssize, depth + 1)
        # PI spec: sections are 4-byte aligned; small ui/version sections are
        # followed by padding, and skipping the alignment drops the next PE32
        # (observed on the January FD: UniXNU.efi follows a 0x12-byte UI section).
        s += (ssize + 3) & ~3


def main():
    fd = Path(sys.argv[1])
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    data = fd.read_bytes()
    print(f'FD {fd.name} sha256 {hashlib.sha256(data).hexdigest()}')
    o = data.find(b'_FVH')
    walk_fv(data, o - 0x28, len(data))
    for blob, kind in apps:
        sha = hashlib.sha256(blob).hexdigest()
        ident = KNOWN.get(sha[:8])
        name = ident if ident else f'{sha[:8]}.efi'
        out = outdir / name
        out.write_bytes(blob)
        print(f'  {kind:4s} {len(blob):,} B magic {blob[:2]!r} sha256 {sha} -> {out.name} ({ident or "?"})')


if __name__ == '__main__':
    main()
