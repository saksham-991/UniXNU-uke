#!/usr/bin/env python3
"""OCR the XNU 8x16 video console out of a QEMU ramfb screendump (PPM).

The XNU video console renders 8x16 glyphs from osfmk/console/iso_font.c.
This reads a P6 PPM, thresholds it, and matches each 8x16 cell against the
font (normal and inverted).  No third-party dependencies.
"""
import re
from pathlib import Path


def load_glyphs(font_source):
    text = Path(font_source).read_text()
    m = re.search(r'iso_font\[256 \* 16\] = \{(.*?)\};', text, re.S)
    if not m:
        raise ValueError(f'iso_font table not found in {font_source}')
    vals = [int(v, 0) for v in
            re.findall(r'0x[0-9a-fA-F]+|\d+',
                       re.sub(r'/\*.*?\*/', '', m.group(1), flags=re.S))]
    if len(vals) < 256 * 16:
        raise ValueError(f'iso_font table has {len(vals)} values')
    glyphs = {}
    for ch in range(256):
        rows = tuple(vals[ch * 16:(ch + 1) * 16])
        glyphs.setdefault(rows, chr(ch) if 32 <= ch < 127 else None)
    return glyphs


def read_ppm(path):
    data = Path(path).read_bytes()
    pos, n, tokens = 0, len(data), []
    while len(tokens) < 4:
        while pos < n and data[pos:pos + 1] in b' \t\r\n':
            pos += 1
        if data[pos:pos + 1] == b'#':
            pos = data.index(b'\n', pos) + 1
            continue
        start = pos
        while pos < n and data[pos:pos + 1] not in b' \t\r\n':
            pos += 1
        tokens.append(data[start:pos])
    if tokens[0] != b'P6':
        raise ValueError(f'unsupported PPM magic {tokens[0]!r}')
    w, h, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if maxval != 255:
        raise ValueError(f'unsupported PPM maxval {maxval}')
    pos += 1
    raw = data[pos:]
    if len(raw) < w * h * 3:
        raise ValueError('short PPM pixel data')
    return w, h, raw


def ocr_ppm(path, glyphs, scale_x=1, lum_threshold=60):
    w, h, raw = read_ppm(path)
    lines = []
    for cy in range(0, h, 16):
        text = ''
        for cx in range(0, w, 8 * scale_x):
            pat = []
            for gy in range(16):
                row, y = 0, cy + gy
                for gx in range(8):
                    lit = False
                    for dx in range(scale_x):
                        x = cx + gx * scale_x + dx
                        if x >= w or y >= h:
                            continue
                        i = (y * w + x) * 3
                        if (raw[i] + raw[i + 1] + raw[i + 2]) // 3 > lum_threshold:
                            lit = True
                            break
                    if lit:
                        row |= (1 << (7 - gx))
                pat.append(row)
            pat = tuple(pat)
            if not any(pat):
                text += ' '
                continue
            ch = glyphs.get(pat)
            if ch is None:
                ch = glyphs.get(tuple(~b & 0xff for b in pat)) or '?'
            text += ch
        if text.strip():
            lines.append(text.rstrip())
    return lines
