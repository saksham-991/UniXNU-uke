#!/usr/bin/env python3
"""Boot the dry QEMU ESP under TCG, capture serial + periodic ramfb frames,
OCR the XNU video console, and stop early once a panic screen is visible.

Exit status is 0 for any completed boot attempt (panic or timeout) so the CI
run keeps its evidence; only start-up failures are non-zero.
"""
import argparse
import json
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from console_ocr import load_glyphs, ocr_ppm, read_ppm  # noqa: E402


class QMP:
    def __init__(self, sock_path, timeout=30):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(sock_path))
        self.f = self.sock.makefile('rw')
        self._read()  # greeting
        self.cmd('qmp_capabilities')

    def _read(self):
        line = self.f.readline()
        if not line:
            raise RuntimeError('QMP closed')
        return json.loads(line)

    def cmd(self, execute, arguments=None):
        msg = {'execute': execute}
        if arguments:
            msg['arguments'] = arguments
        self.f.write(json.dumps(msg) + '\n')
        self.f.flush()
        while True:
            r = self._read()
            if 'return' in r or 'error' in r:
                return r

    def screendump(self, path):
        return self.cmd('screendump', {'filename': str(path)})

    def pc(self):
        try:
            r = self.cmd('human-monitor-command', {'command-line': 'info registers'})
            text = r.get('return', '')
        except Exception:
            return ''
        m = re.search(r'PC[=:]\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]+)', text)
        return m.group(1) if m else ''

    def close(self):
        try:
            self.f.close()
            self.sock.close()
        except Exception:
            pass


def ppm_to_png(ppm_path, png_path):
    w, h, raw = read_ppm(ppm_path)

    def chunk(tag, data):
        return (struct.pack('>I', len(data)) + tag + data
                + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff))

    ihdr = struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)
    rows = b''.join(b'\x00' + raw[y * w * 3:(y + 1) * w * 3] for y in range(h))
    png = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr)
           + chunk(b'IDAT', zlib.compress(rows, 6)) + chunk(b'IEND', b''))
    Path(png_path).write_bytes(png)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--esp', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--serial', required=True)
    ap.add_argument('--font', required=True)
    ap.add_argument('--code', required=True)
    ap.add_argument('--vars', required=True)
    ap.add_argument('--timeout', type=float, default=1800)
    ap.add_argument('--first-dump', type=float, default=30)
    ap.add_argument('--poll', type=float, default=20)
    ap.add_argument('--mem', default='2048')
    ap.add_argument('--cpu', default='cortex-a710')
    ap.add_argument('--accel', default='tcg')
    ap.add_argument('--machine', default='virt,virtualization=off,secure=off,gic-version=3')
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    serial = Path(args.serial)
    serial.parent.mkdir(parents=True, exist_ok=True)
    vars_fd = out / 'vars.fd'
    shutil.copyfile(args.vars, vars_fd)

    esp = Path(args.esp)
    if esp.is_dir():
        esp_drv = f'if=none,id=esp,format=raw,readonly=on,file=fat:{esp}'
    else:
        esp_drv = f'if=none,id=esp,format=raw,readonly=on,file={esp}'

    qmp_sock = out / 'qmp.sock'
    qmp_sock.unlink(missing_ok=True)
    cmd = [
        'qemu-system-aarch64',
        '-M', args.machine,
        '-accel', args.accel,
        '-cpu', args.cpu, '-smp', '1', '-m', args.mem,
        '-display', 'none', '-device', 'ramfb',
        '-monitor', 'none', '-nic', 'none', '-no-reboot',
        '-serial', f'file:{serial}',
        '-qmp', f'unix:{qmp_sock},server=on,wait=off',
        '-drive', f'if=pflash,format=raw,readonly=on,file={args.code}',
        '-drive', f'if=pflash,format=raw,file={vars_fd}',
        '-drive', esp_drv,
        '-device', 'virtio-blk-pci,drive=esp',
    ]
    (out / 'qemu-command.txt').write_text(' '.join(cmd) + '\n')
    log = open(out / 'qemu-stdout.log', 'wb')
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    print('+', ' '.join(cmd), flush=True)

    glyphs = load_glyphs(args.font)
    qmp = None
    deadline = time.time() + args.timeout
    connect_deadline = time.time() + 60
    while qmp is None and time.time() < connect_deadline:
        if proc.poll() is not None:
            print('qemu exited before QMP connect, rc=', proc.returncode, flush=True)
            break
        if qmp_sock.exists():
            try:
                qmp = QMP(qmp_sock)
            except Exception as e:
                print('QMP connect retry:', e, flush=True)
        if qmp is None:
            time.sleep(1)

    timeline = []
    frames = []
    panic = False
    result = 'unknown'
    if qmp is None:
        result = 'no-qmp'
    else:
        next_dump = time.time() + args.first_dump
        idx = 0
        while True:
            now = time.time()
            if proc.poll() is not None:
                result = f'qemu-exited-{proc.returncode}'
                print(f'qemu exited rc={proc.returncode}', flush=True)
                break
            if now >= deadline:
                result = 'timeout'
                print('timeout reached', flush=True)
                break
            if now >= next_dump:
                frame = out / f'frame-{idx:04d}.ppm'
                text = ''
                pc = ''
                try:
                    qmp.screendump(frame)
                    lines = ocr_ppm(frame, glyphs)
                    text = '\n'.join(lines)
                    pc = qmp.pc()
                    frames.append(frame)
                except Exception as e:
                    print('screendump/ocr error:', e, flush=True)
                entry = {
                    't': round(time.time() - (deadline - args.timeout), 1),
                    'frame': frame.name,
                    'pc': pc,
                    'serial_bytes': serial.stat().st_size if serial.exists() else 0,
                    'text': text,
                }
                timeline.append(entry)
                (out / 'timeline.json').write_text(json.dumps(timeline, indent=1))
                print(f"[t+{entry['t']}s] pc={pc or '?'} serial={entry['serial_bytes']}B", flush=True)
                if text.strip():
                    print('--- console ---\n' + text + '\n---------------', flush=True)
                low = text.lower()
                serial_low = ''
                if serial.exists():
                    try:
                        serial_low = serial.read_bytes()[-200000:].decode('latin1').lower()
                    except Exception:
                        serial_low = ''
                markers = ('panic', 'fileset: original component', 'unmapped kernel function')
                if any(m in low for m in markers) or any(m in serial_low for m in markers):
                    panic = True
                    result = 'panic'
                    print('PANIC SCREEN DETECTED', flush=True)
                    if serial.exists():
                        print('--- serial tail ---\n'
                              + serial.read_bytes()[-4000:].decode('latin1', 'replace'), flush=True)
                    time.sleep(5)
                    try:
                        qmp.screendump(frame)
                        lines = ocr_ppm(frame, glyphs)
                        text = '\n'.join(lines)
                        (out / 'console.txt').write_text(text + '\n')
                    except Exception:
                        pass
                    break
                # keep only the newest two frames
                for old in frames[:-2]:
                    old.unlink(missing_ok=True)
                frames = frames[-2:]
                next_dump = time.time() + args.poll
                idx += 1
            time.sleep(1)
        qmp.close()

    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    log.close()

    # final artifacts
    final = None
    for cand in reversed(frames):
        if cand.exists():
            final = cand
            break
    if final is not None:
        shutil.copyfile(final, out / 'final.ppm')
        ppm_to_png(final, out / 'final.png')
        try:
            text = '\n'.join(ocr_ppm(final, glyphs))
            if text.strip():
                (out / 'console.txt').write_text(text + '\n')
        except Exception:
            pass
    (out / 'timeline.txt').write_text(
        ''.join(f"[t+{e['t']}s] pc={e['pc']} serial={e['serial_bytes']}B\n"
                + (e['text'] + '\n' if e['text'].strip() else '')
                for e in timeline))
    print(f'RESULT: {result} panic={panic} frames={len(timeline)}', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
