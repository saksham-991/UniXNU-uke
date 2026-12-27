#!/usr/bin/env python3
"""Dry-assemble the QEMU ESP for the UniXNU/DarwinBoot/XNU rehearsal.

December stand-in: kernel-out/kernel.macho (56a76fe2...) split into halves,
December trustcache + scratch-data, a freshly generated QEMU ADT (dts/qemu.dts
from device tip 86dc791 through the common ADT generator), the FD-extracted
UniXNU.efi (BOOTAA64.EFI) + DarwinBoot.efi, and a QEMU unixnu.toml.

No flashing, no /storage writes. Everything lands under this directory.
"""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REHEARSE = Path(os.environ.get('UKE_ESP_DIR', REPO / 'qemu-esprehearse'))
ESP = REHEARSE / 'esp'
OUT = REHEARSE / 'out'
DEVICE = Path(os.environ.get('UKE_DEVICE', REPO))
CORE = Path(os.environ.get('UKE_CORE', REPO.parent / 'UniXNU'))
FD = Path(os.environ.get('UKE_FD', REHEARSE / 'SILICIUM_UEFI.fd'))
KERNEL = Path(os.environ.get('UKE_KERNEL', REHEARSE / 'kernel.macho'))
FATDEC = Path(os.environ.get('UKE_FATDEC', REHEARSE / 'fat-dec'))
ESP_TOOLS = Path(__file__).resolve().parent
WORKFLOW = DEVICE / '.github/workflows/linux-kernel.yml'

# Trust cache (dc655bcb…): prefer the persistent part1-check bundle; fall back to
# the tmp fat-dec copy. (scratch-data/initrd is omitted for QEMU — see NO_INITRD.)
def mirror_phandles(data):
    """Add AAPL,phandle next to every phandle in an Apple ADT.

    Apple's IODT resolves interrupt-parent only through AAPL,phandle
    (AddPHandle/FindPHandle in IODeviceTreeSupport.cpp); the common ADT
    generator emits the plain DT phandle only. Property values keep their
    exact bytes (the cell encoding is already what IODT compares).
    """
    pos = 0
    def node():
        nonlocal pos
        nprops, nchild = struct.unpack_from('<II', data, pos)
        pos += 8
        props = []
        for _ in range(nprops):
            name = bytes(data[pos:pos+32]).split(b'\0')[0]
            pos += 32
            length, = struct.unpack_from('<I', data, pos)
            pos += 4
            value = bytes(data[pos:pos+length])
            pos += length + -length % 4
            props.append((name, value))
        children = [node() for _ in range(nchild)]
        names = {name for name, _ in props}
        out = []
        for name, value in props:
            out.append((name, value))
            if name == b'phandle' and b'AAPL,phandle' not in names:
                out.append((b'AAPL,phandle', value))
        body = struct.pack('<II', len(out), len(children))
        for name, value in out:
            body += name.ljust(32, b'\0') + struct.pack('<I', len(value)) + value + bytes(-len(value) % 4)
        return body + b''.join(children)
    result = node()
    assert pos == len(data), (pos, len(data))
    return result


TRUST = Path(os.environ.get('UKE_TRUST', REHEARSE / '24A446-trust.bundle'))

# Placeholder platform identity for the DRY rehearsal. NEVER the real chip id
# (a device secret); QEMU is not a real device so a synthetic u64 is correct.
UNIQUE_CHIP_ID = '0x1234567890abcdef'
# Required under TCG (QEMU-POLICY.md): 5 ms preemption-disable hygiene timeout
# fires inside kprintf during arm_init otherwise.
TCG_EXTRA_ARG = 'ml-timeout-sched-preemption-scale=1000'
IMAGE_MIB = 160
# The QEMU board overlay deletes owned_memory_size / packed_data_ramdisk /
# persistent_data: the QEMU board carries NO Data ramdisk. The December Data
# seed (owner-data-80.dbr) is an 80 GiB PACKED volume; with a plain RAMDisk ADT
# node DarwinBoot expands it (RamdiskExpandedSize) to 80 GiB, which overflows
# the 256 MiB DarwinBoot window -> "boot refused: Bad Buffer Size". Set
# UKE_NO_INITRD=1 (default for the QEMU rehearsal) to omit the initrd; the
# expected fileset-unmapped panic happens before any Data mount regardless.
NO_INITRD = os.environ.get('UKE_NO_INITRD', '1').lower() in ('1', 'true', 'yes')

def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def run(cmd, **kw):
    print('+', ' '.join(str(c) for c in cmd))
    return subprocess.run([str(c) for c in cmd], check=True, **kw)

def patch_darwinboot_display_reserved(path):
    """Zero the tablet 'Display Reserved' descriptor (address+size) baked into the
    FD's DarwinBoot.efi. Returns True if a descriptor was zeroed, False otherwise."""
    data = bytearray(Path(path).read_bytes())
    needle = struct.pack('<Q', 0xE3940000)   # 64-bit LE tablet Display_Reserved address
    off = data.find(needle)
    if off < 0:
        return False
    # Descriptor layout observed at this build: [addr:8][size:8]; zero both so the
    # region is empty and the hand-off draw never touches 0xE3940000.
    data[off:off + 16] = bytes(16)
    Path(path).write_bytes(bytes(data))
    return True

def main():
    if ESP.exists():
        shutil.rmtree(ESP)
    if OUT.exists():
        shutil.rmtree(OUT)
    ESP.mkdir(parents=True)
    OUT.mkdir(parents=True)
    payloads = ESP / 'EFI' / 'UniXNU' / 'Payloads'
    boot = ESP / 'EFI' / 'BOOT'
    boot.mkdir(parents=True)
    payloads.mkdir(parents=True)
    report = []

    # 0. Inputs sanity.
    assert FD.is_file(), FD
    assert KERNEL.is_file(), KERNEL
    ksha = sha256(KERNEL)
    report.append(f'kernel               : {KERNEL}  sha256 {ksha}  ({KERNEL.stat().st_size:,} B)')
    fsha = sha256(FD)
    report.append(f'FD (December)        : {FD}  sha256 {fsha}')

    # 1. Extract the FD apps (UniXNU.efi -> BOOTAA64.EFI, DarwinBoot.efi).
    appdir = REHEARSE / 'fd-apps'
    if appdir.exists():
        shutil.rmtree(appdir)
    run([sys.executable, ESP_TOOLS / 'extract-fd-apps.py', FD, appdir])
    unix = appdir / 'UniXNU.efi'
    darwin = appdir / 'DarwinBoot.efi'
    usha, dsha = sha256(unix), sha256(darwin)
    report.append(f'UniXNU.efi           : {unix}  sha256 {usha}  ({unix.stat().st_size:,} B)')
    report.append(f'DarwinBoot.efi       : {darwin}  sha256 {dsha}  ({darwin.stat().st_size:,} B)')
    assert usha.startswith('69ca5460'), f'unexpected UniXNU.efi {usha}'
    assert dsha.startswith('4bfbcade'), f'unexpected DarwinBoot.efi {dsha}'
    shutil.copyfile(unix, boot / 'BOOTAA64.EFI')
    shutil.copyfile(darwin, payloads / 'DarwinBoot.efi')
    # QEMU hand-off fix (iPad-handoff ledger): the FD's DarwinBoot.efi carries the
    # tablet "Display Reserved" memory descriptor {0xE3940000, 0x02B00000}. On QEMU
    # that address is unmapped and the post-"exiting boot services" hand-off draw
    # faults there (Synchronous Exception in DarwinBoot.pdb). Zero the descriptor's
    # address+size so DarwinBoot skips the region. Disable with UKE_NO_DB_PATCH=1.
    if os.environ.get('UKE_NO_DB_PATCH', '').lower() not in ('1', 'true', 'yes'):
        patched = patch_darwinboot_display_reserved(payloads / 'DarwinBoot.efi')
        report.append(f'DarwinBoot patch     : Display Reserved descriptor {"ZEROED" if patched else "absent (already patched / other build)"}; new sha256 {sha256(payloads/"DarwinBoot.efi")}')

    # 2. Split the stand-in kernel into halves (payload.py: half=(len+1)//2).
    data = KERNEL.read_bytes()
    half = (len(data) + 1) // 2
    (payloads / 'kernel.macho.0').write_bytes(data[:half])
    (payloads / 'kernel.macho.1').write_bytes(data[half:])
    rejoined = hashlib.sha256((payloads / 'kernel.macho.0').read_bytes()
                              + (payloads / 'kernel.macho.1').read_bytes()).hexdigest()
    assert rejoined == ksha, 'split/rejoin mismatch'
    report.append(f'kernel split         : .0 {half:,} B + .1 {len(data)-half:,} B; rejoin sha256 {rejoined} == stand-in')

    # 3. December payload parts (trustcache always; scratch-data unless NO_INITRD).
    shutil.copyfile(TRUST, payloads / 'kernel.macho.trustcache')
    report.append(f'trustcache           : {sha256(payloads/"kernel.macho.trustcache")}  (from {TRUST})')
    if NO_INITRD:
        report.append('scratch-data         : OMITTED (UKE_NO_INITRD; 80 GiB packed Data seed overflows the QEMU window)')
    else:
        shutil.copyfile(FATDEC / 'scratch-data.img', payloads / 'scratch-data.img')
        report.append(f'scratch-data         : {sha256(payloads/"scratch-data.img")}')

    # 4. QEMU ADT from dts/qemu.dts via the common generator (tip 86dc791).
    #    Apply docs/qemu-board-overlay.toml to a sandbox copy of board.toml using
    #    the exact inline applier from the CI workflow (same as validate-qemu-dts.py).
    lines = WORKFLOW.read_text().splitlines()
    marker = next(i for i, l in enumerate(lines) if 'board, overlay = Path(' in l)
    start = max(i for i in range(marker) if lines[i].strip() == "python3 - <<'PY'")
    end = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == 'PY')
    applier = textwrap.dedent('\n'.join(lines[start + 1:end])) + '\n'
    sandbox = REHEARSE / 'board-sandbox'
    (sandbox / 'UniXNU-uke' / 'docs').mkdir(parents=True, exist_ok=True)
    (sandbox / 'UniXNU-uke' / 'board.toml').write_text((DEVICE / 'board.toml').read_text())
    (sandbox / 'UniXNU-uke' / 'docs' / 'qemu-board-overlay.toml').write_text(
        (DEVICE / 'docs' / 'qemu-board-overlay.toml').read_text())
    subprocess.run([sys.executable, '-c', applier], cwd=sandbox, check=True)
    board = tomllib.loads((sandbox / 'UniXNU-uke' / 'board.toml').read_text())

    dtb = REHEARSE / 'qemu.dtb'
    run(['dtc', '-I', 'dts', '-O', 'dtb', '-o', dtb, DEVICE / 'dts' / 'qemu.dts'],
        capture_output=True)
    sys.path.insert(0, str(CORE / 'scripts'))
    from unixnu.devicetree import generate
    adt = generate(dtb, board, unique_chip_id=UNIQUE_CHIP_ID, data=not NO_INITRD, trust=True)
    (REHEARSE / 'adt-pre.bin').write_bytes(adt)
    adt = mirror_phandles(adt)
    (payloads / 'kernel.macho.adt').write_bytes(adt)
    report.append(f'QEMU ADT             : {len(adt):,} B  sha256 {sha256(payloads/"kernel.macho.adt")}  (data={not NO_INITRD}, trust=True)')

    # 5. unixnu.toml from the overlaid QEMU board config (loader=driver).
    pay = board.get('payload', {})
    args = list(pay.get('kernel_args', []))
    # For QEMU panic capture the XNU console must draw: the board overlay
    # deliberately mutes it (offline-legacy-noconsole=1) and defers it
    # (-ukedeferredconsole).  Drop both only when explicitly asked.
    if os.environ.get('UKE_QEMU_CONSOLE', '0').lower() in ('1', 'true', 'yes'):
        drop = ('offline-legacy-noconsole=1', '-ukedeferredconsole')
        dropped = [a for a in args if a in drop]
        args = [a for a in args if a not in drop]
        report.append(f'QEMU console         : enabled (dropped {dropped})')
    if TCG_EXTRA_ARG not in args:
        args.append(TCG_EXTRA_ARG)
    line = ' '.join(args)
    assert len(line.encode()) <= 1024, f'kernel_args {len(line.encode())} B > DarwinBoot 1024 B buffer'
    loader = '[[driver]]\npath = "Payloads/DarwinBoot.efi"\n' if pay.get('loader', 'firmware') != 'firmware' else ''
    title = pay.get('title', 'UniXNU')
    initrd_line = '' if NO_INITRD else 'initrd = "Payloads/scratch-data.img"\n'
    toml = (f'version = 1\n[boot]\ntimeout = {pay.get("timeout", 3)}\ndefault = "xnu"\n[kits]\nautoload = false\n{loader}'
            f'[[entry]]\nid = "xnu"\ntitle = "{title}"\ntype = "xnu"\npath = "Payloads/kernel.macho"\n'
            f'{initrd_line}args = "{line}"\n'
            '[[entry]]\nid = "reset"\ntitle = "Restart"\ntype = "action"\naction = "reset"\n'
            '[[entry]]\nid = "shutdown"\ntitle = "Power off"\ntype = "action"\naction = "shutdown"\n')
    (ESP / 'EFI' / 'UniXNU' / 'unixnu.toml').write_text(toml)
    report.append(f'unixnu.toml          : {len(toml.encode())} B; kernel_args {len(line.encode())} B; loader={"driver" if loader else "firmware"}')

    # 6. Build the FAT volume (mtools, superfloppy like payload.py write_volume).
    image = REHEARSE / 'esp.img'
    env = dict(os.environ, MTOOLS_SKIP_CHECK='1', TZ='UTC')
    sectors = IMAGE_MIB * 2048
    run(['mformat', '-C', '-F', '-T', str(sectors), '-v', 'UKEESP', '-N', '53484e47', '-i', image, '::'], env=env, capture_output=True)
    run(['mcopy', '-i', image, '-s', '-Q', '-m', ESP / 'EFI', '::/'], env=env, capture_output=True)
    report.append(f'FAT image            : {image}  {image.stat().st_size:,} B  sha256 {sha256(image)}')

    # 7. Verify with mdir + record every payload hash.
    listing = subprocess.run(['mdir', '-i', image, '::/EFI/UniXNU/Payloads/'],
                             env=env, capture_output=True, text=True)
    (OUT / 'fat-listing.txt').write_text(listing.stdout + listing.stderr)
    hashes = []
    for p in sorted(ESP.rglob('*')):
        if p.is_file():
            hashes.append(f'{sha256(p)}  {p.relative_to(ESP)}')
    (OUT / 'ESP-SHA256SUMS').write_text('\n'.join(hashes) + '\n')

    print('\n'.join(report))
    print('\n== ESP tree ==')
    for p in sorted(ESP.rglob('*')):
        print(' ', p.relative_to(ESP), p.stat().st_size if p.is_file() else '<dir>')
    print('\n== FAT Payloads listing ==')
    print(listing.stdout)
    print('DRY ASSEMBLY OK')

if __name__ == '__main__':
    main()