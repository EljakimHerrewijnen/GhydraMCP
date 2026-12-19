#!/usr/bin/env python3
"""Compile and test binary imports against a disposable copy of a real Ghidra install.

python3 tests/run_binary_loader_integration.py --ghidra-home <ghidra-11.4.2> \
    --java-home <jdk-21>

Uses only Python's standard library, javac, and the Ghidra distribution JARs.
It neither installs into the supplied Ghidra directory nor opens user projects.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zipfile


def elf(bits, preferred_base=0, *, thumb=False, relocation=False):
    """Build a little-endian ARM ELF with one load segment and no section table."""
    data = bytearray(0x300)
    is64 = bits == 64
    header_size, ph_size = (64, 56) if is64 else (52, 32)
    elf_class, machine = (2, 183) if is64 else (1, 40)
    ident = b'\x7fELF' + bytes([elf_class, 1, 1])
    entry = 0x100
    code = bytes.fromhex('c0035fd6' if is64 else '704700bf' if thumb else '1eff2fe1')
    data[entry:entry + len(code)] = code
    struct.pack_into('<16sHHI' + ('QQQ' if is64 else 'III') + 'I6H', data, 0,
                     ident, 3, machine, 1, preferred_base + entry + int(thumb),
                     header_size, 0, 0 if is64 else 0x05000000, header_size, ph_size,
                     2 if relocation else 1, 0, 0, 0)

    def segment(index, kind, offset, size, flags, alignment):
        pos = header_size + index * ph_size
        address = preferred_base + offset
        if is64:
            struct.pack_into('<II6Q', data, pos, kind, flags, offset, address, address, size, size, alignment)
        else:
            struct.pack_into('<8I', data, pos, kind, offset, address, address, size, size, flags, alignment)

    segment(0, 1, 0, len(data), 7, 0x1000)  # PT_LOAD
    if relocation:
        # Give the loader a DT_NEEDED library and an R_AARCH64_RELATIVE relocation.
        strings = b'\0libbinaryfixture.so\0'
        data[0x200:0x200 + len(strings)] = strings
        struct.pack_into('<QQq', data, 0x230, 0x260, 1027, entry)
        # A single null symbol and its SysV hash table allow dynamic relocation.
        struct.pack_into('<4I', data, 0x2a0, 1, 1, 0, 0)
        dynamic = [(4, 0x2a0), (6, 0x280), (11, 24),  # HASH, SYMTAB, SYMENT
                   (5, 0x200), (10, len(strings)), (1, 1),  # STRTAB, STRSZ, NEEDED
                   (7, 0x230), (8, 24), (9, 24), (0, 0)]  # RELA, RELASZ, RELAENT, NULL
        for index, pair in enumerate(dynamic):
            struct.pack_into('<QQ', data, 0x140 + 16 * index, *pair)
        segment(1, 2, 0x140, 16 * len(dynamic), 6, 8)  # PT_DYNAMIC
    return bytes(data)


def write_fixtures(fixtures):
    fixtures.mkdir()
    cases = []

    def add(name, data, bits, base, *, raw=False, thumb=False, **checks):
        language = 'AARCH64:LE:64:v8A' if bits == 64 else 'ARM:LE:32:v8'
        if thumb:
            language = 'ARM:LE:32:Cortex'
        view = 'physical' if raw else 'virtual'
        runtime = {'physical_base': None, 'virtual_base': None}
        runtime[view + '_base'] = hex(base)
        digest = hashlib.sha256(data).hexdigest()
        image = {'language': language, 'entry_point': hex(base + (0 if raw else 0x100) + int(thumb)),
                 'segments': [{'address': hex(base), 'size': hex(len(data)),
                               'file_offset': '0x0', 'file_size': hex(len(data))}]}
        if not raw:
            image.update(elf_class=2 if bits == 64 else 1, elf_machine=183 if bits == 64 else 40)
        descriptor = {
            'name': name, 'format': 'raw' if raw else 'elf', 'language': language,
            'image_base': hex(base), 'address_view': view, 'runtime': runtime, 'image': image,
            'source_root': 'fixtures', 'source_path': name, 'source_size': len(data),
            'source_sha256': digest, 'mapped_sha256': digest,
            'memory': [{'name': 'scratch', 'address': '0x20000000', 'size': '0x1000',
                        'readable': True, 'writable': True, 'executable': False}],
        }
        if thumb:
            descriptor['language_override'] = language
        (fixtures / name).write_bytes(data)
        fingerprint = hashlib.sha256(json.dumps(descriptor, sort_keys=True).encode()).hexdigest()
        cases.append({'folder': '/samples', 'descriptor': descriptor,
                      'fingerprint': fingerprint, 'bytes_file': name, **checks})

    for bits in (32, 64):
        for base in (0, 0x100000, 0x80000000):
            add(f'raw-{bits}-{base:x}.bin', bytes(range(256)) * 16, bits, base, raw=True)
        for preferred in (0, 0x400000):
            relocate = bits == 64 and preferred == 0
            checks = {'relocation_offset': '0x260'} if relocate else {'check_elf_bytes': True}
            add(f'test-{bits}-{preferred:x}.elf', elf(bits, preferred, relocation=relocate),
                bits, 0x100000, **checks)
    (fixtures / 'libbinaryfixture.so').write_bytes(elf(64))
    add('thumb.elf', elf(32, thumb=True), 32, 0, thumb=True, check_elf_bytes=True,
        expected_language='ARM:LE:32:Cortex', expected_thumb_entry='0x100', expected_mnemonic='bx')
    (fixtures / 'device.json').write_text(json.dumps({'runtime': cases[0]['descriptor']['runtime']}))
    (fixtures / 'imports.json').write_text(json.dumps(cases))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ghidra-home', required=True, type=Path)
    ap.add_argument('--java-home', type=Path, default=os.environ.get('JAVA_HOME'))
    ap.add_argument('--extension-zip', type=Path, help='write the tested installable extension ZIP after success')
    args = ap.parse_args()
    if args.java_home is None:
        ap.error('--java-home or JAVA_HOME is required')
    work = Path(tempfile.mkdtemp(prefix='ghydra-binary-integration-'))
    print('Integration workspace:', work, flush=True)
    sdk = work / 'ghidra'
    def link_or_copy(source, target):
        try: os.link(source, target)
        except OSError: shutil.copy2(source, target)
    shutil.copytree(args.ghidra_home, sdk, copy_function=link_or_copy, symlinks=True)
    repo = Path(__file__).resolve().parents[1]
    classes, testclasses = work / 'classes', work / 'testclasses'
    classes.mkdir(); testclasses.mkdir()
    extension = sdk / 'Ghidra/Extensions/GhydraMCP'
    if extension.exists(): shutil.rmtree(extension)
    cp = os.pathsep.join(str(p) for p in sdk.rglob('*.jar'))
    javac, java = args.java_home / 'bin/javac', args.java_home / 'bin/java'
    subprocess.run([str(javac), '--release', '21', '-proc:none', '-nowarn', '-cp', cp,
                    '-d', str(classes), *map(str, (repo / 'src/main/java').rglob('*.java'))], check=True)
    (extension / 'lib').mkdir(parents=True)
    (extension / 'backend').mkdir()
    shell = work / 'GhydraMCP.jar'
    backend = work / 'GhydraMCP-backend.jar'
    common_manifest = ('Manifest-Version: 1.0\r\nImplementation-Title: GhydraMCP\r\n'
                       'Implementation-Version: cortex-import-local\r\n')
    with zipfile.ZipFile(shell, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('META-INF/MANIFEST.MF', common_manifest + '\r\n')
        for path in classes.rglob('*.class'):
            name = path.relative_to(classes).as_posix()
            if name.startswith('eu/starsong/ghidra/reload/') or name.startswith('eu/starsong/ghidra/GhydraMCPPlugin') or name.startswith('eu/starsong/ghidra/documents/'):
                archive.write(path, name)
    with zipfile.ZipFile(backend, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('META-INF/MANIFEST.MF', common_manifest
            + 'Ghydra-Loader-Protocol: 1\r\nGhydra-API-Version: 2020\r\n'
            + 'Ghydra-Backend-Class: eu.starsong.ghidra.backend.GhydraBackend\r\n\r\n')
        for path in classes.rglob('*.class'):
            name = path.relative_to(classes).as_posix()
            if not name.startswith('eu/starsong/ghidra/reload/') and not name.startswith('eu/starsong/ghidra/GhydraMCPPlugin') and not name.startswith('eu/starsong/ghidra/documents/'):
                archive.write(path, name)
        for path in (repo / 'src/main/resources').rglob('*'):
            name = path.relative_to(repo / 'src/main/resources').as_posix()
            if path.is_file() and name != 'META-INF/MANIFEST.MF':
                archive.write(path, name)

    shutil.copy2(shell, extension / 'lib/GhydraMCP.jar')
    shutil.copy2(backend, extension / 'backend/GhydraMCP-backend.jar')
    for name in ('extension.properties', 'Module.manifest'):
        value = (repo / 'src/main/resources' / name).read_text().replace('${ghidra.version}', '11.4.2')
        (extension / name).write_text(value)
    cp += os.pathsep + str(extension / 'lib/GhydraMCP.jar') + os.pathsep + str(extension / 'backend/GhydraMCP-backend.jar')
    test = repo / 'src/test/java/eu/starsong/ghidra/endpoints/BinaryLoaderIntegration.java'
    subprocess.run([str(javac), '--release', '21', '-proc:none', '-cp', cp, '-d', str(testclasses), str(test)], check=True)

    fixtures = work / 'fixtures'
    write_fixtures(fixtures)
    runtime_cp = cp + os.pathsep + str(testclasses)
    command = [str(java), '-Djava.awt.headless=true', f'-Duser.home={work / "home"}',
               '-cp', runtime_cp, 'eu.starsong.ghidra.endpoints.BinaryLoaderIntegration',
               str(sdk), str(fixtures), str(work / 'projects'), str(extension / 'backend/GhydraMCP-backend.jar')]
    result = subprocess.run(command, cwd=fixtures, timeout=300)
    if result.returncode:
        raise SystemExit(result.returncode)
    if args.extension_zip:
        args.extension_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(args.extension_zip, 'w', zipfile.ZIP_DEFLATED) as archive:
            for path in extension.rglob('*'):
                if path.is_file(): archive.write(path, 'GhydraMCP/' + path.relative_to(extension).as_posix())
        print('Tested extension ZIP:', args.extension_zip.resolve(), flush=True)
    print('Build/test artifacts:', work, flush=True)


if __name__ == '__main__': main()
