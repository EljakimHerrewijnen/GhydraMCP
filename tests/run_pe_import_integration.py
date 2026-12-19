#!/usr/bin/env python3
"""Test the saved PE import endpoint against real extracted modules in an isolated project."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ghidra-home', required=True, type=Path)
    parser.add_argument('--java-home', required=True, type=Path)
    parser.add_argument('--backend', required=True, type=Path)
    parser.add_argument('--loader', required=True, type=Path, help='Installed GhydraMCP.jar')
    parser.add_argument('--cases', required=True, type=Path, help='JSON array of objects with source_path')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    work = Path(tempfile.mkdtemp(prefix='ghydra-pe-test-'))
    classes = work / 'classes'; classes.mkdir()
    cp = os.pathsep.join(map(str, [args.backend.resolve(), args.loader.resolve(),
        *args.ghidra_home.resolve().glob('Ghidra/**/lib/*.jar')]))
    source = repo / 'src/test/java/eu/starsong/ghidra/endpoints/PeImportIntegration.java'
    subprocess.run([str(args.java_home / 'bin/javac'), '-proc:none', '--release', '21',
                    '-cp', cp, '-d', str(classes), str(source)], check=True)
    print('Isolated test artifacts:', work, flush=True)
    subprocess.run([str(args.java_home / 'bin/java'), '-Djava.awt.headless=true',
                    '-Duser.home=' + str(work / 'home'), '-cp', str(classes) + os.pathsep + cp,
                    'eu.starsong.ghidra.endpoints.PeImportIntegration', str(args.ghidra_home.resolve()),
                    str(work / 'projects'), str(args.cases.resolve())], check=True, timeout=300)


if __name__ == '__main__':
    main()
