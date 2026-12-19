#!/usr/bin/env python3
"""Run lifecycle checks with Ghidra's complete runtime rather than compile-only jars."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    repository = Path(__file__).resolve().parents[1]
    installation = os.environ.get("GHIDRA_HOME")
    if not installation:
        raise SystemExit("Set GHIDRA_HOME to a complete Ghidra installation")
    jars = sorted((Path(installation) / "Ghidra").glob("**/lib/*.jar"))
    if not jars:
        raise SystemExit("No runtime jars found under GHIDRA_HOME/Ghidra")
    subprocess.run(["mvn", "-q", "package", "dependency:build-classpath",
                    "-Dmdep.outputFile=target/test-classpath.txt", "-DincludeScope=test"],
                   cwd=repository, check=True)
    # Prefer installed runtime jars over the repository's compile-only subset.
    output = repository / "target/lifecycle-checks"
    output.mkdir(exist_ok=True)
    runtime_names = {jar.name for jar in jars}
    extra_jars = [path for path in (repository / "target/test-classpath.txt").read_text().strip().split(os.pathsep)
                  if Path(path).name not in runtime_names]
    classpath = os.pathsep.join([
        str(repository / "target/classes"), str(output),
        *(str(jar) for jar in jars),
        *extra_jars,
    ])
    subprocess.run(["javac", "-cp", classpath, "-d", str(output),
                    *(str(path) for path in sorted((repository / "tests/java/eu").rglob("*Checks.java")))],
                   cwd=repository, check=True)
    # Avoid loading user extensions or writing to the active installation's logs/settings.
    with tempfile.TemporaryDirectory(prefix="ghydra-test-settings-") as settings:
        result = subprocess.run(["java", "-Djava.awt.headless=true", f"-Duser.home={settings}",
                                 f"-Dghydramcp.testPython={sys.executable}",
                                 "-cp", classpath, "org.junit.runner.JUnitCore",
                                 "eu.starsong.ghidra.util.ProgramPersistenceChecks",
                                 "eu.starsong.ghidra.util.ProgramAccessChecks",
                                 "eu.starsong.ghidra.util.ProgramDatabaseChecks",
                                 "eu.starsong.ghidra.util.ProgramHttpChecks",
                                 "eu.starsong.ghidra.util.FunctionAnnotationChecks",
                                 "eu.starsong.ghidra.util.TransactionChecks",
                                 "eu.starsong.ghidra.util.CheckinChecks",
                                 "eu.starsong.ghidra.util.DecompilerChecks",
                                 "eu.starsong.ghidra.reload.BackendReloadChecks"], cwd=repository)
        if result.returncode:
            raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
