# Testing GhydraMCP

Run commands from the repository root with Python 3.11 or later. For Java
integration tests, set `JAVA_HOME` to a JDK 21 installation and `GHIDRA_HOME`
to a complete Ghidra installation. The JARs in `lib/` support compilation only.

## Offline Python tests

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
```

These tests check the bridge and CLI with mocked HTTP calls. They run without
a Ghidra instance. Test discovery never edits an open program.

## Plugin lifecycle and HTTP tests

```sh
python scripts/test_program_lifecycle.py
```

The runner invokes Maven, compiles the JUnit checks in `tests/java/` and
starts local HTTP listeners. It uses temporary projects and a stub GUI service.
The checks cover program selection, saving, memory writes, typed data, comments,
function queries, transactions, native decompilation and backend replacement.
They also verify that an MCP stdio session survives an update and rollback.

## Import and workbench tests

Each runner uses a disposable project and prints the location of its test
artifacts. Run the binary loader test with generated raw and ELF files.

```sh
python tests/run_binary_loader_integration.py --ghidra-home "$GHIDRA_HOME" --java-home "$JAVA_HOME"
```

The PE and workbench runners use the built loader and backend. Match
`ghidra.version` to the installed SDK when packaging.

```sh
mvn clean package -Dghidra.version=12.0.4
python tests/run_workbench_integration.py --ghidra-home "$GHIDRA_HOME" --java-home "$JAVA_HOME"
```

The [workbench suite](WORKBENCH_API.md) starts a temporary local repository
server and checks context isolation, checkouts, review, check-in and restart.

For PE import and relocation, provide a local JSON array with at least two
different AArch64 PE32+ samples. Each object needs a `source_path` field.
Keep the samples and manifest outside the checkout.

```sh
python tests/run_pe_import_integration.py \
  --ghidra-home "$GHIDRA_HOME" --java-home "$JAVA_HOME" \
  --loader target/GhydraMCP.jar --backend target/GhydraMCP-backend.jar \
  --cases /path/to/cases.json
```

## Manual GUI reload check

Use a disposable project for this check. A backend update affects all
CodeBrowsers in the same Ghidra JVM.

After reinstalling the loader, test in a live CodeBrowser using a separate newly built backend. A matching active SHA-256 is normally a no-op; `force=True` verifies reinstalling the current artifact and changes `active.generation` while retaining the previous distinct rollback artifact:

1. Reconnect the MCP client to the updated bridge and run `plugin_update_status`.
2. Open an independent background API program and leave an unsaved edit; keep a different GUI program and cursor selected.
3. Run `plugin_update` with the new backend JAR and poll `plugin_update_status` until the job finishes. Verify its active build/digest, API selection, unsaved edit, and unchanged GUI navigation.
4. Run `plugin_rollback`, poll again, then verify the same state and save/read-back through the restored backend.
5. With multiple CodeBrowsers, verify that every reported port serves the new/restored build. Exercise a long API analysis and a short drain deadline to verify busy failure without GUI dialogs.
