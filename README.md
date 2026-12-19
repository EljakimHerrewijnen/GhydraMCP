[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![GitHub release (latest by date)](https://img.shields.io/github/v/release/starsong-consulting/GhydraMCP)](https://github.com/starsong-consulting/GhydraMCP/releases)
[![API Version](https://img.shields.io/badge/API-v2020-orange)](https://github.com/starsong-consulting/GhydraMCP/blob/main/GHIDRA_HTTP_API.md)
[![GitHub stars](https://img.shields.io/github/stars/starsong-consulting/GhydraMCP)](https://github.com/starsong-consulting/GhydraMCP/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/starsong-consulting/GhydraMCP)](https://github.com/starsong-consulting/GhydraMCP/network/members)
[![GitHub contributors](https://img.shields.io/github/contributors/starsong-consulting/GhydraMCP)](https://github.com/starsong-consulting/GhydraMCP/graphs/contributors)
[![Build Status](https://github.com/starsong-consulting/GhydraMCP/actions/workflows/build.yml/badge.svg)](https://github.com/starsong-consulting/GhydraMCP/actions/workflows/build.yml)

# GhydraMCP

GhydraMCP connects [Ghidra](https://ghidra-sre.org/) to command-line tools and [MCP](https://github.com/modelcontextprotocol/mcp) clients.

![GhydraMCP logo](https://github.com/user-attachments/assets/86b9b2de-767c-4ed5-b082-510b8109f00f)

## Overview

The Ghidra plugin exposes an [HTTP API](GHIDRA_HTTP_API.md) for browsing projects,
decompiling functions, editing programs and saving changes. Each CodeBrowser
instance has its own port and API program selection.

- Use [`ghydra`](#cli-tool) to work from a terminal or script.
- Existing [MCP clients](#client-setup) can use the deprecated Python bridge over stdio.
- See the [workbench API](WORKBENCH_API.md) for headless operation and repository contexts.

GhydraMCP is based on [GhidraMCP by Laurie Wired](https://github.com/LaurieWired/GhidraMCP/).

# Installation

## Prerequisites
- Install [Ghidra](https://ghidra-sre.org)
- Python 3.11 or later for the CLI and bridge

## Ghidra
First, download the latest [release](https://github.com/starsong-consulting/GhydraMCP/releases) from this repository. The `GhydraMCP-Complete-vX.Y.Z.zip` artifact contains the zipped Ghidra plugin and the Python MCP bridge. Unpack the outer archive, then add the plugin to Ghidra:

1. Run Ghidra
2. Select `File` -> `Install Extensions`
3. Click the `+` button
4. Select the `GhydraMCP-vX.Y.Z.zip` file from the downloaded release
5. Restart Ghidra
6. Make sure the GhydraMCPPlugin is enabled in `File` -> `Configure` -> `Developer`

> **Note:** By default, the first CodeBrowser opened in Ghidra gets port 8192, the second gets 8193, and so on. You can check which ports are being used by looking at the Console in the Ghidra main (project) window - click the computer icon in the bottom right to "Open Console". Look for log entries like:
> ```
> (GhydraMCPPlugin) GhydraMCP loader listening on port 8193
> ```
>
> GhydraMCP now includes auto-discovery of running Ghidra instances, so manually registering each instance is typically not necessary. The MCP bridge will automatically discover and register instances on startup and periodically check for new ones.

Video Installation Guide:

https://github.com/user-attachments/assets/75f0c176-6da1-48dc-ad96-c182eb4648c3

## Updating without restarting Ghidra

After installing the loader and restarting Ghidra, you can update a compatible backend while keeping the HTTP ports and MCP connection open.

```python
plugin_update_status(port=8192)
plugin_update(path="/absolute/path/to/GhydraMCP-backend.jar", port=8192)
plugin_update_status(port=8192)  # Poll result.job.state until succeeded or failed
plugin_rollback(port=8192)       # Reload the previous backend if needed; poll again
```

Use the standalone backend JAR from a release, the `GhydraMCP-backend.jar` in the complete archive, or `target/GhydraMCP-backend.jar` after `mvn package`. The bridge computes SHA-256 unless you supply `sha256`. Extension ZIPs and loader JARs are rejected by the updater.

The active SHA-256 is normally a no-op. To reinstall the same backend through a fresh classloader, pass `force=True` (or `--force` with the shell helper). Status exposes a new `active.generation` identifier, and the previous distinct rollback artifact is preserved.

An update covers **all GhydraMCP instances in the selected Ghidra JVM**. It prepares a fresh classloader, briefly pauses new API requests, and waits for active requests and API analysis jobs to finish. The default drain deadline is 30 seconds (`wait_seconds=0..300`). A busy timeout or preparation failure keeps the existing backend. Normal API routes return `503` with `Retry-After: 1` during the pause; update status remains available. Do not automatically retry database mutations.

Program ownership and API selections remain in the loader. Updates preserve open background programs, unsaved changes, and undo state, without selecting GUI programs or opening dialogs. Rollback changes code; it does not undo program edits. The active and previous artifacts are retained under `<Ghidra user settings>/GhydraMCP/updates`, and the active selection survives restarting Ghidra. A rejected startup artifact falls back to the bundled backend, with details in `plugin_update_status().result.warning`.

Update controls require a loopback client and a private local token. The bridge automatically reads the `update.token` path reported by the loader when it is under your home directory; it checks the file's ownership and permissions. For another settings location, set `GHYDRAMCP_UPDATE_TOKEN_FILE` in the bridge environment. `GHYDRAMCP_UPDATE_TOKEN` can supply the token directly. Tokens are never included in status responses.

The local shell helper uses the same controls and waits for completion:

```bash
./reload_plugin.sh --status
./reload_plugin.sh target/GhydraMCP-backend.jar --port 8192
./reload_plugin.sh --rollback --port 8192
```

The helper prefers `.venv/bin/python`; set `GHYDRAMCP_PYTHON` to choose another interpreter with the bridge dependencies installed. Loader changes require reinstalling the extension and restarting Ghidra. Changes to the Python bridge or its MCP tool definitions still require reconnecting the MCP client.

## CLI Tool

GhydraMCP includes `ghydra`, a command-line tool for interacting with Ghidra directly from the terminal. It works standalone — no MCP client needed.

```bash
# Install
pip install -e .

# List running Ghidra instances
ghydra instances list

# Decompile a function
ghydra functions decompile --name main

# List strings matching a pattern
ghydra data list-strings --filter "password"

# Read memory as hex dump
ghydra memory read --address 0x401000 --length 64

# JSON output for scripting and piping
ghydra --json functions list | jq '.result[].name'
```

Place global options such as `--host`, `--port`, `--json`, and `--no-color` before
the command group. Use `ghydra --help` to list groups and `ghydra project --help`
to see the commands in a group. Connection defaults come from
`~/.ghydra/config.json`. Set `GHYDRA_HOST` or `GHYDRA_PORT` to override them.

## MCP tools

The following groups cover common workflows. Use your MCP client's tool list
for the full set of available tools and their input schemas.

**Instance Management** (`instances_*`):
- `instances_list`: List active Ghidra instances (auto-discovers on default host) - **use this first**
- `instances_discover`: Discover instances on a specific host (params: host [optional]) - **only use for non-default hosts**
- `instances_register`: Register new instance (params: port, url [optional])
- `instances_unregister`: Remove instance (params: port)
- `instances_use`: Set current working instance (params: port, allow_gui_changes [optional, default false])
- `instances_current`: Get current working instance info

**Function Analysis** (`functions_*`):
- `functions_list`: List all functions (params: offset, limit, port [optional])
- `functions_get`: Get function details (params: name or address, port [optional])
- `functions_decompile`: Get decompiled C code (params: name or address, syntax_tree, style, timeout, port [optional])
- `functions_disassemble`: Get disassembled instructions (params: name or address, port [optional])
- `functions_create`: Create function at address (params: address, port [optional])
- `functions_rename`: Rename a function (params: old_name or address, new_name, port [optional])
- `functions_set_signature`: Update function prototype (params: name or address, signature, port [optional])
- `functions_set_properties` updates the entry-point flag, variadic flag or calling convention by name or address.
- `functions_get_variables`: Get function variables (params: name or address, port [optional])
- `functions_get_callers`: List functions that call this function (params: name or address, offset, limit, port [optional])
- `functions_get_callees`: List functions called by this function (params: name or address, offset, limit, port [optional])
- `functions_set_comment`: Set function comment (params: address, comment, port [optional])

**Data Manipulation** (`data_*`):
- `data_list`: List data items (params: offset, limit, addr, name, name_contains, port [optional])
- `data_list_strings`: List all defined strings (params: offset, limit, filter, port [optional])
- `data_create`: Create data at address (params: address, data_type, size [optional], port [optional])
- `ensure_data`: Create or update typed data and an optional label atomically (params: address, data_type, label [optional], clear_conflicts, size [optional], port [optional])
- `data_create_region`: Create a typed data region (params: address, data_type, size, name [optional], port [optional])
- `data_rename`: Rename data item (params: address, name, port [optional])
- `data_delete`: Delete data item (params: address, port [optional])
- `data_set_type`: Change data type (params: address, data_type, size [optional], port [optional])

**Struct Management** (`structs_*`):
- `structs_list`: List struct and enum data types (params: offset, limit, category [optional], port [optional])
- `structs_get`: Get detailed struct or enum information (params: name, port [optional]; result includes `isEnum`)
- `structs_create`: Create new struct (params: name, category [optional], description [optional], port [optional])
- `structs_add_field`: Add field to struct (params: struct_name, field_name, field_type, offset [optional], comment [optional], port [optional])
- `structs_update_field`: Update struct field (params: struct_name, field_name or field_offset, new_name [optional], new_type [optional], new_comment [optional], port [optional])
- `structs_delete`: Delete struct (params: name, port [optional])

**Memory Operations** (`memory_*`):
- `memory_read`: Read bytes from memory (params: address, length, format, port [optional])
- `memory_write`: Write bytes to memory (params: address, bytes_data, format, port [optional])
- `memory_map_add`: Create a named memory mapping/block (params: name, address, size, readable, writable, executable, initialized, port [optional])
- `ensure_memory_block`: Create or update a named memory block idempotently (params: name, address, size, readable, writable, executable, initialized, port [optional])

HTTP compatibility aliases are also available for integrators that need body-based route shapes:
- `POST /memory/write`: Alias for writing memory with `address` in the JSON body.
- `POST /memory/map`: Alias for creating a memory block with the same payload as `POST /memory/blocks`.

**Automation & Sync**:
- `get_capabilities`: Discover supported sync features and batch operations (params: port [optional])
- `run_batch`: Execute multiple sync operations inside one Ghidra transaction with rollback on failure (params: operations, rollback_on_error, port [optional])

**Memory Segments** (`segments_*`):
- `segments_list`: List memory segments with range and permissions (params: offset, limit, name [optional], port [optional])
- `segments_map`: Build an ordered memory segment map and optionally resolve an address to a segment (params: address [optional], port [optional])

**Cross-References** (`xrefs_*`):
- `xrefs_list`: List cross-references (params: to_addr [optional], from_addr [optional], type [optional], offset, limit, port [optional])

**Analysis** (`analysis_*`):
- `analysis_run`: Trigger program analysis (params: background, port [optional])
- `analysis_status`: Check analysis status (params: port [optional])
- `analysis_get_callgraph`: Get function call graph (params: name or address, max_depth, port [optional])
- `analysis_get_dataflow`: Perform data flow analysis (params: address, direction, max_steps, port [optional])

**Project Management** (`project_*`):
- `project_info`: Get current project information (params: port [optional])
- `project_list_files`: List files in project (params: folder, recursive, offset, limit, port [optional])
- `project_open_file`: Silently load and select an API program in the existing instance (params: path, port [optional], activate [optional, default false])

**Program Selection and Saving** (`programs_*`):
- `programs_current`: Inspect the API working program (params: port [optional])
- `programs_copy`: Copy saved state to a new background program and select it for API work (params: source_program_id, name, folder [optional], port [optional])
- `programs_use`: Select an open API program without changing the GUI tab; `program_id="current"` resumes following the GUI (params: program_id, port [optional])
- `programs_save`: Save the API working program or a specific open program (params: program_id [optional, default "current"], port [optional])
- `programs_saveall`: Save every open program in the selected instance, including background programs, with per-program failure details (params: port [optional])

API-opened programs remain selected for subsequent API operations even while you browse another GUI tab. Selection is shared within an instance/port. Initial analysis prompts are suppressed; analysis remains explicit. Set `activate=true` when opening if you also want the GUI to select the program. Saves write to existing project files; they do not check changes into a shared repository.

Background programs stay outside the GUI program manager, and edits/batches run off the GUI thread. If the source is already open in the GUI, use `programs_copy` for isolated background work. GUI-owned database edits return `PROGRAM_IN_GUI` unless explicitly enabled with `instances_use(port, allow_gui_changes=True)` or the CLI's `--allow-gui-changes`. Analysis always requires a background program. Repository sync now requests exclusive checkout and returns merge errors instead of opening an interactive merge UI. See the [GUI audit and behavior table](GHIDRA_HTTP_API.md#gui-concurrency).

CLI equivalents: `ghydra save`, `ghydra save --program-id 'MyProject:/sample.exe'`, and `ghydra saveall` (also available under `ghydra project`). Use `ghydra project open-file --path /sample.exe` for quiet loading, or add `--activate` to select the GUI tab. See [the HTTP API](GHIDRA_HTTP_API.md#2-program) for endpoint details.

**Example Usage**:
```python
# Instance Management - Always start here
client.use_tool("ghydra", "instances_list")  # Auto-discovers instances on localhost
client.use_tool("ghydra", "instances_use", {"port": 8192})  # Set working instance
client.use_tool("ghydra", "instances_current")  # Check current instance

# Function Analysis
client.use_tool("ghydra", "functions_list", {"offset": 0, "limit": 100})
client.use_tool("ghydra", "functions_get", {"name": "main"})
client.use_tool("ghydra", "functions_decompile", {"address": "0x00401000"})
client.use_tool("ghydra", "functions_disassemble", {"name": "main"})
client.use_tool("ghydra", "functions_rename", {"address": "0x00401000", "new_name": "process_data"})
client.use_tool("ghydra", "functions_set_signature", {"address": "0x00401000", "signature": "int process_data(char* buf, int len)"})
client.use_tool("ghydra", "functions_set_comment", {"address": "0x00401000", "comment": "Main processing function"})

# Retyping a function — set return type and all parameter types in one call
# Use functions_set_signature with a full C prototype string.
# Ghidra parses the signature and applies the return type, parameter names, and parameter types.
#
# Example: recovered function with unknown types -> apply known struct types
client.use_tool("ghydra", "functions_set_signature", {
    "address": "0x00401234",
    "signature": "some_struct * clear_some_struct(some_struct input, bool check_empty)"
})
# Example: pointer return type with multiple typed parameters
client.use_tool("ghydra", "functions_set_signature", {
    "name": "parse_packet",
    "signature": "NetworkPacket * parse_packet(uint8_t * buf, uint32_t len, ParseContext * ctx)"
})

# To update a single parameter or local variable type without changing the whole signature:
client.use_tool("ghydra", "functions_update_variable", {
    "address": "0x00401234",
    "variable_name": "param_0",
    "new_name": "input",
    "data_type": "some_struct"
})
# To update only the return type, use functions_set_signature with the full prototype.

# Data Manipulation
client.use_tool("ghydra", "data_list_strings", {"filter": "password"})  # Find strings containing "password"
client.use_tool("ghydra", "data_list", {"offset": 0, "limit": 50})
client.use_tool("ghydra", "data_create", {"address": "0x00401234", "data_type": "int"})
client.use_tool("ghydra", "data_create_region", {"address": "0x00402000", "data_type": "char", "size": 64, "name": "packet_buffer"})
client.use_tool("ghydra", "data_rename", {"address": "0x00401234", "name": "counter"})
client.use_tool("ghydra", "data_set_type", {"address": "0x00401238", "data_type": "char *", "size": 16})
client.use_tool("ghydra", "data_delete", {"address": "0x0040123C"})

# Struct Management
client.use_tool("ghydra", "structs_create", {"name": "NetworkPacket", "category": "/network"})
client.use_tool("ghydra", "structs_add_field", {
    "struct_name": "NetworkPacket",
    "field_name": "header",
    "field_type": "dword",
    "comment": "Packet header"
})
client.use_tool("ghydra", "structs_add_field", {
    "struct_name": "NetworkPacket",
    "field_name": "data_ptr",
    "field_type": "pointer"
})
client.use_tool("ghydra", "structs_update_field", {
    "struct_name": "NetworkPacket",
    "field_name": "header",
    "new_name": "packet_header",
    "new_comment": "Updated header field"
})
client.use_tool("ghydra", "structs_get", {"name": "NetworkPacket"})
client.use_tool("ghydra", "structs_list", {"category": "/network"})

# Memory Operations
client.use_tool("ghydra", "memory_read", {"address": "0x00401000", "length": 16, "format": "hex"})
client.use_tool("ghydra", "memory_write", {"address": "0x00401000", "bytes_data": "90909090", "format": "hex"})
client.use_tool("ghydra", "memory_map_add", {
  "name": "devicename",
  "address": "0xF0000000",
  "size": 4096,
  "readable": True,
  "writable": True,
  "executable": False
})

# Function callers and callees
client.use_tool("ghydra", "functions_get_callers", {"name": "process_packet", "offset": 0, "limit": 25})
client.use_tool("ghydra", "functions_get_callees", {"address": "0x00401100", "offset": 0, "limit": 25})

# Memory segment mapping
client.use_tool("ghydra", "segments_list", {"offset": 0, "limit": 100})
client.use_tool("ghydra", "segments_map")  # Build full ordered segment map
client.use_tool("ghydra", "segments_map", {"address": "0x00401000"})  # Resolve one address to its containing segment

# Cross-References
client.use_tool("ghydra", "xrefs_list", {"to_addr": "0x00401000"})  # Find callers
client.use_tool("ghydra", "xrefs_list", {"from_addr": "0x00401000"})  # Find callees

# Analysis
client.use_tool("ghydra", "analysis_status")  # Check if analysis is running
client.use_tool("ghydra", "analysis_run", {"background": True})  # Trigger analysis in background
client.use_tool("ghydra", "analysis_get_callgraph", {"name": "main", "max_depth": 5})
client.use_tool("ghydra", "analysis_get_dataflow", {"address": "0x00401050", "direction": "forward"})

# Project Management
client.use_tool("ghydra", "project_info")  # Get current project info
client.use_tool("ghydra", "project_list_files", {"folder": "/", "recursive": True})
client.use_tool("ghydra", "project_open_file", {"path": "/malware_samples/sample2.exe"})
```

## Client setup

Configure a stdio server in your MCP client. Use the bridge from the same
release as the installed plugin. For a checkout installed with
`python -m pip install -e .`, set the command to the absolute path of the
virtual environment’s `ghydramcp` executable. To run the standalone script
with `uv`, use the following configuration and replace the example path.

```json
{
  "mcpServers": {
    "ghydra": {
      "command": "uv",
      "args": ["run", "/path/to/bridge_mcp_hydra.py"],
      "env": {"GHIDRA_HYDRA_HOST": "localhost"}
    }
  }
}
```

Reconnect the client and run `instances_list`. If multiple CodeBrowsers are
open, use `instances_use` to select the intended port before editing a program.

## Testing

[TESTING.md](TESTING.md) covers offline Python checks, disposable Ghidra projects,
backend reloads, binary imports and the workbench integration suite.

# Building from Source

The repository includes a release build script that produces the same versioned zip files used by GitHub releases.

## Build Release Archives
Build both the Ghidra plugin zip and the complete release zip:

```
./scripts/build_release.sh
```

This creates:
- `target/GhydraMCP-[label].zip` - The Ghidra plugin only
- `target/GhydraMCP-Complete-[label].zip` - Complete package with plugin and bridge script
- `target/GhydraMCP-backend-[label].jar` - Standalone artifact for live updates
- `target/GhydraMCP-[label]-SHA256SUMS.txt` - SHA-256 checksums for the archives and backend

By default, the label is `<git-sha>-<utc-timestamp>`. To build release-grade artifacts with a predictable filename, pass the release tag explicitly:

```
./scripts/build_release.sh --label v2.2.0
```

If you only need the raw Maven package step, it still works and uses the same filename convention:

```
mvn clean package -Drelease.label=v2.2.0
```

Set `GHIDRA_HOME` when compiling against your installed Ghidra. The release script reads its version for the extension metadata. With raw Maven, supply `-Dghidra.version=12.0.4` (or your installed version) to generate matching extension metadata.

## Build on GitHub

GitHub Actions now supports both automated and manual release packaging:

- Pushing a `v*` tag builds the release zip files, generates checksums, and publishes a GitHub release.
- Running the `Build Ghidra Plugin` workflow manually lets you choose a `release_label` and optionally publish a release without pushing a tag first.

The Ghidra plugin includes these files required for Ghidra to recognize the extension:
- lib/GhydraMCP.jar
- backend/GhydraMCP-backend.jar (kept outside `lib` to allow replacement)
- extension.properties
- Module.manifest
