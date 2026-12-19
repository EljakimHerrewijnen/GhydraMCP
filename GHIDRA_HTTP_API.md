# GhydraMCP HTTP API

## Overview

This API provides a Hypermedia-driven interface (HATEOAS) to interact with Ghidra's CodeBrowser, enabling AI-driven and automated reverse engineering workflows. It allows interaction with Ghidra projects, programs (binaries), functions, symbols, data, memory segments, cross-references, and analysis features. Each CodeBrowser tool has its own plugin instance and port, with an independently selectable API working program.

## GUI concurrency

API-loaded background programs have their own consumers and stay outside the GUI program manager. This prevents Ghidra from capturing and restoring your cursor, selection, and focus when an API transaction rolls back. API background programs still appear in program/project listings and are included in `saveall`. Opening the same project file that is already open in a GUI shares that existing database; use `POST /programs/copy` to obtain an independent background copy of its saved state.

Database mutations of a GUI-owned program return `409 PROGRAM_IN_GUI` by default. An explicit `?allowGui=true` query opts into modifying that GUI-owned database for that request; Ghidra may refresh views and restore navigation on rollback. MCP clients can opt in with `instances_use(port, allow_gui_changes=True)`; selecting the instance again without that argument restores the default. The CLI equivalent is the global `--allow-gui-changes` flag. Saves remain available for GUI-owned programs without this flag.

| API area | Behavior after GUI audit |
| --- | --- |
| Functions, variables, data, data types, structures, memory, comments, batches | Database work runs on the HTTP worker. API mutations are serialized per program; active transactions and program locks are rejected. Nested batch operations share the outer transaction. |
| Address colors | Writes the API program's persisted `LISTING_COLOR` map directly, without the GUI color service or GUI thread. |
| Analysis and analysis status, including by-ID routes | Dedicated API jobs, with real queued/running/error status. `background=false` waits on the request worker. Analysis requires a program without GUI owners, including when GUI mutation opt-in is enabled; use a background copy for a GUI-open program. Analyzer exceptions are reported as job errors. |
| Program creation, loading, copying, folder creation | Disk work runs on request workers. `activate=true` explicitly attaches and selects a GUI program; background loads do not attach. Copies require saved source changes. |
| Program deletion | Disk deletion runs off Swing. Deleting a GUI-open program requires explicit `allowGui=true`; only its GUI close runs on Swing. Busy programs are rejected. |
| Repository sync and check-in | Exclusive, current database checkouts only. Merge-required or non-exclusive cases return errors without entering Ghidra's merge UI. |
| Metadata, listings, symbols, imports/exports, namespaces, classes, segments, xrefs, callgraphs, dataflow, decompilation/disassembly | Reads stay on request workers; no GUI navigation or selection commands. Decompiler program/cache switching is serialized. |
| `/address`, `/function` | Read the GUI cursor state; do not select a program or move the cursor. |
| Tool shutdown | Native decompiler cleanup runs off Swing and retains a program reference while needed. |

The regression checks use real temporary Ghidra databases, a stub GUI service, HTTP requests, and a Swing event-thread heartbeat. They do not verify behavior in a live CodeBrowser or against a connected shared server.

## Live backend updates

The installed loader owns these controls independently of backend routing. They remain reachable while API work is paused. All controls require a loopback peer and reject requests with an `Origin` header. Mutating controls also require `X-GhydraMCP-Update-Token`, read from the private `tokenFile` reported by status. These responses use `success`, `result`, and `error`; they do not depend on the backend's HATEOAS builders.

| Method and path | Request | Result |
| --- | --- | --- |
| `GET /plugin/status` | No body or token required | `loaderProtocol`, `apiVersion`, `ready`, `paused`, `ports`, `activeRequests`, `active`, `previous`, `job`, `tokenFile`, and optional `warning`. Artifacts contain `path`, `sha256`, `build`. |
| `POST /plugin/update` | `{"path":"/absolute/backend.jar","sha256":"<64 hex characters>","waitSeconds":30}` | `202` with a job ID. Stages an immutable copy, validates the digest and loader/API protocol, prepares every instance, drains old work, switches every instance, and records the startup selection. |
| `POST /plugin/rollback` | `{"waitSeconds":30}` | `202` with a job ID. Loads the previous artifact through a fresh classloader using the same checks. |

`waitSeconds` is between 0 and 300 and bounds the drain phase. The latest job has `id`, `operation`, `state` (`queued`, `running`, `succeeded`, `failed`), `phase`, `started`, and terminal `finished` plus optional `error`. **A successful status request does not mean that the update succeeded**: inspect `result.job.state`. Submitting an artifact whose digest is already active finishes with phase `unchanged`. Optional `"force":true` reloads that artifact in a fresh generation and preserves the previous distinct rollback artifact. `active.generation` identifies each loaded generation independently of its digest. Only the latest job is retained in status.

New backend requests receive `503 PLUGIN_UNAVAILABLE` and `Retry-After: 1` while draining. Existing requests are allowed to finish. Background analysis also participates in the drain. If the deadline expires, the job fails with an `UPDATE_BUSY` message and the old backend resumes. Preparation and compatibility failures leave the old backend and startup selection intact. Invalid control requests return `400`, missing/invalid tokens return `403 UPDATE_AUTH_REQUIRED`, overlapping updates return `409 UPDATE_IN_PROGRESS`, and oversized control bodies return `413`.

Updates cover every plugin instance in this JVM. Listeners, program consumers, selections, unsaved database state, and GUI navigation remain in place. Rollback does not roll back database edits. Artifacts and startup selection are under `<Ghidra user settings>/GhydraMCP/updates`; a corrupt or incompatible persisted selection falls back to the bundled backend and reports a warning. Compatibility checks cover loader and HTTP API versions; build against the Ghidra and Java APIs available in the running process.

The extension contains `lib/GhydraMCP.jar` (permanent loader) and `backend/GhydraMCP-backend.jar` (reloadable implementation). Supply only a backend JAR for updates. Loader installation and loader changes require a Ghidra restart. Python bridge updates require an MCP client reconnect.

## General Concepts

### Request Format

- Use standard HTTP verbs:
  - `GET`: Retrieve resources or lists.
  - `POST`: Create new resources.
  - `PATCH`: Modify existing resources partially.
  - `PUT`: Replace existing resources entirely (Use with caution, `PATCH` is often preferred).
  - `DELETE`: Remove resources.
- Request bodies for `POST`, `PUT`, `PATCH` should be JSON (`Content-Type: application/json`).
- Include an optional `X-Request-ID` header with a unique identifier for correlation.

### Response Format

All non-error responses are JSON (`Content-Type: application/json`) containing at least the following keys:

```json
{
  "id": "[correlation identifier]",
  "instance": "[instance url]",
  "success": true,
  "result": Object | Array<Object>,
  "_links": { // Optional: HATEOAS links
    "self": { "href": "/path/to/current/resource" },
    "related_resource": { "href": "/path/to/related" }
    // ... other relevant links
  }
}
```

- `id`: The identifier from the `X-Request-ID` header if provided, or a random opaque identifier otherwise.
- `instance`: The URL of the Ghidra plugin instance that handled the request.
- `success`: Boolean `true` for successful operations.
- `result`: The main data payload, either a single JSON object or an array of objects for lists.
- `_links`: (Optional) Contains HATEOAS-style links to related resources or actions, facilitating discovery.

#### List Responses

List results (arrays in `result`) will typically include pagination information and a total count:

```json
{
  "id": "req-123",
  "instance": "http://localhost:8192",
  "success": true,
  "result": [ ... objects ... ],
  "size": 150, // Total number of items matching the query across all pages
  "offset": 0,
  "limit": 50,
  "_links": {
    "self": { "href": "/functions?offset=0&limit=50" },
    "next": { "href": "/functions?offset=50&limit=50" }, // Present if more items exist
    "prev": { "href": "/functions?offset=0&limit=50" }  // Present if not the first page
  }
}
```

### Error Responses

Errors use appropriate HTTP status codes (4xx, 5xx) and have a JSON payload with an `error` key:

```json
{
  "id": "[correlation identifier]",
  "instance": "[instance url]",
  "success": false,
  "error": {
    "code": "RESOURCE_NOT_FOUND", // Optional: Machine-readable code
    "message": "Descriptive error message"
    // Potentially other details like invalid parameters
  }
}
```

Common HTTP Status Codes:
- `200 OK`: Successful `GET`, `PATCH`, `PUT`, `DELETE`.
- `201 Created`: Successful `POST` resulting in resource creation.
- `204 No Content`: Successful `DELETE` or `PATCH`/`PUT` where no body is returned.
- `400 Bad Request`: Invalid syntax, missing required parameters, invalid data format.
- `401 Unauthorized`: Authentication required or failed (if implemented).
- `403 Forbidden`: Authenticated user lacks permission (if implemented).
- `404 Not Found`: Resource or endpoint does not exist, or query yielded no results.
- `405 Method Not Allowed`: HTTP verb not supported for this endpoint.
- `500 Internal Server Error`: Unexpected error within the Ghidra plugin.

### Addressing and Searching

Resources like functions, data, and symbols often exist at specific memory addresses and may have names.

- **By Address:** Use the resource's path with the address (hexadecimal, e.g., `0x401000` or `08000004`).
  - Example: `GET /functions/0x401000`
- **Querying Lists:** List endpoints (e.g., `/functions`, `/symbols`, `/data`) support filtering via query parameters:
  - `?addr=[address in hex]`: Find item at a specific address.
  - `?name=[full_name]`: Find item(s) with an exact name match (case-sensitive).
  - `?name_contains=[substring]`: Find item(s) whose name contains the substring (case-insensitive).
  - `?name_matches_regex=[regex]`: Find item(s) whose name matches the Java-compatible regular expression.

### Pagination

List endpoints support pagination using query parameters:
- `?offset=[int]`: Number of items to skip (default: 0).
- `?limit=[int]`: Maximum number of items to return (default: implementation-defined, e.g., 100).

## Meta Endpoints

### `GET /plugin-version`
Returns the version of the running Ghidra plugin and its API. Essential for compatibility checks by clients like the MCP bridge.
```json
{
  "id": "req-meta-ver",
  "instance": "http://localhost:8192",
  "success": true,
  "result": {
    "plugin_version": "v2.3.0",
    "api_version": 2020,
    "backend_build": "development"
  },
  "_links": {
    "self": { "href": "/plugin-version" },
    "root": { "href": "/" }
  }
}
```

### `GET /info`
Returns information about the current plugin instance, including details about the loaded program and project.
```json
{
  "id": "req-info",
  "instance": "http://localhost:8192",
  "success": true,
  "result": {
    "isBaseInstance": true,
    "file": "example.exe",
    "architecture": "x86:LE:64:default",
    "processor": "x86",
    "addressSize": 64,
    "creationDate": "2023-01-01T12:00:00Z",
    "executable": "/path/to/example.exe",
    "project": "MyProject",
    "projectLocation": "/path/to/MyProject",
    "serverPort": 8192,
    "serverStartTime": 1672531200000,
    "instanceCount": 1
  },
  "_links": {
    "self": { "href": "/info" },
    "root": { "href": "/" },
    "instances": { "href": "/instances" },
    "program": { "href": "/program" }
  }
}
```

### `GET /instances`
Returns information about all active GhydraMCP plugin instances.
```json
{
  "id": "req-instances",
  "instance": "http://localhost:8192",
  "success": true,
  "result": [
    {
      "port": 8192,
      "url": "http://localhost:8192",
      "type": "base",
      "project": "MyProject",
      "file": "example.exe",
      "_links": {
        "self": { "href": "/instances/8192" },
        "info": { "href": "http://localhost:8192/info" },
        "connect": { "href": "http://localhost:8192" }
      }
    },
    {
      "port": 8193,
      "url": "http://localhost:8193",
      "type": "standard",
      "project": "MyProject",
      "file": "library.dll",
      "_links": {
        "self": { "href": "/instances/8193" },
        "info": { "href": "http://localhost:8193/info" },
        "connect": { "href": "http://localhost:8193" }
      }
    }
  ],
  "_links": {
    "self": { "href": "/instances" },
    "register": { "href": "/registerInstance", "method": "POST" },
    "unregister": { "href": "/unregisterInstance", "method": "POST" },
    "programs": { "href": "/programs" }
  }
}
```

### `GET /capabilities`
Returns the server's currently supported sync and automation features. This is intended for clients that need to adapt to different plugin versions without probing individual endpoints.
```json
{
  "id": "req-capabilities",
  "instance": "http://localhost:8192",
  "success": true,
  "result": {
    "serverVersion": "development",
    "programLoaded": true,
    "features": {
      "ensure_memory_block": true,
      "ensure_data": true,
      "project_file_schema_v2": true,
      "variable_ids": true,
      "variable_mutation_by_id": true,
      "address_targeted_function_writes": true,
      "run_batch": true,
      "project_json_documents": true,
      "saved_binary_import": true,
      "elf_language_override": true
    },
    "supportedBatchOperations": [
      "ensure_memory_block",
      "ensure_data",
      "update_variable",
      "apply_struct"
    ]
  },
  "_links": {
    "self": { "href": "/capabilities" },
    "run_batch": { "href": "/transactions/run-batch", "method": "POST" }
  }
}
```

### Saved firmware imports and explicit ELF languages

`project_json_documents` advertises revision-checked `GET /project/documents`
and `PUT /project/documents`. `saved_binary_import` advertises saved
`GET /programs/import` records and `POST /programs/import` staged binary imports.
These routes work with an open project independently of the currently selected
Program. Imports remain closed and are not automatically analyzed.

For ELF requests, an optional `descriptor.language_override` string selects a
specific compatible native Ghidra language instead of the loader's first
preferred opinion. The client must require `features.elf_language_override`
before sending it. For example, a prepared Cortex-M ELF descriptor includes:

```json
{
  "format": "elf",
  "language": "ARM:LE:32:Cortex",
  "language_override": "ARM:LE:32:Cortex",
  "image": {
    "language": "ARM:LE:32:Cortex",
    "elf_class": 1,
    "elf_machine": 40
  }
}
```

This is a descriptor fragment; the ordinary image, source identity, runtime,
context, bytes and fingerprint fields are still required. The server parses the
actual ELF header and validates machine, class and little-endian encoding
against the requested language's processor, size and endian setting. This
option supports the existing little-endian ARM32/AArch64 executable/shared-object
contract. All three language fields must agree. A nonexistent or incompatible
language, inconsistent header metadata, or an override on raw input is rejected
before publication.

Cortex-M's native `ARM:LE:32:Cortex` processor specification supplies Thumb
context; no instruction patch or fake ARM entry point is used. Its ELF load
specification uses that language's actual default compiler specification, with
an explicit compatible specification when standard ELF opinions omit Cortex-M.
Without `language_override`, raw and ELF language selection behave as before.
Existing source/mapping fingerprints are unchanged unless clients opt into the
new descriptor field.

The integration test generates raw and ELF samples in a disposable SDK copy
and imports them into a temporary project. Run it with the following command.

```sh
python3 tests/run_binary_loader_integration.py \
  --ghidra-home /path/to/ghidra_11.4.2_PUBLIC --java-home /path/to/jdk-21 \
  --extension-zip /tmp/GhydraMCP-cortex-import-11.4.2.zip
```

The resulting extension preserves the current loader/backend JAR separation.
JSON document DomainObject and ContentHandler classes reside in the stable
loader JAR so Ghidra can discover them. Upgrade an older installation with the
**complete extension ZIP and restart Ghidra**; backend-only hot reload cannot
install these new stable classes. Updating source files does not update the
running service. After restart, verify all three capabilities before importing.

## Resource Types

Each Ghidra plugin instance runs in the context of a single program, so all resources are relative to the current program. The program's details are available through the `GET /info` and `GET /program` endpoints.

### 1. Project

Represents the current Ghidra project, which is a container for programs.

- **`GET /project`**: Get details about the current project (e.g., location, list of open programs within it via links).

#### 1.1 Ghidra Server Sync

These endpoints expose version-control synchronization against a shared Ghidra Server project repository.

- **`GET /server/status`**: Get current server/repository connectivity status for the open project.
  ```json
  // Example Response
  "result": {
    "project": "MySharedProject",
    "shared": true,
    "connected": true,
    "serverInfo": "ghidra://server:13100/MySharedProject"
  }
  ```

- **`POST /server/version_control/sync`**: Sync a specific project file to the remote repository.
  - Request Payload:
    - `path` (required): Domain file path in the project, e.g. `/sample.exe`.
    - `comment` (optional): Check-in comment. Default: `Synced via GhydraMCP`.
    - `auto_add` (optional, default `true`): If the file is not yet versioned on the server, add it first.
    - `keep_checked_out` (optional, default `false`): Keep checkout after check-in.
    - `exclusive_checkout` (optional, default `true`): Request exclusive checkout before silent check-in.
    - `force` (optional, default `false`): Continue if checkout cannot be immediately acquired.
    - `fail_if_modified` (optional, default `false`): Fail if local uncommitted changes are detected.
    - `allow_merge` (optional, default `false`): Compatibility hint; the API always rejects interactive merge workflows.
  - Behavior:
    - If file is unversioned and `auto_add=true`, the plugin adds it to version control first.
    - Then the plugin ensures checkout and performs check-in with the provided comment.
  ```json
  // Example Response
  "result": {
    "path": "/sample.exe",
    "name": "sample.exe",
    "auto_add": true,
    "added_to_server": true,
    "checked_out": true,
    "checked_in": true,
    "versioned": true,
    "latest_version": 2,
    "message": "File added to server and synced successfully"
  }
  ```

- **`POST /server/version_control/sync-current`**: Sync the currently active program's `DomainFile` to the remote repository.
  - Request Payload:
    - `comment` (optional): Check-in comment.
    - `auto_add` (optional, default `true`): Add if not yet versioned.
    - `keep_checked_out` (optional, default `false`).
    - `exclusive_checkout` (optional, default `true`).
    - `force` (optional, default `false`).
    - `fail_if_modified` (optional, default `false`).
    - `allow_merge` (optional, default `false`; interactive merges remain disabled).
  - Behavior:
    - Resolves the current program's backing `DomainFile`.
    - If file is unversioned and `auto_add=true`, adds to version control first.
    - Ensures checkout and then checks in with the provided comment.
  ```json
  // Example Response
  "result": {
    "path": "/sample.exe",
    "name": "sample.exe",
    "currentProgram": "sample.exe",
    "auto_add": true,
    "added_to_server": false,
    "checked_out": true,
    "checked_in": true,
    "versioned": true,
    "latest_version": 7,
    "message": "File synced successfully"
  }
  ```

- **`POST /server/version_control/sync-bulk`**: Sync multiple project files in one operation.
  - Request Payload:
    - `paths` (required): Comma-separated domain file paths (e.g. `"/a.exe,/b.dll"`).
    - `comment`, `auto_add`, `keep_checked_out`, `exclusive_checkout`, `force`, `fail_if_modified`, `allow_merge`.
    - `continue_on_error` (optional, default `true`): Continue remaining files after an item failure.
  ```json
  // Example Response
  "result": {
    "operation_id": "sync-bulk-1713390000000-4",
    "timestamp": 1713390000000,
    "total": 2,
    "succeeded": 2,
    "failed": 0,
    "results": [
      {
        "path": "/a.exe",
        "success": true,
        "result": {
          "operation": "sync",
          "operation_id": "sync-1713390000000-5",
          "added_to_server": true,
          "checked_out": true,
          "checked_in": true
        }
      }
    ]
  }
  ```

- **`GET /server/version_control/sync-preflight`**: Dry-run sync plan for a path or current program file.
  - Query Parameters:
    - `path` (optional): Target file path.
    - `current` (optional, default `false`): Use current program DomainFile.
    - `auto_add` (optional, default `true`).
  - Returns planned actions such as `would_add`, `would_checkout`, and `would_checkin`.

- **`POST /server/version_control/checkout`**: Check out a versioned file.
  - Request Payload:
    - `path` (optional if `current=true`)
    - `current` (optional, default `false`)
    - `exclusive` (optional, default `false`)

- **`POST /server/version_control/checkin`**: Check in a checked-out file.
  - Request Payload:
    - `path` (optional if `current=true`)
    - `current` (optional, default `false`)
    - `comment` (optional)
    - `keep_checked_out` (optional, default `false`)

- **`POST /server/version_control/undo_checkout`**: Undo checkout for a file.
  - Request Payload:
    - `path` (optional if `current=true`)
    - `current` (optional, default `false`)
    - `keep` (optional, default `false`): Keep local copy.

- **`GET /server/version_control/file-status`**: Get version-control status for a file.
  - Query Parameters:
    - `path` (optional if `current=true`)
    - `current` (optional, default `false`)
  - Returns `is_versioned`, `is_checked_out`, `is_checked_out_exclusive`, `version`, `latest_version`, `has_local_changes`, etc.

- **`GET /server/repository/files`**: List repository/project files for server workflows.
  - Query Parameters:
    - `folder` (optional, default `/`)
    - `recursive` (optional, default `true`)
    - `offset` / `limit` pagination

- **`GET /server/version_history`**: Get version history for a file.
  - Query Parameters:
    - `path` (optional if `current=true`)
    - `current` (optional, default `false`)

Operation/Audit metadata for server operations:
- Mutating and status/history responses include:
  - `operation`: operation name (e.g., `sync`, `checkin`, `file-status`)
  - `operation_id`: unique operation identifier
  - `timestamp`: server-side epoch milliseconds

Common failure cases for server sync endpoints:
- `409 EXCLUSIVE_CHECKOUT_REQUIRED`: obtain an exclusive checkout before silent check-in. Sync requests one by default; an existing non-exclusive checkout must be resolved outside this API.
- `409 MERGE_REQUIRED`: resolve repository changes in Ghidra before retrying.
- `409 PROGRAM_IN_GUI`: the checked-in program is attached to a GUI; close it or explicitly opt into GUI changes.
- `400 NO_PROGRAM_LOADED`: `sync-current` called when no program is active.
- `404 FILE_NOT_FOUND`: explicit `path` not found for `sync`.
- `503 NO_PROJECT_OPEN`: no project open in the tool.
- `500 INTERNAL_ERROR`: project is not shared/connected to a Ghidra Server repository or checkout/checkin operation fails.

### 2. Program

Represents the API's working program. Before an API program is selected, this follows the active GUI tab. Opening a program through the API pins the API target independently of the GUI, so changing GUI tabs does not redirect later API reads or writes. Selection is shared by clients using the same instance/port. A closed target returns a no-program error until another target is selected.

- **`POST /project/open`**: Silently load a project program and select it for API work in the existing instance. Body: `{ "path": "/sample.exe", "activate": false }`. `activate` defaults to `false`; set it to `true` to select the GUI tab as well. No new CodeBrowser or instance is created. Automatic checkout, database upgrades, and recovery are disabled; loading failures are returned through the API. The initial analysis prompt is suppressed without marking the program analyzed. Run analysis explicitly through `POST /analysis/run`.
- **`POST /program`**: Select an already open API program with `{ "programId": "MyProject:/sample.exe" }`. Use `{ "programId": "current" }` to resume following the active GUI tab. This operation leaves the GUI selection unchanged.
- **`POST /program/save`**: Save the API working program to its existing project file. No body is required.
- **`POST /programs/{encoded_program_id}/save`**: Save a specific open program, e.g. `/programs/MyProject%3A%2Fnested%2Fsample.exe/save`. Percent-encode the entire program ID, including slashes.
- **`POST /programs/saveall`**: Save all open programs in this instance, including background API programs. Closed project files are already persisted and are not opened by this operation. Returns `{ "saved": 2, "unchanged": 1, "failed": 0, "programs": [...] }`. Each program has a `status` of `saved`, `unchanged`, or `failed`, with error details for failures. A partial failure returns HTTP `207`, `success: false`, and all individual results; other programs are still saved.

Saving uses the database directly without GUI dialogs or version-control checkins. Active transactions return `409 PROGRAM_BUSY`; unsaved read-only programs return `403 NOT_WRITABLE`. These operations never force or terminate transactions or open a Save As dialog. A clean program returns `status: unchanged` and `saved: false`. New edits made after a save may leave the program changed again.

`analysisComplete` reflects Ghidra's stored analyzed flag; query `GET /analysis/status` for whether analysis is currently running. The cursor endpoints `/address` and `/function` continue to describe the GUI's active program.

- **`GET /program`**: Get metadata for the current program (e.g., name, architecture, memory layout, analysis status).
  ```json
  // Example Response Fragment for GET /program
  "result": {
    "programId": "myproject:/path/to/mybinary.exe",
    "name": "mybinary.exe",
    "isOpen": true,
    "languageId": "x86:LE:64:default",
    "compilerSpecId": "gcc",
    "imageBase": "0x400000",
    "memorySize": 1048576,
    "analysisComplete": true
  },
  "_links": {
    "self": { "href": "/program" },
    "project": { "href": "/project" },
    "functions": { "href": "/functions" },
    "symbols": { "href": "/symbols" },
    "data": { "href": "/data" },
    "segments": { "href": "/segments" },
    "memory": { "href": "/memory" },
    "xrefs": { "href": "/xrefs" },
    "analysis": { "href": "/analysis" }
  }
  ```

- **`GET /programs`**: List the program files in the current project (paginated).
- **`POST /programs`**: Create a new, **empty** program in the project and (by default) open it for API work in the background. Useful for building up a synthetic memory map with `POST /memory/blocks` + memory writes, without importing a binary file. Request body:
  ```json
  {
    "name": "sample.bin",          // required — program/file name
    "languageId": "AARCH64:LE:64:v8A", // optional — default "AARCH64:LE:64:v8A"
    "folder": "/samples",         // optional — default "/"; created if missing
    "compilerSpecId": "default",   // optional — default = language default
    "open": true,                   // optional — load + select API target (default true)
    "activate": false               // optional — also select GUI tab (default false)
  }
  ```
  Returns `201 Created` with `{ programId, name, path, languageId, compilerSpecId, open, activated }`. Errors: `400 MISSING_PARAMETER` (no name), `400 UNKNOWN_LANGUAGE`, `409 ALREADY_EXISTS`, `503 NO_PROJECT_OPEN`. `POST /programs/copy` also accepts `activate: false` when `open: true` is requested.

- **`POST /folders`**: Create a folder in the current project, creating any missing parents. Request body `{ "path": "/samples" }`. Returns `201 Created` with `{ path, name }`.

### 3. Current Location

Provides information about the current cursor position and function in Ghidra's CodeBrowser.

- **`GET /address`**: Get the current cursor position.
  ```json
  // Example Response
  "result": {
    "address": "0x401000",
    "program": "mybinary.exe"
  },
  "_links": {
    "self": { "href": "/address" },
    "program": { "href": "/program" },
    "memory": { "href": "/memory/0x401000?length=16" },
    "function": { "href": "/functions/0x401000" },
    "decompile": { "href": "/functions/0x401000/decompile" }
  }
  ```

- **`GET /function`**: Get information about the function at the current cursor position.
  ```json
  // Example Response
  "result": {
    "name": "main",
    "address": "0x401000",
    "signature": "int main(int argc, char** argv)",
    "size": 256
  },
  "_links": {
    "self": { "href": "/function" },
    "program": { "href": "/program" },
    "function": { "href": "/functions/0x401000" },
    "decompile": { "href": "/functions/0x401000/decompile" },
    "disassembly": { "href": "/functions/0x401000/disassembly" },
    "variables": { "href": "/functions/0x401000/variables" },
    "xrefs": { "href": "/xrefs?to_addr=0x401000" }
  }
  ```

### 4. Functions

Represents functions within the current program.

- **`GET /functions`**: List functions. Supports searching (by name/address/regex) and pagination.
  ```json
  // Example Response Fragment
  "result": [
    { "name": "FUN_08000004", "address": "08000004", "_links": { "self": { "href": "/functions/08000004" } } },
    { "name": "init_peripherals", "address": "08001cf0", "_links": { "self": { "href": "/functions/08001cf0" } } }
  ]
  ```
- **`POST /functions`**: Create a function at a specific address. Requires `address` in the request body. Returns the created function resource.
  ```json
  // Example Request Payload
  {
    "address": "0x4010a0"
  }

  // Example Response
  "result": {
    "name": "FUN_4010A0",
    "address": "0x4010a0",
    "signature": "int FUN_4010A0(void)",
    "size": 64,
    "message": "Function created successfully"
  }
  ```
- **`GET /functions/{address}`**: Get details for a specific function (name, signature, size, stack info, etc.).
  ```json
  // Example Response Fragment for GET /functions/0x4010a0
  "result": {
    "name": "process_data",
    "address": "0x4010a0",
    "signature": "int process_data(char * data, int size)",
    "size": 128,
    "stack_depth": 16,
    "has_varargs": false,
    "calling_convention": "__stdcall"
    // ... other details
  },
  "_links": {
    "self": { "href": "/functions/0x4010a0" },
    "decompile": { "href": "/functions/0x4010a0/decompile" },
    "disassembly": { "href": "/functions/0x4010a0/disassembly" },
    "variables": { "href": "/functions/0x4010a0/variables" },
    "xrefs_to": { "href": "/xrefs?to_addr=0x4010a0" },
    "xrefs_from": { "href": "/xrefs?from_addr=0x4010a0" }
  }
  ```
- **`PATCH /functions/{address}`**: Modify a function. Addressable only by address. Payload can contain:
  - `name`: New function name.
  - `signature`: Full C-style function prototype string (e.g., `void my_func(int p1, char * p2)`).
    - **This is the primary mechanism to set or change a function's return type and parameter types.**
      Provide the complete prototype — Ghidra's `FunctionSignatureParser` applies the return type,
      parameter names, and parameter types atomically. Struct pointer return types and nested struct
      parameters are fully supported (the struct must already exist in the type database).
    - Example: `"some_struct * clear_some_struct(some_struct input, bool check_empty)"` sets:
      - Return type → `some_struct *`
      - Parameter 0 → name `input`, type `some_struct`
      - Parameter 1 → name `check_empty`, type `bool`
    - Signature failures return the parser or type-system rejection reason when available.
    - A trailing `...` sets the variadic flag; a fixed prototype clears it. Omitting a
      calling convention preserves the function's existing convention.
  - `comment`: Set/update the function's primary comment.
  ```json
  // Example PATCH payload — rename and retype a function in one request
  {
    "name": "clear_some_struct",
    "signature": "some_struct * clear_some_struct(some_struct input, bool check_empty)"
  }
  ```
  ```json
  // Example Response
  {
    "success": true,
    "result": {
      "name": "clear_some_struct",
      "address": "0x401234",
      "signature": "some_struct * clear_some_struct(some_struct input, bool check_empty)",
      "returnType": "some_struct *",
      "parameters": [
        { "name": "input", "dataType": "some_struct", "ordinal": 0 },
        { "name": "check_empty", "dataType": "bool", "ordinal": 1 }
      ]
    }
  }
  ```
- **`DELETE /functions/{address}`**: Delete the function definition at the specified address.

- **`GET /functions/{address}/properties`** and **`PATCH /functions/{address}/properties`**:
  Read or update function properties. The same routes support
  `/functions/by-name/{name}/properties`. PATCH accepts one or more of:
  - `external_entry_point` (boolean): add or remove the native program entry-point flag.
    This is distinct from `isExternal`, which identifies imported functions.
  - `variadic` (boolean): set or clear the function's `...` flag.
  - `calling_convention` (string): a convention supported by the program's compiler
    specification, or `default` to select its default convention.

  Omitted properties are preserved, and all supplied properties are validated before
  applying them in one transaction. Normal GUI-edit and analysis-busy guards apply.
  The response contains function details, including `externalEntryPoint`, `variadic`,
  and `callingConvention`; these fields are also returned by normal function queries.
  The MCP equivalent is `functions_set_properties(address="0x401000",
  external_entry_point=True, variadic=True, calling_convention="default", port=8192)`.
  Supply either `address` or `name`. For example:
  ```json
  {"external_entry_point": true, "variadic": false, "calling_convention": "default"}
  ```

- **`GET /functions/at?address={addr}`** and **`GET /functions/at/{addr}`**: Convenience look-up that returns the function that starts at or contains the given address. Useful when you only have an interior address (e.g., instruction site) and want the owning function.
  ```json
  // Example Response for GET /functions/at/0x401050
  {
    "id": "req-func-at",
    "instance": "http://localhost:8192",
    "success": true,
    "result": {
      "name": "main",
      "address": "0x401000",
      "signature": "int main(int argc, char** argv)",
      "returnType": "int",
      "callingConvention": "__cdecl",
      "namespace": "Global",
      "isExternal": false,
      "parameters": [
        { "name": "argc", "dataType": "int", "ordinal": 0, "storage": "stack" },
        { "name": "argv", "dataType": "char **", "ordinal": 1, "storage": "stack" }
      ]
    },
    "_links": {
      "self": { "href": "/functions/at/0x401050" },
      "by_address": { "href": "/functions/0x401000" },
      "by_name": { "href": "/functions/by-name/main" },
      "decompile": { "href": "/functions/0x401000/decompile" },
      "disassembly": { "href": "/functions/0x401000/disassembly" },
      "program": { "href": "/program" }
    }
  }
  ```

#### Function Sub-Resources

- **`GET /functions/{address}/decompile`**: Get decompiled C-like code for the function.
  - Query Parameters:
    - `?syntax_tree=true`: Include the decompiler's internal syntax tree (JSON).
    - `?style=[style_name]`: Apply a specific decompiler simplification style (e.g., `normalize`, `paramid`).
    - `?timeout=[seconds]`: Set a timeout for the decompilation process.
  ```json
  // Example Response Fragment (without syntax tree)
  "result": {
    "address": "0x4010a0",
    "ccode": "int process_data(char *param_1, int param_2)\n{\n  // ... function body ...\n  return result;\n}\n"
  }
  ```
- **`GET /functions/{address}/disassembly`**: Get assembly listing for the function. Supports pagination (`?offset=`, `?limit=`).
  ```json
  // Example Response Fragment
  "result": [
    { "address": "0x4010a0", "mnemonic": "PUSH", "operands": "RBP", "bytes": "55" },
    { "address": "0x4010a1", "mnemonic": "MOV", "operands": "RBP, RSP", "bytes": "4889E5" }
  ]
  ```
- **`GET /functions/{address}/variables`**: List local variables defined within the function. Supports searching by name.
  ```json
  // Example Response
  "result": [
    {
      "name": "param_1",
      "dataType": "char *",
      "storage": "stack",
      "ordinal": 0,
      "address": "0x4010a8"
    },
    {
      "name": "local_flag",
      "dataType": "int",
      "storage": "stack",
      "ordinal": 1,
      "address": "0x4010b0"
    }
  ]
  ```
- **`PATCH /functions/{address}/variables/{variable_name}`**: Modify a local variable (rename, change type).
  - Request Payload fields:
    - `name`: New variable name (optional).
    - `data_type`: New data type name to apply (optional).
  - At least one of `name` or `data_type` is required.
  - Returns `404 DATATYPE_NOT_FOUND` if the requested data type cannot be resolved.
  ```json
  // Example Request Payload
  {
    "name": "packet_count",
    "data_type": "uint32_t"
  }

  // Example Response
  "result": {
    "name": "packet_count",
    "dataType": "uint32_t",
    "address": "0x4010b0",
    "message": "Variable updated successfully"
  }
  ```
- **`PATCH /functions/{address}/variables/{variable_name}/struct`**: Apply a struct type to a function variable.
  ```json
  // Example Request Payload
  {
    "struct_name": "NetworkPacket",
    "as_pointer": true,
    "new_name": "packet_ptr"
  }

  // Example Response
  "result": {
    "name": "packet_ptr",
    "dataType": "NetworkPacket *",
    "address": "0x4010a8",
    "message": "Struct applied to variable successfully"
  }
  ```
- **`PATCH /functions/by-name/{name}/variables/{variable_name}/struct`**: Name-based variant of the same operation.
  - Request Payload fields:
    - `struct_name`: Struct type name to apply (required).
    - `as_pointer`: Apply as `struct*` when `true`, or as value type when `false` (optional, default: `true`).
    - `new_name`: Rename variable while applying struct type (optional).
  - Returns `404 STRUCT_NOT_FOUND` if the struct type cannot be resolved.
  ```json
  // Example Request Payload
  {
    "struct_name": "NetworkPacket",
    "as_pointer": false,
    "new_name": "packet_value"
  }
  ```
- **`GET /functions/{address}/comments`**: Get comment information at function scope and entry point. Returns `plate`, `decompiler_comment`, `disassembly_comment`, and `eol_comment`.
  ```json
  // Example Response
  "result": {
    "plate": "Main processing routine",
    "decompiler_comment": "Handles packet parsing and dispatch.",
    "disassembly_comment": "Entry comment for disassembly.",
    "eol_comment": "Return value is status code."
  }
  ```
- **`PATCH /functions/{address}/comments`**: Set one or more comment types for a function.
  - Request Payload fields (all optional, at least one required):
    - `plate`: Function plate comment.
    - `decompiler_comment`: Pre-comment at function entry (decompiler-friendly).
    - `disassembly_comment`: EOL comment at function entry.
    - `eol_comment`: Alias for setting EOL comment at function entry.
  ```json
  // Example Request Payload
  {
    "plate": "Packet processing entry",
    "eol_comment": "Returns zero on success"
  }

  // Example Response
  "result": {
    "address": "0x4010a0",
    "message": "Comments updated successfully"
  }
  ```
- **`DELETE /functions/{address}/comments`**: Clear comments for a function.
  - Query Parameters:
    - `?type=[all|plate|decompiler|disassembly|eol]` (default: `all`)
  ```json
  // Example Request
  DELETE /functions/0x4010a0/comments?type=eol

  // Example Response
  "result": {
    "address": "0x4010a0",
    "message": "EOL comments cleared"
  }
  ```
- **`GET /functions/{address}/callers`**: List functions that call the specified function. Supports pagination (`?offset=`, `?limit=`).
  ```json
  // Example Response
  "result": [
    { "name": "dispatch_packet", "address": "0x401020" },
    { "name": "handle_input", "address": "0x401080" }
  ]
  ```
- **`GET /functions/{address}/callees`**: List functions called by the specified function. Supports pagination (`?offset=`, `?limit=`).
  ```json
  // Example Response
  "result": [
    { "name": "parse_header", "address": "0x401100" },
    { "name": "compute_checksum", "address": "0x401140" }
  ]
  ```
- **`GET /functions/{address}/hash`**: Compute a normalized SHA-256 hash for the function body, suitable for cross-binary matching where raw addresses may differ.
  ```json
  // Example Response
  "result": {
    "name": "process_data",
    "address": "0x4010a0",
    "algorithm": "SHA-256",
    "hash": "e3b0c44298fc1c149afbf4c8996fb924..."
  }
  ```

### 5. Symbols & Labels

Represents named locations (functions, data, labels).

- **`GET /symbols`**: List all symbols in the program. Supports searching (by name/address/regex) and pagination. Can filter by type (`?type=function`, `?type=data`, `?type=label`).
  ```json
  // Example Response
  "result": [
    { "address": "0x00401234", "name": "data_buffer", "type": "data" },
    { "address": "0x00402000", "name": "main", "type": "function" }
  ]
  ```
- **`POST /symbols`**: Create or rename a symbol at a specific address. Requires `address` and `name` in the payload. If a symbol exists, it's renamed; otherwise, a new label is created.
  ```json
  // Example Request Payload
  {
    "address": "0x00401234",
    "name": "packet_buffer"
  }

  // Example Response
  "result": {
    "address": "0x00401234",
    "name": "packet_buffer",
    "namespace": "",
    "message": "Symbol created successfully"
  }
  ```
- **`GET /symbols/{address}`**: Get details of the symbol at the specified address.
  ```json
  // Example Response
  "result": {
    "address": "0x00401234",
    "name": "data_buffer",
    "type": "data",
    "namespace": "",
    "isPrimary": true
  }
  ```
- **`PATCH /symbols/{address}`**: Modify properties of the symbol (e.g., set as primary, change namespace). Payload specifies changes.
  ```json
  // Example Request Payload
  {
    "name": "packet_buffer",
    "namespace": "global",
    "isPrimary": true
  }

  // Example Response
  "result": {
    "address": "0x00401234",
    "name": "packet_buffer",
    "namespace": "global",
    "isPrimary": true,
    "message": "Symbol updated successfully"
  }
  ```
- **`DELETE /symbols/{address}`**: Remove the symbol at the specified address.
  ```json
  // Example Request
  DELETE /symbols/0x00401234

  // Example Response
  "result": {
    "address": "0x00401234",
    "message": "Symbol deleted successfully"
  }
  ```

### 6. Data

Represents defined data items in memory.

- **`GET /data`**: List defined data items. Supports searching (by name/address/regex) and pagination. Can filter by type (`?type=string`, `?type=dword`, etc.).
  ```json
  // Example Response
  "result": [
    { "address": "0x00401234", "dataType": "int", "size": 4, "name": "counter" },
    { "address": "0x00402000", "dataType": "string", "size": 16, "name": "packet_buffer" }
  ]
  ```
- **`POST /data`**: Define a new data item. Requires `address`, `type`, and optionally `size` or `length` in the payload.
  ```json
  // Example Request Payload
  {
    "address": "0x00401234",
    "type": "int"
  }

  // Example Response
  "result": {
    "address": "0x00401234",
    "dataType": "int",
    "size": 4,
    "message": "Data created successfully"
  }
  ```
- **`POST /data/region`**: Create a typed data region at the specified address. Requires `address`, `type`, and `size`. Optionally accepts `name` to label the start of the region.
  ```json
  // Example Request Payload
  {
    "address": "0x00402000",
    "type": "char",
    "size": 64,
    "name": "packet_buffer"
  }

  // Example Response
  "result": {
    "address": "0x00402000",
    "dataType": "char",
    "size": 64,
    "name": "packet_buffer",
    "message": "Data region created successfully"
  }
  ```
- **`GET /data/{address}`**: Get details of the data item at the specified address (type, size, value representation).
  ```json
  // Example Response
  "result": {
    "address": "0x00401234",
    "dataType": "int",
    "size": 4,
    "value": "0x00000000",
    "name": "counter"
  }
  ```
- **`PATCH /data/{address}`**: Modify a data item (e.g., change `name`, `type`, `size`, `comment`). Payload specifies changes.
  ```json
  // Example Request Payload
  {
    "type": "char *",
    "size": 16,
    "name": "packet_label"
  }

  // Example Response
  "result": {
    "address": "0x00401238",
    "dataType": "char *",
    "size": 16,
    "name": "packet_label",
    "message": "Data item updated successfully"
  }
  ```
- **`DELETE /data/{address}`**: Undefine the data item at the specified address.
  ```json
  // Example Request
  DELETE /data/0x00401234

  // Example Response
  "result": {
    "address": "0x00401234",
    "message": "Data item deleted successfully"
  }
  ```

### 6.1 Strings

Provides access to string data in the binary.

- **`GET /strings`**: List all defined strings in the binary. Supports pagination and filtering.
  - Query Parameters:
    - `?offset=[int]`: Number of strings to skip (default: 0).
    - `?limit=[int]`: Maximum number of strings to return (default: 2000).
    - `?filter=[string]`: Only include strings containing this substring (case-insensitive).
  ```json
  // Example Response
  "result": [
    {
      "address": "0x00401234",
      "value": "Hello, world!",
      "length": 14,
      "type": "string",
      "name": "aHelloWorld"
    },
    {
      "address": "0x00401250",
      "value": "Error: could not open file",
      "length": 26,
      "type": "string",
      "name": "aErrorCouldNotO"
    }
  ],
  "_links": {
    "self": { "href": "/strings?offset=0&limit=10" },
    "next": { "href": "/strings?offset=10&limit=10" }
  }
  ```

### 6.2 Structs

Provides functionality for creating and managing struct (composite) data types. The listing endpoint also includes enum data types for convenient discovery.

- **`GET /structs`**: List struct and enum data types in the program. Supports pagination and filtering.
  - Query Parameters:
    - `?offset=[int]`: Number of structs to skip (default: 0).
    - `?limit=[int]`: Maximum number of structs to return (default: 100).
    - `?category=[string]`: Filter by category path (e.g. "/winapi").
  ```json
  // Example Response
  "result": [
    {
      "name": "MyStruct",
      "path": "/custom/MyStruct",
      "size": 16,
      "isEnum": false,
      "numFields": 4,
      "category": "/custom",
      "description": "Custom data structure"
    },
    {
      "name": "REGION",
      "path": "/windows/REGION",
      "size": 4,
      "isEnum": true,
      "numValues": 6,
      "category": "/windows",
      "description": ""
    }
  ],
  "_links": {
    "self": { "href": "/structs?offset=0&limit=100" },
    "program": { "href": "/program" }
  }
  ```

- **`GET /structs?name={type_name}`**: Get detailed information about a specific struct or enum.

  Response shape depends on type:
  - Struct: includes `numFields`, `fields`, and `isEnum: false`.
  - Enum: includes `numValues`, `values`, and `isEnum: true`.
  ```json
  // Example Response for GET /structs?name=MyStruct
  "result": {
    "name": "MyStruct",
    "path": "/custom/MyStruct",
    "size": 16,
    "isEnum": false,
    "category": "/custom",
    "description": "Custom data structure",
    "numFields": 4,
    "fields": [
      {
        "name": "id",
        "offset": 0,
        "length": 4,
        "type": "int",
        "typePath": "/int",
        "comment": "Unique identifier"
      },
      {
        "name": "flags",
        "offset": 4,
        "length": 4,
        "type": "dword",
        "typePath": "/dword",
        "comment": ""
      },
      {
        "name": "data_ptr",
        "offset": 8,
        "length": 4,
        "type": "pointer",
        "typePath": "/pointer",
        "comment": "Pointer to data"
      },
      {
        "name": "size",
        "offset": 12,
        "length": 4,
        "type": "uint",
        "typePath": "/uint",
        "comment": ""
      }
    ]
  },
  "_links": {
    "self": { "href": "/structs?name=MyStruct" },
    "structs": { "href": "/structs" },
    "program": { "href": "/program" }
  }
  ```

  ```json
  // Example Response for GET /structs?name=REGION
  "result": {
    "name": "REGION",
    "path": "/windows/REGION",
    "size": 4,
    "isEnum": true,
    "category": "/windows",
    "description": "",
    "numValues": 6,
    "values": [
      { "name": "MEM_PRIVATE", "value": 131072 },
      { "name": "MEM_MAPPED", "value": 262144 },
      { "name": "MEM_IMAGE", "value": 16777216 }
    ]
  },
  "_links": {
    "self": { "href": "/structs?name=REGION" },
    "structs": { "href": "/structs" },
    "program": { "href": "/program" }
  }
  ```

- **`POST /structs/create`**: Create a new struct data type.
  - Request Payload:
    - `name`: Name for the new struct (required).
    - `category`: Category path (optional, defaults to root).
    - `description`: Description for the struct (optional).
  ```json
  // Example Request Payload
  {
    "name": "NetworkPacket",
    "category": "/network",
    "description": "Network packet structure"
  }

  // Example Response
  "result": {
    "name": "NetworkPacket",
    "path": "/network/NetworkPacket",
    "category": "/network",
    "size": 0,
    "message": "Struct created successfully"
  }
  ```

- **`POST /structs/addfield`**: Add a field to an existing struct.
  - Request Payload:
    - `struct`: Name of the struct to modify (required).
    - `fieldName`: Name for the new field (required).
    - `fieldType`: Data type for the field (required, e.g. "int", "char", "pointer").
    - `offset`: Specific offset to insert field (optional, appends to end if not specified).
    - `comment`: Comment for the field (optional).
  ```json
  // Example Request Payload
  {
    "struct": "NetworkPacket",
    "fieldName": "header",
    "fieldType": "dword",
    "comment": "Packet header"
  }

  // Example Response
  "result": {
    "struct": "NetworkPacket",
    "fieldName": "header",
    "fieldType": "dword",
    "offset": 0,
    "length": 4,
    "structSize": 4,
    "message": "Field added successfully"
  }
  ```

- **`POST /structs/updatefield`**: Update an existing field in a struct (rename, change type, or modify comment).
  - Request Payload:
    - `struct`: Name of the struct to modify (required).
    - `fieldOffset` OR `fieldName`: Identify the field to update (one required).
    - `newName`: New name for the field (optional).
    - `newType`: New data type for the field (optional).
    - `newComment`: New comment for the field (optional).
    - At least one of `newName`, `newType`, or `newComment` must be provided.
  ```json
  // Example Request Payload - rename a field
  {
    "struct": "NetworkPacket",
    "fieldName": "header",
    "newName": "packet_header",
    "newComment": "Updated packet header field"
  }

  // Example Request Payload - change type by offset
  {
    "struct": "NetworkPacket",
    "fieldOffset": 0,
    "newType": "qword"
  }

  // Example Response
  "result": {
    "struct": "NetworkPacket",
    "offset": 0,
    "originalName": "header",
    "originalType": "dword",
    "originalComment": "Packet header",
    "newName": "packet_header",
    "newType": "dword",
    "newComment": "Updated packet header field",
    "length": 4,
    "message": "Field updated successfully"
  }
  ```

- **`POST /structs/delete`**: Delete a struct data type.
  - Request Payload:
    - `name`: Name of the struct to delete (required).
  ```json
  // Example Request Payload
  {
    "name": "NetworkPacket"
  }

  // Example Response
  "result": {
    "name": "NetworkPacket",
    "path": "/network/NetworkPacket",
    "category": "/network",
    "message": "Struct deleted successfully"
  }
  ```

### 6.3 Data Types

Provides functionality for listing and creating custom data types managed by Ghidra's data type manager.

- **`GET /datatypes`**: List data types. Supports pagination and filtering.
  - Query Parameters:
    - `?name=[full_name]`: Return a single data type by exact name match.
    - `?query=[string]`: Search data types by substring match.
    - `?exact=true`: When combined with `query`, require an exact match and return `404` when absent.
    - `?offset=[int]`: Number of data types to skip (default: 0).
    - `?limit=[int]`: Maximum number of data types to return (default: 100).
    - `?category=[string]`: Filter by category path substring (e.g. `/winapi`).
    - `?kind=[struct|enum|union]`: Filter by data type kind.

  When `name` is provided, the response `result` is a single object instead of a paginated list.
  When `query` is provided, the response `result` is a filtered list. If `exact=true` and no match exists, the endpoint returns `404 RESOURCE_NOT_FOUND`.

  ```json
  // Example Response for GET /datatypes?name=MyStruct
  "result": {
    "name": "MyStruct",
    "displayName": "MyStruct",
    "category": "/custom",
    "length": 16,
    "kind": "struct",
    "numComponents": 4
  },
  "_links": {
    "self": { "href": "/datatypes?name=MyStruct" },
    "datatypes": { "href": "/datatypes" }
  }
  ```

  ```json
  // Example Response
  "result": [
    {
      "name": "MyStruct",
      "displayName": "MyStruct",
      "category": "/custom",
      "length": 16,
      "kind": "struct",
      "numComponents": 4
    },
    {
      "name": "ErrorCode",
      "displayName": "ErrorCode",
      "category": "/custom",
      "length": 4,
      "kind": "enum",
      "numValues": 12
    }
  ],
  "_links": {
    "self": { "href": "/datatypes" },
    "create_struct": { "href": "/datatypes/struct", "method": "POST" },
    "create_enum": { "href": "/datatypes/enum", "method": "POST" },
    "create_union": { "href": "/datatypes/union", "method": "POST" }
  }
  ```

- **`POST /datatypes/struct`**: Create a new structure data type.
  - Request Payload:
    - `name`: Name for the struct (required).
    - `category`: Category path (optional, defaults to `/`).
    - `fields`: Optional field definition array. Currently accepted but not yet applied.
  ```json
  // Example Request Payload
  {
    "name": "NetworkHeader",
    "category": "/network",
    "fields": [
      { "name": "magic", "type": "dword", "size": 4 }
    ]
  }

  // Example Response
  "result": {
    "name": "NetworkHeader",
    "category": "/network",
    "length": 0,
    "kind": "struct"
  }
  ```

- **`POST /datatypes/enum`**: Create a new enum data type.
  - Request Payload:
    - `name`: Name for the enum (required).
    - `category`: Category path (optional, defaults to `/`).
    - `size`: Enum storage size in bytes (optional, defaults to `4`).
    - `values`: Optional key/value enum members. Currently accepted but not yet applied.
  ```json
  // Example Request Payload
  {
    "name": "StatusCode",
    "category": "/network",
    "size": 4,
    "values": {
      "OK": 0,
      "ERROR": 1
    }
  }

  // Example Response
  "result": {
    "name": "StatusCode",
    "category": "/network",
    "length": 4,
    "kind": "enum"
  }
  ```

- **`POST /datatypes/union`**: Create a new union data type.
  - Request Payload:
    - `name`: Name for the union (required).
    - `category`: Category path (optional, defaults to `/`).
    - `fields`: Optional field definition array. Currently accepted but not yet applied.
  ```json
  // Example Request Payload
  {
    "name": "ScalarValue",
    "category": "/types",
    "fields": [
      { "name": "asInt", "type": "int" },
      { "name": "asFloat", "type": "float" }
    ]
  }

  // Example Response
  "result": {
    "name": "ScalarValue",
    "category": "/types",
    "length": 0,
    "kind": "union"
  }
  ```

### 7. Memory Segments

Represents memory blocks/sections defined in the program.

- **`GET /segments`**: List all memory segments (e.g., `.text`, `.data`, `.bss`).
- **`GET /segments/{segment_name}`**: Get details for a specific segment (address range, permissions, size).

### 8. Memory Access

Provides raw memory access.

- **`GET /memory/{address}`**: Read bytes from memory.
  - Query Parameters:
    - `?length=[bytes]`: Number of bytes to read (required, max limit applies).
    - `?format=[hex|base64|string]`: How to encode the returned bytes (default: hex).
  ```json
  // Example Response Fragment for GET /programs/proj%3A%2Ffile.bin/memory/0x402000?length=16&format=hex
  "result": {
    "address": "0x402000",
    "length": 16,
    "format": "hex",
    "bytes": "48656C6C6F20576F726C642100000000" // "Hello World!...."
  }
  ```
- **`PATCH /memory/{address}`**: Write bytes to memory. Requires `bytes` (in specified `format`) and `format` in the payload. Use with extreme caution.
- **`PUT /memory/{address}`**: Alternative write method with the same request/response shape as `PATCH /memory/{address}`.

- **`POST /memory/write`** (also accepts **`PUT`** and **`PATCH`**): Compatibility alias for memory writes when the caller sends the address in the request body instead of the path.
  - Request Payload:
    - `address` (required): Target memory address.
    - `bytes` or `bytes_data` (required): Bytes to write.
    - `format` (optional, default `hex`): One of `hex`, `base64`, or `string`.
  ```json
  // Example Request
  {
    "address": "0x00401000",
    "bytes": "90909090",
    "format": "hex"
  }
  ```

- **`GET /memory/blocks`**: List memory blocks with address ranges and permission flags.
- **`POST /memory/blocks`**: Create a new named memory block mapping.
  - Request Payload:
    - `name` (required): Block/mapping name.
    - `address` (required): Start address.
    - `size` (required): Block size in bytes.
    - `readable` (optional, default `true`): Read permission.
    - `writable` (optional, default `false`): Write permission.
    - `executable` (optional, default `false`): Execute permission.
    - `initialized` (optional, default `false`): Create initialized block.
  ```json
  // Example Request
  {
    "name": "devicename",
    "address": "0xF0000000",
    "size": "4096",
    "readable": "true",
    "writable": "true",
    "executable": "false",
    "initialized": "false"
  }

  // Example Response
  {
    "success": true,
    "result": {
      "name": "devicename",
      "start": "f0000000",
      "end": "f0000fff",
      "size": 4096,
      "permissions": "rw--",
      "isInitialized": false,
      "isLoaded": true,
      "isMapped": false
    },
    "_links": {
      "self": { "href": "/memory/blocks" },
      "memory": { "href": "/memory" },
      "segments": { "href": "/segments" }
    }
  }
  ```

- **`POST /memory/map`**: Compatibility alias for `POST /memory/blocks` with the same request and response shape.
- **`DELETE /memory/blocks/{identifier}`**: Delete a memory block by start address (e.g. `0x10000000`) or by block name.
  ```json
  // Example Response
  {
    "success": true,
    "result": {
      "deleted": true,
      "name": "test_block",
      "start": "10000000",
      "end": "100003ff",
      "size": 1024
    }
  }
  ```

- **`POST /memory/{address}/background-color`** (or **`PATCH`**): Set a background color for a specific address.
  - Request Payload:
    - `color` (required): Color value in one of these formats: `#RRGGBB`, `RRGGBB`, `#AARRGGBB`, `AARRGGBB`, a `java.awt.Color` constant (e.g. `YELLOW`), or a fully-qualified color constant (e.g. `java.awt.Color.YELLOW`).
  ```json
  // Example Request
  {
    "color": "#FFF59D"
  }

  // Example Response
  {
    "success": true,
    "result": {
      "address": "0x401000",
      "color": "#FFF59D",
      "alpha": 255
    },
    "_links": {
      "self": { "href": "/memory/0x401000/background-color" },
      "clearAll": { "href": "/memory/background-colors" }
    }
  }
  ```

- **`DELETE /memory/{address}/background-color`**: Remove the background color at one address.

- **`POST /memory/background-colors`** (or **`PATCH`**): Set the same background color for multiple addresses.
  - Request Payload:
    - `addresses` (required): Array of addresses (`["0x401000", "0x401010"]`) or numeric values (`[4198400, 4198416]`).
    - `color` (required): Same formats as above.
  ```json
  // Example Request
  {
    "addresses": ["0x401000", "0x401010", "0x401020"],
    "color": "java.awt.Color.YELLOW"
  }

  // Example Response
  {
    "success": true,
    "result": {
      "addresses": ["0x401000", "0x401010", "0x401020"],
      "count": 3,
      "color": "#FFFF00",
      "alpha": 255
    },
    "_links": {
      "self": { "href": "/memory/background-colors" }
    }
  }
  ```

- **`DELETE /memory/background-colors`**: Remove all background colors in the current program.
  ```json
  // Example Response
  {
    "success": true,
    "result": {
      "cleared": true,
      "scope": "all"
    },
    "_links": {
      "self": { "href": "/memory/background-colors" }
    }
  }
  ```

### 9. Cross-References (XRefs)

Provides information about references to/from addresses.

- **`GET /xrefs`**: Search for cross-references. Supports pagination.
  - Query Parameters (at least one required):
    - `?to_addr=[address]`: Find references *to* this address.
    - `?from_addr=[address]`: Find references *from* this address or within the function/data at this address.
    - `?type=[CALL|READ|WRITE|DATA|POINTER|...]`: Filter by reference type.
- **`GET /functions/{address}/xrefs`**: Convenience endpoint, equivalent to `GET /xrefs?to_addr={address}` and potentially `GET /xrefs?from_addr={address}` combined or linked.

### 10. Analysis

Provides access to Ghidra's analysis results.

- **`GET /analysis`** or **`GET /analysis/status`**: Get actual analysis job status. A stored analyzed flag is separate from a running job; failures include an `error` string in the result.
  ```json
  {
    "result": {
      "programName": "mybinary.exe",
      "isAnalyzing": false,
      "analysisComplete": true
    }
  }
  ```

- **`POST /analysis`** or **`POST /analysis/run`**: Start analysis with the program's stored analyzer configuration. Body `{ "background": true }` returns after scheduling; `{ "background": false }` waits on the request worker. Analysis of a GUI-owned program returns `409 PROGRAM_IN_GUI`; use a background copy. Per-request analyzer configuration is not implemented. The by-ID `/programs/{encoded_id}/analysis`, `/analysis/run`, and `/analysis/status` resources use the same execution and status path.
  ```json
  {
    "result": {
      "started": true,
      "background": true,
      "programName": "mybinary.exe",
      "isAnalyzing": true,
      "analysisComplete": false
    }
  }
  ```

- **`GET /analysis/callgraph`**: Retrieve the function call graph.
  - Query Parameters:
    - `?function=[function_name]`: Start the call graph from this function (default: entry point).
    - `?max_depth=[int]`: Maximum depth of the call graph (default: 3).
  ```json
  // Example Response
  "result": {
    "root": "main",
    "root_address": "0x401000",
    "max_depth": 3,
    "nodes": [
      {
        "id": "0x401000",
        "name": "main",
        "address": "0x401000",
        "depth": 0,
        "_links": {
          "self": { "href": "/functions/0x401000" }
        }
      },
      // ... more nodes
    ],
    "edges": [
      {
        "from": "0x401000",
        "to": "0x401100",
        "type": "call",
        "call_site": "0x401050"
      },
      // ... more edges
    ]
  }
  ```

- **`GET /analysis/dataflow`**: Perform data flow analysis starting from a specific address.
  - Query Parameters:
    - `?address=[address]`: Starting address for data flow analysis (required).
    - `?direction=[forward|backward]`: Direction of data flow analysis (default: forward).
    - `?max_steps=[int]`: Maximum number of steps to analyze (default: 50).
  ```json
  // Example Response
  "result": {
    "start_address": "0x401050",
    "direction": "forward",
    "max_steps": 50,
    "steps": [
      {
        "address": "0x401050",
        "instruction": "MOV EAX, [RBP+0x8]",
        "description": "Starting point of data flow analysis"
      },
      // ... more steps
    ]
  }
  ```

### 11. Automation & Batch Sync

Provides automation-oriented endpoints for capability discovery and grouped transactional mutations.

- **`POST /transactions/run-batch`**: Execute multiple supported operations inside one outer program transaction.
  - Request Body:
    - `ops`: Array of operation objects. Each operation must include an `op` key.
    - `rollback_on_error`: When `true` (default), any failing operation aborts the batch and rolls back all prior changes.
  - Supported `op` values:
    - `ensure_memory_block`
    - `ensure_data`
    - `update_variable` or `functions_update_variable`
    - `apply_struct` or `functions_apply_struct`
  ```json
  {
    "ops": [
      {
        "op": "ensure_memory_block",
        "name": "ram",
        "address": "0x80000000",
        "size": 4096,
        "readable": true,
        "writable": true
      },
      {
        "op": "ensure_data",
        "address": "0x80000000",
        "type": "byte[16]",
        "label": "g_header"
      },
      {
        "op": "apply_struct",
        "function_address": "0x401000",
        "variable_id": "param:0:1234",
        "struct_name": "/types/header_t",
        "as_pointer": true
      }
    ],
    "rollback_on_error": true
  }
  ```
  ```json
  {
    "success": true,
    "result": {
      "operations": [
        {
          "index": 0,
          "op": "ensure_memory_block",
          "success": true,
          "result": {
            "name": "ram",
            "start": "0x80000000",
            "size": 4096,
            "action": "created"
          }
        },
        {
          "index": 1,
          "op": "ensure_data",
          "success": true,
          "result": {
            "address": "0x80000000",
            "action": "updated"
          }
        }
      ],
      "rollbackOnError": true,
      "rolledBack": false,
      "appliedCount": 2,
      "failedCount": 0
    }
  }
  ```



### 12. LLM Dossiers (v2.2+)

Aggregated endpoints designed exclusively to hand an LLM the complete "neighborhood" context in a single request, reducing the need for iterative API calls.

- **`GET /functions/{address}/dossier`**: Provides the function's own decompilation, the decompiled bodies of its callers and callees up to `depth`, and statically referenced strings/globals.
  - Query Parameters:
    - `?depth=[int]`: Walk depth for callers/callees (default: 1). Note that higher values exponentially increase payload size.
  ```json
  // Example Response Fragment
  "result": {
    "name": "check_license",
    "address": "0x4010a0",
    "signature": "int check_license(void)",
    "decompiled_code": "int check_license(void) { ... }",
    "referenced_strings": [
      { "address": "0x405000", "type": "string", "value": "License OK" }
    ],
    "referenced_globals": [
      { "address": "0x408000", "type": "int" }
    ],
    "neighbors": [
      {
         "relation": "caller",
         "depth": 1,
         "call_site": "0x400500",
         "name": "main",
         "address": "0x400000",
         "signature": "int main(void)",
         "decompiled_code": "int main(void) { ... }"
      }
    ]
  }
  ```

- **`GET /data/{address}/dossier`**: Provides information about a data element (struct instance, global variable, string) along with decompilation of functions that reference it.
  ```json
  // Example Response Fragment
  "result": {
    "address": "0x408000",
    "type": "undefined4",
    "length": 4,
    "value": "0",
    "name": "g_status",
    "xrefs": [
      {
         "from_address": "0x4010a3",
         "type": "WRITE",
         "function_name": "check_license",
         "decompiled_code": "int check_license(void) { ... g_status = 1; }"
      }
    ]
  }
  ```

## Design Considerations for AI Usage

- **Structured responses**: JSON format ensures predictable parsing by AI agents.
- **HATEOAS Links**: `_links` allow agents to discover available actions and related resources without hardcoding paths.
- **Address and Name Resolution**: Key elements like functions and symbols are addressable by both memory address and name where applicable.
- **Explicit Operations**: Actions like decompilation, disassembly, and analysis are distinct endpoints.
- **Pagination & Filtering**: Essential for handling potentially large datasets (symbols, functions, xrefs, disassembly).
- **Clear Error Reporting**: `success: false` and the `error` object provide actionable feedback.
- **No Injected Summaries**: The API should return raw or structured Ghidra data, leaving interpretation and summarization to the AI agent.

## Extracted PE imports

`POST /programs/import/pe` imports an extracted AArch64 PE32+ executable into the
open project without opening GUI tabs or changing the selected program. The
`saved_pe_import` capability identifies availability. MCP exposes this as
`programs_import_pe` (reconnect the Python bridge after installing a new tool).

Required JSON fields are `project` (expected project name), `folder` (absolute
project folder), `name`, `bytes` (base64 of the complete extracted PE file), and
`sha256`. Optional `metadata` is stored with the import's provenance. The MCP
argument for the payload is `bytes_base64`.

The native PE loader uses the preferred image base. Headers, section bytes,
permissions, and the entrypoint are checked, including after saving and reopening
the program. An entry function is seeded; full automatic analysis is not run.
The response includes `program_id`, `sha256`, `status` (`created` or `unchanged`),
`mapped_bytes_verified`, and the recorded metadata. Existing matching imports are
verified and reused. Conflicting or unmanaged programs are preserved with HTTP
409; there is no overwrite option. Invalid hashes, non-PE input, and unsupported
architectures return HTTP 400. Archives, compressed volumes, and ELF wrappers
must be extracted before calling this endpoint. The API does not infer runtime
load addresses or UEFI protocol relationships.

`tests/run_pe_import_integration.py` tests real supplied PE fixtures in a disposable
project, including reruns, hash/format rejection, and conflict preservation.

### Relocate a saved PE program

`POST /programs/import/pe/relocate` accepts `project`, `source` (absolute project
file path), destination `folder`, unchanged `name`, observed `file_id`, expected
`sha256`, and optional replacement `metadata`. Optional original PE `bytes`
(base64) override the original input retained in Ghidra. Without that field, the
endpoint reads the single original FileBytes record and verifies its SHA-256.

The endpoint verifies mapped bytes, moves the existing domain file, updates its
import provenance, saves, and verifies it again. File identity and user analysis
are preserved. Open/modified programs and destination conflicts return 409;
malformed paths, hashes, and PE data return 400. A repeated request whose source
has already moved verifies the matching destination file ID. Failures after a
move can leave the file at its destination; inspect before explicitly resuming.
No automatic mutation retries, program selection, or GUI changes are performed.
The bridge exposes this as `programs_relocate_pe`.

### Prune empty project folders

`POST /project/folders/prune-empty` accepts the expected `project`, an absolute
`path` other than `/`, and optional `recursive` (default false). It removes only
empty folders, returning their paths in `removed`. Files and occupied folders are
preserved. Missing folders are a successful no-op. The bridge exposes
`project_prune_empty_folders`; capability `prune_empty_project_folders` advertises
support. PE relocation is advertised as `saved_pe_relocation`.
