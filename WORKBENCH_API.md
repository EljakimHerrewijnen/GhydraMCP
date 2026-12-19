# Managed runtime contract

Start the packaged extension using Ghidra 12.0.4 and Java 21:

```sh
support/launch.sh fg jdk GhydraWorkbench 4G '-Djava.awt.headless=true -Duser.home=/state/ghidra/home -XX:ActiveProcessorCount=2' eu.starsong.ghidra.reload.HeadlessLauncher --state-dir /state/ghidra --token-file /state/ghidra/runtime.token --port 8192 --max-cpu 2
```

The extension retains its split layout: stable `lib/GhydraMCP.jar` and reloadable
`backend/GhydraMCP-backend.jar`. No repository or project is needed at startup.
The token file must be owner-only, non-symlink, and contain at least 32 bytes.
Bind defaults to `127.0.0.1`. `--bind` may override it for a private managed network.
`--generation UUID` permits the supervisor to assert its expected process identity.

`GET /workbench/status` is public and returns the ordinary `{success,result}`
envelope. Result includes `contractVersion:1`, `instanceId`, `generation`, `pid`,
`mode`, `startedAt`, `contextCount` and capability flags. Managed instance identity
persists in the state directory; generation changes on process/backend replacement.

All other managed requests require `Authorization: Bearer <token>` and
`X-Ghydra-Generation`. Ordinary API calls additionally require `X-Ghydra-Context`.
Unknown contexts and stale generations return 409 without executing the handler.
GUI legacy clients without either context header retain existing behavior.
Explicit GUI contexts use the tool's existing project and never select GUI tabs.

`GET /workbench/contexts` lists immutable contexts. `POST /workbench/contexts`
creates a context. The local fixture/operator form accepts `projectPath`,
`projectName`, and optional `programPath`; it requires the managed launcher option
`--allow-local-projects`. GUI contexts reject `projectPath`. Omit `programPath`
to browse with `GET /project/files`; program routes then fail `PROGRAM_REQUIRED`.
The response includes `contextId`, `instanceId`, `generation`, `projectName`,
`programPath`, `write` and `allowGuiEdits`.

Program contexts support function, variable, class, segment, symbol, namespace,
datatype, data, string, struct, memory, xref, program/project metadata and analysis
routes. Legacy target selection, import and lifecycle endpoints are denied in
explicit mode. Requests to each program are serialized. Capabilities include
`explicitContexts`, `snapshotRefresh`, `repositories` and `versionControl`.

`POST /workbench/connections` accepts `{id,host,port,username,password}`;
`GET /workbench/connections` lists non-secret connection state, and
`GET /workbench/connections/{id}/repositories` lists repository names. Credentials
are used only during explicit authentication. The managed harness owns credential
persistence. Connections reject changing the native user for an already-bound
server. GUI connections validate the existing project's exact server, port and
user; a repository binding must match that existing GUI project.

Repository context creation accepts `{id,connectionId,repository,programPath,write,
allowGuiEdits}`. The caller `id` is idempotent and rejects a different binding.
Projects persist under the managed state directory. Contexts without a program
can list project files. Write permission allows checkout; it does not itself grant
write access before native exclusive checkout.

A GUI context retains an already-open native program and observes its current
state without changing tabs. Otherwise a read context owns a snapshot. Responses
identify `view`, `snapshotVersion` and `snapshotModificationNumber`.
`POST /workbench/contexts/{contextId}/refresh` explicitly reopens the current saved
snapshot, or retains the currently-open GUI program. The broker refreshes read
contexts before browsing. Write contexts retain their live checkout and reject
refresh. Refresh never changes the selected GUI tab.

`DELETE /workbench/contexts/{contextId}` explicitly releases a context after the
broker fences active workers and revokes its edit grants. It rejects running
analysis, transactions, locked programs and unsaved changes. Successful release
removes the native consumer, caller-id mapping, review token and writer reservation;
it preserves the project, native checkout, saved edits and durable receipts. A
new conversation can then take ownership through a new context and explicit
checkout. Released context IDs fail closed. Capability `contextRelease:true`
advertises this lifecycle operation.

| POST route | Body | Behavior |
| --- | --- | --- |
| `/workbench/checkout` | `contextId` | Native exclusive checkout; one writer context per program |
| `/workbench/save` | `contextId` | Save the local checkout |
| `/workbench/review` | `contextId` | Save and compare against the checked-out repository version |
| `/workbench/checkin` | `contextId,reviewToken,comment` | Check in the exact reviewed state, retaining exclusive checkout |

Check-in additionally requires `X-Ghydra-User-Action: checkin`; the broker supplies
this header only for an explicit user action. Successful program transactions
save locally. Analysis captures the explicit context before running asynchronously.
Shutdown cancels and drains analysis before releasing project consumers. Unsaved
programs retain their consumers and attempt a recovery snapshot; opening a native
checkout with recovery data is refused until the user resolves it.

Review returns `reviewToken`, `revision`, `complete` and `summary`. Native diff
categories/ranges include bounded concrete before/after function signatures,
flags and variables, comments, symbols, bytes, code units and references; options
and datatype definitions are compared separately. Unsupported or truncated detail
sets `complete:false`, and native check-in rejects that review. There is no
counter-only approval fallback. The UI must also refuse incomplete review.

Review tokens bind the native checkout ID, base version and program modification
number. Changes or repository advancement invalidate the token. A durable receipt
is fsynced before native check-in; uncertain, malformed or unknown receipt state
blocks further mutations. Tokens cannot be replayed. There is no automatic merge,
recovery/discard, uncertain check-in retry or receipt-clear route. Check-in requires
closing a GUI-owned program first to prevent concurrent GUI edits invalidating its
review. GUI editing itself requires explicit `allowGuiEdits`.

Validation uses only disposable synthetic programs and a copied SDK:

```sh
GHIDRA_HOME=/path/to/ghidra JAVA_HOME=/path/to/java21 mvn -Pplugin-only -Dghidra.version=12.0.4 package
python3 tests/run_workbench_integration.py --ghidra-home /path/to/ghidra --java-home /path/to/java21
```

On hosts with exhausted inotify quota, the integration runner's optional
`--poll-command-queue` uses a fixture-only polling adapter for Ghidra Server's
administrative command queue. Authentication, database and version-control code
remain native. This adapter is never packaged or deployed. The fixture tests
binding isolation, native decompilation, password authentication, exclusive
checkout, conflict/stale review/replay gates, concrete differences, persistence,
receipt corruption and analysis shutdown. Actual GUI tabs are not exercised by
the headless fixture; its GUI adapter checks use a disposable native project.

Source-only image builds can disable Git metadata plugin resolution using
`-Dgit.metadata.phase=none -Drelease.label=workbench`; ordinary builds retain
Git metadata in the `initialize` phase.
