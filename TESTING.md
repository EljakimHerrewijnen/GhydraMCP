# Testing GhydraMCP

This document describes how to test the GhydraMCP plugin and bridge.

## Program loading and saving checks

Run the offline MCP/CLI checks without a running Ghidra instance:

```bash
python -m unittest discover -s tests -p test_program_commands.py -v
```

Run the Java lifecycle checks against a complete installed Ghidra runtime:

```bash
GHIDRA_HOME=/path/to/ghidra python3 scripts/test_program_lifecycle.py
```

These checks compile the plugin and tests, verify detached loading and consumer cleanup, exercise HTTP reads and mutations with a stub GUI service, check independent API selection, color targeting, analysis, batch rollback, busy transactions, GUI mutation opt-in and request isolation, deletion, and partial saveall failures, and save/reopen a real database. A paused mutation must leave Swing responsive. Check-in tests reject unsafe merge paths before invoking Ghidra. Projects and Ghidra settings are temporary; no running instance is modified. The tests under `tests/java` require runtime dependencies beyond the repository's compile-only JAR subset. They do not verify modal behavior in a live CodeBrowser or network operations against a connected shared server.

## Backend reload checks

The same lifecycle runner packages the loader/backend JARs and also tests live backend replacement over real HTTP sockets. Its Python interpreter needs the bridge dependencies (`mcp==1.6.0`, `requests`). Run the bridge unit checks separately:

```bash
python -m unittest discover -s tests -p test_plugin_updates.py -v
```

`BackendReloadChecks` verifies all-instance handover, rollback, persisted selection after coordinator restart, checksum/protocol rejection, authentication and browser rejection, failed preparation in a second tool, busy request and background-analysis drain, unchanged GUI selection and undo state, unsaved program ownership, native decompiler retirement/recreation, tool removal on Swing, and fallback after corrupting a staged test artifact. It changes actual backend bytecode and verifies the changed response. It also starts the Python bridge over MCP stdio and updates/rolls back within one client session. Fixtures, sockets, settings, projects, and tokens are isolated from the running Ghidra installation; the bridge fixture disables normal port discovery.

After reinstalling the loader, test in a live CodeBrowser using a separate newly built backend. A matching active SHA-256 is normally a no-op; `force=True` verifies reinstalling the current artifact and changes `active.generation` while retaining the previous distinct rollback artifact:

1. Reconnect the MCP client to the updated bridge and run `plugin_update_status`.
2. Open an independent background API program and leave an unsaved edit; keep a different GUI program and cursor selected.
3. Run `plugin_update` with the new backend JAR and poll `plugin_update_status` until the job finishes. Verify its active build/digest, API selection, unsaved edit, and unchanged GUI navigation.
4. Run `plugin_rollback`, poll again, then verify the same state and save/read-back through the restored backend.
5. With multiple CodeBrowsers, verify that every reported port serves the new/restored build. Exercise a long API analysis and a short drain deadline to verify busy failure without GUI dialogs.

The live GUI checks above remain manual; the automated checks use a stub GUI service inside the full headless Ghidra runtime.

## Prerequisites

- Python 3.11 or higher
- Ghidra with the GhydraMCP plugin installed and running
- The `requests` Python package (`pip install requests`)

## Running All Tests

The easiest way to run all tests is to use the test runner script:

```bash
python run_tests.py
```

This will run both the HTTP API tests and the MCP bridge tests and provide a summary of the results.

You can also run specific test suites:

```bash
# Run only the HTTP API tests
python run_tests.py --http

# Run only the MCP bridge tests
python run_tests.py --mcp
```

## HTTP API Tests

The `test_http_api.py` script tests the HTTP API exposed by the Java plugin. It verifies that the endpoints return the expected JSON structure and that the response format is consistent.

### Running the HTTP API Tests

1. Make sure Ghidra is running with the GhydraMCP plugin loaded
2. Run the tests:

```bash
python test_http_api.py
```

The tests will automatically skip if Ghidra is not running or if the plugin is not responding.

### What's Being Tested

- Basic connectivity to the plugin
- Response format and structure
- JSON structure consistency
- Required fields in responses
- Error handling

## MCP Bridge Tests

The `test_mcp_client.py` script tests the MCP bridge functionality using the MCP client library. It verifies that the bridge responds correctly to MCP requests and that the response format is consistent.

### Running the MCP Bridge Tests

1. Make sure Ghidra is running with the GhydraMCP plugin loaded
2. Run the tests:

```bash
python test_mcp_client.py
```

The test script will:
1. Connect to the bridge using the MCP client
2. Initialize the session
3. List the available tools
4. Call the list_instances tool
5. Call the discover_instances tool
6. Call the list_functions tool

### What's Being Tested

- MCP protocol communication
- Tool availability and structure
- Response format and structure
- JSON structure consistency
- Required fields in responses
- Proper initialization of the MCP session
- Ability to call tools and receive responses
- Mutating operations (tested by changing and reverting):
  - Function renaming
  - Comment addition/removal

## Troubleshooting

### HTTP API Tests

- If tests are skipped with "Ghidra server not running or not accessible", make sure Ghidra is running and the GhydraMCP plugin is loaded.
- If tests fail with connection errors, check that the plugin is listening on the expected port (default: 8192).

### MCP Bridge Tests

- If tests are skipped with "Failed to start MCP bridge process", check that the bridge script is executable and that all dependencies are installed.
- If tests fail with JSON parsing errors, check that the bridge is responding with valid JSON.

## Adding New Tests

### HTTP API Tests

To add a new test for an HTTP endpoint:

1. Add a new test method to the `GhydraMCPHttpApiTests` class
2. Use the `requests` library to make HTTP requests to the endpoint
3. Verify the response using assertions

Example:

```python
def test_new_endpoint(self):
    """Test the /new_endpoint endpoint"""
    response = requests.get(f"{BASE_URL}/new_endpoint")
    self.assertEqual(response.status_code, 200)
    
    # Verify response is valid JSON
    data = response.json()
    
    # Check required fields in the standard response format
    self.assertIn("success", data)
    self.assertTrue(data["success"])
    self.assertIn("timestamp", data)
    self.assertIn("port", data)
```

### MCP Bridge Tests

To add a new test for an MCP tool:

1. Add a new test method to the `MCPBridgeTests` class
2. Use the `send_mcp_request` method to send an MCP request to the bridge
3. Verify the response using assertions

Example:

```python
def test_new_tool(self):
    """Test the new_tool tool"""
    response = self.send_mcp_request("call_tool", {
        "name": "new_tool",
        "arguments": {
            "param1": "value1",
            "param2": "value2"
        }
    })
    
    # Check basic response structure
    self.assertIn("result", response)
    self.assertIn("content", response["result"])
    
    # Parse the content
    content = response["result"]["content"]
    self.assertIsInstance(content, list)
    self.assertGreaterEqual(len(content), 1)
```
