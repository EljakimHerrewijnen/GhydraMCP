#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "mcp==1.6.0",
#     "requests==2.32.3",
# ]
# ///
# GhydraMCP Bridge for Ghidra HATEOAS API - Optimized for MCP integration
# Provides namespaced tools for interacting with Ghidra's reverse engineering capabilities
import functools
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import signal
import stat
import sys
import threading
import time
from threading import Lock
from typing import Dict, List, Optional, Union, Any
from urllib.parse import quote, urlencode, urlparse

import requests
from mcp.server.fastmcp import FastMCP

# ================= Core Infrastructure =================

ALLOWED_ORIGINS = os.environ.get(
    "GHIDRA_ALLOWED_ORIGINS", "http://localhost").split(",")

active_instances: Dict[int, dict] = {}
instances_lock = Lock()
DEFAULT_GHIDRA_PORT = 8192
DEFAULT_GHIDRA_HOST = "localhost"
QUICK_DISCOVERY_RANGE = range(DEFAULT_GHIDRA_PORT, DEFAULT_GHIDRA_PORT+10)
FULL_DISCOVERY_RANGE = range(DEFAULT_GHIDRA_PORT, DEFAULT_GHIDRA_PORT+20)

BRIDGE_VERSION = "v2.3.0"
REQUIRED_API_VERSION = 2020

DEFAULT_TIMEOUT = int(os.environ.get("GHIDRA_TIMEOUT", "10"))

current_instance_port = DEFAULT_GHIDRA_PORT

instructions = """
GhydraMCP allows interacting with multiple Ghidra SRE instances. Ghidra SRE is a tool for reverse engineering and analyzing binaries, e.g. malware.

First, run `instances_list()` to see all available Ghidra instances (automatically discovers instances on the default host).
Then use `instances_use(port)` to set your working instance.

Use project_open_file to load and pin a background API target. Database edits to
programs already attached to a GUI return PROGRAM_IN_GUI by default. Use
programs_copy to work on an independent background copy. Only enable
instances_use(port, allow_gui_changes=True) when GUI changes are explicitly wanted.

Note: Use `instances_discover(host)` only if you need to scan a different host.

The API is organized into namespaces for different types of operations:
- instances_* : For managing Ghidra instances
- programs_* : Select API programs and save changes without changing GUI tabs
- functions_* : For working with functions
- data_* : For working with data items
- structs_* : For creating and managing struct data types
- memory_* : For memory access
- xrefs_* : For cross-references
- analysis_* : For program analysis
- classes_* : For listing classes and namespaces
- symbols_* : For symbols, imports, and exports
- segments_* : For memory segments/blocks
- namespaces_* : For namespace hierarchy
- variables_* : For global and local variables
- datatypes_* : For data type management
- get_capabilities : Discover supported sync and automation features
- run_batch : Execute supported mutations inside one Ghidra transaction
- plugin_update_status, plugin_update, plugin_rollback : Update all API backends
  in this Ghidra JVM without restarting Ghidra. Updates are asynchronous; poll
  plugin_update_status until the job succeeds or fails. Requests can return 503
  during the handover. Never automatically retry a database mutation.
"""

mcp = FastMCP("GhydraMCP", instructions=instructions)

ghidra_host = os.environ.get("GHIDRA_HYDRA_HOST", DEFAULT_GHIDRA_HOST)

# Helper function to get the current instance or validate a specific port
def _get_instance_port(port=None):
    """Internal helper to get the current instance port or validate a specific port"""
    port = port or current_instance_port
    # Validate that the instance exists and is active
    if port not in active_instances:
        # Try to register it if not found
        register_instance(port)
        if port not in active_instances:
            raise ValueError(f"No active Ghidra instance on port {port}")
    return port

# The rest of the utility functions (HTTP helpers, etc.) remain the same...
def get_instance_url(port: int) -> str:
    """Get URL for a Ghidra instance by port"""
    with instances_lock:
        if port in active_instances:
            return active_instances[port]["url"]

        if 8192 <= port <= 65535:
            register_instance(port)
            if port in active_instances:
                return active_instances[port]["url"]

        return f"http://{ghidra_host}:{port}"

def validate_origin(headers: dict) -> bool:
    """Validate request origin against allowed origins"""
    origin = headers.get("Origin")
    if not origin:
        # No origin header - allow (browser same-origin policy applies)
        return True

    # Parse origin to get scheme+hostname
    try:
        parsed = urlparse(origin)
        origin_base = f"{parsed.scheme}://{parsed.hostname}"
        if parsed.port:
            origin_base += f":{parsed.port}"
    except (ValueError, AttributeError):
        return False

    return origin_base in ALLOWED_ORIGINS

def _make_request(method: str, port: int, endpoint: str, params: dict = None,
                 json_data: dict = None, data: str = None,
                 headers: dict = None) -> dict:
    """Internal helper to make HTTP requests and handle common errors."""
    url = f"{get_instance_url(port)}/{endpoint}"

    # Set up headers according to HATEOAS API expected format
    request_headers = {
        'Accept': 'application/json',
        'X-Request-ID': f"mcp-bridge-{int(time.time() * 1000)}"
    }

    if headers:
        request_headers.update(headers)

    is_state_changing = method.upper() in ["POST", "PUT", "PATCH", "DELETE"]
    if is_state_changing:
        with instances_lock:
            allow_gui = active_instances.get(port, {}).get("allow_gui_changes", False)
        if allow_gui:
            params = {**(params or {}), "allowGui": "true"}
        check_headers = json_data.get("headers", {}) if isinstance(
            json_data, dict) else (headers or {})
        if not validate_origin(check_headers):
            return {
                "success": False,
                "error": {
                    "code": "ORIGIN_NOT_ALLOWED",
                    "message": "Origin not allowed for state-changing request"
                },
                "status_code": 403,
                "timestamp": int(time.time() * 1000)
            }
        if json_data is not None:
            request_headers['Content-Type'] = 'application/json'
        elif data is not None:
            request_headers['Content-Type'] = 'text/plain'

    try:
        response = requests.request(
            method,
            url,
            params=params,
            json=json_data,
            data=data,
            headers=request_headers,
            timeout=DEFAULT_TIMEOUT
        )

        try:
            parsed_json = response.json()

            # Add timestamp if not present
            if isinstance(parsed_json, dict) and "timestamp" not in parsed_json:
                parsed_json["timestamp"] = int(time.time() * 1000)

            # Check for HATEOAS compliant error response format and reformat if needed
            if not response.ok and isinstance(parsed_json, dict) and "success" in parsed_json and not parsed_json["success"]:
                # Check if error is in the expected HATEOAS format
                if "error" in parsed_json and not isinstance(parsed_json["error"], dict):
                    # Convert string error to the proper format
                    error_message = parsed_json["error"]
                    parsed_json["error"] = {
                        "code": f"HTTP_{response.status_code}",
                        "message": error_message
                    }

            return parsed_json

        except ValueError:
            if response.ok:
                return {
                    "success": False,
                    "error": {
                        "code": "NON_JSON_RESPONSE",
                        "message": "Received non-JSON success response from Ghidra plugin"
                    },
                    "status_code": response.status_code,
                    "response_text": response.text[:500],
                    "timestamp": int(time.time() * 1000)
                }
            else:
                return {
                    "success": False,
                    "error": {
                        "code": f"HTTP_{response.status_code}",
                        "message": f"Non-JSON error response: {response.text[:100]}..."
                    },
                    "status_code": response.status_code,
                    "response_text": response.text[:500],
                    "timestamp": int(time.time() * 1000)
                }

    except requests.exceptions.Timeout:
        return {
            "success": False,
            "error": {
                "code": "REQUEST_TIMEOUT",
                "message": "Request timed out"
            },
            "status_code": 408,
            "timestamp": int(time.time() * 1000)
        }
    except requests.exceptions.ConnectionError:
        return {
            "success": False,
            "error": {
                "code": "CONNECTION_ERROR",
                "message": f"Failed to connect to Ghidra instance at {url}"
            },
            "status_code": 503,
            "timestamp": int(time.time() * 1000)
        }
    except Exception as e:
        return {
            "success": False,
            "error": {
                "code": "UNEXPECTED_ERROR",
                "message": f"An unexpected error occurred: {str(e)}"
            },
            "exception": e.__class__.__name__,
            "timestamp": int(time.time() * 1000)
        }

def safe_get(port: int, endpoint: str, params: dict = None) -> dict:
    """Make GET request to Ghidra instance"""
    return _make_request("GET", port, endpoint, params=params)

def safe_put(port: int, endpoint: str, data: dict) -> dict:
    """Make PUT request to Ghidra instance with JSON payload"""
    headers = data.pop("headers", None) if isinstance(data, dict) else None
    return _make_request("PUT", port, endpoint, json_data=data, headers=headers)

def safe_post(port: int, endpoint: str, data: Union[dict, str]) -> dict:
    """Perform a POST request to a specific Ghidra instance with JSON or text payload"""
    headers = None
    json_payload = None
    text_payload = None

    if isinstance(data, dict):
        headers = data.pop("headers", None)
        json_payload = data
    else:
        text_payload = data

    return _make_request("POST", port, endpoint, json_data=json_payload, data=text_payload, headers=headers)

def safe_patch(port: int, endpoint: str, data: dict) -> dict:
    """Perform a PATCH request to a specific Ghidra instance with JSON payload"""
    headers = data.pop("headers", None) if isinstance(data, dict) else None
    return _make_request("PATCH", port, endpoint, json_data=data, headers=headers)

def safe_delete(port: int, endpoint: str) -> dict:
    """Perform a DELETE request to a specific Ghidra instance"""
    return _make_request("DELETE", port, endpoint)


def _resolve_function_address(name: str, port: int) -> Union[str, dict]:
    """Resolve function address by name using raw API response data."""
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Function name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    response = safe_get(port, f"functions/by-name/{quote(name)}")
    simplified = simplify_response(response)

    if not isinstance(simplified, dict):
        return {
            "success": False,
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "Unexpected function lookup response type"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not simplified.get("success", False):
        return simplified

    func_result = simplified.get("result", {})
    if not isinstance(func_result, dict):
        return {
            "success": False,
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "Unexpected function lookup result format"
            },
            "timestamp": int(time.time() * 1000)
        }

    resolved_address = func_result.get("address")
    if not resolved_address:
        return {
            "success": False,
            "error": {
                "code": "FUNCTION_NOT_FOUND",
                "message": f"Unable to resolve function address for name: {name}"
            },
            "timestamp": int(time.time() * 1000)
        }

    return resolved_address


def _parse_hex_address(address: str) -> Optional[int]:
    """Parse Ghidra-style address strings to integer offsets."""
    if not isinstance(address, str):
        return None

    raw = address.strip()
    if not raw:
        return None

    # Handle possible address space prefixes, e.g. ram:00401000
    if ":" in raw:
        raw = raw.split(":")[-1]

    if raw.lower().startswith("0x"):
        raw = raw[2:]

    try:
        return int(raw, 16)
    except ValueError:
        return None


# ================= Text Formatters =================
# Format API responses as plain text for efficient LLM consumption

def format_error(response: dict) -> str:
    """Format an error response as plain text"""
    if isinstance(response, dict) and "error" in response:
        err = response["error"]
        if isinstance(err, dict):
            return f"Error: {err.get('message', 'Unknown error')}"
        return f"Error: {err}"
    return "Error: Unknown error"


def format_functions_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format function list as plain text table"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Functions ({offset+1}-{offset+len(items)} of {total}):", ""]

    for fn in items:
        name = fn.get("name", "???")
        addr = fn.get("address", "???")
        sig = fn.get("signature", "")
        if len(sig) > 60:
            sig = sig[:57] + "..."
        lines.append(f"  {addr}  {name:<30}  {sig}")

    if offset + len(items) < total:
        lines.append(f"\n  ... {total - offset - len(items)} more (use offset={offset+limit})")

    return "\n".join(lines)


def format_function_info(response: dict, **kwargs) -> str:
    """Format single function info as plain text"""
    if not response.get("success", False):
        return format_error(response)

    fn = response.get("result", {})
    lines = [
        f"Function: {fn.get('name', '???')}",
        f"Address:  {fn.get('address', '???')}",
        f"Signature: {fn.get('signature', 'unknown')}",
    ]

    if fn.get("entryPoint"):
        lines.append(f"Entry:    {fn.get('entryPoint')}")
    if fn.get("returnType"):
        lines.append(f"Returns:  {fn.get('returnType')}")
    if "externalEntryPoint" in fn:
        lines.append(f"External entry: {str(fn['externalEntryPoint']).lower()}")
    if "variadic" in fn:
        lines.append(f"Variadic: {str(fn['variadic']).lower()}")
    if fn.get("callingConvention"):
        lines.append(f"Calling convention: {fn['callingConvention']}")

    params = fn.get("parameters", [])
    if params:
        lines.append(f"Parameters ({len(params)}):")
        for p in params:
            lines.append(f"  {p.get('dataType', '?')} {p.get('name', '?')}")

    local_vars = fn.get("localVariables", [])
    if local_vars:
        lines.append(f"Local variables ({len(local_vars)}):")
        for v in local_vars[:10]:
            lines.append(f"  {v.get('dataType', '?')} {v.get('name', '?')}")
        if len(local_vars) > 10:
            lines.append(f"  ... and {len(local_vars) - 10} more")

    return "\n".join(lines)


def format_decompile(response: dict, **kwargs) -> str:
    """Format decompiled code - just return the code"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    code = result.get("ccode") or result.get("decompiled") or ""

    if not code:
        return "Error: No decompiled code returned"

    return code


def format_disassembly(response: dict, **kwargs) -> str:
    """Format disassembly as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    instructions = result.get("instructions", [])

    # simplify_response converts instructions list to disassembly_text
    if not instructions and "disassembly_text" in result:
        return result["disassembly_text"].rstrip()

    if not instructions:
        return "Error: No disassembly returned"

    lines = []
    for instr in instructions:
        addr = instr.get("address", "")
        bytes_hex = instr.get("bytes", "")
        mnemonic = instr.get("mnemonic", "")
        operands = instr.get("operands", "")
        lines.append(f"  {addr}  {bytes_hex:<12} {mnemonic:<8} {operands}")

    return "\n".join(lines)


def format_xrefs(response: dict, to_addr: str = None, from_addr: str = None, **kwargs) -> str:
    """Format cross-references as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    # Handle both dict (with references key) and list format
    if isinstance(result, dict):
        items = result.get("references", [])
    else:
        items = result if isinstance(result, list) else []

    total = response.get("size", len(items))
    target = to_addr or from_addr

    header = f"References"
    if target:
        header += f" {'to' if to_addr else 'from'} {target}"
    header += f" ({len(items)}"
    if total > len(items):
        header += f" of {total}"
    header += "):"

    lines = [header]
    for xref in items:
        from_a = xref.get("from_addr", "???")
        ref_type = xref.get("refType", "???")
        from_func_obj = xref.get("from_function", {})

        # Extract function name if from_function is a dict
        if isinstance(from_func_obj, dict):
            from_func = from_func_obj.get("name", "")
        else:
            from_func = from_func_obj or ""

        line = f"  {from_a}  {ref_type:<10}"
        if from_func:
            line += f"  from {from_func}"
        lines.append(line)

    return "\n".join(lines)


def format_strings(response: dict, offset: int = 0, **kwargs) -> str:
    """Format strings list as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Strings ({offset+1}-{offset+len(items)} of {total}):", ""]

    for s in items:
        addr = s.get("address", "???")
        value = s.get("value", "")
        value = repr(value)[1:-1]
        if len(value) > 60:
            value = value[:57] + "..."
        lines.append(f"  {addr}  \"{value}\"")

    return "\n".join(lines)


def format_data_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format data items list as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Data items ({offset+1}-{offset+len(items)} of {total}):", ""]

    for d in items:
        addr = d.get("address", "???")
        label = d.get("name", "")
        dtype = d.get("dataType", "???")  # Java returns 'dataType' not 'type'
        value = d.get("value", "")

        line = f"  {addr}  {dtype:<16}"
        if label and label != "(unnamed)":
            line += f"  {label}"
        if value:
            val_str = str(value)
            if len(val_str) > 30:
                val_str = val_str[:27] + "..."
            line += f"  = {val_str}"
        lines.append(line)

    return "\n".join(lines)


def format_instances(response: dict, **kwargs) -> str:
    """Format instances list as plain text"""
    # Handle both dict with 'instances' key and direct list
    if isinstance(response, dict):
        instances = response.get("instances", [])
    else:
        instances = response if isinstance(response, list) else []

    if not instances:
        return "No Ghidra instances found."

    lines = [f"Ghidra instances ({len(instances)}):", ""]

    for inst in instances:
        port = inst.get("port", "???")
        project = inst.get("project", "")
        file = inst.get("file", "")

        line = f"  :{port}"
        if project:
            line += f"  {project}"
        if file:
            line += f" / {file}"
        lines.append(line)

    return "\n".join(lines)


def format_instance_info(response: dict, **kwargs) -> str:
    """Format single instance info as plain text"""
    if "error" in response:
        return format_error(response)

    port = response.get("port", "???")
    program = response.get("program_name", "unknown")
    project = response.get("project", "")
    lang = response.get("language", "")
    base = response.get("base_address", "")
    analysis = "complete" if response.get("analysis_complete") else "incomplete"

    lines = [f"Instance :{port}"]
    if project:
        lines.append(f"Project:  {project}")
    lines.append(f"Program:  {program}")
    if lang:
        lines.append(f"Language: {lang}")
    if base:
        lines.append(f"Base:     {base}")
    lines.append(f"Analysis: {analysis}")

    return "\n".join(lines)


def format_memory(response: dict, **kwargs) -> str:
    """Format memory read as hex dump"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", response)
    addr = result.get("address", "???")
    hex_bytes = result.get("hexBytes", "")
    length = result.get("bytesRead", result.get("length", 0))

    lines = [f"Memory at {addr} ({length} bytes):"]

    if hex_bytes:
        hex_bytes = hex_bytes.replace(" ", "")  # Strip any spaces for safety
        byte_pairs = [hex_bytes[i:i+2] for i in range(0, len(hex_bytes), 2)]

        for i in range(0, len(byte_pairs), 16):
            chunk = byte_pairs[i:i+16]
            hex_part = " ".join(chunk)

            ascii_part = ""
            for bp in chunk:
                try:
                    b = int(bp, 16)
                    ascii_part += chr(b) if 32 <= b < 127 else "."
                except ValueError:
                    ascii_part += "?"

            lines.append(f"  {hex_part:<48}  {ascii_part}")

    return "\n".join(lines)


def format_variables(response: dict, **kwargs) -> str:
    """Format function variables as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    function_info = result.get("function", {}) if isinstance(result, dict) else {}
    fn_name = function_info.get("name") or result.get("functionName", "???")
    variables = result.get("variables", []) if isinstance(result, dict) else []
    params = [var for var in variables if var.get("isParameter")]
    locals_list = [var for var in variables if not var.get("isParameter")]

    lines = [f"Variables for {fn_name}:"]

    if params:
        lines.append(f"\nParameters ({len(params)}):")
        for p in params:
            variable_id = p.get("variableId") or p.get("variable_id") or "-"
            lines.append(
                f"  {p.get('dataType', p.get('type', '?')):<20} {p.get('name', '?'):<20} id={variable_id}"
            )

    if locals_list:
        lines.append(f"\nLocal variables ({len(locals_list)}):")
        for v in locals_list:
            storage = v.get('storage', '')
            variable_id = v.get("variableId") or v.get("variable_id") or "-"
            lines.append(
                f"  {v.get('dataType', v.get('type', '?')):<20} {v.get('name', '?'):<20} {storage:<16} id={variable_id}"
            )

    if not params and not locals_list:
        lines.append("  (no variables)")

    return "\n".join(lines)


def format_callgraph(response: dict, **kwargs) -> str:
    """Format call graph as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    nodes = result.get("nodes", [])
    edges = result.get("edges", [])

    node_lookup = {}
    for node in nodes:
        node_id = node.get("id") or node.get("address") or node.get("name")
        if not node_id:
            continue
        node_lookup[node_id] = {
            "name": node.get("name") or node.get("displayName") or node_id,
            "address": node.get("address") or node_id,
        }

    root_id = result.get("root_address") or result.get("root")
    root_node = node_lookup.get(root_id, {
        "name": result.get("root") or root_id or "???",
        "address": result.get("root_address") or "???",
    })

    def describe_node(node_id: str) -> str:
        node = node_lookup.get(node_id)
        if node is None:
            return node_id or "???"
        return f"{node['name']} ({node['address']})"

    lines = [
        f"Call graph from {root_node['name']} ({root_node['address']}):",
        f"  {len(nodes)} functions, {len(edges)} calls",
        ""
    ]

    calls = {}
    for edge in edges:
        caller = edge.get("from", "")
        callee = edge.get("to", "")
        if caller not in calls:
            calls[caller] = []
        calls[caller].append(callee)

    def show_calls(fn, indent=0, seen=None):
        if seen is None:
            seen = set()
        if fn in seen:
            return [f"{'  ' * indent}{describe_node(fn)} (recursive)"]
        seen.add(fn)
        result_lines = [f"{'  ' * indent}{describe_node(fn)}"]
        if fn in calls and indent < 3:
            for callee in calls[fn][:10]:
                result_lines.extend(show_calls(callee, indent + 1, seen.copy()))
            if len(calls[fn]) > 10:
                result_lines.append(f"{'  ' * (indent + 1)}... and {len(calls[fn]) - 10} more")
        return result_lines

    lines.extend(show_calls(root_id))
    return "\n".join(lines)


def format_structs_list(response: dict, offset: int = 0, **kwargs) -> str:
    """Format struct list as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Structs ({offset+1}-{offset+len(items)} of {total}):", ""]

    for s in items:
        name = s.get("name", "???")
        size = s.get("size", 0)
        fields = s.get("fieldCount", s.get("numFields", "?"))
        lines.append(f"  {name:<40} {size:>6} bytes  {fields} fields")

    return "\n".join(lines)


def format_struct_info(response: dict, **kwargs) -> str:
    """Format struct details as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if isinstance(result, list):
        result = result[0] if result else {}

    name = result.get("name", "???")
    size = result.get("size", 0)
    fields = result.get("fields", [])

    lines = [f"Struct: {name} ({size} bytes)", ""]

    if fields:
        lines.append(f"Fields ({len(fields)}):")
        for f in fields:
            foffset = f.get("offset", 0)
            fname = f.get("name", "???")
            ftype = f.get("type", "???")
            fsize = f.get("size", "?")
            lines.append(f"  +{foffset:<4} {ftype:<20} {fname:<20} ({fsize} bytes)")
    else:
        lines.append("  (no fields)")

    return "\n".join(lines)


def format_project_info(response: dict, **kwargs) -> str:
    """Format project info as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    name = result.get("name", "???")
    location = result.get("location", "???")
    file_count = result.get("fileCount", "?")

    return f"Project: {name}\nLocation: {location}\nFiles: {file_count}"


def format_project_files(response: dict, **kwargs) -> str:
    """Format project files as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", [])
    if isinstance(result, dict):
        items = result.get("items", [])
    else:
        items = result
    lines = [f"Project files ({len(items)}):", ""]

    for f in items:
        path = f.get("path", f.get("name", "???"))
        ftype = "DIR" if f.get("type") == "folder" or f.get("isFolder") else "   "
        lines.append(f"  {ftype}  {path}")

    return "\n".join(lines)


def format_capabilities(response: dict, **kwargs) -> str:
    """Format capability discovery as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    features = result.get("features", {})
    batch_ops = result.get("supportedBatchOperations", [])

    lines = [
        f"Capabilities (server {result.get('serverVersion', 'unknown')}):",
        f"Program loaded: {result.get('programLoaded', False)}",
        "",
        "Features:",
    ]

    for name, enabled in features.items():
        status = "yes" if enabled else "no"
        lines.append(f"  {status:<3}  {name}")

    if batch_ops:
        lines.extend(["", "Batch operations:"])
        for op_name in batch_ops:
            lines.append(f"  {op_name}")

    return "\n".join(lines)


def format_batch_result(response: dict, **kwargs) -> str:
    """Format batch execution results as plain text"""
    result = response.get("result", {}) if isinstance(response, dict) else {}
    operations = result.get("operations", []) if isinstance(result, dict) else []
    rolled_back = result.get("rolledBack", False) if isinstance(result, dict) else False
    applied_count = result.get("appliedCount", 0) if isinstance(result, dict) else 0
    failed_count = result.get("failedCount", 0) if isinstance(result, dict) else 0

    lines = [
        "Batch transaction:",
        f"Applied: {applied_count}",
        f"Failed: {failed_count}",
        f"Rolled back: {rolled_back}",
    ]

    transaction_error = result.get("transactionError") if isinstance(result, dict) else None
    if transaction_error:
        lines.append(f"Transaction error: {transaction_error}")

    if operations:
        lines.append("")
        lines.append("Operations:")
        for item in operations:
            index = item.get("index", "?")
            op_name = item.get("op", "???")
            if item.get("success"):
                summary = item.get("result", {})
                action = summary.get("action") if isinstance(summary, dict) else None
                if action:
                    lines.append(f"  [{index}] OK     {op_name} ({action})")
                else:
                    lines.append(f"  [{index}] OK     {op_name}")
            else:
                error = item.get("error", {})
                message = error.get("message", "Unknown error") if isinstance(error, dict) else str(error)
                lines.append(f"  [{index}] FAIL   {op_name}: {message}")

    if not response.get("success", True):
        error = response.get("error", {})
        message = error.get("message") if isinstance(error, dict) else None
        if message:
            lines.append("")
            lines.append(f"Status: {message}")

    return "\n".join(lines)



def format_dossier(response: dict, **kwargs) -> str:
    """Format dossier response as text (by returning raw JSON of the result)"""
    if not response.get("success", False):
        return format_error(response)
    import json
    return json.dumps(response.get("result", {}), indent=2)

def format_simple_result(response: dict, success_msg: str = "Done", **kwargs) -> str:
    """Format a simple success/error response"""
    if not response.get("success", False):
        return format_error(response)
    return success_msg


def format_save_result(response: dict, **kwargs) -> str:
    """Keep per-program failures visible, including partial saveall results."""
    import json
    return json.dumps(response, indent=2)


def format_classes_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format classes list as text"""
    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Classes ({offset+1}-{offset+len(items)} of {total}):", ""]

    for c in items:
        name = c.get("name", "???")
        namespace = c.get("namespace", "")
        simple = c.get("simpleName", name)
        if namespace and namespace != "default":
            lines.append(f"  {simple}  ({namespace})")
        else:
            lines.append(f"  {simple}")

    return "\n".join(lines)


def format_symbols_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format symbols list as text"""
    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Symbols ({offset+1}-{offset+len(items)} of {total}):", ""]

    for s in items:
        addr = s.get("address", "???")
        name = s.get("name", "???")
        stype = s.get("type", "")
        namespace = s.get("namespace", "")
        primary = " *" if s.get("isPrimary") else ""
        ns_str = f"  [{namespace}]" if namespace and namespace != "Global" else ""
        lines.append(f"  {addr}  {stype:<12}  {name}{primary}{ns_str}")

    return "\n".join(lines)


def format_imports_exports(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format imports/exports list as text"""
    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Entries ({offset+1}-{offset+len(items)} of {total}):", ""]

    for item in items:
        addr = item.get("address", "???")
        name = item.get("name", "???")
        lines.append(f"  {addr}  {name}")

    return "\n".join(lines)


def format_segments_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format segments list as text"""
    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Segments ({offset+1}-{offset+len(items)} of {total}):", ""]

    for seg in items:
        name = seg.get("name", "???")
        start = seg.get("start", "???")
        end = seg.get("end", "???")
        size = seg.get("size", 0)
        perms = ""
        perms += "R" if seg.get("readable") else "-"
        perms += "W" if seg.get("writable") else "-"
        perms += "X" if seg.get("executable") else "-"
        init = "init" if seg.get("initialized") else "uninit"
        lines.append(f"  {name:<16}  {start}-{end}  {size:>8} bytes  {perms}  {init}")

    return "\n".join(lines)


def format_segments_map(response: dict, address: str = None, **kwargs) -> str:
    """Format segment map output as text."""
    mapped = response.get("result", {}) if isinstance(response, dict) else {}
    segments = mapped.get("segments", []) if isinstance(mapped, dict) else []
    count = mapped.get("count", len(segments)) if isinstance(mapped, dict) else len(segments)

    lines = [f"Segment map ({count} segments):", ""]

    for seg in segments:
        name = seg.get("name", "???")
        start = seg.get("start", "???")
        end = seg.get("end", "???")
        size = seg.get("size", 0)
        perms = seg.get("permissions", "---")
        init = "init" if seg.get("initialized") else "uninit"
        lines.append(f"  {name:<16}  {start}-{end}  {size:>8} bytes  {perms}  {init}")

    if address is not None:
        lines.append("")
        matched = mapped.get("segment") if isinstance(mapped, dict) else None
        if isinstance(matched, dict):
            lines.append(
                f"Address {address} is in segment {matched.get('name', '???')} "
                f"({matched.get('start', '???')}-{matched.get('end', '???')})"
            )
        else:
            lines.append(f"Address {address} is not inside any mapped segment")

    return "\n".join(lines)


def format_namespaces_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format namespaces list as text"""
    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Namespaces ({offset+1}-{offset+len(items)} of {total}):", ""]

    for ns in items:
        if isinstance(ns, str):
            lines.append(f"  {ns}")
        else:
            lines.append(f"  {ns.get('name', '???')}")

    return "\n".join(lines)


def format_variables_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format variables list as text"""
    items = response.get("result", [])
    total = response.get("size", response.get("total_estimate", len(items)))

    lines = [f"Variables ({offset+1}-{offset+len(items)} of ~{total}):", ""]

    for v in items:
        addr = v.get("address", "???")
        name = v.get("name", "???")
        vtype = v.get("type", "")
        dtype = v.get("dataType", "")
        func = v.get("function", "")
        loc = f"  [{func}]" if func else ""
        lines.append(f"  {addr}  {vtype:<10}  {dtype:<16}  {name}{loc}")

    return "\n".join(lines)


def format_datatypes_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format datatypes list as text"""
    items = response.get("result", [])
    total = response.get("size", len(items))

    lines = [f"Data Types ({offset+1}-{offset+len(items)} of {total}):", ""]

    for dt in items:
        name = dt.get("name", "???")
        kind = dt.get("kind", "")
        category = dt.get("category", "/")
        length = dt.get("length", 0)
        extra = ""
        if kind in ("struct", "union"):
            extra = f"  ({dt.get('numComponents', 0)} fields)"
        elif kind == "enum":
            extra = f"  ({dt.get('numValues', 0)} values)"
        lines.append(f"  {kind:<8}  {name:<24}  {length:>4}B  {category}{extra}")

    return "\n".join(lines)


# ================= Formatter Registry & Decorator =================

FORMATTERS = {
    "functions_set_properties": format_save_result,
    "programs_save": format_save_result,
    "programs_saveall": format_save_result,
    "programs_current": format_save_result,
    "programs_copy": format_save_result,
    "analysis_run": format_save_result,
    "analysis_status": format_save_result,
    "functions_list": format_functions_list,
    "functions_get": format_function_info,
    "functions_decompile": format_decompile,
    "functions_disassemble": format_disassembly,
    "functions_get_variables": format_variables,
    "xrefs_list": format_xrefs,
    "data_list": format_data_list,
    "data_list_strings": format_strings,
    "memory_read": format_memory,
    "instances_list": format_instances,
    "instances_discover": format_instances,
    "instances_current": format_instance_info,
    "structs_list": format_structs_list,
    "structs_get": format_struct_info,
    "analysis_get_callgraph": format_callgraph,
    "project_info": format_project_info,
    "project_list_files": format_project_files,
    "get_capabilities": format_capabilities,
    "functions_dossier": format_dossier,
    "data_dossier": format_dossier,
    "run_batch": format_batch_result,
    "classes_list": format_classes_list,
    "symbols_list": format_symbols_list,
    "symbols_imports": format_imports_exports,
    "symbols_exports": format_imports_exports,
    "segments_list": format_segments_list,
    "segments_map": format_segments_map,
    "namespaces_list": format_namespaces_list,
    "variables_list": format_variables_list,
    "datatypes_list": format_datatypes_list,
    "datatypes_search": format_datatypes_list,
}


FORMAT_FAILED_RESPONSES = {"run_batch", "programs_save", "programs_saveall"}


def text_output(func):
    """Decorator that converts dict responses to plain text using registered formatters"""
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        response = func(*args, **kwargs)

        # If already a string, pass through
        if isinstance(response, str):
            return response

        # Look up formatter by function name
        formatter = FORMATTERS.get(func.__name__)
        if formatter:
            if isinstance(response, dict) and not response.get("success", True) and func.__name__ not in FORMAT_FAILED_RESPONSES:
                return format_error(response)
            return formatter(response, **kwargs)

        # Check for error first
        if isinstance(response, dict) and not response.get("success", True):
            return format_error(response)

        # Fallback: format_simple_result for mutation operations
        return format_simple_result(response, "Done")

    wrapper.__annotations__['return'] = str
    return wrapper


def simplify_response(response: dict) -> dict:
    """
    Simplify HATEOAS response data for easier AI agent consumption
    - Removes _links from result entries
    - Flattens nested structures when appropriate
    - Preserves important metadata
    - Converts structured data like disassembly to text for easier consumption
    """
    if not isinstance(response, dict):
        return response

    # Make a copy to avoid modifying the original
    result = response.copy()

    # Store API response metadata
    api_metadata = {}
    for key in ["id", "instance", "timestamp", "size", "offset", "limit"]:
        if key in result:
            api_metadata[key] = result.get(key)

    # Simplify the main result data if present
    if "result" in result:
        # Handle array results
        if isinstance(result["result"], list):
            simplified_items = []
            for item in result["result"]:
                if isinstance(item, dict):
                    # Store but remove HATEOAS links from individual items
                    item_copy = item.copy()
                    links = item_copy.pop("_links", None)

                    # Optionally store direct href links as more accessible properties
                    # This helps AI agents navigate the API without understanding HATEOAS
                    if isinstance(links, dict):
                        for link_name, link_data in links.items():
                            if isinstance(link_data, dict) and "href" in link_data:
                                item_copy[f"{link_name}_url"] = link_data["href"]

                    simplified_items.append(item_copy)
                else:
                    simplified_items.append(item)
            result["result"] = simplified_items

        # Handle object results
        elif isinstance(result["result"], dict):
            result_copy = result["result"].copy()

            # Store but remove links from result object
            links = result_copy.pop("_links", None)

            # Add direct href links for easier navigation
            if isinstance(links, dict):
                for link_name, link_data in links.items():
                    if isinstance(link_data, dict) and "href" in link_data:
                        result_copy[f"{link_name}_url"] = link_data["href"]

            # Special case for disassembly - convert to text for easier consumption
            if "instructions" in result_copy and isinstance(result_copy["instructions"], list):
                disasm_text = ""
                for instr in result_copy["instructions"]:
                    if isinstance(instr, dict):
                        addr = instr.get("address", "")
                        mnemonic = instr.get("mnemonic", "")
                        operands = instr.get("operands", "")
                        bytes_str = instr.get("bytes", "")

                        # Format: address: bytes  mnemonic operands
                        disasm_text += f"{addr}: {bytes_str.ljust(10)}  {mnemonic} {operands}\n"

                # Add the text representation
                result_copy["disassembly_text"] = disasm_text
                # Remove the original structured instructions to simplify the response
                result_copy.pop("instructions", None)

            # Special case for decompiled code - make sure it's directly accessible
            if "ccode" in result_copy:
                result_copy["decompiled_text"] = result_copy["ccode"]
            elif "decompiled" in result_copy:
                result_copy["decompiled_text"] = result_copy["decompiled"]

            result["result"] = result_copy

    # Store but remove HATEOAS links from the top level
    links = result.pop("_links", None)

    # Add direct href links in a more accessible format
    if isinstance(links, dict):
        api_links = {}
        for link_name, link_data in links.items():
            if isinstance(link_data, dict) and "href" in link_data:
                api_links[link_name] = link_data["href"]

        # Add simplified links
        if api_links:
            result["api_links"] = api_links

    # Restore API metadata
    for key, value in api_metadata.items():
        if key not in result:
            result[key] = value

    return result

def register_instance(port: int, url: str = None) -> str:
    """Register a new Ghidra instance

    Args:
        port: Port number of the Ghidra instance
        url: Optional URL if different from default http://host:port

    Returns:
        str: Confirmation message or error
    """
    if url is None:
        url = f"http://{ghidra_host}:{port}"

    try:
        # Check for HATEOAS API by checking plugin-version endpoint
        test_url = f"{url}/plugin-version"
        response = requests.get(test_url, timeout=2)

        if not response.ok:
            return f"Error: Instance at {url} is not responding properly to HATEOAS API"

        project_info = {"url": url}

        try:
            # Check plugin version to ensure compatibility
            try:
                version_data = response.json()
                if "result" in version_data:
                    result = version_data["result"]
                    if isinstance(result, dict):
                        plugin_version = result.get("plugin_version", "")
                        api_version = result.get("api_version", 0)

                        project_info["plugin_version"] = plugin_version
                        project_info["api_version"] = api_version

                        # Verify API version compatibility
                        if api_version != REQUIRED_API_VERSION:
                            error_msg = f"API version mismatch: Plugin reports version {api_version}, but bridge requires version {REQUIRED_API_VERSION}"
                            print(error_msg, file=sys.stderr)
                            return error_msg

                        print(f"Connected to Ghidra plugin version {plugin_version} with API version {api_version} ")
                        print(project_info)

            except Exception as e:
                print(f"Error parsing plugin version: {e}", file=sys.stderr)

            # Get program info from HATEOAS API
            info_url = f"{url}/program"

            try:
                info_response = requests.get(info_url, timeout=2)
                if info_response.ok:
                    try:
                        info_data = info_response.json()
                        if "result" in info_data:
                            result = info_data["result"]
                            if isinstance(result, dict):
                                # Extract project and file from programId (format: "project:/file")
                                program_id = result.get("programId", "")
                                if ":" in program_id:
                                    project_name, file_path = program_id.split(":", 1)
                                    project_info["project"] = project_name
                                    # Remove leading slash from file path if present
                                    if file_path.startswith("/"):
                                        file_path = file_path[1:]
                                    project_info["path"] = file_path

                                # Get file name directly from the result
                                project_info["file"] = result.get("name", "")

                                # Get other metadata
                                project_info["language_id"] = result.get("languageId", "")
                                project_info["compiler_spec_id"] = result.get("compilerSpecId", "")
                                project_info["image_base"] = result.get("image_base", "")

                                # Store _links from result for HATEOAS navigation
                                if "_links" in result:
                                    project_info["_links"] = result.get("_links", {})
                    except Exception as e:
                        print(f"Error parsing info endpoint: {e}", file=sys.stderr)
            except Exception as e:
                print(f"Error connecting to info endpoint: {e}", file=sys.stderr)
        except Exception:
            # Non-critical, continue with registration even if project info fails
            pass

        with instances_lock:
            active_instances[port] = project_info

        return f"Registered instance on port {port} at {url}"
    except Exception as e:
        return f"Error: Could not connect to instance at {url}: {str(e)}"

def _discover_instances(port_range, host=None, timeout=0.5) -> dict:
    """Internal function to discover NEW Ghidra instances by scanning ports

    This function only returns newly discovered instances that weren't already
    in the active_instances registry. Use instances_discover() for a complete
    list including already known instances.
    """
    found_instances = []
    scan_host = host if host is not None else ghidra_host

    for port in port_range:
        if port in active_instances:
            continue  # Skip already known instances

        url = f"http://{scan_host}:{port}"
        try:
            # Try HATEOAS API via plugin-version endpoint
            test_url = f"{url}/plugin-version"
            response = requests.get(test_url,
                                  headers={'Accept': 'application/json',
                                           'X-Request-ID': f"discovery-{int(time.time() * 1000)}"},
                                  timeout=timeout)

            if response.ok:
                # Further validate it's a GhydraMCP instance by checking response format
                try:
                    json_data = response.json()
                    if "success" in json_data and json_data["success"] and "result" in json_data:
                        # Looks like a valid HATEOAS API response
                        # Instead of relying only on register_instance, which already checks program info,
                        # extract additional information here for more detailed discovery results
                        result = register_instance(port, url)

                        # Initialize report info
                        instance_info = {
                            "port": port,
                            "url": url
                        }

                        # Extract version info for reporting
                        if isinstance(json_data["result"], dict):
                            instance_info["plugin_version"] = json_data["result"].get("plugin_version", "unknown")
                            instance_info["api_version"] = json_data["result"].get("api_version", "unknown")
                        else:
                            instance_info["plugin_version"] = "unknown"
                            instance_info["api_version"] = "unknown"

                        # Include project details from registered instance in the report
                        if port in active_instances:
                            instance_info["project"] = active_instances[port].get("project", "")
                            instance_info["file"] = active_instances[port].get("file", "")

                        instance_info["result"] = result
                        found_instances.append(instance_info)
                except (ValueError, KeyError):
                    # Not a valid JSON response or missing expected keys
                    print(f"Port {port} returned non-HATEOAS response", file=sys.stderr)
                    continue

        except requests.exceptions.RequestException:
            # Instance not available, just continue
            continue

    return {
        "found": len(found_instances),
        "instances": found_instances
    }

def periodic_discovery():
    """Periodically discover new instances"""
    while True:
        try:
            _discover_instances(FULL_DISCOVERY_RANGE, timeout=0.5)

            with instances_lock:
                ports_to_remove = []
                for port, info in active_instances.items():
                    url = info["url"]
                    try:
                        # Check HATEOAS API via plugin-version endpoint
                        response = requests.get(f"{url}/plugin-version", timeout=1)
                        if not response.ok:
                            ports_to_remove.append(port)
                            continue

                        # Update program info if available (especially to get project name)
                        try:
                            info_url = f"{url}/program"
                            info_response = requests.get(info_url, timeout=1)
                            if info_response.ok:
                                try:
                                    info_data = info_response.json()
                                    if "result" in info_data:
                                        result = info_data["result"]
                                        if isinstance(result, dict):
                                            # Extract project and file from programId (format: "project:/file")
                                            program_id = result.get("programId", "")
                                            if ":" in program_id:
                                                project_name, file_path = program_id.split(":", 1)
                                                info["project"] = project_name
                                                # Remove leading slash from file path if present
                                                if file_path.startswith("/"):
                                                    file_path = file_path[1:]
                                                info["path"] = file_path

                                            # Get file name directly from the result
                                            info["file"] = result.get("name", "")

                                            # Get other metadata
                                            info["language_id"] = result.get("languageId", "")
                                            info["compiler_spec_id"] = result.get("compilerSpecId", "")
                                            info["image_base"] = result.get("image_base", "")
                                except Exception as e:
                                    print(f"Error parsing info endpoint during discovery: {e}", file=sys.stderr)
                        except Exception:
                            # Non-critical, continue even if update fails
                            pass

                    except requests.exceptions.RequestException:
                        ports_to_remove.append(port)

                for port in ports_to_remove:
                    del active_instances[port]
                    print(f"Removed unreachable instance on port {port}")
        except Exception as e:
            print(f"Error in periodic discovery: {e}")

        time.sleep(30)

def handle_sigint(signum, frame):
    os._exit(0)

# ================= MCP Resources =================
# Resources provide information that can be loaded directly into context
# They focus on data and minimize metadata

@mcp.resource(uri="/instance/{port}")
def ghidra_instance(port: int = None) -> dict:
    """Get detailed information about a Ghidra instance and the loaded program

    Args:
        port: Specific Ghidra instance port (optional, uses current if omitted)

    Returns:
        dict: Detailed information about the Ghidra instance and loaded program
    """
    port = _get_instance_port(port)
    response = safe_get(port, "program")

    if not isinstance(response, dict) or not response.get("success", False):
        return {"error": f"Unable to access Ghidra instance on port {port}"}

    # Extract only the most relevant information for the resource
    result = response.get("result", {})

    if not isinstance(result, dict):
        return {
            "success": False,
            "error": {
                "code": "INVALID_RESPONSE",
                "message": "Invalid response format from Ghidra instance"
            },
            "timestamp": int(time.time() * 1000)
        }

    instance_info = {
        "port": port,
        "url": get_instance_url(port),
        "program_name": result.get("name", "unknown"),
        "program_id": result.get("programId", "unknown"),
        "language": result.get("languageId", "unknown"),
        "compiler": result.get("compilerSpecId", "unknown"),
        "base_address": result.get("imageBase", "0x0"),
        "memory_size": result.get("memorySize", 0),
        "analysis_complete": result.get("analysisComplete", False)
    }

    # Add project information if available
    if "project" in active_instances[port]:
        instance_info["project"] = active_instances[port]["project"]

    return instance_info

@mcp.resource(uri="/instance/{port}/function/decompile/address/{address}")
def decompiled_function_by_address(port: int = None, address: str = None) -> str:
    """Get decompiled C code for a function by address

    Args:
        port: Specific Ghidra instance port
        address: Function address in hex format

    Returns:
        str: The decompiled C code as a string, or error message
    """
    if not address:
        return "Error: Address parameter is required"

    port = _get_instance_port(port)

    params = {
        "syntax_tree": "false",
        "style": "normalize"
    }

    endpoint = f"functions/{address}/decompile"

    response = safe_get(port, endpoint, params)
    simplified = simplify_response(response)

    # For a resource, we want to directly return just the decompiled code
    if (not isinstance(simplified, dict) or
        not simplified.get("success", False) or
        "result" not in simplified):
        error_message = "Error: Could not decompile function"
        if isinstance(simplified, dict) and "error" in simplified:
            if isinstance(simplified["error"], dict):
                error_message = simplified["error"].get("message", error_message)
            else:
                error_message = str(simplified["error"])
        return error_message

    # Extract just the decompiled code text
    result = simplified["result"]

    # Different endpoints may return the code in different fields, try all of them
    if isinstance(result, dict):
        for key in ["decompiled_text", "ccode", "decompiled"]:
            if key in result:
                return result[key]

    return "Error: Could not extract decompiled code from response"

@mcp.resource(uri="/instance/{port}/function/decompile/name/{name}")
def decompiled_function_by_name(port: int = None, name: str = None) -> str:
    """Get decompiled C code for a function by name

    Args:
        port: Specific Ghidra instance port
        name: Function name

    Returns:
        str: The decompiled C code as a string, or error message
    """
    if not name:
        return "Error: Name parameter is required"

    port = _get_instance_port(port)

    params = {
        "syntax_tree": "false",
        "style": "normalize"
    }

    endpoint = f"functions/by-name/{quote(name)}/decompile"

    response = safe_get(port, endpoint, params)
    simplified = simplify_response(response)

    # For a resource, we want to directly return just the decompiled code
    if (not isinstance(simplified, dict) or
        not simplified.get("success", False) or
        "result" not in simplified):
        error_message = "Error: Could not decompile function"
        if isinstance(simplified, dict) and "error" in simplified:
            if isinstance(simplified["error"], dict):
                error_message = simplified["error"].get("message", error_message)
            else:
                error_message = str(simplified["error"])
        return error_message

    # Extract just the decompiled code text
    result = simplified["result"]

    # Different endpoints may return the code in different fields, try all of them
    if isinstance(result, dict):
        for key in ["decompiled_text", "ccode", "decompiled"]:
            if key in result:
                return result[key]

    return "Error: Could not extract decompiled code from response"

@mcp.resource(uri="/instance/{port}/function/info/address/{address}")
def function_info_by_address(port: int = None, address: str = None) -> dict:
    """Get detailed information about a function by address

    Args:
        port: Specific Ghidra instance port
        address: Function address in hex format

    Returns:
        dict: Complete function information including signature, parameters, etc.
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    endpoint = f"functions/{address}"

    response = safe_get(port, endpoint)
    simplified = simplify_response(response)

    if (not isinstance(simplified, dict) or
        not simplified.get("success", False) or
        "result" not in simplified):
        return {
            "success": False,
            "error": {
                "code": "FUNCTION_NOT_FOUND",
                "message": "Could not get function information",
                "details": simplified.get("error") if isinstance(simplified, dict) else None
            },
            "timestamp": int(time.time() * 1000)
        }

    # Return just the function data without API metadata
    return simplified["result"]

@mcp.resource(uri="/instance/{port}/function/info/name/{name}")
def function_info_by_name(port: int = None, name: str = None) -> dict:
    """Get detailed information about a function by name

    Args:
        port: Specific Ghidra instance port
        name: Function name

    Returns:
        dict: Complete function information including signature, parameters, etc.
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    endpoint = f"functions/by-name/{quote(name)}"

    response = safe_get(port, endpoint)
    simplified = simplify_response(response)

    if (not isinstance(simplified, dict) or
        not simplified.get("success", False) or
        "result" not in simplified):
        return {
            "success": False,
            "error": {
                "code": "FUNCTION_NOT_FOUND",
                "message": "Could not get function information",
                "details": simplified.get("error") if isinstance(simplified, dict) else None
            },
            "timestamp": int(time.time() * 1000)
        }

    # Return just the function data without API metadata
    return simplified["result"]

@mcp.resource(uri="/instance/{port}/function/disassembly/address/{address}")
def disassembly_by_address(port: int = None, address: str = None) -> str:
    """Get disassembled instructions for a function by address

    Args:
        port: Specific Ghidra instance port
        address: Function address in hex format

    Returns:
        str: Formatted disassembly listing as a string
    """
    if not address:
        return "Error: Address parameter is required"

    port = _get_instance_port(port)

    endpoint = f"functions/{address}/disassembly"

    response = safe_get(port, endpoint)
    simplified = simplify_response(response)

    if (not isinstance(simplified, dict) or
        not simplified.get("success", False) or
        "result" not in simplified):
        error_message = "Error: Could not get disassembly"
        if isinstance(simplified, dict) and "error" in simplified:
            if isinstance(simplified["error"], dict):
                error_message = simplified["error"].get("message", error_message)
            else:
                error_message = str(simplified["error"])
        return error_message

    # For a resource, we want to directly return just the disassembly text
    result = simplified["result"]

    # Check if we have a disassembly_text field already
    if isinstance(result, dict) and "disassembly_text" in result:
        return result["disassembly_text"]

    # Otherwise if we have raw instructions, format them ourselves
    if isinstance(result, dict) and "instructions" in result and isinstance(result["instructions"], list):
        disasm_text = ""
        for instr in result["instructions"]:
            if isinstance(instr, dict):
                addr = instr.get("address", "")
                mnemonic = instr.get("mnemonic", "")
                operands = instr.get("operands", "")
                bytes_str = instr.get("bytes", "")

                # Format: address: bytes  mnemonic operands
                disasm_text += f"{addr}: {bytes_str.ljust(10)}  {mnemonic} {operands}\n"

        return disasm_text

    # If we have a direct disassembly field, try that as well
    if isinstance(result, dict) and "disassembly" in result:
        return result["disassembly"]

    return "Error: Could not extract disassembly from response"

@mcp.resource(uri="/instance/{port}/function/disassembly/name/{name}")
def disassembly_by_name(port: int = None, name: str = None) -> str:
    """Get disassembled instructions for a function by name

    Args:
        port: Specific Ghidra instance port
        name: Function name

    Returns:
        str: Formatted disassembly listing as a string
    """
    if not name:
        return "Error: Name parameter is required"

    port = _get_instance_port(port)

    endpoint = f"functions/by-name/{quote(name)}/disassembly"

    response = safe_get(port, endpoint)
    simplified = simplify_response(response)

    if (not isinstance(simplified, dict) or
        not simplified.get("success", False) or
        "result" not in simplified):
        error_message = "Error: Could not get disassembly"
        if isinstance(simplified, dict) and "error" in simplified:
            if isinstance(simplified["error"], dict):
                error_message = simplified["error"].get("message", error_message)
            else:
                error_message = str(simplified["error"])
        return error_message

    # For a resource, we want to directly return just the disassembly text
    result = simplified["result"]

    # Check if we have a disassembly_text field already
    if isinstance(result, dict) and "disassembly_text" in result:
        return result["disassembly_text"]

    # Otherwise if we have raw instructions, format them ourselves
    if isinstance(result, dict) and "instructions" in result and isinstance(result["instructions"], list):
        disasm_text = ""
        for instr in result["instructions"]:
            if isinstance(instr, dict):
                addr = instr.get("address", "")
                mnemonic = instr.get("mnemonic", "")
                operands = instr.get("operands", "")
                bytes_str = instr.get("bytes", "")

                # Format: address: bytes  mnemonic operands
                disasm_text += f"{addr}: {bytes_str.ljust(10)}  {mnemonic} {operands}\n"

        return disasm_text

    # If we have a direct disassembly field, try that as well
    if isinstance(result, dict) and "disassembly" in result:
        return result["disassembly"]

    return "Error: Could not extract disassembly from response"

# ================= MCP Prompts =================
# Prompts define reusable templates for LLM interactions

@mcp.prompt("analyze_function")
def analyze_function_prompt(name: str = None, address: str = None, port: int = None):
    """A prompt to guide the LLM through analyzing a function

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with address)
        port: Specific Ghidra instance port (optional)
    """
    port = _get_instance_port(port)

    # Get function name if only address is provided
    if address and not name:
        fn_info = function_info_by_address(address=address, port=port)
        if isinstance(fn_info, dict) and "name" in fn_info:
            name = fn_info["name"]

    # Create the template that guides analysis
    decompiled = ""
    disasm = ""
    fn_info = None

    if address:
        decompiled = decompiled_function_by_address(address=address, port=port)
        disasm = disassembly_by_address(address=address, port=port)
        fn_info = function_info_by_address(address=address, port=port)
    elif name:
        decompiled = decompiled_function_by_name(name=name, port=port)
        disasm = disassembly_by_name(name=name, port=port)
        fn_info = function_info_by_name(name=name, port=port)

    return {
        "prompt": f"""
        Analyze the following function: {name or address}

        Decompiled code:
        ```c
        {decompiled}
        ```

        Disassembly:
        ```
        {disasm}
        ```

        1. What is the purpose of this function?
        2. What are the key parameters and their uses?
        3. What are the return values and their meanings?
        4. Are there any security concerns in this implementation?
        5. Describe the algorithm or process being implemented.
        """,
        "context": {
            "function_info": fn_info
        }
    }

@mcp.prompt("identify_vulnerabilities")
def identify_vulnerabilities_prompt(name: str = None, address: str = None, port: int = None):
    """A prompt to help identify potential vulnerabilities in a function

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with address)
        port: Specific Ghidra instance port (optional)
    """
    port = _get_instance_port(port)

    # Get function name if only address is provided
    if address and not name:
        fn_info = function_info_by_address(address=address, port=port)
        if isinstance(fn_info, dict) and "name" in fn_info:
            name = fn_info["name"]

    # Create the template focused on security analysis
    decompiled = ""
    disasm = ""
    fn_info = None

    if address:
        decompiled = decompiled_function_by_address(address=address, port=port)
        disasm = disassembly_by_address(address=address, port=port)
        fn_info = function_info_by_address(address=address, port=port)
    elif name:
        decompiled = decompiled_function_by_name(name=name, port=port)
        disasm = disassembly_by_name(name=name, port=port)
        fn_info = function_info_by_name(name=name, port=port)

    return {
        "prompt": f"""
        Analyze the following function for security vulnerabilities: {name or address}

        Decompiled code:
        ```c
        {decompiled}
        ```

        Look for these vulnerability types:
        1. Buffer overflows or underflows
        2. Integer overflow/underflow
        3. Use-after-free or double-free bugs
        4. Format string vulnerabilities
        5. Missing bounds checks
        6. Insecure memory operations
        7. Race conditions or timing issues
        8. Input validation problems

        For each potential vulnerability:
        - Describe the vulnerability and where it occurs
        - Explain the security impact
        - Suggest how it could be exploited
        - Recommend a fix
        """,
        "context": {
            "function_info": fn_info,
            "disassembly": disasm
        }
    }

@mcp.prompt("reverse_engineer_binary")
def reverse_engineer_binary_prompt(port: int = None):
    """A comprehensive prompt to guide the process of reverse engineering an entire binary

    Args:
        port: Specific Ghidra instance port (optional)
    """
    port = _get_instance_port(port)

    # Get program info for context
    program_info = ghidra_instance(port=port)

    # Create a comprehensive reverse engineering guide
    return {
        "prompt": f"""
        # Comprehensive Binary Reverse Engineering Plan

        Begin reverse engineering the binary {program_info.get('program_name', 'unknown')} using a methodical approach.

        ## Phase 1: Initial Reconnaissance
        1. Analyze entry points and the main function
        2. Identify and catalog key functions and libraries
        3. Map the overall program structure
        4. Identify important data structures

        ## Phase 2: Functional Analysis
        1. Start with main() or entry point functions and trace the control flow
        2. Find and rename all unnamed functions (FUN_*) called from main
        3. For each function:
           - Decompile and analyze its purpose
           - Rename with descriptive names following consistent patterns
           - Add comments for complex logic
           - Identify parameters and return values
        4. Follow cross-references (xrefs) to understand context of function usage
        5. Pay special attention to:
           - File I/O operations
           - Network communication
           - Memory allocation/deallocation
           - Authentication/encryption routines
           - Data processing algorithms

        ## Phase 3: Data Flow Mapping
        1. Identify key data structures and rename them meaningfully
        2. Track global variables and their usage across functions
        3. Map data transformations through the program
        4. Identify sensitive data handling (keys, credentials, etc.)

        ## Phase 4: Deep Analysis
        1. For complex functions, perform deeper analysis using:
           - Data flow analysis
           - Call graph analysis
           - Security vulnerability scanning
        2. Look for interesting patterns:
           - Command processing routines
           - State machines
           - Protocol implementations
           - Cryptographic operations

        ## Implementation Strategy
        1. Start with functions called from main
        2. Search for unnamed functions with pattern "FUN_*"
        3. Decompile each function and analyze its purpose
        4. Look at its call graph and cross-references to understand context
        5. Rename the function based on its behavior
        6. Document key insights
        7. Continue iteratively until the entire program flow is mapped

        ## Function Prioritization
        1. Start with entry points and initialization functions
        2. Focus on functions with high centrality in the call graph
        3. Pay special attention to functions with:
           - Command processing logic
           - Error handling
           - Security checks
           - Data transformation

        Remember to use the available GhydraMCP tools:
        - Use functions_list to find functions matching patterns
        - Use xrefs_list to find cross-references
        - Use functions_decompile for C-like representations
        - Use functions_disassemble for lower-level analysis
        - Use functions_rename to apply meaningful names
        - Use data_* tools to work with program data
        """,
        "context": {
            "program_info": program_info
        }
    }

# ================= MCP Tools =================
# Since we can't use tool groups, we'll use namespaces in the function names

# Instance management tools
@mcp.tool()
@text_output
def instances_list() -> dict:
    """List all known Ghidra instances with automatic discovery

    This is the PRIMARY tool for discovering instances. It automatically scans
    for new instances on the default host (ports 8192-8201) before returning the list.

    IMPORTANT: This performs discovery automatically. You do NOT need to call
    instances_discover() separately unless scanning a different host.

    Returns:
        dict: Contains 'instances' list with all available Ghidra instances,
              each showing port, url, project, and file
    """
    # Auto-discover new instances before listing
    _discover_instances(QUICK_DISCOVERY_RANGE, host=None, timeout=0.5)

    with instances_lock:
        return {
            "instances": [
                {
                    "port": port,
                    "url": info["url"],
                    "project": info.get("project", ""),
                    "file": info.get("file", "")
                }
                for port, info in active_instances.items()
            ]
        }

@mcp.tool()
@text_output
def instances_discover(host: str = None) -> dict:
    """Scan a specific host for Ghidra instances (RARELY NEEDED)

    Use this ONLY when scanning a different host than the default.

    For normal usage, use instances_list() instead - it performs discovery
    automatically on the default host.

    Args:
        host: Hostname or IP to scan (default: localhost/configured ghidra_host)

    Returns:
        dict: Contains 'instances' list with all available instances after discovery
    """
    # Discover instances on the specified host
    _discover_instances(QUICK_DISCOVERY_RANGE, host=host, timeout=0.5)

    # Return all instances (same format as instances_list for consistency)
    with instances_lock:
        return {
            "instances": [
                {
                    "port": port,
                    "url": info["url"],
                    "project": info.get("project", ""),
                    "file": info.get("file", "")
                }
                for port, info in active_instances.items()
            ]
        }

@mcp.tool()
@text_output
def instances_register(port: int, url: str = None) -> str:
    """Register a new Ghidra instance

    Args:
        port: Port number of the Ghidra instance
        url: Optional URL if different from default http://host:port

    Returns:
        str: Confirmation message or error
    """
    return register_instance(port, url)

@mcp.tool()
@text_output
def instances_unregister(port: int) -> str:
    """Unregister a Ghidra instance

    Args:
        port: Port number of the instance to unregister

    Returns:
        str: Confirmation message or error
    """
    with instances_lock:
        if port in active_instances:
            del active_instances[port]
            return f"Unregistered instance on port {port}"
        return f"No instance found on port {port}"

@mcp.tool()
@text_output
def instances_use(port: int, allow_gui_changes: bool = False) -> str:
    """Set the current working Ghidra instance

    Args:
        port: Port number of the instance to use
        allow_gui_changes: Explicitly allow edits to GUI-owned programs (default: False).
            Such edits can refresh views or restore navigation on rollback.

    Returns:
        str: Confirmation message or error
    """
    global current_instance_port

    # First validate that the instance exists and is active
    if port not in active_instances:
        # Try to register it if not found
        register_instance(port)
        if port not in active_instances:
            return f"Error: No active Ghidra instance found on port {port}"

    # Set as current instance
    current_instance_port = port

    # Return information about the selected instance
    with instances_lock:
        info = active_instances[port]
        info["allow_gui_changes"] = allow_gui_changes
        program = info.get("file", "unknown program")
        project = info.get("project", "unknown project")
        return f"Now using Ghidra instance on port {port} with {program} in project {project}; GUI edits {'enabled' if allow_gui_changes else 'disabled'}"

@mcp.tool()
@text_output
def instances_current() -> dict:
    """Get information about the current working instance set by instances_use()

    Shows which Ghidra instance will be used when port is omitted from other tools.
    The default current instance is port 8192.

    Returns:
        dict: Details about the current instance including port, program, and project
    """
    return ghidra_instance(port=current_instance_port)

# Function tools
@mcp.tool()
@text_output
def functions_list(offset: int = 0, limit: int = 100,
                  name_contains: str = None,
                  name_matches_regex: str = None,
                  port: int = None) -> dict:
    """List functions with filtering and pagination

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        name_contains: Substring name filter (case-insensitive)
        name_matches_regex: Regex name filter
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of functions with pagination information
    """
    port = _get_instance_port(port)

    params = {
        "offset": offset,
        "limit": limit
    }
    if name_contains:
        params["name_contains"] = name_contains
    if name_matches_regex:
        params["name_matches_regex"] = name_matches_regex

    response = safe_get(port, "functions", params)
    simplified = simplify_response(response)

    # Ensure we maintain pagination metadata
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)

    return simplified

@mcp.tool()
@text_output
def functions_get(name: str = None, address: str = None, port: int = None) -> dict:
    """Get detailed information about a function

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Detailed function information
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}"
    else:
        endpoint = f"functions/by-name/{quote(name)}"

    response = safe_get(port, endpoint)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_decompile(name: str = None, address: str = None,
                        syntax_tree: bool = False, style: str = "normalize",
                        show_constants: bool = True, timeout: int = 30,
                        start_line: int = None, end_line: int = None, max_lines: int = None,
                        port: int = None) -> dict:
    """Get decompiled code for a function with optional line filtering and configurable options

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        syntax_tree: Include syntax tree (default: False)
        style: Decompiler style (default: "normalize")
        show_constants: Show actual constant values (strings, numbers) instead of placeholder addresses (default: True)
        timeout: Decompilation timeout in seconds (default: 30)
        start_line: Start at this line number (1-indexed, optional)
        end_line: End at this line number (inclusive, optional)
        max_lines: Maximum number of lines to return (optional, takes precedence over end_line)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains function information and decompiled code (potentially filtered).
              If filtering is applied, includes a 'filter' object with total_lines and applied parameters.

    Examples:
        # Get first 20 lines of decompiled code
        functions_decompile(name="main", max_lines=20)

        # Get lines 10-30
        functions_decompile(name="main", start_line=10, end_line=30)

        # Get 15 lines starting from line 25
        functions_decompile(name="main", start_line=25, max_lines=15)
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {
        "syntax_tree": str(syntax_tree).lower(),
        "style": style,
        "show_constants": str(show_constants).lower(),
        "timeout": str(timeout)
    }

    # Add line filtering parameters if provided
    if start_line is not None:
        params["start_line"] = str(start_line)
    if end_line is not None:
        params["end_line"] = str(end_line)
    if max_lines is not None:
        params["max_lines"] = str(max_lines)

    if address:
        endpoint = f"functions/{address}/decompile"
    else:
        endpoint = f"functions/by-name/{quote(name)}/decompile"

    response = safe_get(port, endpoint, params)
    simplified = simplify_response(response)

    return simplified

@mcp.tool()
@text_output
def functions_disassemble(name: str = None, address: str = None, offset: int = 0, limit: int = 0, port: int = None) -> dict:
    """Get disassembly for a function

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        offset: Number of instructions to skip (default 0)
        limit: Maximum number of instructions to return (default 0 = all)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains function information and disassembly text
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}/disassembly"
    else:
        endpoint = f"functions/by-name/{quote(name)}/disassembly"

    params = {}
    if offset > 0:
        params["offset"] = offset
    if limit > 0:
        params["limit"] = limit

    response = safe_get(port, endpoint, params)
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_dossier(name: str = None, address: str = None, depth: int = 1, port: int = None) -> dict:
    """Get an aggregated dossier of a function, including neighborhood decompilation up to a given depth.

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        depth: Graph depth for neighborhood collection (callers and callees). Default 1.
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Dossier including function info, referenced strings, referenced globals,
              and decompiled code for the function and its neighbors up to max_depth.
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            }
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}/dossier"
    else:
        endpoint = f"functions/by-name/{quote(name)}/dossier"

    response = safe_get(port, endpoint, {"depth": depth})
    return simplify_response(response)

@mcp.tool()
@text_output
def data_dossier(address: str, port: int = None) -> dict:
    """Get an aggregated dossier of a data location, including referencing function's decompilation.

    Args:
        address: Data address in hex format 
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Dossier including data info, value, symbols, and xrefs with neighboring decompiled code.
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "address parameter is required"
            }
        }

    port = _get_instance_port(port)
    endpoint = f"data/{address}/dossier"

    response = safe_get(port, endpoint)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_create(address: str, port: int = None) -> dict:
    """Create a new function at the specified address

    Args:
        address: Memory address in hex format where function starts
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with the created function information
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "address": address
    }

    response = safe_post(port, "functions", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_rename(old_name: str = None, address: str = None, new_name: str = "", port: int = None) -> dict:
    """Rename a function

    Args:
        old_name: Current function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        new_name: New function name
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with the updated function information
    """
    if not (old_name or address) or not new_name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either old_name or address, and new_name parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "name": new_name
    }

    if address:
        endpoint = f"functions/{address}"
    else:
        endpoint = f"functions/by-name/{quote(old_name)}"

    response = safe_patch(port, endpoint, payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_set_signature(name: str = None, address: str = None, signature: str = "", port: int = None) -> dict:
    """Set function signature/prototype, including the variadic flag from `...`.

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        signature: New function signature (e.g., "int func(char *data, int size)")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with the updated function information
    """
    if not (name or address) or not signature:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address, and signature parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "signature": signature
    }

    if address:
        endpoint = f"functions/{address}"
    else:
        endpoint = f"functions/by-name/{quote(name)}"

    response = safe_patch(port, endpoint, payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_set_properties(name: str = None, address: str = None,
                             external_entry_point: Optional[bool] = None,
                             variadic: Optional[bool] = None,
                             calling_convention: str = None, port: int = None) -> dict:
    """Set function metadata atomically without changing its body, name or parameters.

    Select exactly one of name/address. Omitted properties remain unchanged.
    external_entry_point marks a native entry, not an imported/external function.
    Set variadic to enable/disable `...` without rebuilding the signature.
    calling_convention accepts a known convention or "default" for the compiler default.
    Returns the updated properties as JSON; functions_get also reports them.
    """
    payload = {key: value for key, value in {
        "external_entry_point": external_entry_point, "variadic": variadic,
        "calling_convention": calling_convention,
    }.items() if value is not None}
    if bool(name) == bool(address) or not payload:
        return {"success": False, "error": {"code": "INVALID_PARAMETER",
                "message": "Select exactly one name/address and at least one property"}}
    if any(value is not None and not isinstance(value, bool)
           for value in (external_entry_point, variadic)):
        return {"success": False, "error": {"code": "INVALID_PARAMETER",
                "message": "external_entry_point and variadic must be booleans"}}
    port = _get_instance_port(port)
    endpoint = f"functions/{quote(address, safe='')}/properties" if address else \
        f"functions/by-name/{quote(name, safe='')}/properties"
    return simplify_response(safe_patch(port, endpoint, payload))

@mcp.tool()
@text_output
def functions_get_variables(name: str = None, address: str = None, port: int = None) -> dict:
    """Get variables for a function

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains function information and list of variables
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}/variables"
    else:
        endpoint = f"functions/by-name/{quote(name)}/variables"

    response = safe_get(port, endpoint)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_update_variable(variable_name: str = None, variable_id: str = None,
                              new_name: str = None, data_type: str = None,
                              name: str = None, address: str = None, port: int = None) -> dict:
    """Rename or retype a function parameter/local variable.

    Args:
        variable_name: Existing parameter/local variable name to update
        variable_id: Stable function variable identifier from functions_get_variables
        new_name: New variable name (optional)
        data_type: New data type name to apply (optional)
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with updated variable details
    """
    if not (variable_name or variable_id) or not (name or address):
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either variable_name or variable_id, and either name or address are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if new_name is None and data_type is None:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "At least one of new_name or data_type is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    if variable_id:
        endpoint = f"functions/{address}/variables/by-id/{quote(variable_id)}" if address else \
            f"functions/by-name/{quote(name)}/variables/by-id/{quote(variable_id)}"
    else:
        endpoint = f"functions/{address}/variables/{quote(variable_name)}" if address else \
            f"functions/by-name/{quote(name)}/variables/{quote(variable_name)}"

    payload = {}
    if new_name is not None:
        payload["name"] = new_name
    if data_type is not None:
        payload["data_type"] = data_type
    if variable_id is not None:
        payload["variable_id"] = variable_id

    response = safe_patch(port, endpoint, payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_apply_struct(variable_name: str = None,
                           variable_id: str = None,
                           struct_name: str = None,
                           as_pointer: bool = True,
                           new_name: str = None,
                           name: str = None,
                           address: str = None,
                           port: int = None) -> dict:
    """Apply a struct type to a function variable (GUI-like retyping workflow).

    This mirrors the common Ghidra GUI operation "set variable data type to struct"
    and supports applying either the raw struct type or a pointer-to-struct.

    Args:
        variable_name: Existing parameter/local variable name to update
        variable_id: Stable function variable identifier from functions_get_variables
        struct_name: Struct type name/path to apply
        as_pointer: Apply struct* when true, struct when false (default: True)
        new_name: Optional new variable name
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with applied type details
    """
    if not (variable_name or variable_id) or not struct_name or not (name or address):
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either variable_name or variable_id, plus struct_name and either name or address are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    if variable_id:
        endpoint = f"functions/{address}/variables/by-id/{quote(variable_id)}/struct" if address else \
            f"functions/by-name/{quote(name)}/variables/by-id/{quote(variable_id)}/struct"
        fallback_endpoint = f"functions/{address}/variables/by-id/{quote(variable_id)}" if address else \
            f"functions/by-name/{quote(name)}/variables/by-id/{quote(variable_id)}"
    else:
        endpoint = f"functions/{address}/variables/{quote(variable_name)}/struct" if address else \
            f"functions/by-name/{quote(name)}/variables/{quote(variable_name)}/struct"
        fallback_endpoint = f"functions/{address}/variables/{quote(variable_name)}" if address else \
            f"functions/by-name/{quote(name)}/variables/{quote(variable_name)}"

    payload = {
        "struct_name": struct_name,
        "as_pointer": str(as_pointer).lower()
    }
    if new_name is not None:
        payload["new_name"] = new_name
    if variable_id is not None:
        payload["variable_id"] = variable_id

    response = safe_patch(port, endpoint, payload)

    if not response.get("success", False):
        error = response.get("error", {})
        error_code = error.get("code") if isinstance(error, dict) else None

        if error_code in {"MISSING_PARAMETER", "METHOD_NOT_ALLOWED", "NOT_FOUND", "HTTP_404"}:
            fallback_payload = {
                "data_type": f"{struct_name} *" if as_pointer else struct_name
            }
            if new_name is not None:
                fallback_payload["name"] = new_name

            response = safe_patch(port, fallback_endpoint, fallback_payload)

    return simplify_response(response)

@mcp.tool()
@text_output
def functions_get_hash(name: str = None, address: str = None, port: int = None) -> dict:
    """Get SHA-256 normalized opcode hash for a function.

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Hash result for the function
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}/hash"
    else:
        resolved_address = _resolve_function_address(name, port)
        if isinstance(resolved_address, dict):
            return resolved_address
        endpoint = f"functions/{resolved_address}/hash"

    response = safe_get(port, endpoint)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_get_comments(name: str = None, address: str = None, port: int = None) -> dict:
    """Get function comments (plate/decompiler/disassembly) for a function.

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Function comment information
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    if address:
        endpoint = f"functions/{address}/comments"
    else:
        resolved_address = _resolve_function_address(name, port)
        if isinstance(resolved_address, dict):
            return resolved_address
        endpoint = f"functions/{resolved_address}/comments"

    response = safe_get(port, endpoint)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_set_comments(address: str, plate: str = None, decompiler_comment: str = None,
                           disassembly_comment: str = None, eol_comment: str = None,
                           port: int = None) -> dict:
    """Set one or more comment types on a function.

    Args:
        address: Function address in hex format
        plate: Function plate comment
        decompiler_comment: Decompiler-friendly pre comment
        disassembly_comment: Disassembly EOL comment
        eol_comment: Explicit EOL comment alias
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if plate is None and decompiler_comment is None and disassembly_comment is None and eol_comment is None:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "At least one comment field must be provided"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    payload = {}
    if plate is not None:
        payload["plate"] = plate
    if decompiler_comment is not None:
        payload["decompiler_comment"] = decompiler_comment
    if disassembly_comment is not None:
        payload["disassembly_comment"] = disassembly_comment
    if eol_comment is not None:
        payload["eol_comment"] = eol_comment

    response = safe_patch(port, f"functions/{address}/comments", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_clear_comments(address: str, comment_type: str = "all", port: int = None) -> dict:
    """Clear function comments by type.

    Args:
        address: Function address in hex format
        comment_type: One of all, plate, decompiler, disassembly, eol
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    endpoint = f"functions/{address}/comments"
    if comment_type:
        endpoint += f"?type={quote(comment_type)}"

    response = safe_delete(port, endpoint)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_get_callers(name: str = None, address: str = None,
                          offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """Get callers for a function.

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of callers
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}/callers"
    else:
        resolved_address = _resolve_function_address(name, port)
        if isinstance(resolved_address, dict):
            return resolved_address
        endpoint = f"functions/{resolved_address}/callers"

    response = safe_get(port, endpoint, {"offset": offset, "limit": limit})
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_get_callees(name: str = None, address: str = None,
                          offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """Get callees for a function.

    Args:
        name: Function name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of callees
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}/callees"
    else:
        resolved_address = _resolve_function_address(name, port)
        if isinstance(resolved_address, dict):
            return resolved_address
        endpoint = f"functions/{resolved_address}/callees"

    response = safe_get(port, endpoint, {"offset": offset, "limit": limit})
    return simplify_response(response)

# Memory tools
@mcp.tool()
@text_output
def memory_read(address: str, length: int = 16, format: str = "hex", port: int = None) -> dict:
    """Read bytes from memory

    Args:
        address: Memory address in hex format
        length: Number of bytes to read (default: 16)
        format: Output format - "hex", "base64", or "string" (default: "hex")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: {
            "address": original address,
            "length": bytes read,
            "format": output format,
            "hexBytes": the memory contents as hex string,
            "rawBytes": the memory contents as base64 string,
            "timestamp": response timestamp
        }
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    # Use query parameters instead of path parameters for more reliable handling
    params = {
        "address": address,
        "length": length,
        "format": format
    }

    response = safe_get(port, "memory", params)
    simplified = simplify_response(response)

    # Ensure the result is simple and directly usable
    if "result" in simplified and isinstance(simplified["result"], dict):
        result = simplified["result"]

        # Pass through all representations of the bytes
        memory_info = {
            "success": True,
            "address": result.get("address", address),
            "length": result.get("bytesRead", length),
            "format": format,
            "timestamp": simplified.get("timestamp", int(time.time() * 1000))
        }

        # Include all the different byte representations
        if "hexBytes" in result:
            memory_info["hexBytes"] = result["hexBytes"]
        if "rawBytes" in result:
            memory_info["rawBytes"] = result["rawBytes"]

        return memory_info

    return simplified

@mcp.tool()
@text_output
def memory_write(address: str, bytes_data: str, format: str = "hex", port: int = None) -> dict:
    """Write bytes to memory (use with caution)

    Args:
        address: Memory address in hex format
        bytes_data: Data to write (format depends on 'format' parameter)
        format: Input format - "hex", "base64", or "string" (default: "hex")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with success status
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not bytes_data:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Bytes parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "bytes": bytes_data,
        "format": format
    }

    # Memory write is handled by ProgramEndpoints, not MemoryEndpoints
    response = safe_patch(port, f"programs/current/memory/{address}", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def memory_map_add(name: str, address: str, size: int,
                   readable: bool = True, writable: bool = False,
                   executable: bool = False, initialized: bool = False,
                   port: int = None) -> dict:
    """Create a named memory block mapping at a specific address range.

    Args:
        name: Mapping/block name (e.g. device name)
        address: Start address in hex format
        size: Mapping size in bytes
        readable: Read permission (default: True)
        writable: Write permission (default: False)
        executable: Execute permission (default: False)
        initialized: Create initialized block instead of uninitialized (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Created mapping information
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if size is None or size <= 0:
        return {
            "success": False,
            "error": {
                "code": "INVALID_PARAMETER",
                "message": "Size must be greater than 0"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "name": name,
        "address": address,
        "size": str(size),
        "readable": str(readable).lower(),
        "writable": str(writable).lower(),
        "executable": str(executable).lower(),
        "initialized": str(initialized).lower(),
    }

    response = safe_post(port, "memory/blocks", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def ensure_memory_block(name: str, address: str, size: int,
                        readable: bool = True, writable: bool = False,
                        executable: bool = False, initialized: bool = False,
                        port: int = None) -> dict:
    """Create or update a named memory block mapping idempotently.

    Args:
        name: Mapping/block name
        address: Start address in hex format
        size: Mapping size in bytes
        readable: Read permission (default: True)
        writable: Write permission (default: False)
        executable: Execute permission (default: False)
        initialized: Create initialized block instead of uninitialized (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Mapping information with action set to created, updated, or unchanged
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if size is None or size <= 0:
        return {
            "success": False,
            "error": {
                "code": "INVALID_PARAMETER",
                "message": "Size must be greater than 0"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "name": name,
        "address": address,
        "size": str(size),
        "readable": str(readable).lower(),
        "writable": str(writable).lower(),
        "executable": str(executable).lower(),
        "initialized": str(initialized).lower(),
        "mode": "create_or_update",
    }

    response = safe_post(port, "memory/blocks/ensure", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def create_folder(path: str, port: int = None) -> dict:
    """Create a folder in the current Ghidra project (with any missing parents).

    Args:
        path: Project folder path to create, e.g. "/samples"
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: {"path": <created folder path>, "name": <leaf name>}
    """
    if not path:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Path parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    response = safe_post(port, "folders", {"path": path})
    return simplify_response(response)


@mcp.tool()
@text_output
def create_program(name: str, language_id: str = "AARCH64:LE:64:v8A",
                   folder: str = "/", compiler_spec_id: str = None,
                   open: bool = True, port: int = None) -> dict:
    """Create a new, empty program in the current Ghidra project.

    The created program is added to the project (folder is created if missing)
    and, when ``open`` is true, opened and made the current program so that
    subsequent ``ensure_memory_block`` / ``memory_write`` calls target it.

    Args:
        name: Program/file name, e.g. "sample.bin"
        language_id: Ghidra LanguageID (default "AARCH64:LE:64:v8A")
        folder: Project folder path (default "/", created if missing)
        compiler_spec_id: Compiler-spec id (optional; default = language default)
        open: Open + make current after creation (default True)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Created program info (programId, path, languageId, ...)
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "name": name,
        "languageId": language_id,
        "folder": folder,
        "open": str(open).lower(),
    }
    if compiler_spec_id:
        payload["compilerSpecId"] = compiler_spec_id

    response = safe_post(port, "programs", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def programs_import_pe(project: str, folder: str, name: str, bytes_base64: str,
                       sha256: str, metadata: dict = None, port: int = None) -> dict:
    """Save an already-extracted AArch64 PE32+ executable in the open project.

    Uses Ghidra's PE loader at its preferred image base, verifies saved section
    bytes, and seeds the entry function. Full auto-analysis is not run. Existing
    matching imports are verified and reused; other existing programs are never
    replaced. Does not open tabs or change GUI/API selection. Compressed blobs,
    archives, firmware volumes, and ELF wrappers are not accepted.
    """
    payload = {"project": project, "folder": folder, "name": name,
               "bytes": bytes_base64, "sha256": sha256}
    if metadata is not None:
        payload["metadata"] = metadata
    return simplify_response(safe_post(_get_instance_port(port), "programs/import/pe", payload))


@mcp.tool()
@text_output
def programs_relocate_pe(project: str, source: str, folder: str, name: str,
                         file_id: str, sha256: str, bytes_base64: str = None,
                         metadata: dict = None, port: int = None) -> dict:
    """Move a saved managed PE program while retaining its file identity and analysis.

    Requires the observed file ID and original PE SHA-256. Uses Ghidra-retained
    original file bytes unless bytes_base64 is supplied. Rejects open
    programs, changed identities, and occupied destinations. Verifies mapped
    bytes before and after moving; never closes tabs or overwrites another file.
    Metadata, when supplied, replaces the import record's metadata only.
    """
    payload = {"project": project, "source": source, "folder": folder, "name": name,
               "file_id": file_id, "sha256": sha256}
    if bytes_base64 is not None:
        payload["bytes"] = bytes_base64
    if metadata is not None:
        payload["metadata"] = metadata
    return simplify_response(safe_post(_get_instance_port(port), "programs/import/pe/relocate", payload))


@mcp.tool()
@text_output
def project_prune_empty_folders(project: str, path: str, recursive: bool = False,
                                port: int = None) -> dict:
    """Remove an explicitly named empty project folder and optionally empty children.

    Preserves every file and every occupied folder. Rejects the project root.
    Does not open programs, change selection, or interact with GUI controls.
    """
    return simplify_response(safe_post(_get_instance_port(port), "project/folders/prune-empty",
                                      {"project": project, "path": path, "recursive": recursive}))


@mcp.tool()
@text_output
def delete_program(program_id: str, port: int = None) -> dict:
    """Delete a program from the current Ghidra project (closing it first if open).

    Args:
        program_id: Program id "Project:/path", e.g. "Example:/samples/sample.bin"
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: {"programId": ..., "path": ..., "deleted": true}
    """
    if not program_id:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "program_id parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    # program_id contains a colon and slashes; encode for the path segment.
    from urllib.parse import quote
    response = safe_delete(port, f"programs/{quote(program_id, safe='')}")
    return simplify_response(response)


@mcp.tool()
@text_output
def memory_disassemble(address: str, limit: int = 50, offset: int = 0, port: int = None) -> dict:
    """Disassemble instructions at an arbitrary address (not tied to a function)

    Args:
        address: Start address in hex format
        limit: Number of instructions to return (default: 50)
        offset: Number of instructions to skip (default: 0)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains instructions list with address, bytes, mnemonic, operands
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {"limit": limit}
    if offset > 0:
        params["offset"] = offset

    response = safe_get(port, f"memory/{address}/disassembly", params)
    return simplify_response(response)

# Xrefs tools
@mcp.tool()
@text_output
def xrefs_list(to_addr: str = None, from_addr: str = None, type: str = None,
              offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """List cross-references with filtering and pagination

    Args:
        to_addr: Filter references to this address (hexadecimal)
        from_addr: Filter references from this address (hexadecimal)
        type: Filter by reference type (e.g. "CALL", "READ", "WRITE")
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Cross-references matching the filters
    """
    # At least one of the address parameters must be provided
    if not to_addr and not from_addr:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either to_addr or from_addr parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {
        "offset": offset,
        "limit": limit
    }
    if to_addr:
        params["to_addr"] = to_addr
    if from_addr:
        params["from_addr"] = from_addr
    if type:
        params["type"] = type

    response = safe_get(port, "xrefs", params)
    simplified = simplify_response(response)

    # Ensure we maintain pagination metadata
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)

    return simplified

# Data tools
@mcp.tool()
@text_output
def data_list(offset: int = 0, limit: int = 100, addr: str = None,
            name: str = None, name_contains: str = None, type: str = None,
            port: int = None) -> dict:
    """List defined data items with filtering and pagination

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        addr: Filter by address (hexadecimal)
        name: Exact name match filter (case-sensitive)
        name_contains: Substring name filter (case-insensitive)
        type: Filter by data type (e.g. "string", "dword")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Data items matching the filters
    """
    port = _get_instance_port(port)

    params = {
        "offset": offset,
        "limit": limit
    }
    if addr:
        params["addr"] = addr
    if name:
        params["name"] = name
    if name_contains:
        params["name_contains"] = name_contains
    if type:
        params["type"] = type

    response = safe_get(port, "data", params)
    simplified = simplify_response(response)

    # Ensure we maintain pagination metadata
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)

    return simplified

@mcp.tool()
@text_output
def data_create(address: str, data_type: str, size: int = None, port: int = None) -> dict:
    """Define a new data item at the specified address

    Args:
        address: Memory address in hex format
        data_type: Data type (e.g. "string", "dword", "byte")
        size: Optional size in bytes for the data item
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with the created data information
    """
    if not address or not data_type:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address and data_type parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {"type": data_type}
    if size is not None:
        payload["size"] = size

    response = safe_post(port, f"data/{address}", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def ensure_data(address: str, data_type: str, label: str = None,
                clear_conflicts: bool = True, size: int = None,
                port: int = None) -> dict:
    """Create or update typed data and an optional label in one operation.

    Args:
        address: Memory address in hex format
        data_type: Data type name
        label: Optional label to apply at the address
        clear_conflicts: Clear conflicting data/instructions before creating data
        size: Optional size in bytes for arrays or strings
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Ensured data information with action set to created, updated, or unchanged
    """
    if not address or not data_type:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address and data_type parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "address": address,
        "type": data_type,
        "clear_conflicts": str(clear_conflicts).lower(),
    }
    if label is not None:
        payload["label"] = label
    if size is not None:
        payload["size"] = size

    response = safe_post(port, "data/ensure", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def get_capabilities(port: int = None) -> dict:
    """Get the current server's supported sync and automation capabilities.

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Feature flags and supported batch operations
    """
    port = _get_instance_port(port)
    response = safe_get(port, "capabilities")
    return simplify_response(response)


@mcp.tool()
@text_output
def run_batch(operations: List[dict], rollback_on_error: bool = True,
              port: int = None) -> dict:
    """Run multiple sync operations inside one Ghidra transaction.

    Supported op values include: ensure_memory_block, ensure_data,
    update_variable/functions_update_variable, and apply_struct/functions_apply_struct.

    Args:
        operations: List of operation dictionaries with an `op` key
        rollback_on_error: Roll back the whole batch when any operation fails
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Per-operation results plus transaction rollback status
    """
    if not isinstance(operations, list) or not operations:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "operations must be a non-empty list"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "ops": operations,
        "rollback_on_error": rollback_on_error,
    }

    response = safe_post(port, "transactions/run-batch", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def data_list_strings(offset: int = 0, limit: int = 2000, filter: str = None, port: int = None) -> dict:
    """List all defined strings in the binary with their memory addresses

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum strings to return (default: 2000)
        filter: Optional string content filter
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of string data with addresses, values, and metadata
    """
    port = _get_instance_port(port)

    params = {
        "offset": offset,
        "limit": limit
    }

    if filter:
        params["filter"] = filter

    response = safe_get(port, "strings", params)
    return simplify_response(response)

@mcp.tool()
@text_output
def data_rename(address: str, name: str, port: int = None) -> dict:
    """Rename a data item

    Args:
        address: Memory address in hex format
        name: New name for the data item
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with the updated data information
    """
    if not address or not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address and name parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_patch(port, f"data/{address}", {"name": name})
    return simplify_response(response)

@mcp.tool()
@text_output
def data_delete(address: str, port: int = None) -> dict:
    """Delete data at the specified address

    Args:
        address: Memory address in hex format
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_delete(port, f"data/{address}")
    return simplify_response(response)

@mcp.tool()
@text_output
def data_set_type(address: str, data_type: str, size: int = None, port: int = None) -> dict:
    """Set the data type of a data item

    Args:
        address: Memory address in hex format
        data_type: Data type name (e.g. "uint32_t", "char[10]")
        size: Optional size in bytes when applying an array or string type
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with the updated data information
    """
    if not address or not data_type:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address and data_type parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {"type": data_type}
    if size is not None:
        payload["size"] = size

    response = safe_patch(port, f"data/{address}/type", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def data_create_region(address: str, data_type: str, size: int, name: str = None, port: int = None) -> dict:
    """Create a typed data region at the specified address range

    Args:
        address: Memory address in hex format
        data_type: Data type name (e.g. "MyStruct", "string")
        size: Size in bytes for the region
        name: Optional label to apply at the start address
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with the created data region information
    """
    if not address or not data_type or size is None:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address, data_type, and size parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "type": data_type,
        "size": size
    }
    if name:
        payload["name"] = name

    response = safe_post(port, "data/region", payload)
    return simplify_response(response)

# Struct tools
@mcp.tool()
@text_output
def structs_list(offset: int = 0, limit: int = 100, category: str = None, port: int = None) -> dict:
    """List all struct data types in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        category: Filter by category path (e.g. "/winapi")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of structs with name, size, and field count
    """
    port = _get_instance_port(port)

    params = {
        "offset": offset,
        "limit": limit
    }
    if category:
        params["category"] = category

    response = safe_get(port, "structs", params)
    simplified = simplify_response(response)

    # Ensure we maintain pagination metadata
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)

    return simplified

@mcp.tool()
@text_output
def structs_get(name: str, port: int = None) -> dict:
    """Get detailed information about a specific struct including all fields

    Args:
        name: Struct name
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Struct details including all fields with their names, types, and offsets
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Struct name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_get(port, f"structs/{quote(name)}")
    return simplify_response(response)

@mcp.tool()
@text_output
def structs_create(name: str, category: str = None, description: str = None, port: int = None) -> dict:
    """Create a new struct data type

    Args:
        name: Name for the new struct
        category: Category path for the struct (e.g. "/custom")
        description: Optional description for the struct
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Created struct information
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Struct name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {"name": name}
    if category:
        payload["category"] = category
    if description:
        payload["description"] = description

    response = safe_post(port, "structs", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def structs_add_field(struct_name: str, field_name: str, field_type: str,
                     offset: int = None, comment: str = None, port: int = None) -> dict:
    """Add a field to an existing struct

    Args:
        struct_name: Name of the struct to modify
        field_name: Name for the new field
        field_type: Data type for the field (e.g. "int", "char", "pointer")
        offset: Specific offset to insert field (optional, appends to end if not specified)
        comment: Optional comment for the field
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with updated struct size and field information
    """
    if not struct_name or not field_name or not field_type:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "struct_name, field_name, and field_type parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "name": field_name,
        "type": field_type
    }
    if offset is not None:
        payload["offset"] = offset
    if comment:
        payload["comment"] = comment

    response = safe_post(port, f"structs/{quote(struct_name)}/fields", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def structs_update_field(struct_name: str, field_name: str = None, field_offset: int = None,
                        new_name: str = None, new_type: str = None, new_comment: str = None,
                        port: int = None) -> dict:
    """Update an existing field in a struct (change name, type, or comment)

    Args:
        struct_name: Name of the struct to modify
        field_name: Name of the field to update (use this OR field_offset)
        field_offset: Offset of the field to update (use this OR field_name)
        new_name: New name for the field (optional)
        new_type: New data type for the field (optional, e.g. "int", "pointer")
        new_comment: New comment for the field (optional)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with old and new field values
    """
    if not struct_name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "struct_name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not field_name and field_offset is None:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either field_name or field_offset must be provided"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not new_name and not new_type and new_comment is None:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "At least one of new_name, new_type, or new_comment must be provided"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    # Identify field by offset (preferred) or name
    field_id = str(field_offset) if field_offset is not None else quote(field_name)

    payload = {}
    if new_name:
        payload["name"] = new_name
    if new_type:
        payload["type"] = new_type
    if new_comment is not None:
        payload["comment"] = new_comment

    response = safe_patch(port, f"structs/{quote(struct_name)}/fields/{field_id}", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def structs_delete(name: str, port: int = None) -> dict:
    """Delete a struct data type

    Args:
        name: Name of the struct to delete
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result confirming deletion
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Struct name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_delete(port, f"structs/{quote(name)}")
    return simplify_response(response)

# Analysis tools
@mcp.tool()
@text_output
def analysis_get_callgraph(name: str = None, address: str = None, max_depth: int = 3, port: int = None) -> dict:
    """Get function call graph visualization data

    Args:
        name: Starting function name (mutually exclusive with address)
        address: Starting function address (mutually exclusive with name)
        max_depth: Maximum call depth to analyze (default: 3). Increase for deeper call chains (e.g., 10-15 for complex functions)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Graph data with nodes and edges
    """
    port = _get_instance_port(port)

    params = {"max_depth": max_depth}

    # Explicitly pass either name or address parameter based on what was provided
    if address:
        params["address"] = address
    elif name:
        params["name"] = name
    # If neither is provided, the Java endpoint will use the entry point

    response = safe_get(port, "analysis/callgraph", params)
    return simplify_response(response)

@mcp.tool()
@text_output
def analysis_get_dataflow(address: str, direction: str = "forward", max_steps: int = 50, port: int = None) -> dict:
    """Perform data flow analysis from an address

    Args:
        address: Starting address in hex format
        direction: "forward" or "backward" (default: "forward")
        max_steps: Maximum analysis steps (default: 50)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Data flow analysis results
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {
        "address": address,
        "direction": direction,
        "max_steps": max_steps
    }

    response = safe_get(port, "analysis/dataflow", params)
    return simplify_response(response)

@mcp.tool()
@text_output
def ui_get_current_address(port: int = None) -> dict:
    """Get the address currently selected in Ghidra's UI

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        Dict containing address information or error
    """
    port = _get_instance_port(port)
    response = safe_get(port, "address")
    return simplify_response(response)

@mcp.tool()
@text_output
def ui_get_current_function(port: int = None) -> dict:
    """Get the function currently selected in Ghidra's UI

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        Dict containing function information or error
    """
    port = _get_instance_port(port)
    response = safe_get(port, "function")
    return simplify_response(response)

@mcp.tool()
@text_output
def comments_set(address: str, comment: str = "", comment_type: str = "plate", port: int = None) -> dict:
    """Set a comment at the specified address

    Args:
        address: Memory address in hex format
        comment: Comment text (empty string removes comment)
        comment_type: Type of comment - "plate", "pre", "post", "eol", "repeatable" (default: "plate")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    payload = {
        "comment": comment
    }

    response = safe_post(port, f"memory/{address}/comments/{comment_type}", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_set_comment(address: str, comment: str = "", port: int = None) -> dict:
    """Set a decompiler-friendly comment (tries function comment, falls back to pre-comment)

    Args:
        address: Memory address in hex format (preferably function entry point)
        comment: Comment text (empty string removes comment)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port_to_use = _get_instance_port(port)

    # Try setting as a function comment first using PATCH
    try:
        func_patch_payload = {
            "comment": comment
        }
        patch_response = safe_patch(port_to_use, f"functions/{address}", func_patch_payload)
        if patch_response.get("success", False):
            return simplify_response(patch_response) # Success setting function comment
        else:
             print(f"Note: Failed to set function comment via PATCH on {address}, falling back. Error: {patch_response.get('error')}", file=sys.stderr)
    except Exception as e:
        print(f"Exception trying function comment PATCH: {e}. Falling back.", file=sys.stderr)
        # Fall through to set pre-comment if PATCH fails

    # Fallback: Set as a "pre" comment using the comments_set tool
    print(f"Falling back to setting 'pre' comment for address {address}", file=sys.stderr)
    return comments_set(address=address, comment=comment, comment_type="pre", port=port_to_use)


# ================= Project Management =================

@mcp.tool()
@text_output
def project_info(port: int = None) -> dict:
    """Get information about the currently open Ghidra project

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Project information including name, location, file counts
    """
    port = _get_instance_port(port)
    response = safe_get(port, "project")
    return simplify_response(response)


@mcp.tool()
@text_output
def project_list_files(folder: str = "/", recursive: bool = True,
                       offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """List files in the current Ghidra project

    Args:
        folder: Folder path to list (default: "/")
        recursive: Recursively list all files (default: True)
        offset: Pagination offset (default: 0)
        limit: Maximum number of items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of project files and folders
    """
    port = _get_instance_port(port)

    params = {
        "folder": folder,
        "recursive": str(recursive).lower(),
        "offset": str(offset),
        "limit": str(limit)
    }

    response = safe_get(port, "project/files", params)
    simplified = simplify_response(response)
    result = simplified.get("result") if isinstance(simplified, dict) else None
    if isinstance(result, dict) and isinstance(result.get("items"), list):
        simplified["project"] = result.get("project")
        simplified["folder"] = result.get("folder")
        simplified["recursive"] = result.get("recursive")
        simplified["result"] = result.get("items", [])
        simplified.setdefault("size", len(simplified["result"]))
    return simplified


@mcp.tool()
@text_output
def project_open_file(path: str, port: int = None, activate: bool = False) -> dict:
    """Open and select a program for API work in the existing instance.

    Loading is silent and leaves the GUI tab and cursor alone by default.
    Later program operations keep using this target even if the user changes tabs.

    Args:
        path: Path to the file in the project (e.g., "/malware.exe")
        port: Specific Ghidra instance port (optional)
        activate: Also select the program in the GUI (default: False)

    Returns:
        dict: Result of the open operation
    """
    port = _get_instance_port(port)

    data = {"path": path, "activate": activate}
    response = safe_post(port, "project/open", data)
    return simplify_response(response)


@mcp.tool()
@text_output
def programs_current(port: int = None) -> dict:
    """Get the API working program, which may differ from the active GUI tab."""
    return simplify_response(safe_get(_get_instance_port(port), "program"))


@mcp.tool()
@text_output
def programs_use(program_id: str, port: int = None) -> dict:
    """Select an open API program by Project:/path ID without changing the GUI.

    Use program_id='current' to resume following the active GUI tab.
    To load a closed program, use project_open_file instead.
    """
    return simplify_response(safe_post(_get_instance_port(port), "program", {"programId": program_id}))


@mcp.tool()
@text_output
def programs_copy(source_program_id: str, name: str, folder: str = "/",
                  port: int = None) -> dict:
    """Copy a saved project program and select the copy for background API work.

    Preserves saved analysis, labels, comments, and types. Unsaved source edits
    must be saved first. A new destination name is required; existing files are
    never overwritten. The source program and GUI selection remain unchanged.
    """
    return simplify_response(safe_post(_get_instance_port(port), "programs/copy", {
        "sourceProgramId": source_program_id, "name": name, "folder": folder,
        "open": True, "activate": False,
    }))


@mcp.tool()
@text_output
def programs_save(program_id: str = "current", port: int = None) -> dict:
    """Save the API working program or an open program by Project:/path ID.

    Saves to its existing project file without dialogs or a version-control checkin.
    Active transactions and read-only changes are reported as errors.
    """
    endpoint = "program/save" if program_id == "current" else f"programs/{quote(program_id, safe='')}/save"
    return simplify_response(safe_post(_get_instance_port(port), endpoint, {}))


@mcp.tool()
@text_output
def programs_saveall(port: int = None) -> dict:
    """Save all open programs in this instance, including background API programs.

    Returns saved, unchanged, and failed counts plus per-program results.
    Continues saving other programs after a failure; never forces a transaction.
    """
    return simplify_response(safe_post(_get_instance_port(port), "programs/saveall", {}))


@mcp.tool()
@text_output
def server_status(port: int = None) -> dict:
    """Get Ghidra Server connection status for the current project.

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Server status including shared/connected flags
    """
    port = _get_instance_port(port)
    response = safe_get(port, "server/status")
    return simplify_response(response)


@mcp.tool()
@text_output
def server_sync_file(path: str,
                     comment: str = "Synced via GhydraMCP",
                     auto_add: bool = True,
                     keep_checked_out: bool = False,
                     exclusive_checkout: bool = True,
                     force: bool = False,
                     fail_if_modified: bool = False,
                     allow_merge: bool = False,
                     port: int = None) -> dict:
    """Sync a project file to remote Ghidra Server version control.

    If the file is not yet under server version control and auto_add=True,
    the file is added first, then checked out and checked in.

    Args:
        path: Domain file path in project (e.g., "/malware.exe")
        comment: Check-in comment
        auto_add: Add unversioned file to server automatically (default: True)
        keep_checked_out: Keep checkout after sync (default: False)
        exclusive_checkout: Request exclusive checkout for silent checkin (default: True)
        force: Continue when checkout is not immediately available (default: False)
        fail_if_modified: Fail pre-check if local changes are detected (default: False)
        allow_merge: Compatibility hint; interactive merges are always rejected (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Sync operation result and status flags
    """
    if not path:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Path parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    data = {
        "path": path,
        "comment": comment,
        "auto_add": str(auto_add).lower(),
        "keep_checked_out": str(keep_checked_out).lower(),
        "exclusive_checkout": str(exclusive_checkout).lower(),
        "force": str(force).lower(),
        "fail_if_modified": str(fail_if_modified).lower(),
        "allow_merge": str(allow_merge).lower()
    }
    response = safe_post(port, "server/version_control/sync", data)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_sync_current(comment: str = "Synced via GhydraMCP",
                        auto_add: bool = True,
                        keep_checked_out: bool = False,
                        exclusive_checkout: bool = True,
                        force: bool = False,
                        fail_if_modified: bool = False,
                        allow_merge: bool = False,
                        port: int = None) -> dict:
    """Sync the current program's DomainFile to remote Ghidra Server version control.

    If the file is not yet under server version control and auto_add=True,
    the file is added first, then checked out and checked in.

    Args:
        comment: Check-in comment
        auto_add: Add unversioned file to server automatically (default: True)
        keep_checked_out: Keep checkout after sync (default: False)
        exclusive_checkout: Request exclusive checkout for silent checkin (default: True)
        force: Continue when checkout is not immediately available (default: False)
        fail_if_modified: Fail pre-check if local changes are detected (default: False)
        allow_merge: Compatibility hint; interactive merges are always rejected (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Sync operation result for current program file
    """
    port = _get_instance_port(port)
    data = {
        "comment": comment,
        "auto_add": str(auto_add).lower(),
        "keep_checked_out": str(keep_checked_out).lower(),
        "exclusive_checkout": str(exclusive_checkout).lower(),
        "force": str(force).lower(),
        "fail_if_modified": str(fail_if_modified).lower(),
        "allow_merge": str(allow_merge).lower()
    }
    response = safe_post(port, "server/version_control/sync-current", data)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_sync_preflight(path: str = None,
                          current: bool = False,
                          auto_add: bool = True,
                          port: int = None) -> dict:
    """Dry-run/preflight for sync operations.

    Args:
        path: Domain file path in project (optional if current=True)
        current: Use current program DomainFile when true
        auto_add: Whether sync would auto-add unversioned file
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Planned sync actions and status flags
    """
    port = _get_instance_port(port)
    params = {
        "current": str(current).lower(),
        "auto_add": str(auto_add).lower()
    }
    if path:
        params["path"] = path
    response = safe_get(port, "server/version_control/sync-preflight", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_sync_files(paths: list,
                      comment: str = "Synced via GhydraMCP",
                      auto_add: bool = True,
                      keep_checked_out: bool = False,
                      exclusive_checkout: bool = True,
                      force: bool = False,
                      fail_if_modified: bool = False,
                      allow_merge: bool = False,
                      continue_on_error: bool = True,
                      port: int = None) -> dict:
    """Bulk sync multiple project files to remote Ghidra Server version control.

    Args:
        paths: List of domain file paths (e.g., ["/a.exe", "/b.dll"])
        comment: Check-in comment
        auto_add: Add unversioned file to server automatically
        keep_checked_out: Keep checkout after sync
        exclusive_checkout: Request exclusive checkout
        force: Continue when checkout is not immediately available
        fail_if_modified: Fail item if local changes detected
        allow_merge: Hint to allow merge workflows
        continue_on_error: Continue syncing remaining files on per-file failure
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Bulk sync operation summary and per-file results
    """
    if not paths or not isinstance(paths, list):
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "paths list parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    data = {
        "paths": ",".join([str(p) for p in paths]),
        "comment": comment,
        "auto_add": str(auto_add).lower(),
        "keep_checked_out": str(keep_checked_out).lower(),
        "exclusive_checkout": str(exclusive_checkout).lower(),
        "force": str(force).lower(),
        "fail_if_modified": str(fail_if_modified).lower(),
        "allow_merge": str(allow_merge).lower(),
        "continue_on_error": str(continue_on_error).lower()
    }
    response = safe_post(port, "server/version_control/sync-bulk", data)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_checkout_file(path: str = None,
                         current: bool = False,
                         exclusive: bool = False,
                         port: int = None) -> dict:
    """Check out a file from Ghidra Server version control."""
    port = _get_instance_port(port)
    data = {
        "current": str(current).lower(),
        "exclusive": str(exclusive).lower()
    }
    if path:
        data["path"] = path
    response = safe_post(port, "server/version_control/checkout", data)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_checkin_file(path: str = None,
                        current: bool = False,
                        comment: str = "Checked in via GhydraMCP",
                        keep_checked_out: bool = False,
                        port: int = None) -> dict:
    """Check in a file to Ghidra Server version control."""
    port = _get_instance_port(port)
    data = {
        "current": str(current).lower(),
        "comment": comment,
        "keep_checked_out": str(keep_checked_out).lower()
    }
    if path:
        data["path"] = path
    response = safe_post(port, "server/version_control/checkin", data)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_undo_checkout_file(path: str = None,
                              current: bool = False,
                              keep: bool = False,
                              port: int = None) -> dict:
    """Undo checkout for a version-controlled file."""
    port = _get_instance_port(port)
    data = {
        "current": str(current).lower(),
        "keep": str(keep).lower()
    }
    if path:
        data["path"] = path
    response = safe_post(port, "server/version_control/undo_checkout", data)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_file_status(path: str = None,
                       current: bool = False,
                       port: int = None) -> dict:
    """Get version-control status for a file."""
    port = _get_instance_port(port)
    params = {"current": str(current).lower()}
    if path:
        params["path"] = path
    response = safe_get(port, "server/version_control/file-status", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_list_repository_files(folder: str = "/",
                                 recursive: bool = True,
                                 offset: int = 0,
                                 limit: int = 100,
                                 port: int = None) -> dict:
    """List files from repository/project tree for server workflows."""
    port = _get_instance_port(port)
    params = {
        "folder": folder,
        "recursive": str(recursive).lower(),
        "offset": str(offset),
        "limit": str(limit)
    }
    response = safe_get(port, "server/repository/files", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_get_version_history(path: str = None,
                               current: bool = False,
                               port: int = None) -> dict:
    """Get version history for a file from Ghidra Server-backed project."""
    port = _get_instance_port(port)
    params = {"current": str(current).lower()}
    if path:
        params["path"] = path
    response = safe_get(port, "server/version_history", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def server_checkout_current(exclusive: bool = False, port: int = None) -> dict:
    """Convenience wrapper: checkout current program file."""
    return server_checkout_file(current=True, exclusive=exclusive, port=port)


@mcp.tool()
@text_output
def server_checkin_current(comment: str = "Checked in via GhydraMCP",
                           keep_checked_out: bool = False,
                           port: int = None) -> dict:
    """Convenience wrapper: checkin current program file."""
    return server_checkin_file(current=True, comment=comment, keep_checked_out=keep_checked_out, port=port)


@mcp.tool()
@text_output
def server_undo_checkout_current(keep: bool = False, port: int = None) -> dict:
    """Convenience wrapper: undo checkout for current program file."""
    return server_undo_checkout_file(current=True, keep=keep, port=port)


# ================= Analysis =================

@mcp.tool()
@text_output
def analysis_status(port: int = None) -> dict:
    """Get analysis status for the current program

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Analysis status including whether analysis is running
    """
    port = _get_instance_port(port)
    response = safe_get(port, "analysis/status")
    return simplify_response(response)


@mcp.tool()
@text_output
def analysis_run(background: bool = True, port: int = None, analysis_options: dict = None) -> dict:
    """Trigger auto-analysis on the current program

    Args:
        background: Run analysis in background (default: True)
        port: Specific Ghidra instance port (optional)
        analysis_options: Deprecated compatibility input; nonempty options are rejected

    Returns:
        dict: Result of starting analysis
    """
    if analysis_options:
        return {"success": False, "error": {"code": "UNSUPPORTED_OPTIONS",
                "message": "Per-request analyzer options are unsupported; use the program's stored analysis configuration"}}
    port = _get_instance_port(port)

    data = {"background": str(background).lower()}
    response = safe_post(port, "analysis/run", data)
    return simplify_response(response)


# ================= Classes, Symbols, Segments, Namespaces, Variables, DataTypes =================

@mcp.tool()
@text_output
def classes_list(offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """List classes and namespaces in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of classes with pagination
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "classes", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def symbols_list(offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """List all symbols in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of symbols with name, address, type, and namespace
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "symbols", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def symbols_imports(offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """List imported symbols (external function references)

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of imported symbols with name and address
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "symbols/imports", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def symbols_exports(offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """List exported symbols

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of exported symbols with name and address
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "symbols/exports", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def segments_list(offset: int = 0, limit: int = 100, name: str = None, port: int = None) -> dict:
    """List memory segments/blocks with permissions

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        name: Filter segments by name substring (optional)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of segments with name, address range, size, and RWX permissions
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    if name:
        params["name"] = name
    response = safe_get(port, "segments", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def segments_map(address: str = None, port: int = None) -> dict:
    """Build a memory segment map and optionally resolve one address to its segment.

    Args:
        address: Optional address in hex format to resolve within mapped segments
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Ordered segment map and optional address-to-segment resolution
    """
    port = _get_instance_port(port)
    response = safe_get(port, "segments", {"offset": 0, "limit": 10000})
    simplified = simplify_response(response)

    if not isinstance(simplified, dict):
        return {
            "success": False,
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "Unexpected segments response type"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not simplified.get("success", False):
        return simplified

    items = simplified.get("result", [])
    if not isinstance(items, list):
        return {
            "success": False,
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "Unexpected segments result format"
            },
            "timestamp": int(time.time() * 1000)
        }

    mapped = []
    for seg in items:
        if not isinstance(seg, dict):
            continue

        start = seg.get("start")
        end = seg.get("end")
        start_int = _parse_hex_address(start)
        end_int = _parse_hex_address(end)
        if start_int is None or end_int is None:
            continue

        perms = ""
        perms += "R" if seg.get("readable") else "-"
        perms += "W" if seg.get("writable") else "-"
        perms += "X" if seg.get("executable") else "-"

        mapped.append({
            "name": seg.get("name", ""),
            "start": start,
            "end": end,
            "start_offset": start_int,
            "end_offset": end_int,
            "size": seg.get("size", 0),
            "permissions": perms,
            "readable": bool(seg.get("readable")),
            "writable": bool(seg.get("writable")),
            "executable": bool(seg.get("executable")),
            "initialized": bool(seg.get("initialized")),
        })

    mapped.sort(key=lambda s: s.get("start_offset", 0))

    result = {
        "count": len(mapped),
        "segments": mapped,
    }

    if address is not None:
        target = _parse_hex_address(address)
        if target is None:
            return {
                "success": False,
                "error": {
                    "code": "INVALID_PARAMETER",
                    "message": f"Invalid address format: {address}"
                },
                "timestamp": int(time.time() * 1000)
            }

        matched_segment = None
        for seg in mapped:
            if seg["start_offset"] <= target <= seg["end_offset"]:
                matched_segment = seg
                break

        result["address"] = address
        result["address_offset"] = target
        result["segment"] = matched_segment

    output = {
        "success": True,
        "result": result,
        "size": len(mapped),
        "timestamp": int(time.time() * 1000)
    }

    for key in ("id", "instance", "api_links"):
        if key in simplified:
            output[key] = simplified[key]

    return output


@mcp.tool()
@text_output
def namespaces_list(offset: int = 0, limit: int = 100, port: int = None) -> dict:
    """List namespaces in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of namespace names
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "namespaces", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def variables_list(offset: int = 0, limit: int = 100, search: str = None,
                   global_only: bool = False, port: int = None) -> dict:
    """List variables in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        search: Filter variables by name (optional)
        global_only: Only show global variables (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of variables with name, address, type, and data type
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    if search:
        params["search"] = search
    if global_only:
        params["global_only"] = "true"
    response = safe_get(port, "variables", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", simplified.get("total_estimate", len(simplified.get("result", []))))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def datatypes_list(offset: int = 0, limit: int = 100, category: str = None,
                   kind: str = None, port: int = None) -> dict:
    """List data types defined in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        category: Filter by category path (optional)
        kind: Filter by kind: "struct", "enum", or "union" (optional)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of data types with name, kind, category, and size
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    if category:
        params["category"] = category
    if kind:
        params["kind"] = kind
    response = safe_get(port, "datatypes", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def datatypes_get(name: str, category: str = None, kind: str = None, port: int = None) -> dict:
    """Get a single data type by exact name.

    Args:
        name: Exact data type name to look up
        category: Optional category filter
        kind: Optional kind filter: "struct", "enum", or "union"
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Exact matching data type details or a clear not-found error
    """
    port = _get_instance_port(port)
    params = {"name": name}
    if category:
        params["category"] = category
    if kind:
        params["kind"] = kind
    response = safe_get(port, "datatypes", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def datatypes_search(name: str, offset: int = 0, limit: int = 100,
                     exact: bool = False, category: str = None,
                     kind: str = None, port: int = None) -> dict:
    """Search for data types by name.

    Args:
        name: Data type name or query string to search for
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        exact: Require an exact name match and return not found clearly when absent
        category: Optional category filter
        kind: Optional kind filter: "struct", "enum", or "union"
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Matching data types
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    if exact:
        params["query"] = name
        params["exact"] = "true"
    else:
        params["query"] = name
    if category:
        params["category"] = category
    if kind:
        params["kind"] = kind
    response = safe_get(port, "datatypes", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
        simplified.setdefault("exact", exact)
    return simplified


# ================= Live backend updates =================

def _plugin_error(code: str, message: str) -> dict:
    return {"success": False, "error": {"code": code, "message": message}}


def _plugin_local_url(port: int = None) -> str:
    selected = current_instance_port if port is None else port
    if not 1 <= selected <= 65535:
        raise ValueError("Invalid Ghidra port")
    # Discovery probes backend routes, which are intentionally paused during a swap.
    with instances_lock:
        registered = active_instances.get(selected, {}).get("url")
    host_name = f"[{ghidra_host}]" if ":" in ghidra_host and not ghidra_host.startswith("[") else ghidra_host
    url = (registered or f"http://{host_name}:{selected}").rstrip("/")
    parsed = urlparse(url)
    host = parsed.hostname
    if (parsed.scheme != "http" or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("Plugin updates require a local HTTP listener")
    if host != "localhost":
        if not host or not ipaddress.ip_address(host).is_loopback:
            raise ValueError("Plugin updates require a loopback Ghidra instance")
    return url


def _plugin_json_request(method: str, url: str, body: dict = None, token: str = None) -> dict:
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["X-GhydraMCP-Update-Token"] = token
    response = requests.request(method, url, json=body, headers=headers,
                                timeout=DEFAULT_TIMEOUT, allow_redirects=False)
    if response.is_redirect:
        return _plugin_error("UPDATE_REDIRECT_REFUSED", "Update controls must not redirect")
    result = response.json()
    if not isinstance(result, dict):
        return _plugin_error("INVALID_CONTROL_RESPONSE", "Expected a JSON object from the loader")
    return result


def _plugin_token(url: str) -> str:
    configured = os.environ.get("GHYDRAMCP_UPDATE_TOKEN")
    if configured:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", configured):
            raise ValueError("GHYDRAMCP_UPDATE_TOKEN must contain 64 hexadecimal characters")
        return configured
    configured_file = os.environ.get("GHYDRAMCP_UPDATE_TOKEN_FILE")
    if configured_file:
        path = Path(configured_file).expanduser()
    else:
        status = _plugin_json_request("GET", url + "/plugin/status")
        if not status.get("success"):
            raise ValueError("Cannot discover the loader token file; reinstall the loader and restart Ghidra first")
        path = Path(status.get("result", {}).get("tokenFile", ""))
        if (not path.is_absolute() or path.name != "update.token" or ".." in path.parts
                or not path.parent.resolve().is_relative_to(Path.home().resolve())):
            raise ValueError("Loader reported an unexpected token path; configure GHYDRAMCP_UPDATE_TOKEN_FILE explicitly")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "r", encoding="ascii") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 128:
            raise ValueError("Update token must be a small regular file")
        if os.name == "posix" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
            raise ValueError("Update token must belong to this user and have private permissions")
        token = stream.read(129).strip()
    if not re.fullmatch(r"[0-9a-f]{64}", token):
        raise ValueError("Invalid update token file")
    return token


@mcp.tool()
def plugin_update_status(port: int = None) -> dict:
    """Get loader readiness, active/previous backend builds, and the last asynchronous update job.

    Works while normal API requests are paused. Updates affect every GhydraMCP
    instance in the selected Ghidra JVM. Does not change GUI or program selection.
    """
    try:
        return _plugin_json_request("GET", _plugin_local_url(port) + "/plugin/status")
    except (OSError, ValueError, requests.RequestException) as error:
        return _plugin_error("PLUGIN_STATUS_FAILED", str(error))


@mcp.tool()
def plugin_update(path: str, sha256: str = None, wait_seconds: int = 30, port: int = None, force: bool = False) -> dict:
    """Stage and activate a local GhydraMCP backend JAR without restarting Ghidra.

    Supply target/GhydraMCP-backend.jar, not an extension ZIP or loader JAR. If
    sha256 is omitted, the bridge hashes the local artifact. The loader validates
    that digest and its protocol before loading it. wait_seconds (0..300) bounds
    the pause waiting for active requests and analysis; a busy timeout retains
    the current backend. Poll plugin_update_status until the job finishes.
    Existing programs and unsaved edits survive the handover. The selection is
    unchanged for an already active digest unless force=True requests a fresh
    backend generation; this preserves the previous distinct rollback artifact.
    The selected artifact is also used after the next Ghidra restart.
    Requires the loader to be installed
    once and the updated MCP bridge to be running on the same machine as Ghidra.
    """
    try:
        url = _plugin_local_url(port)
        if not isinstance(wait_seconds, int) or not 0 <= wait_seconds <= 300:
            raise ValueError("wait_seconds must be between 0 and 300")
        artifact = Path(path).expanduser().resolve(strict=True)
        if not artifact.is_file() or artifact.stat().st_size > 64 * 1024 * 1024:
            raise ValueError("Backend must be a regular JAR no larger than 64 MiB")
        if sha256 is None:
            digest = hashlib.sha256()
            with artifact.open("rb") as stream:
                for block in iter(lambda: stream.read(65536), b""):
                    digest.update(block)
            sha256 = digest.hexdigest()
        if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
            raise ValueError("sha256 must contain 64 hexadecimal characters")
        token = _plugin_token(url)
        body = {
            "path": str(artifact), "sha256": sha256, "waitSeconds": wait_seconds,
        }
        if force:
            body["force"] = True
        return _plugin_json_request("POST", url + "/plugin/update", body, token)
    except (OSError, ValueError, requests.RequestException) as error:
        return _plugin_error("PLUGIN_UPDATE_FAILED", str(error))


@mcp.tool()
def plugin_rollback(wait_seconds: int = 30, port: int = None) -> dict:
    """Asynchronously reload the previous backend across this Ghidra JVM.

    Uses the same drain and compatibility checks as plugin_update. Preserves
    program state; rollback changes backend code, it does not undo program edits.
    Poll plugin_update_status for completion.
    """
    try:
        url = _plugin_local_url(port)
        if not isinstance(wait_seconds, int) or not 0 <= wait_seconds <= 300:
            raise ValueError("wait_seconds must be between 0 and 300")
        return _plugin_json_request("POST", url + "/plugin/rollback", {
            "waitSeconds": wait_seconds,
        }, _plugin_token(url))
    except (OSError, ValueError, requests.RequestException) as error:
        return _plugin_error("PLUGIN_ROLLBACK_FAILED", str(error))


# ================= Startup =================

def main():
    register_instance(DEFAULT_GHIDRA_PORT,
                      f"http://{ghidra_host}:{DEFAULT_GHIDRA_PORT}")

    # Use quick discovery on startup
    _discover_instances(QUICK_DISCOVERY_RANGE)

    # Start background discovery thread
    discovery_thread = threading.Thread(
        target=periodic_discovery,
        daemon=True,
        name="GhydraMCP-Discovery"
    )
    discovery_thread.start()

    signal.signal(signal.SIGINT, handle_sigint)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
