package eu.starsong.ghidra.endpoints;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.starsong.ghidra.api.ResponseBuilder;
import eu.starsong.ghidra.model.FunctionInfo;
import eu.starsong.ghidra.util.DecompilerCache;
import eu.starsong.ghidra.util.GhidraUtil;
import eu.starsong.ghidra.util.HttpUtil;
import eu.starsong.ghidra.util.TransactionHelper;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.task.ConsoleTaskMonitor;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.Set;
import java.util.HashSet;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Endpoints for managing functions within a program.
 * Implements the /functions endpoints with HATEOAS pattern.
 */
public class FunctionEndpoints extends AbstractEndpoint {

    private PluginTool tool;

    public FunctionEndpoints(Program program, int port) {
        super(program, port);
    }

    public FunctionEndpoints(Program program, int port, PluginTool tool) {
        super(program, port);
        this.tool = tool;
    }

    public FunctionEndpoints(Program program, int port, PluginTool tool, DecompilerCache cache) {
        super(program, port, cache);
        this.tool = tool;
    }

    @Override
    protected PluginTool getTool() {
        return tool;
    }

    @Override
    public void registerEndpoints(HttpServer server) {
        // Register endpoints in order from most specific to least specific to ensure proper URL path matching
        // Use safeHandler wrapper to catch StackOverflowError and other critical errors

        // Specifically handle sub-resource endpoints first (these are the most specific)
        server.createContext("/functions/by-name/", HttpUtil.safeHandler(this::handleFunctionByName, port));

        // Then handle address-based endpoints with clear pattern matching
        server.createContext("/functions/", HttpUtil.safeHandler(this::handleFunctionByAddress, port));

        // Base endpoint last as it's least specific
        server.createContext("/functions", HttpUtil.safeHandler(this::handleFunctions, port));

        // Register function-specific endpoints
        registerAdditionalEndpoints(server);
    }

    /**
     * Register additional convenience endpoints
     */
    private void registerAdditionalEndpoints(HttpServer server) {
        // NOTE: The /function endpoint is already registered in ProgramEndpoints
        // We don't register it here to avoid duplicating functionality
    }

    /**
     * Handle requests to the /functions/{address} endpoint
     */
    private void handleFunctionByAddress(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();

            // Check if this is the base endpoint
            if (path.equals("/functions") || path.equals("/functions/")) {
                handleFunctions(exchange);
                return;
            }

            // Get the current program
            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
                return;
            }

            // Extract function address from path
            String functionAddress = path.substring("/functions/".length());

            // Check for nested resources
            if (functionAddress.contains("/")) {
                String resource = functionAddress.substring(functionAddress.indexOf('/') + 1);
                functionAddress = functionAddress.substring(0, functionAddress.indexOf('/'));
                handleFunctionResource(exchange, functionAddress, resource);
                return;
            }

            Function function = findFunctionByAddress(functionAddress);
            if (function == null) {
                sendErrorResponse(exchange, 404, "Function not found at address: " + functionAddress, "FUNCTION_NOT_FOUND");
                return;
            }

            String method = exchange.getRequestMethod();

            if ("GET".equals(method)) {
                // Get function details using RESTful response structure
                FunctionInfo info = buildFunctionInfo(function);

                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(info);

                // Add HATEOAS links
                String baseUrl = "/functions/" + functionAddress;
                builder.addLink("self", baseUrl);
                builder.addLink("program", "/program");
                builder.addLink("decompile", baseUrl + "/decompile");
                builder.addLink("disassembly", baseUrl + "/disassembly");
                builder.addLink("variables", baseUrl + "/variables");
                builder.addLink("comments", baseUrl + "/comments");
                builder.addLink("callers", baseUrl + "/callers");
                builder.addLink("callees", baseUrl + "/callees");
                builder.addLink("hash", baseUrl + "/hash");
                builder.addLink("by_name", "/functions/by-name/" + function.getName());

                // Add xrefs links
                builder.addLink("xrefs_to", "/xrefs?to_addr=" + function.getEntryPoint());
                builder.addLink("xrefs_from", "/xrefs?from_addr=" + function.getEntryPoint());

                sendJsonResponse(exchange, builder.build(), 200);
            } else if ("PATCH".equals(method)) {
                // Update function
                handleUpdateFunctionRESTful(exchange, function);
            } else if ("DELETE".equals(method)) {
                // Delete function
                handleDeleteFunctionRESTful(exchange, function);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /functions/{address} endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to the /functions/by-name/{name} endpoint
     */
    private void handleFunctionByName(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();

            // Extract function name from path (only supporting new format)
            String functionName = path.substring("/functions/by-name/".length());

            // Check for nested resources
            if (functionName.contains("/")) {
                String resource = functionName.substring(functionName.indexOf('/') + 1);
                functionName = functionName.substring(0, functionName.indexOf('/'));
                handleFunctionResource(exchange, functionName, resource);
                return;
            }

            Function function = findFunctionByName(functionName);
            if (function == null) {
                sendErrorResponse(exchange, 404, "Function not found with name: " + functionName, "FUNCTION_NOT_FOUND");
                return;
            }

            String method = exchange.getRequestMethod();

            if ("GET".equals(method)) {
                // Get function details using RESTful response structure
                FunctionInfo info = buildFunctionInfo(function);

                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(info);

                // Add HATEOAS links
                builder.addLink("self", "/functions/by-name/" + functionName);
                builder.addLink("program", "/program");
                builder.addLink("by_address", "/functions/" + function.getEntryPoint());
                builder.addLink("decompile", "/functions/" + function.getEntryPoint() + "/decompile");
                builder.addLink("disassembly", "/functions/" + function.getEntryPoint() + "/disassembly");
                builder.addLink("variables", "/functions/by-name/" + functionName + "/variables");
                builder.addLink("comments", "/functions/" + function.getEntryPoint() + "/comments");
                builder.addLink("callers", "/functions/" + function.getEntryPoint() + "/callers");
                builder.addLink("callees", "/functions/" + function.getEntryPoint() + "/callees");
                builder.addLink("hash", "/functions/" + function.getEntryPoint() + "/hash");

                sendJsonResponse(exchange, builder.build(), 200);
            } else if ("PATCH".equals(method)) {
                // Update function
                handleUpdateFunctionRESTful(exchange, function);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /programs/current/functions/by-name/{name} endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to all functions within the current program
     */
    private void handleProgramFunctions(HttpExchange exchange) throws IOException {
        try {
            if ("GET".equals(exchange.getRequestMethod())) {
                Map<String, String> params = parseQueryParams(exchange);
                int offset = parseIntOrDefault(params.get("offset"), 0);
                int limit = parseIntOrDefault(params.get("limit"), 100);
                String nameFilter = params.get("name");
                String nameContainsFilter = params.get("name_contains");
                String nameRegexFilter = params.get("name_matches_regex");
                String addrFilter = params.get("addr");

                Program program = getCurrentProgram();
                if (program == null) {
                    sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
                    return;
                }

                List<Map<String, Object>> functions = new ArrayList<>();

                // Get all functions
                for (Function f : program.getFunctionManager().getFunctions(true)) {
                    // Apply filters
                    if (nameFilter != null && !f.getName().equals(nameFilter)) {
                        continue;
                    }

                    if (nameContainsFilter != null && !f.getName().toLowerCase().contains(nameContainsFilter.toLowerCase())) {
                        continue;
                    }

                    if (nameRegexFilter != null && !f.getName().matches(nameRegexFilter)) {
                        continue;
                    }

                    if (addrFilter != null && !f.getEntryPoint().toString().equals(addrFilter)) {
                        continue;
                    }

                    Map<String, Object> func = new HashMap<>();
                    func.put("name", f.getName());
                    func.put("address", f.getEntryPoint().toString());

                    // Add HATEOAS links
                    Map<String, Object> links = new HashMap<>();
                    Map<String, String> selfLink = new HashMap<>();
                    selfLink.put("href", "/programs/current/functions/" + f.getEntryPoint());
                    links.put("self", selfLink);

                    Map<String, String> byNameLink = new HashMap<>();
                    byNameLink.put("href", "/programs/current/functions/by-name/" + f.getName());
                    links.put("by_name", byNameLink);

                    Map<String, String> decompileLink = new HashMap<>();
                    decompileLink.put("href", "/programs/current/functions/" + f.getEntryPoint() + "/decompile");
                    links.put("decompile", decompileLink);

                    func.put("_links", links);

                    functions.add(func);
                }

                // Apply pagination
                int endIndex = Math.min(functions.size(), offset + limit);
                List<Map<String, Object>> paginatedFunctions = offset < functions.size()
                    ? functions.subList(offset, endIndex)
                    : new ArrayList<>();

                // Build response with pagination links
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(paginatedFunctions);

                // Add pagination metadata
                Map<String, Object> metadata = new HashMap<>();
                metadata.put("size", functions.size());
                metadata.put("offset", offset);
                metadata.put("limit", limit);
                builder.metadata(metadata);

                // Add query parameters for self link
                StringBuilder queryParams = new StringBuilder();
                if (nameFilter != null) {
                    queryParams.append("name=").append(nameFilter).append("&");
                }
                if (nameContainsFilter != null) {
                    queryParams.append("name_contains=").append(nameContainsFilter).append("&");
                }
                if (nameRegexFilter != null) {
                    queryParams.append("name_matches_regex=").append(nameRegexFilter).append("&");
                }
                if (addrFilter != null) {
                    queryParams.append("addr=").append(addrFilter).append("&");
                }

                String queryString = queryParams.toString();

                // Add HATEOAS links
                builder.addLink("self", "/programs/current/functions?" + queryString + "offset=" + offset + "&limit=" + limit);
                builder.addLink("program", "/programs/current");

                // Add next/prev links if applicable
                if (endIndex < functions.size()) {
                    builder.addLink("next", "/programs/current/functions?" + queryString + "offset=" + endIndex + "&limit=" + limit);
                }

                if (offset > 0) {
                    int prevOffset = Math.max(0, offset - limit);
                    builder.addLink("prev", "/programs/current/functions?" + queryString + "offset=" + prevOffset + "&limit=" + limit);
                }

                // Add link to create a new function
                builder.addLink("create", "/programs/current/functions", "POST");

                sendJsonResponse(exchange, builder.build(), 200);
            } else if ("POST".equals(exchange.getRequestMethod())) {
                // Create a new function
                handleCreateFunctionRESTful(exchange);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /programs/current/functions endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to function resources like /programs/current/functions/{address}/decompile
     */
    private void handleFunctionResourceRESTful(HttpExchange exchange, String functionAddress, String resource) throws IOException {
        Function function = findFunctionByAddress(functionAddress);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found at address: " + functionAddress, "FUNCTION_NOT_FOUND");
            return;
        }

        if (resource.equals("decompile")) {
            handleDecompileFunction(exchange, function);
        } else if (resource.equals("disassembly")) {
            handleDisassembleFunction(exchange, function);
        } else if (resource.equals("variables")) {
            handleFunctionVariables(exchange, function);
        } else if (resource.equals("dossier")) {
            handleFunctionDossier(exchange, function);
        } else {
            sendErrorResponse(exchange, 404, "Function resource not found: " + resource, "RESOURCE_NOT_FOUND");
        }
    }

    /**
     * Handle requests to function resources by name like /programs/current/functions/by-name/{name}/variables
     */
    private void handleFunctionResourceByNameRESTful(HttpExchange exchange, String functionName, String resource) throws IOException {
        Function function = findFunctionByName(functionName);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found with name: " + functionName, "FUNCTION_NOT_FOUND");
            return;
        }

        if (resource.equals("variables")) {
            handleFunctionVariables(exchange, function);
        } else if (resource.equals("decompile")) {
            handleDecompileFunction(exchange, function);
        } else if (resource.equals("disassembly")) {
            handleDisassembleFunction(exchange, function);
        } else {
            sendErrorResponse(exchange, 404, "Function resource not found: " + resource, "RESOURCE_NOT_FOUND");
        }
    }

    /**
     * Read or atomically update native function flags and calling convention.
     */
    private void handleFunctionProperties(HttpExchange exchange, Function function) throws IOException {
        String method = exchange.getRequestMethod();
        if (!"GET".equals(method) && !"PATCH".equals(method)) {
            sendErrorResponse(exchange, 405, "Use GET or PATCH for function properties", "METHOD_NOT_ALLOWED");
            return;
        }
        if ("PATCH".equals(method)) {
            Map<String, String> params = parseJsonPostParams(exchange);
            if (params.isEmpty()) {
                sendErrorResponse(exchange, 400, "No properties specified", "NO_CHANGES");
                return;
            }
            try {
                for (String key : params.keySet()) {
                    if (!key.equals("external_entry_point") && !key.equals("variadic") &&
                        !key.equals("calling_convention")) {
                        throw new IllegalArgumentException("Unknown function property: " + key);
                    }
                }
                Boolean entry = optionalBoolean(params, "external_entry_point");
                Boolean variadic = optionalBoolean(params, "variadic");
                Program program = function.getProgram();
                String requestedConvention = params.get("calling_convention");
                String convention = "default".equals(requestedConvention)
                    ? program.getCompilerSpec().getDefaultCallingConvention().getName()
                    : requestedConvention;
                if (params.containsKey("calling_convention") &&
                    (convention == null || convention.isBlank() ||
                     program.getCompilerSpec().getCallingConvention(convention) == null)) {
                    throw new IllegalArgumentException("Unknown calling convention: " + requestedConvention);
                }
                if (Boolean.TRUE.equals(entry) && function.isExternal()) {
                    throw new IllegalArgumentException("An imported function cannot be a program entry point");
                }
                // Validate every property first, then commit all requested changes together.
                TransactionHelper.executeInTransaction(program, "Set function properties", () -> {
                    if (convention != null) function.setCallingConvention(convention);
                    if (variadic != null) function.setVarArgs(variadic);
                    if (entry != null) {
                        if (entry) program.getSymbolTable().addExternalEntryPoint(function.getEntryPoint());
                        else program.getSymbolTable().removeExternalEntryPoint(function.getEntryPoint());
                    }
                    return null;
                });
                if (decompilerCache != null) decompilerCache.invalidate(function.getEntryPoint());
            } catch (IllegalArgumentException e) {
                sendErrorResponse(exchange, 400, e.getMessage(), "INVALID_PARAMETER");
                return;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function properties: " + e.getMessage(), "PROPERTIES_FAILED");
                return;
            }
        }
        ResponseBuilder builder = new ResponseBuilder(exchange, port).success(true).result(buildFunctionInfo(function));
        builder.addLink("self", "/functions/" + function.getEntryPoint() + "/properties");
        sendJsonResponse(exchange, builder.build(), 200);
    }

    private static Boolean optionalBoolean(Map<String, String> params, String name) {
        if (!params.containsKey(name)) return null;
        String value = params.get(name);
        if (!"true".equals(value) && !"false".equals(value)) {
            throw new IllegalArgumentException(name + " must be true or false");
        }
        return Boolean.valueOf(value);
    }

    private void handleUpdateFunctionRESTful(HttpExchange exchange, Function function) throws IOException {
        // Implementation similar to handleUpdateFunction but with RESTful response structure
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }

        // Parse request body
        Map<String, String> params = parseJsonPostParams(exchange);
        String newName = params.get("name");
        String signature = params.get("signature");
        String comment = params.get("comment");

        // Apply changes
        boolean changed = false;

        if (newName != null && !newName.isEmpty() && !newName.equals(function.getName())) {
            // Rename function
            try {
                TransactionHelper.executeInTransaction(program, "Rename function to " + newName, () -> {
                    function.setName(newName, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                    return null;
                });
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to rename function: " + e.getMessage(), "RENAME_FAILED");
                return;
            }
        }

        if (signature != null && !signature.isEmpty()) {
            try {
                GhidraUtil.SignatureUpdateResult signatureResult = TransactionHelper.executeInTransaction(
                    program,
                    "Set function signature for " + function.getName(),
                    () -> {
                        GhidraUtil.SignatureUpdateResult result = GhidraUtil.setFunctionSignatureDetailed(function, signature);
                        if (!result.isSuccess()) throw new IllegalArgumentException(result.getMessage());
                        return result;
                    }
                );

                if (!signatureResult.isSuccess()) {
                    sendErrorResponse(exchange, 400,
                        "Failed to set function signature: " + signatureResult.getMessage(),
                        "SIGNATURE_FAILED");
                    return;
                }
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function signature: " + e.getMessage(), "SIGNATURE_FAILED");
                return;
            }
        }

        if (comment != null) {
            try {
                TransactionHelper.executeInTransaction(program, "Set comment on function " + function.getName(), () -> {
                    function.setComment(comment);
                    return null;
                });
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function comment: " + e.getMessage(), "COMMENT_FAILED");
                return;
            }
        }

        if (!changed) {
            sendErrorResponse(exchange, 400, "No changes specified", "NO_CHANGES");
            return;
        }

        // Return updated function with RESTful response structure
        FunctionInfo info = buildFunctionInfo(function);

        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(info);

        // Add HATEOAS links
        builder.addLink("self", "/programs/current/functions/" + function.getEntryPoint());
        builder.addLink("by_name", "/programs/current/functions/by-name/" + function.getName());
        builder.addLink("program", "/programs/current");

        sendJsonResponse(exchange, builder.build(), 200);
    }

    /**
     * Handle DELETE requests to delete a function using the RESTful endpoint
     */
    private void handleDeleteFunctionRESTful(HttpExchange exchange, Function function) throws IOException {
        // Placeholder for function deletion
        sendErrorResponse(exchange, 501, "Function deletion not implemented", "NOT_IMPLEMENTED");
    }

    /**
     * Handle POST requests to create a new function using the RESTful endpoint
     */
    private void handleCreateFunctionRESTful(HttpExchange exchange) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }

        // Parse request body
        Map<String, String> params = parseJsonPostParams(exchange);
        String addressStr = params.get("address");

        if (addressStr == null || addressStr.isEmpty()) {
            sendErrorResponse(exchange, 400, "Missing address parameter", "MISSING_PARAMETER");
            return;
        }

        // Get address
        AddressFactory addressFactory = program.getAddressFactory();
        Address address;

        try {
            address = addressFactory.getAddress(addressStr);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400, "Invalid address format: " + addressStr, "INVALID_ADDRESS");
            return;
        }

        if (address == null) {
            sendErrorResponse(exchange, 400, "Invalid address: " + addressStr, "INVALID_ADDRESS");
            return;
        }

        // Check if address is in a valid memory block
        if (program.getMemory().getBlock(address) == null) {
             sendErrorResponse(exchange, 400, "Address is not in a defined memory block: " + addressStr, "INVALID_ADDRESS");
             return;
        }

        // Check if function already exists
        if (program.getFunctionManager().getFunctionAt(address) != null) {
            sendErrorResponse(exchange, 409, "Function already exists at address: " + addressStr, "FUNCTION_EXISTS");
            return;
        }

        // Use CreateFunctionCmd — same as pressing F in the UI
        try {
            Function function = TransactionHelper.executeInTransaction(program, "Create function at " + addressStr, () -> {
                ghidra.app.cmd.function.CreateFunctionCmd cmd =
                    new ghidra.app.cmd.function.CreateFunctionCmd(address);
                if (!cmd.applyTo(program)) {
                    throw new Exception(cmd.getStatusMsg());
                }
                return program.getFunctionManager().getFunctionAt(address);
            });

            if (function == null) {
                sendErrorResponse(exchange, 500, "Function created but not found at address", "CREATE_FAILED");
                return;
            }

            FunctionInfo info = buildFunctionInfo(function);

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(info);

            builder.addLink("self", "/functions/" + function.getEntryPoint());
            builder.addLink("by_name", "/functions/by-name/" + function.getName());
            builder.addLink("program", "/program");
            builder.addLink("decompile", "/functions/" + function.getEntryPoint() + "/decompile");
            builder.addLink("disassembly", "/functions/" + function.getEntryPoint() + "/disassembly");

            sendJsonResponse(exchange, builder.build(), 201);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400, "Failed to create function: " + e.getMessage(), "CREATE_FAILED");
        }
    }

    /**
     * Handle requests to the /functions endpoint
     */
    public void handleFunctions(HttpExchange exchange) throws IOException {
        try {
            // Always check for program availability first
            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
                return;
            }

            if ("GET".equals(exchange.getRequestMethod())) {
                Map<String, String> params = parseQueryParams(exchange);
                int offset = parseIntOrDefault(params.get("offset"), 0);
                int limit = parseIntOrDefault(params.get("limit"), 100);
                String nameFilter = params.get("name");
                String nameContainsFilter = params.get("name_contains");
                String nameRegexFilter = params.get("name_matches_regex");
                String addrFilter = params.get("addr");
                String containingAddrFilter = params.get("containing_addr");

                List<Map<String, Object>> functions = new ArrayList<>();

                // Handle special case: if containing_addr is specified, find the function containing that address
                if (containingAddrFilter != null && !containingAddrFilter.isEmpty()) {
                    try {
                        Address containingAddr = program.getAddressFactory().getAddress(containingAddrFilter);
                        Function containingFunc = program.getFunctionManager().getFunctionContaining(containingAddr);

                        if (containingFunc != null) {
                            // Apply other filters to the found function
                            boolean matches = true;

                            if (nameFilter != null && !containingFunc.getName().equals(nameFilter)) {
                                matches = false;
                            }

                            if (nameContainsFilter != null && !containingFunc.getName().toLowerCase().contains(nameContainsFilter.toLowerCase())) {
                                matches = false;
                            }

                            if (nameRegexFilter != null && !containingFunc.getName().matches(nameRegexFilter)) {
                                matches = false;
                            }

                            if (addrFilter != null && !containingFunc.getEntryPoint().toString().equals(addrFilter)) {
                                matches = false;
                            }

                            if (matches) {
                                Map<String, Object> func = new HashMap<>();
                                func.put("name", containingFunc.getName());
                                func.put("address", containingFunc.getEntryPoint().toString());

                                // Add HATEOAS links (fixed to use proper URL paths)
                                Map<String, Object> links = new HashMap<>();
                                Map<String, String> selfLink = new HashMap<>();
                                selfLink.put("href", "/functions/" + containingFunc.getEntryPoint());
                                links.put("self", selfLink);

                                Map<String, String> programLink = new HashMap<>();
                                programLink.put("href", "/program");
                                links.put("program", programLink);

                                func.put("_links", links);

                                functions.add(func);
                            }
                        }
                    } catch (Exception e) {
                        sendErrorResponse(exchange, 400, "Invalid containing_addr format: " + containingAddrFilter, "INVALID_PARAMETER");
                        return;
                    }
                } else {
                    // Get all functions
                    for (Function f : program.getFunctionManager().getFunctions(true)) {
                        // Apply filters
                        if (nameFilter != null && !f.getName().equals(nameFilter)) {
                            continue;
                        }

                        if (nameContainsFilter != null && !f.getName().toLowerCase().contains(nameContainsFilter.toLowerCase())) {
                            continue;
                        }

                        if (nameRegexFilter != null && !f.getName().matches(nameRegexFilter)) {
                            continue;
                        }

                        if (addrFilter != null && !f.getEntryPoint().toString().equals(addrFilter)) {
                            continue;
                        }

                        Map<String, Object> func = new HashMap<>();
                        func.put("name", f.getName());
                        func.put("address", f.getEntryPoint().toString());

                        // Add HATEOAS links (fixed to use proper URL paths)
                        Map<String, Object> links = new HashMap<>();
                        Map<String, String> selfLink = new HashMap<>();
                        selfLink.put("href", "/functions/" + f.getEntryPoint());
                        links.put("self", selfLink);

                        Map<String, String> programLink = new HashMap<>();
                        programLink.put("href", "/program");
                        links.put("program", programLink);

                        func.put("_links", links);

                        functions.add(func);
                    }
                }

                // Apply pagination
                int endIndex = Math.min(functions.size(), offset + limit);
                List<Map<String, Object>> paginatedFunctions = offset < functions.size()
                    ? functions.subList(offset, endIndex)
                    : new ArrayList<>();

                // Build response with pagination links
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(paginatedFunctions);

                // Add pagination metadata
                Map<String, Object> metadata = new HashMap<>();
                metadata.put("size", functions.size());
                metadata.put("offset", offset);
                metadata.put("limit", limit);
                builder.metadata(metadata);

                // Add HATEOAS links
                builder.addLink("self", "/functions?offset=" + offset + "&limit=" + limit);

                // Add next/prev links if applicable
                if (endIndex < functions.size()) {
                    builder.addLink("next", "/functions?offset=" + endIndex + "&limit=" + limit);
                }

                if (offset > 0) {
                    int prevOffset = Math.max(0, offset - limit);
                    builder.addLink("prev", "/functions?offset=" + prevOffset + "&limit=" + limit);
                }

                // Add link to create a new function
                builder.addLink("create", "/functions", "POST");

                sendJsonResponse(exchange, builder.build(), 200);
            } else if ("POST".equals(exchange.getRequestMethod())) {
                // Create a new function
                handleCreateFunction(exchange);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /functions endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to the /functions/{name} endpoint
     */
    private void handleFunction(HttpExchange exchange, String path) throws IOException {
        try {
            String functionName;

            // If path is provided, use it; otherwise extract from the request URI
            if (path != null && path.startsWith("/functions/")) {
                functionName = path.substring("/functions/".length());
            } else {
                String requestPath = exchange.getRequestURI().getPath();
                functionName = requestPath.substring("/functions/".length());
            }

            // Check for nested resources
            if (functionName.contains("/")) {
                handleFunctionResource(exchange, functionName);
                return;
            }

            String method = exchange.getRequestMethod();

            if ("GET".equals(method)) {
                // Get function details
                handleGetFunction(exchange, functionName);
            } else if ("PATCH".equals(method)) {
                // Update function
                handleUpdateFunction(exchange, functionName);
            } else if ("DELETE".equals(method)) {
                // Delete function
                handleDeleteFunction(exchange, functionName);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /functions/{name} endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to the /functions/{name} endpoint derived from the path
     */
    private void handleFunctionByPath(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            String functionName = path.substring("/functions/".length());

            // Check for nested resources
            if (functionName.contains("/")) {
                handleFunctionResource(exchange, functionName);
                return;
            }

            String method = exchange.getRequestMethod();

            if ("GET".equals(method)) {
                // Get function details
                handleGetFunction(exchange, functionName);
            } else if ("PATCH".equals(method)) {
                // Update function
                handleUpdateFunction(exchange, functionName);
            } else if ("DELETE".equals(method)) {
                // Delete function
                handleDeleteFunction(exchange, functionName);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /functions/{name} endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to function resources like /functions/{name}/decompile
     */
    private void handleFunctionResource(HttpExchange exchange, String functionIdent, String resource) throws IOException {
        Function function = null;

        // Try to find function by address first
        function = findFunctionByAddress(functionIdent);

        // If not found by address, try by name
        if (function == null) {
            function = findFunctionByName(functionIdent);
        }

        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found: " + functionIdent, "FUNCTION_NOT_FOUND");
            return;
        }

        if (resource.equals("properties")) {
            handleFunctionProperties(exchange, function);
        } else if (resource.equals("decompile")) {
            handleDecompileFunction(exchange, function);
        } else if (resource.equals("disassembly")) {
            handleDisassembleFunction(exchange, function);
        } else if (resource.equals("variables")) {
            handleFunctionVariables(exchange, function);
        } else if (resource.equals("dossier")) {
            handleFunctionDossier(exchange, function);
        } else if (resource.equals("comments")) {
            handleFunctionComments(exchange, function);
        } else if (resource.equals("callers")) {
            handleFunctionCallers(exchange, function);
        } else if (resource.equals("callees")) {
            handleFunctionCallees(exchange, function);
        } else if (resource.equals("hash")) {
            handleFunctionHash(exchange, function);
        } else if (resource.equals("dossier")) {
            handleFunctionDossier(exchange, function);
        } else if (resource.equals("dossier")) {
            handleFunctionDossier(exchange, function);
        } else if (resource.startsWith("variables/by-id/")) {
            String variablePath = resource.substring("variables/by-id/".length());
            String variableId = variablePath;
            String variableResource = null;

            if (variablePath.contains("/")) {
                int slashIdx = variablePath.indexOf('/');
                variableId = variablePath.substring(0, slashIdx);
                variableResource = variablePath.substring(slashIdx + 1);
            }

            String method = exchange.getRequestMethod();
            if (variableResource == null || variableResource.isEmpty()) {
                if ("PATCH".equals(method)) {
                    handleUpdateVariable(exchange, function, null, variableId);
                } else {
                    sendErrorResponse(exchange, 405, "Method not allowed for variable operations", "METHOD_NOT_ALLOWED");
                }
            } else if ("struct".equals(variableResource)) {
                if ("PATCH".equals(method) || "POST".equals(method)) {
                    handleApplyStructToVariable(exchange, function, null, variableId);
                } else {
                    sendErrorResponse(exchange, 405, "Method not allowed for struct application", "METHOD_NOT_ALLOWED");
                }
            } else {
                sendErrorResponse(exchange, 404, "Variable resource not found: " + variableResource, "RESOURCE_NOT_FOUND");
            }
        } else if (resource.startsWith("variables/")) {
            // Handle variable operations with optional nested variable sub-resources.
            String variablePath = resource.substring("variables/".length());
            String variableName = variablePath;
            String variableResource = null;

            if (variablePath.contains("/")) {
                int slashIdx = variablePath.indexOf('/');
                variableName = variablePath.substring(0, slashIdx);
                variableResource = variablePath.substring(slashIdx + 1);
            }

            String method = exchange.getRequestMethod();
            if (variableResource == null || variableResource.isEmpty()) {
                if ("PATCH".equals(method)) {
                    handleUpdateVariable(exchange, function, variableName, null);
                } else {
                    sendErrorResponse(exchange, 405, "Method not allowed for variable operations", "METHOD_NOT_ALLOWED");
                }
            } else if ("struct".equals(variableResource)) {
                if ("PATCH".equals(method) || "POST".equals(method)) {
                    handleApplyStructToVariable(exchange, function, variableName, null);
                } else {
                    sendErrorResponse(exchange, 405, "Method not allowed for struct application", "METHOD_NOT_ALLOWED");
                }
            } else {
                sendErrorResponse(exchange, 404, "Variable resource not found: " + variableResource, "RESOURCE_NOT_FOUND");
            }
        } else {
            sendErrorResponse(exchange, 404, "Function resource not found: " + resource, "RESOURCE_NOT_FOUND");
        }
    }

    private void handleFunctionResource(HttpExchange exchange, String functionPath) throws IOException {
        int slashIndex = functionPath.indexOf('/');
        if (slashIndex == -1) {
            sendErrorResponse(exchange, 404, "Invalid function resource path: " + functionPath, "RESOURCE_NOT_FOUND");
            return;
        }
        String functionIdent = functionPath.substring(0, slashIndex);
        String resource = functionPath.substring(slashIndex + 1);

        handleFunctionResource(exchange, functionIdent, resource);
    }

    /**
     * Handle GET requests to get function details
     */
    public void handleGetFunction(HttpExchange exchange, String functionName) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }

        Function function = findFunctionByName(functionName);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found: " + functionName, "FUNCTION_NOT_FOUND");
            return;
        }

        // Build function info
        FunctionInfo info = buildFunctionInfo(function);

        // Build response with HATEOAS links
        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(info);

        // Add HATEOAS links
        builder.addLink("self", "/functions/" + functionName);
        builder.addLink("program", "/programs/current");
        builder.addLink("decompile", "/functions/" + functionName + "/decompile");
        builder.addLink("disassembly", "/functions/" + functionName + "/disassembly");
        builder.addLink("variables", "/functions/" + functionName + "/variables");

        // Add xrefs links
        builder.addLink("xrefs_to", "/programs/current/xrefs?to_addr=" + function.getEntryPoint().toString());
        builder.addLink("xrefs_from", "/programs/current/xrefs?from_addr=" + function.getEntryPoint().toString());

        sendJsonResponse(exchange, builder.build(), 200);
    }

    /**
     * Handle PATCH requests to update a function
     */
    private void handleUpdateFunction(HttpExchange exchange, String functionName) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }

        Function function = findFunctionByName(functionName);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found: " + functionName, "FUNCTION_NOT_FOUND");
            return;
        }

        // Parse request body
        Map<String, String> params = parseJsonPostParams(exchange);
        String newName = params.get("name");
        String signature = params.get("signature");
        String comment = params.get("comment");

        // Apply changes
        boolean changed = false;

        if (newName != null && !newName.isEmpty() && !newName.equals(function.getName())) {
            // Rename function
            try {
                TransactionHelper.executeInTransaction(program, "Rename function to " + newName, () -> {
                    function.setName(newName, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                    return null;
                });
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to rename function: " + e.getMessage(), "RENAME_FAILED");
                return;
            }
        }

        if (signature != null && !signature.isEmpty()) {
            try {
                boolean success = TransactionHelper.executeInTransaction(program, "Set function signature for " + function.getName(), () -> {
                    GhidraUtil.SignatureUpdateResult result = GhidraUtil.setFunctionSignatureDetailed(function, signature);
                    if (!result.isSuccess()) throw new IllegalArgumentException(result.getMessage());
                    return true;
                });

                if (!success) {
                    sendErrorResponse(exchange, 400, "Failed to set function signature: invalid signature format", "SIGNATURE_FAILED");
                    return;
                }
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function signature: " + e.getMessage(), "SIGNATURE_FAILED");
                return;
            }
        }

        if (comment != null) {
            try {
                TransactionHelper.executeInTransaction(program, "Set comment on function " + function.getName(), () -> {
                    function.setComment(comment);
                    return null;
                });
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function comment: " + e.getMessage(), "COMMENT_FAILED");
                return;
            }
        }

        if (!changed) {
            sendErrorResponse(exchange, 400, "No changes specified", "NO_CHANGES");
            return;
        }

        // Return updated function
        FunctionInfo info = buildFunctionInfo(function);

        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(info);

        // Add HATEOAS links
        builder.addLink("self", "/functions/" + function.getName());

        sendJsonResponse(exchange, builder.build(), 200);
    }

    /**
     * Handle DELETE requests to delete a function
     */
    private void handleDeleteFunction(HttpExchange exchange, String functionName) throws IOException {
        // This is a placeholder - actual implementation would delete the function
        sendErrorResponse(exchange, 501, "Function deletion not implemented", "NOT_IMPLEMENTED");
    }

    /**
     * Handle POST requests to create a new function
     */
    private void handleCreateFunction(HttpExchange exchange) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }

        // Parse request body
        Map<String, String> params = parseJsonPostParams(exchange);
        String addressStr = params.get("address");

        if (addressStr == null || addressStr.isEmpty()) {
            sendErrorResponse(exchange, 400, "Missing address parameter", "MISSING_PARAMETER");
            return;
        }

        // Get address
        AddressFactory addressFactory = program.getAddressFactory();
        Address address;

        try {
            address = addressFactory.getAddress(addressStr);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400, "Invalid address format: " + addressStr, "INVALID_ADDRESS");
            return;
        }

        if (address == null) {
            sendErrorResponse(exchange, 400, "Invalid address: " + addressStr, "INVALID_ADDRESS");
            return;
        }

        // Check if function already exists
        if (program.getFunctionManager().getFunctionAt(address) != null) {
            sendErrorResponse(exchange, 409, "Function already exists at address: " + addressStr, "FUNCTION_EXISTS");
            return;
        }

        // Use CreateFunctionCmd — same as pressing F in the UI
        try {
            Function function = TransactionHelper.executeInTransaction(program, "Create function at " + addressStr, () -> {
                ghidra.app.cmd.function.CreateFunctionCmd cmd =
                    new ghidra.app.cmd.function.CreateFunctionCmd(address);
                if (!cmd.applyTo(program)) {
                    throw new Exception(cmd.getStatusMsg());
                }
                return program.getFunctionManager().getFunctionAt(address);
            });

            if (function == null) {
                sendErrorResponse(exchange, 500, "Function created but not found at address", "CREATE_FAILED");
                return;
            }

            FunctionInfo info = buildFunctionInfo(function);

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(info);

            builder.addLink("self", "/functions/" + function.getEntryPoint());
            builder.addLink("by_name", "/functions/by-name/" + function.getName());
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 201);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400, "Failed to create function: " + e.getMessage(), "CREATE_FAILED");
        }
    }

    /**
     * Handle requests to decompile a function
     */
    public void handleDecompileFunction(HttpExchange exchange, Function function) throws IOException {
        if ("GET".equals(exchange.getRequestMethod())) {
            Map<String, String> params = parseQueryParams(exchange);
            boolean syntaxTree = Boolean.parseBoolean(params.getOrDefault("syntax_tree", "false"));
            String style = params.getOrDefault("style", "normalize");
            String format = params.getOrDefault("format", "structured");
            boolean showConstants = Boolean.parseBoolean(params.getOrDefault("show_constants", "true"));
            int timeout = parseIntOrDefault(params.get("timeout"), 30);

            // Line filtering parameters for context management
            int startLine = parseIntOrDefault(params.get("start_line"), -1);
            int endLine = parseIntOrDefault(params.get("end_line"), -1);
            int maxLines = parseIntOrDefault(params.get("max_lines"), -1);

            // Decompile function — use cache if available, fall back to static method
            String decompilation;
            DecompilerCache cache = getDecompilerCache();
            if (cache != null) {
                decompilation = cache.getDecompiledCode(function, timeout);
            } else {
                decompilation = GhidraUtil.decompileFunction(function, showConstants, timeout);
            }

            // Apply line filtering if requested
            String filteredDecompilation = decompilation;
            int totalLines = 0;
            if (decompilation != null) {
                String[] lines = decompilation.split("\n");
                totalLines = lines.length;

                // Apply line range filtering
                if (startLine > 0 || endLine > 0 || maxLines > 0) {
                    int start = startLine > 0 ? Math.max(0, startLine - 1) : 0;
                    int end = endLine > 0 ? Math.min(lines.length, endLine) : lines.length;

                    // If maxLines is specified, limit the range
                    if (maxLines > 0) {
                        end = Math.min(end, start + maxLines);
                    }

                    if (start < lines.length) {
                        StringBuilder filtered = new StringBuilder();
                        for (int i = start; i < end && i < lines.length; i++) {
                            if (i > start) {
                                filtered.append("\n");
                            }
                            filtered.append(lines[i]);
                        }
                        filteredDecompilation = filtered.toString();
                    } else {
                        filteredDecompilation = "// No lines in specified range";
                    }
                }
            }

            // Create function info
            Map<String, Object> functionInfo = new HashMap<>();
            functionInfo.put("address", function.getEntryPoint().toString());
            functionInfo.put("name", function.getName());

            // Create the result structure according to GHIDRA_HTTP_API.md
            Map<String, Object> result = new HashMap<>();
            result.put("function", functionInfo);
            result.put("decompiled", filteredDecompilation != null ? filteredDecompilation : "// Decompilation failed");

            // Add metadata about line filtering if applied
            if (startLine > 0 || endLine > 0 || maxLines > 0) {
                Map<String, Object> filterInfo = new HashMap<>();
                filterInfo.put("total_lines", totalLines);
                if (startLine > 0) filterInfo.put("start_line", startLine);
                if (endLine > 0) filterInfo.put("end_line", endLine);
                if (maxLines > 0) filterInfo.put("max_lines", maxLines);
                result.put("filter", filterInfo);
            }

            // Add syntax tree if requested
            if (syntaxTree) {
                result.put("syntax_tree", "Syntax tree not implemented");
            }

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(result);

            // Path for links (updated to use the correct paths)
            String functionPath = "/functions/" + function.getEntryPoint().toString();

            // Add HATEOAS links
            builder.addLink("self", functionPath + "/decompile");
            builder.addLink("function", functionPath);
            builder.addLink("disassembly", functionPath + "/disassembly");
            builder.addLink("variables", functionPath + "/variables");
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 200);
        } else {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
        }
    }

    /**
     * Handle requests to disassemble a function
     */
    public void handleDisassembleFunction(HttpExchange exchange, Function function) throws IOException {
        if ("GET".equals(exchange.getRequestMethod())) {
            Map<String, String> params = parseQueryParams(exchange);
            int offset = parseIntOrDefault(params.get("offset"), 0);
            int limit = parseIntOrDefault(params.get("limit"), 0);

            List<Map<String, Object>> allInstructions = new ArrayList<>();

            Program program = function.getProgram();
            if (program != null) {
                try {
                    Address startAddr = function.getEntryPoint();
                    Address endAddr = function.getBody().getMaxAddress();

                    ghidra.program.model.listing.Listing listing = program.getListing();
                    ghidra.program.model.listing.InstructionIterator instrIter =
                        listing.getInstructions(startAddr, true);

                    while (instrIter.hasNext()) {
                        ghidra.program.model.listing.Instruction instr = instrIter.next();

                        if (instr.getAddress().compareTo(endAddr) > 0) {
                            break;
                        }

                        Map<String, Object> instrMap = new HashMap<>();
                        instrMap.put("address", instr.getAddress().toString());

                        byte[] bytes = new byte[instr.getLength()];
                        program.getMemory().getBytes(instr.getAddress(), bytes);
                        StringBuilder hexBytes = new StringBuilder();
                        for (byte b : bytes) {
                            hexBytes.append(String.format("%02X", b & 0xFF));
                        }
                        instrMap.put("bytes", hexBytes.toString());

                        instrMap.put("mnemonic", instr.getMnemonicString());
                        instrMap.put("operands", instr.toString().substring(instr.getMnemonicString().length()).trim());

                        allInstructions.add(instrMap);
                    }
                } catch (Exception e) {
                    Msg.error(this, "Error getting disassembly for function: " + function.getName(), e);
                }

                if (allInstructions.isEmpty()) {
                    Address addr = function.getEntryPoint();
                    for (int i = 0; i < 5; i++) {
                        Map<String, Object> instruction = new HashMap<>();
                        instruction.put("address", addr.toString());
                        instruction.put("mnemonic", "???");
                        instruction.put("operands", "???");
                        instruction.put("bytes", "????");
                        allInstructions.add(instruction);
                        addr = addr.add(2);
                    }
                }
            }

            int totalCount = allInstructions.size();

            // Apply pagination: offset/limit. limit=0 means return all.
            int startIndex = Math.min(offset, totalCount);
            int endIndex = (limit > 0) ? Math.min(startIndex + limit, totalCount) : totalCount;
            List<Map<String, Object>> page = allInstructions.subList(startIndex, endIndex);

            Map<String, Object> functionInfo = new HashMap<>();
            functionInfo.put("address", function.getEntryPoint().toString());
            functionInfo.put("name", function.getName());
            functionInfo.put("signature", function.getSignature().toString());

            Map<String, Object> result = new HashMap<>();
            result.put("function", functionInfo);
            result.put("instructions", page);
            result.put("totalInstructions", totalCount);
            result.put("offset", startIndex);
            result.put("limit", limit);
            result.put("returned", page.size());

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(result);

            String functionPath = "/functions/" + function.getEntryPoint().toString();
            String basePath = functionPath + "/disassembly";

            if (limit > 0) {
                builder.addLink("self", basePath + "?offset=" + startIndex + "&limit=" + limit);
                if (endIndex < totalCount) {
                    builder.addLink("next", basePath + "?offset=" + endIndex + "&limit=" + limit);
                }
                if (startIndex > 0) {
                    int prevOffset = Math.max(0, startIndex - limit);
                    builder.addLink("prev", basePath + "?offset=" + prevOffset + "&limit=" + limit);
                }
            } else {
                builder.addLink("self", basePath);
            }
            builder.addLink("function", functionPath);
            builder.addLink("decompile", functionPath + "/decompile");
            builder.addLink("variables", functionPath + "/variables");
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 200);
        } else {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
        }
    }

    /**
     * Handle requests to get function variables
     */
    public void handleFunctionVariables(HttpExchange exchange, Function function) throws IOException {
        if ("GET".equals(exchange.getRequestMethod())) {
            List<Map<String, Object>> variables;
            DecompilerCache cache = getDecompilerCache();
            if (cache != null) {
                DecompileResults results = cache.getDecompileResults(function, 30);
                HighFunction hf = (results != null && results.decompileCompleted()) ? results.getHighFunction() : null;
                variables = GhidraUtil.getFunctionVariables(function, hf);
            } else {
                variables = GhidraUtil.getFunctionVariables(function);
            }

            Map<String, Object> functionInfo = new HashMap<>();
            functionInfo.put("address", function.getEntryPoint().toString());
            functionInfo.put("name", function.getName());
            if (function.getReturnType() != null) {
                functionInfo.put("returnType", function.getReturnType().getName());
            }
            if (function.getCallingConventionName() != null) {
                functionInfo.put("callingConvention", function.getCallingConventionName());
            }

            Map<String, Object> result = new HashMap<>();
            result.put("function", functionInfo);
            result.put("variables", variables);

            // Update to use the correct paths
            String functionPath = "/functions/" + function.getEntryPoint().toString();
            String functionByNamePath = "/functions/by-name/" + function.getName();

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(result);

            builder.addLink("self", functionPath + "/variables");
            builder.addLink("function", functionPath);
            builder.addLink("by_name", functionByNamePath);
            builder.addLink("decompile", functionPath + "/decompile");
            builder.addLink("disassembly", functionPath + "/disassembly");
            builder.addLink("comments", functionPath + "/comments");
            builder.addLink("callers", functionPath + "/callers");
            builder.addLink("callees", functionPath + "/callees");
            builder.addLink("hash", functionPath + "/hash");
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 200);
        } else if ("PATCH".equals(exchange.getRequestMethod())) {
            String path = exchange.getRequestURI().getPath();
            if (path.contains("/variables/")) {
                String variableName = path.substring(path.lastIndexOf('/') + 1);
                handleUpdateVariable(exchange, function, variableName, null);
            } else {
                sendErrorResponse(exchange, 400, "Missing variable name", "MISSING_PARAMETER");
            }
        } else {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
        }
    }

    /**
     * Handle requests to function comments.
     */
    private void handleFunctionComments(HttpExchange exchange, Function function) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
            return;
        }

        String method = exchange.getRequestMethod();
        Address entry = function.getEntryPoint();
        CodeUnit codeUnit = program.getListing().getCodeUnitAt(entry);

        if ("GET".equals(method)) {
            Map<String, Object> comments = new HashMap<>();
            comments.put("address", entry.toString());
            comments.put("function", function.getName());
            comments.put("plate", function.getComment());
            comments.put("decompiler_comment", codeUnit != null ? codeUnit.getComment(CodeUnit.PRE_COMMENT) : null);
            comments.put("disassembly_comment", codeUnit != null ? codeUnit.getComment(CodeUnit.EOL_COMMENT) : null);
            comments.put("eol_comment", codeUnit != null ? codeUnit.getComment(CodeUnit.EOL_COMMENT) : null);

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(comments);

            String functionPath = "/functions/" + entry;
            builder.addLink("self", functionPath + "/comments");
            builder.addLink("function", functionPath);
            builder.addLink("decompile", functionPath + "/decompile");
            builder.addLink("disassembly", functionPath + "/disassembly");

            sendJsonResponse(exchange, builder.build(), 200);
            return;
        }

        if ("PATCH".equals(method)) {
            Map<String, String> params = parseJsonPostParams(exchange);
            String plate = params.get("plate");
            String decompilerComment = params.get("decompiler_comment");
            String disassemblyComment = params.get("disassembly_comment");
            String eolComment = params.get("eol_comment");

            if (plate == null && decompilerComment == null && disassemblyComment == null && eolComment == null) {
                sendErrorResponse(exchange, 400, "No comment fields provided", "MISSING_PARAMETER");
                return;
            }

            try {
                TransactionHelper.executeInTransaction(program, "Update function comments " + function.getName(), () -> {
                    if (plate != null) {
                        function.setComment(plate);
                    }
                    CodeUnit cu = program.getListing().getCodeUnitAt(entry);
                    if (cu != null) {
                        if (decompilerComment != null) {
                            cu.setComment(CodeUnit.PRE_COMMENT, decompilerComment);
                        }
                        if (disassemblyComment != null) {
                            cu.setComment(CodeUnit.EOL_COMMENT, disassemblyComment);
                        }
                        if (eolComment != null) {
                            cu.setComment(CodeUnit.EOL_COMMENT, eolComment);
                        }
                    }
                    return null;
                });
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to update comments: " + e.getMessage(), "COMMENT_FAILED");
                return;
            }

            Map<String, Object> result = new HashMap<>();
            result.put("address", entry.toString());
            result.put("function", function.getName());
            result.put("message", "Comments updated");

            sendSuccessResponse(exchange, result);
            return;
        }

        if ("DELETE".equals(method)) {
            String type = parseQueryParams(exchange).getOrDefault("type", "all");

            try {
                TransactionHelper.executeInTransaction(program, "Clear function comments " + function.getName(), () -> {
                    CodeUnit cu = program.getListing().getCodeUnitAt(entry);

                    if ("all".equalsIgnoreCase(type) || "plate".equalsIgnoreCase(type)) {
                        function.setComment(null);
                    }
                    if (cu != null) {
                        if ("all".equalsIgnoreCase(type) || "decompiler".equalsIgnoreCase(type)) {
                            cu.setComment(CodeUnit.PRE_COMMENT, null);
                        }
                        if ("all".equalsIgnoreCase(type) || "disassembly".equalsIgnoreCase(type) || "eol".equalsIgnoreCase(type)) {
                            cu.setComment(CodeUnit.EOL_COMMENT, null);
                        }
                    }
                    return null;
                });
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to clear comments: " + e.getMessage(), "COMMENT_FAILED");
                return;
            }

            Map<String, Object> result = new HashMap<>();
            result.put("address", entry.toString());
            result.put("function", function.getName());
            result.put("cleared", type);

            sendSuccessResponse(exchange, result);
            return;
        }

        sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
    }

    /**
     * Handle requests to list callers of a function.
     */
    private void handleFunctionCallers(HttpExchange exchange, Function function) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            return;
        }

        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
            return;
        }

        Map<String, String> params = parseQueryParams(exchange);
        int offset = parseIntOrDefault(params.get("offset"), 0);
        int limit = parseIntOrDefault(params.get("limit"), 100);

        List<Map<String, Object>> callers = new ArrayList<>();

        for (Reference ref : program.getReferenceManager().getReferencesTo(function.getEntryPoint())) {
            if (!ref.getReferenceType().isCall()) {
                continue;
            }
            Function caller = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            if (caller == null) {
                continue;
            }

            Map<String, Object> item = new HashMap<>();
            item.put("name", caller.getName());
            item.put("address", caller.getEntryPoint().toString());
            item.put("call_site", ref.getFromAddress().toString());
            item.put("type", ref.getReferenceType().toString());
            callers.add(item);
        }

        int endIndex = Math.min(callers.size(), offset + limit);
        List<Map<String, Object>> page = offset < callers.size() ? callers.subList(offset, endIndex) : new ArrayList<>();

        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(page);

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("size", callers.size());
        metadata.put("offset", offset);
        metadata.put("limit", limit);
        builder.metadata(metadata);

        String functionPath = "/functions/" + function.getEntryPoint();
        String basePath = functionPath + "/callers";
        builder.addLink("self", basePath + "?offset=" + offset + "&limit=" + limit);
        builder.addLink("function", functionPath);
        if (endIndex < callers.size()) {
            builder.addLink("next", basePath + "?offset=" + endIndex + "&limit=" + limit);
        }
        if (offset > 0) {
            int prevOffset = Math.max(0, offset - limit);
            builder.addLink("prev", basePath + "?offset=" + prevOffset + "&limit=" + limit);
        }

        sendJsonResponse(exchange, builder.build(), 200);
    }

    /**
     * Handle requests to list callees of a function.
     */
    private void handleFunctionCallees(HttpExchange exchange, Function function) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            return;
        }

        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
            return;
        }

        Map<String, String> params = parseQueryParams(exchange);
        int offset = parseIntOrDefault(params.get("offset"), 0);
        int limit = parseIntOrDefault(params.get("limit"), 100);

        List<Map<String, Object>> callees = new ArrayList<>();

        ghidra.program.model.listing.Listing listing = program.getListing();
        ghidra.program.model.listing.InstructionIterator instructionIterator = listing.getInstructions(function.getBody(), true);

        while (instructionIterator.hasNext()) {
            ghidra.program.model.listing.Instruction instruction = instructionIterator.next();
            for (Reference ref : instruction.getReferencesFrom()) {
                if (!ref.getReferenceType().isCall()) {
                    continue;
                }
                Function callee = program.getFunctionManager().getFunctionAt(ref.getToAddress());
                if (callee == null) {
                    callee = program.getFunctionManager().getFunctionContaining(ref.getToAddress());
                }
                if (callee == null) {
                    continue;
                }

                Map<String, Object> item = new HashMap<>();
                item.put("name", callee.getName());
                item.put("address", callee.getEntryPoint().toString());
                item.put("call_site", instruction.getAddress().toString());
                item.put("type", ref.getReferenceType().toString());
                callees.add(item);
            }
        }

        int endIndex = Math.min(callees.size(), offset + limit);
        List<Map<String, Object>> page = offset < callees.size() ? callees.subList(offset, endIndex) : new ArrayList<>();

        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(page);

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("size", callees.size());
        metadata.put("offset", offset);
        metadata.put("limit", limit);
        builder.metadata(metadata);

        String functionPath = "/functions/" + function.getEntryPoint();
        String basePath = functionPath + "/callees";
        builder.addLink("self", basePath + "?offset=" + offset + "&limit=" + limit);
        builder.addLink("function", functionPath);
        if (endIndex < callees.size()) {
            builder.addLink("next", basePath + "?offset=" + endIndex + "&limit=" + limit);
        }
        if (offset > 0) {
            int prevOffset = Math.max(0, offset - limit);
            builder.addLink("prev", basePath + "?offset=" + prevOffset + "&limit=" + limit);
        }

        sendJsonResponse(exchange, builder.build(), 200);
    }

    /**
     * Handle requests to compute a normalized function hash.
     */
    private void handleFunctionHash(HttpExchange exchange, Function function) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            return;
        }

        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
            return;
        }

        String hash;
        try {
            hash = computeNormalizedFunctionHash(program, function);
        } catch (Exception e) {
            sendErrorResponse(exchange, 500, "Failed to compute function hash: " + e.getMessage(), "HASH_FAILED");
            return;
        }

        Map<String, Object> result = new HashMap<>();
        result.put("name", function.getName());
        result.put("address", function.getEntryPoint().toString());
        result.put("algorithm", "SHA-256");
        result.put("hash", hash);

        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(result);

        String functionPath = "/functions/" + function.getEntryPoint();
        builder.addLink("self", functionPath + "/hash");
        builder.addLink("function", functionPath);
        builder.addLink("decompile", functionPath + "/decompile");
        builder.addLink("disassembly", functionPath + "/disassembly");

        sendJsonResponse(exchange, builder.build(), 200);
    }

    private String computeNormalizedFunctionHash(Program program, Function function)
        throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        ghidra.program.model.listing.Listing listing = program.getListing();
        ghidra.program.model.listing.InstructionIterator iterator = listing.getInstructions(function.getBody(), true);

        StringBuilder normalized = new StringBuilder();

        while (iterator.hasNext()) {
            ghidra.program.model.listing.Instruction instruction = iterator.next();
            normalized.append(instruction.getMnemonicString()).append('|');

            int operandCount = instruction.getNumOperands();
            normalized.append(operandCount).append('|');
            for (int i = 0; i < operandCount; i++) {
                normalized.append(instruction.getOperandType(i)).append(',');
            }

            if (instruction.getFlowType() != null) {
                normalized.append('|').append(instruction.getFlowType().toString());
            }
            normalized.append('\n');
        }

        byte[] hashBytes = digest.digest(normalized.toString().getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder(hashBytes.length * 2);
        for (byte b : hashBytes) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    /**
     * Handle requests to update a function variable
     */
    private void handleUpdateVariable(HttpExchange exchange,
                                      Function function,
                                      String variableName,
                                      String variableId) throws IOException {
        try {
            Map<String, String> params = parseJsonPostParams(exchange);
            String newName = params.get("name");
            String newDataType = params.get("data_type");
            String comment = params.get("comment");
            String requestedVariableId = params.get("variable_id");
            String effectiveVariableId = requestedVariableId != null && !requestedVariableId.isBlank() ?
                requestedVariableId : variableId;

            if (newName == null && newDataType == null && comment == null) {
                sendErrorResponse(exchange, 400, "Missing update parameters - name, data_type, or comment required", "MISSING_PARAMETER");
                return;
            }

            if ((variableName == null || variableName.isBlank()) &&
                (effectiveVariableId == null || effectiveVariableId.isBlank())) {
                sendErrorResponse(exchange, 400, "Missing variable identifier - variable name or variable_id required", "MISSING_PARAMETER");
                return;
            }

            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
                return;
            }

            if (comment != null) {
                sendErrorResponse(exchange, 501,
                    "Variable comments are not yet supported; use name and data_type updates for now",
                    "NOT_IMPLEMENTED");
                return;
            }

            DataType resolvedDataType = null;
            if (newDataType != null && !newDataType.isBlank()) {
                resolvedDataType = GhidraUtil.resolveDataType(program, newDataType);
                if (resolvedDataType == null) {
                    sendErrorResponse(exchange, 404, "Data type not found: " + newDataType, "DATATYPE_NOT_FOUND");
                    return;
                }
            }

            DecompilerCache cache = getDecompilerCache();
            HighFunction highFunc = null;
            if (cache != null) {
                DecompileResults decompResults = cache.getDecompileResults(function, 30);
                if (decompResults != null && decompResults.decompileCompleted()) {
                    highFunc = decompResults.getHighFunction();
                }
            } else {
                DecompInterface decomp = new DecompInterface();
                try {
                    decomp.openProgram(program);
                    DecompileResults decompResults = decomp.decompileFunction(function, 30, new ConsoleTaskMonitor());
                    if (decompResults != null && decompResults.decompileCompleted()) {
                        highFunc = decompResults.getHighFunction();
                    }
                } finally {
                    decomp.dispose();
                }
            }

            final String targetName = (newName != null && !newName.isBlank()) ? newName : null;
            final DataType targetDataType = resolvedDataType;
            final HighFunction targetHighFunction = highFunc;

            Map<String, Object> updateResult = TransactionHelper.executeInTransaction(program,
                "Update variable in " + function.getName(), () -> {
                try {
                    return updateFunctionVariable(function, variableName, effectiveVariableId, targetName, targetDataType, targetHighFunction);
                } catch (Exception e) {
                    Msg.error(this, "Error updating variable: " + e.getMessage(), e);
                    throw e;
                }
            });

            if (cache != null) {
                cache.invalidate(function.getEntryPoint());
            }

            if (updateResult != null) {
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(updateResult);

                sendJsonResponse(exchange, builder.build(), 200);
            } else {
                String missingIdentifier = effectiveVariableId != null ? effectiveVariableId : variableName;
                sendErrorResponse(exchange, 404, "Function variable not found: " + missingIdentifier, "RESOURCE_NOT_FOUND");
            }
        } catch (Exception e) {
            sendErrorResponse(exchange, 500, "Error processing variable update request: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Apply a struct (or pointer-to-struct) type to a function variable.
     *
     * Endpoint:
     *   PATCH/POST /functions/{address}/variables/{variableName}/struct
     *   PATCH/POST /functions/by-name/{name}/variables/{variableName}/struct
     *
     * Body params:
     *   struct_name (required): struct type name/path
     *   as_pointer (optional, default true): apply struct* when true, struct when false
     *   new_name (optional): rename variable while applying type
     */
    private void handleApplyStructToVariable(HttpExchange exchange,
                                             Function function,
                                             String variableName,
                                             String variableId) throws IOException {
        try {
            Map<String, String> params = parseJsonPostParams(exchange);
            String structName = params.get("struct_name");
            String asPointerStr = params.getOrDefault("as_pointer", "true");
            String newName = params.get("new_name");
            String requestedVariableId = params.get("variable_id");
            String effectiveVariableId = requestedVariableId != null && !requestedVariableId.isBlank() ?
                requestedVariableId : variableId;

            if (structName == null || structName.isBlank()) {
                sendErrorResponse(exchange, 400, "Missing required parameter: struct_name", "MISSING_PARAMETER");
                return;
            }

            if ((variableName == null || variableName.isBlank()) &&
                (effectiveVariableId == null || effectiveVariableId.isBlank())) {
                sendErrorResponse(exchange, 400, "Missing variable identifier - variable name or variable_id required", "MISSING_PARAMETER");
                return;
            }

            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
                return;
            }

            boolean asPointer = Boolean.parseBoolean(asPointerStr);

            DataType structType = resolveStructDataType(program, structName);
            if (structType == null || !(structType instanceof Structure)) {
                sendErrorResponse(exchange, 404, "Struct not found: " + structName, "DATATYPE_NOT_FOUND");
                return;
            }

            DataType targetType = structType;
            if (asPointer) {
                DataType pointerCandidate = GhidraUtil.resolveDataType(program, structType.getName() + " *");
                if (pointerCandidate != null) {
                    targetType = pointerCandidate;
                } else {
                    targetType = new PointerDataType(structType);
                }
            }

            final String targetName = (newName != null && !newName.isBlank()) ? newName : null;
            final DataType finalTargetType = targetType;

            DecompilerCache cache = getDecompilerCache();
            HighFunction highFunc = null;
            if (cache != null) {
                DecompileResults decompResults = cache.getDecompileResults(function, 30);
                if (decompResults != null && decompResults.decompileCompleted()) {
                    highFunc = decompResults.getHighFunction();
                }
            }

            final HighFunction finalHighFunc = highFunc;

            Map<String, Object> updateResult = TransactionHelper.executeInTransaction(program,
                "Apply struct type to variable in " + function.getName(), () ->
                    updateFunctionVariable(function, variableName, effectiveVariableId, targetName, finalTargetType, finalHighFunc)
            );

            if (cache != null) {
                cache.invalidate(function.getEntryPoint());
            }

            if (updateResult == null) {
                String missingIdentifier = effectiveVariableId != null ? effectiveVariableId : variableName;
                sendErrorResponse(exchange, 404, "Function variable not found: " + missingIdentifier, "RESOURCE_NOT_FOUND");
                return;
            }

            updateResult.put("applied_struct", structType.getName());
            updateResult.put("applied_as_pointer", asPointer);

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(updateResult);
            sendJsonResponse(exchange, builder.build(), 200);
        } catch (Exception e) {
            sendErrorResponse(exchange, 500, "Error processing struct application: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    DataType resolveStructDataType(Program program, String structName) {
        DataType direct = GhidraUtil.resolveDataType(program, structName);
        if (direct instanceof Structure) {
            return direct;
        }

        DataTypeManager dtm = program.getDataTypeManager();
        final DataType[] found = new DataType[1];
        dtm.getAllDataTypes().forEachRemaining(dt -> {
            if (found[0] == null && dt instanceof Structure) {
                if (structName.equals(dt.getName()) || structName.equals(dt.getPathName())) {
                    found[0] = dt;
                }
            }
        });
        return found[0];
    }

    Map<String, Object> updateFunctionVariable(Function function,
                                               String variableName,
                                               String variableId,
                                               String targetName,
                                               DataType targetDataType,
                                               HighFunction highFunc) throws Exception {
        if (highFunc != null) {
            for (Iterator<HighSymbol> symbolIter = highFunc.getLocalSymbolMap().getSymbols(); symbolIter.hasNext();) {
                HighSymbol symbol = symbolIter.next();
                if (!matchesVariable(symbol, variableName, variableId)) {
                    continue;
                }

                String effectiveName = targetName != null ? targetName : symbol.getName();
                HighFunctionDBUtil.updateDBVariable(symbol, effectiveName, targetDataType, SourceType.USER_DEFINED);
                return buildVariableUpdateResult(function,
                    symbol.getName(),
                    GhidraUtil.getStableVariableId(symbol),
                    effectiveName,
                    targetDataType != null ? targetDataType.getName() : symbol.getDataType().getName(),
                    targetName != null, targetDataType != null);
            }
        }

        for (Variable variable : function.getAllVariables()) {
            if (!matchesVariable(variable, variableName, variableId)) {
                continue;
            }

            String effectiveName = targetName != null ? targetName : variable.getName();
            if (targetName != null && !targetName.equals(variable.getName())) {
                variable.setName(targetName, SourceType.USER_DEFINED);
            }
            if (targetDataType != null) {
                variable.setDataType(targetDataType, SourceType.USER_DEFINED);
            }

            return buildVariableUpdateResult(function,
                variable.getName(),
                GhidraUtil.getStableVariableId(variable),
                effectiveName,
                targetDataType != null ? targetDataType.getName() : variable.getDataType().getName(),
                targetName != null, targetDataType != null);
        }

        return null;
    }

    private boolean matchesVariable(HighSymbol symbol, String variableName, String variableId) {
        if (variableId != null && !variableId.isBlank()) {
            return variableId.equals(GhidraUtil.getStableVariableId(symbol));
        }
        return variableName != null && variableName.equals(symbol.getName());
    }

    private boolean matchesVariable(Variable variable, String variableName, String variableId) {
        if (variableId != null && !variableId.isBlank()) {
            return variableId.equals(GhidraUtil.getStableVariableId(variable));
        }
        return variableName != null && variableName.equals(variable.getName());
    }

    private Map<String, Object> buildVariableUpdateResult(Function function,
                                                          String previousName,
                                                          String variableId,
                                                          String effectiveName,
                                                          String dataTypeName,
                                                          boolean renamed,
                                                          boolean retyped) {
        Map<String, Object> result = new HashMap<>();
        result.put("name", effectiveName);
        result.put("previous_name", previousName);
        result.put("variable_id", variableId);
        result.put("data_type", dataTypeName);
        result.put("function", function.getName());
        result.put("address", function.getEntryPoint().toString());
        result.put("message", buildVariableUpdateMessage(renamed, retyped));
        return result;
    }

    private String buildVariableUpdateMessage(boolean renamed, boolean retyped) {
        if (renamed && retyped) {
            return "Variable name and data type updated successfully";
        }
        if (retyped) {
            return "Variable data type updated successfully";
        }
        return "Variable renamed successfully";
    }

    /**
     * Helper method to find a function by name
     */
    private Function findFunctionByName(String name) {
        Program program = getCurrentProgram();
        if (program == null) {
            return null;
        }

        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (f.getName().equals(name)) {
                return f;
            }
        }

        return null;
    }

    private Function findFunctionByAddress(String addressString) {
        Program program = getCurrentProgram();
        if (program == null) {
            return null;
        }

        try {
            ghidra.program.model.address.Address address = program.getAddressFactory().getAddress(addressString);
            Function func = program.getFunctionManager().getFunctionAt(address);
            if (func == null) {
                func = program.getFunctionManager().getFunctionContaining(address);
            }
            return func;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Helper method to build a FunctionInfo object from a Function
     */
    private FunctionInfo buildFunctionInfo(Function function) {
        FunctionInfo.Builder builder = FunctionInfo.builder()
            .name(function.getName())
            .address(function.getEntryPoint().toString())
            .signature(function.getSignature().getPrototypeString())
            .isExternal(function.isExternal())
            .externalEntryPoint(function.getProgram().getSymbolTable().isExternalEntryPoint(function.getEntryPoint()))
            .variadic(function.hasVarArgs());

        // Add return type
        if (function.getReturnType() != null) {
            builder.returnType(function.getReturnType().getName());
        }

        // Add calling convention
        if (function.getCallingConventionName() != null) {
            builder.callingConvention(function.getCallingConventionName());
        }

        // Add namespace
        if (function.getParentNamespace() != null) {
            builder.namespace(function.getParentNamespace().getName());
        }

        // Add external flag
        builder.isExternal(function.isExternal());

        // Add parameters
        for (int i = 0; i < function.getParameterCount(); i++) {
            ghidra.program.model.listing.Parameter param = function.getParameter(i);
            FunctionInfo.ParameterInfo paramInfo = FunctionInfo.ParameterInfo.builder()
                .name(param.getName())
                .dataType(param.getDataType().getName())
                .ordinal(i)
                .storage(param.getRegister() != null ? param.getRegister().getName() : "stack")
                .build();

            builder.addParameter(paramInfo);
        }

        return builder.build();
    }

    private void handleFunctionDossier(HttpExchange exchange, Function function) throws IOException {
        try {
            if (!"GET".equals(exchange.getRequestMethod())) {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                return;
            }

            Map<String, String> params = parseQueryParams(exchange);
            int maxDepth = parseIntOrDefault(params.get("depth"), 1);

            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
                return;
            }

            Map<String, Object> dossier = new LinkedHashMap<>();
            dossier.put("name", function.getName());
            dossier.put("address", function.getEntryPoint().toString());
            dossier.put("signature", function.getPrototypeString(true, true));
            
            // Get decompilation
            DecompilerCache cache = getDecompilerCache();
            String decompiledCode = null;
            if (cache != null) {
                decompiledCode = cache.getDecompiledCode(function, 30);
            }
            if (decompiledCode == null || decompiledCode.isEmpty()) {
                decompiledCode = GhidraUtil.decompileFunction(function, true, 30);
            }
            dossier.put("decompiled_code", decompiledCode != null ? decompiledCode : "// Decompilation failed");

            // Extract strings & globals referenced from the function body
            List<Map<String, Object>> strings = new ArrayList<>();
            List<Map<String, Object>> globals = new ArrayList<>();
            ghidra.program.model.listing.InstructionIterator instructionIterator = program.getListing().getInstructions(function.getBody(), true);
            Set<String> seenRefs = new HashSet<>();
            
            while (instructionIterator.hasNext()) {
                ghidra.program.model.listing.Instruction instr = instructionIterator.next();
                for (ghidra.program.model.symbol.Reference ref : instr.getReferencesFrom()) {
                    if (ref.getReferenceType().isData() && seenRefs.add(ref.getToAddress().toString())) {
                        ghidra.program.model.listing.Data data = program.getListing().getDataAt(ref.getToAddress());
                        if (data != null) {
                            String dataTypeName = data.getDataType().getName().toLowerCase();
                            boolean isString = dataTypeName.contains("string") || dataTypeName.contains("unicode") || (dataTypeName.contains("char") && data.getLength() > 1);
                            
                            Map<String, Object> refInfo = new HashMap<>();
                            refInfo.put("address", data.getAddress().toString());
                            refInfo.put("type", data.getDataType().getName());
                            refInfo.put("instruction_addr", instr.getAddress().toString());
                            
                            if (isString) {
                                String val = data.getDefaultValueRepresentation();
                                refInfo.put("value", val != null ? val : "");
                                strings.add(refInfo);
                            } else {
                                globals.add(refInfo);
                            }
                        }
                    }
                }
            }
            dossier.put("referenced_strings", strings);
            dossier.put("referenced_globals", globals);

            // Collect neighbors recursively
            List<Map<String, Object>> neighbors = new ArrayList<>();
            Set<String> processedNodes = new HashSet<>();
            processedNodes.add(function.getEntryPoint().toString()); // Add root
            collectNeighborsRecursive(program, function, 1, maxDepth, processedNodes, neighbors, cache);
            dossier.put("neighbors", neighbors);

            ResponseBuilder builder = new ResponseBuilder(exchange, port).success(true).result(dossier);
            
            builder.addLink("self", "/functions/" + function.getEntryPoint() + "/dossier?depth=" + maxDepth);
            builder.addLink("program", "/program");
            
            sendJsonResponse(exchange, builder.build(), 200);
        } catch (Exception e) {
            Msg.error(this, "Error returning function dossier", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    private void collectNeighborsRecursive(Program program, Function currentFunction, int currentDepth, int maxDepth, Set<String> processedNodes, List<Map<String, Object>> neighbors, DecompilerCache cache) {
        if (currentDepth > maxDepth) {
            return;
        }

        // Gather Callers
        for (ghidra.program.model.symbol.Reference ref : program.getReferenceManager().getReferencesTo(currentFunction.getEntryPoint())) {
            if (!ref.getReferenceType().isCall()) continue;
            Function caller = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            if (caller == null) continue;
            
            String callerAddr = caller.getEntryPoint().toString();
            if (processedNodes.add(callerAddr)) {
                Map<String, Object> node = buildNeighborNode(caller, ref.getFromAddress().toString(), "caller", currentDepth, cache);
                neighbors.add(node);
                collectNeighborsRecursive(program, caller, currentDepth + 1, maxDepth, processedNodes, neighbors, cache);
            }
        }

        // Gather Callees
        ghidra.program.model.listing.InstructionIterator instructionIterator = program.getListing().getInstructions(currentFunction.getBody(), true);
        while (instructionIterator.hasNext()) {
            ghidra.program.model.listing.Instruction instr = instructionIterator.next();
            for (ghidra.program.model.symbol.Reference ref : instr.getReferencesFrom()) {
                if (!ref.getReferenceType().isCall()) continue;
                Function callee = program.getFunctionManager().getFunctionAt(ref.getToAddress());
                if (callee == null) {
                    callee = program.getFunctionManager().getFunctionContaining(ref.getToAddress());
                }
                if (callee == null) continue;

                String calleeAddr = callee.getEntryPoint().toString();
                if (processedNodes.add(calleeAddr)) {
                    Map<String, Object> node = buildNeighborNode(callee, instr.getAddress().toString(), "callee", currentDepth, cache);
                    neighbors.add(node);
                    collectNeighborsRecursive(program, callee, currentDepth + 1, maxDepth, processedNodes, neighbors, cache);
                }
            }
        }
    }

    private Map<String, Object> buildNeighborNode(Function function, String callSite, String relation, int depth, DecompilerCache cache) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("relation", relation);
        node.put("depth", depth);
        node.put("call_site", callSite);
        node.put("name", function.getName());
        node.put("address", function.getEntryPoint().toString());
        
        try {
            node.put("signature", function.getPrototypeString(true, true));
        } catch (Exception e) {
            node.put("signature", "");
        }

        String decompiledCode = null;
        try {
            if (cache != null) {
                decompiledCode = cache.getDecompiledCode(function, 30);
            }
            if (decompiledCode == null || decompiledCode.isEmpty()) {
                decompiledCode = GhidraUtil.decompileFunction(function, true, 30);
            }
        } catch(Exception e) {
            // ignore decomp failures on neighbors
        }
        node.put("decompiled_code", decompiledCode != null ? decompiledCode : "// Decompilation failed");
        
        return node;
    }

}
