package eu.starsong.ghidra.backend;

import eu.starsong.ghidra.GhydraMCPPlugin;
import eu.starsong.ghidra.api.*;
import eu.starsong.ghidra.endpoints.*;
import eu.starsong.ghidra.util.*;
import eu.starsong.ghidra.reload.Backend;
import eu.starsong.ghidra.reload.BackendContext;
import com.sun.net.httpserver.HttpServer;
import ghidra.app.services.ProgramManager;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import java.io.IOException;
import java.util.*;

/** All API behavior is loaded from an immutable backend JAR, outside Ghidra's classpath. */
public final class GhydraBackend implements Backend {
    private final PluginTool tool;
    private final eu.starsong.ghidra.workbench.WorkbenchRuntime runtime;
    private final int port;
    private final boolean isBaseInstance;
    private final Map<Integer, GhydraMCPPlugin> activeInstances = GhydraMCPPlugin.activeInstances;
    private final DecompilerCache decompilerCache = new DecompilerCache();

    public GhydraBackend(BackendContext context) {
        tool = context.tool();
        runtime = new eu.starsong.ghidra.workbench.WorkbenchRuntime(tool);
        port = context.port();
        isBaseInstance = context.baseInstance();
    }

    public GhydraBackend(eu.starsong.ghidra.workbench.WorkbenchRuntime runtime, int port) {
        this.runtime = runtime; this.port = port; this.tool = null; this.isBaseInstance = true;
    }

    @Override public void register(HttpServer routes) {
        HttpServer server = new ApiHttpServer(routes, runtime);
        runtime.register(server, port);
        registerMetaEndpoints(server);
        registerProjectEndpoints(server);
        new InstanceEndpoints(getCurrentProgram(), port, activeInstances).registerEndpoints(server);
        registerProgramDependentEndpoints(server);
        registerRootEndpoint(server);
    }
    @Override public boolean isIdle() { return ApiAnalysis.isIdle() && !runtime.hasUnsavedChanges(); }
    @Override public void close() { decompilerCache.dispose(); runtime.close(); }
    @Override public void retireGeneration() { ApiAnalysis.shutdown(); }

    /**
     * Register all endpoints that require a program to function.
     * This method always registers all endpoints, even when no program is loaded.
     * The endpoints will check for program availability at runtime when they're called.
     *
     * IMPORTANT: Endpoints are registered in order from most specific to least specific
     * to ensure proper URL path matching.
     */
    private void registerProgramDependentEndpoints(HttpServer server) {
        // Register all endpoints without checking for a current program
        // The endpoints will check for the current program at runtime when they're called
        Msg.info(this, "Registering program-dependent endpoints. Programs will be checked at runtime.");

        Program currentProgram = getCurrentProgram();
        Msg.info(this, "Current program at registration time: " + (currentProgram != null ? currentProgram.getName() : "none"));

        new FunctionEndpoints(currentProgram, port, tool, decompilerCache).registerEndpoints(server);
        new VariableEndpoints(currentProgram, port, tool, decompilerCache).registerEndpoints(server);
        new ClassEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new SegmentEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new SymbolEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new NamespaceEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new DataTypeEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new DataEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new StructEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new MemoryEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new XrefsEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new AnalysisEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new AutomationEndpoints(currentProgram, port, tool, decompilerCache).registerEndpoints(server);
        new ProjectManagementEndpoints(currentProgram, port, tool).registerEndpoints(server);
        new ProgramEndpoints(currentProgram, port, tool, decompilerCache).registerEndpoints(server);
        if (tool != null) {
            new PeImportEndpoints(currentProgram, port, tool).registerEndpoints(server);
            new ProjectDocumentsEndpoints(currentProgram, port, tool).registerEndpoints(server);
            new BinaryImportEndpoints(currentProgram, port, tool).registerEndpoints(server);
        }

        Msg.info(this, "Registered program-dependent endpoints. Programs will be checked at runtime.");
    }

    /**
     * Register additional endpoints for current program state
     */
    private void registerProgramStateEndpoints(HttpServer server) {
        // Any additional endpoints can be added here if needed
        // But prefer to use the HATEOAS endpoints in ProgramEndpoints, FunctionEndpoints, etc.
    }

    // --- Endpoint Registration Methods ---

    /**
     * Register meta endpoints that provide plugin information
     */
    private void registerMetaEndpoints(HttpServer server) {
        // Plugin version endpoint
        server.createContext("/plugin-version", exchange -> {
            try {
                if ("GET".equals(exchange.getRequestMethod())) {
                    ResponseBuilder builder = new ResponseBuilder(exchange, port)
                        .success(true)
                        .result(Map.of(
                            "plugin_version", ApiConstants.PLUGIN_VERSION,
                            "api_version", ApiConstants.API_VERSION,
                            "backend_build", getClass().getPackage().getImplementationVersion() == null ? "development" : getClass().getPackage().getImplementationVersion()
                        ))
                        .addLink("self", "/plugin-version")
                        .addLink("root", "/");

                    HttpUtil.sendJsonResponse(exchange, builder.build(), 200, port);
                } else {
                    HttpUtil.sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED", port);
                }
            } catch (IOException e) {
                Msg.error(this, "Error handling /plugin-version", e);
            }
        });

        // Info endpoint
        server.createContext("/info", exchange -> {
            try {
                Map<String, Object> infoData = new HashMap<>();
                infoData.put("isBaseInstance", isBaseInstance);

                Program program = getCurrentProgram();
                if (program != null) {
                    infoData.put("file", program.getName());
                    infoData.put("architecture", program.getLanguage().getLanguageID().getIdAsString());
                    infoData.put("processor", program.getLanguage().getProcessor().toString());
                    infoData.put("addressSize", program.getAddressFactory().getDefaultAddressSpace().getSize());
                    infoData.put("creationDate", program.getCreationDate());
                    infoData.put("executable", program.getExecutablePath());
                }

                Project project = tool == null ? null : tool.getProject();
                if (project != null) {
                    infoData.put("project", project.getName());
                    infoData.put("projectLocation", project.getProjectLocator().toString());
                }

                // Add server details
                infoData.put("serverPort", port);
                infoData.put("serverStartTime", System.currentTimeMillis());
                infoData.put("instanceCount", activeInstances.size());

                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                   .success(true)
                   .result(infoData)
                   .addLink("self", "/info")
                   .addLink("root", "/")
                   .addLink("instances", "/instances");

                // Add program link if available
                if (program != null) {
                    builder.addLink("program", "/program");
                }

                HttpUtil.sendJsonResponse(exchange, builder.build(), 200, port);
            } catch (Exception e) {
                Msg.error(this, "Error serving /info endpoint", e);
                try {
                    HttpUtil.sendErrorResponse(exchange, 500, "Internal server error: " + e.getMessage(), "INTERNAL_ERROR", port);
                } catch (IOException ioEx) {
                    Msg.error(this, "Failed to send error for /info", ioEx);
                }
            }
        });
    }

    /**
     * Register project-related endpoints
     */
    private void registerProjectEndpoints(HttpServer server) {
        server.createContext("/projects", exchange -> {
            try {
                if ("GET".equals(exchange.getRequestMethod())) {
                    List<Map<String, String>> projects = new ArrayList<>();
                    Project project = tool == null ? null : tool.getProject();
                    if (project != null) {
                        Map<String, String> projInfo = new HashMap<>();
                        projInfo.put("name", project.getName());
                        projInfo.put("location", project.getProjectLocator().toString());
                        projects.add(projInfo);
                    }

                    ResponseBuilder builder = new ResponseBuilder(exchange, port)
                        .success(true)
                        .result(projects)
                        .addLink("self", "/projects")
                        .addLink("create", "/projects", "POST");

                    // Add link to current project if available
                    if (project != null) {
                        builder.addLink("current", "/projects/" + project.getName());
                    }

                    HttpUtil.sendJsonResponse(exchange, builder.build(), 200, port);
                } else if ("POST".equals(exchange.getRequestMethod())) {
                    // Creating projects is not yet implemented
                    HttpUtil.sendErrorResponse(exchange, 501, "Creating projects via API is not implemented", "NOT_IMPLEMENTED", port);
                } else {
                    HttpUtil.sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED", port);
                }
            } catch (Exception e) {
                Msg.error(this, "Error serving /projects endpoint", e);
                try {
                    HttpUtil.sendErrorResponse(exchange, 500, "Internal server error: " + e.getMessage(), "INTERNAL_ERROR", port);
                } catch (IOException ioEx) {
                    Msg.error(this, "Failed to send error for /projects", ioEx);
                }
            }
        });

        // Specific project endpoint
        server.createContext("/projects/", exchange -> {
            try {
                String path = exchange.getRequestURI().getPath();
                if (path.equals("/projects/") || path.equals("/projects")) {
                    // This should be handled by the /projects context
                    exchange.getResponseHeaders().set("Location", "/projects");
                    exchange.sendResponseHeaders(302, -1);
                    return;
                }

                // Extract project name from path
                String projectName = path.substring("/projects/".length());

                if ("GET".equals(exchange.getRequestMethod())) {
                    Project currentProject = tool == null ? null : tool.getProject();
                    if (currentProject == null) {
                        HttpUtil.sendErrorResponse(exchange, 404, "No project is currently open", "NO_PROJECT_OPEN", port);
                        return;
                    }

                    if (!currentProject.getName().equals(projectName)) {
                        HttpUtil.sendErrorResponse(exchange, 404, "Project not found: " + projectName, "PROJECT_NOT_FOUND", port);
                        return;
                    }

                    // Build project details
                    Map<String, Object> projectDetails = new HashMap<>();
                    projectDetails.put("name", currentProject.getName());
                    projectDetails.put("location", currentProject.getProjectLocator().toString());

                    ResponseBuilder builder = new ResponseBuilder(exchange, port)
                        .success(true)
                        .result(projectDetails)
                        .addLink("self", "/projects/" + projectName)
                        .addLink("programs", "/programs?project=" + projectName);

                    HttpUtil.sendJsonResponse(exchange, builder.build(), 200, port);
                } else {
                    HttpUtil.sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED", port);
                }
            } catch (Exception e) {
                Msg.error(this, "Error serving /projects/{name} endpoint", e);
                try {
                    HttpUtil.sendErrorResponse(exchange, 500, "Internal server error: " + e.getMessage(), "INTERNAL_ERROR", port);
                } catch (IOException ioEx) {
                    Msg.error(this, "Failed to send error for /projects/{name}", ioEx);
                }
            }
        });
    }

    /**
     * Register the root endpoint which provides links to all other API endpoints
     */
    private void registerRootEndpoint(HttpServer server) {
        server.createContext("/", exchange -> {
            try {
                // Check if this is actually a CORS preflight request
                if (exchange.getAttribute("cors.handled") != null) {
                    // CORS was already handled
                    return;
                }

                // Check if this is a request for the root endpoint specifically
                if (!exchange.getRequestURI().getPath().equals("/")) {
                    HttpUtil.sendErrorResponse(exchange, 404, "Endpoint not found", "ENDPOINT_NOT_FOUND", port);
                    return;
                }

                Map<String, Object> rootData = new HashMap<>();
                rootData.put("message", "GhydraMCP API " + ApiConstants.API_VERSION);
                rootData.put("documentation", "See GHIDRA_HTTP_API.md for full API documentation");
                rootData.put("isBaseInstance", isBaseInstance);

                // Build the HATEOAS response
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(rootData)
                    .addLink("self", "/")
                    .addLink("info", "/info")
                    .addLink("plugin-version", "/plugin-version")
                    .addLink("projects", "/projects")
                    .addLink("instances", "/instances")
                    .addLink("programs", "/programs")
                    .addLink("plugin-status", "/plugin/status");

                // Add links to program-dependent endpoints if a program is loaded
                if (getCurrentProgram() != null) {
                    Project project = tool == null ? null : tool.getProject();
                    String projectName = (project != null) ? project.getName() : "unknown";

                    builder.addLink("program", "/program")
                           .addLink("project", "/projects/" + projectName)
                           .addLink("functions", "/functions")
                           .addLink("symbols", "/symbols")
                           .addLink("data", "/data")
                           .addLink("strings", "/strings")
                           .addLink("segments", "/segments")
                           .addLink("structs", "/structs")
                           .addLink("memory", "/memory")
                           .addLink("xrefs", "/xrefs")
                           .addLink("analysis", "/analysis")
                           .addLink("address", "/address")
                           .addLink("function", "/function");
                }

                HttpUtil.sendJsonResponse(exchange, builder.build(), 200, port);
            } catch (Exception e) {
                Msg.error(this, "Error serving / endpoint", e);
                try {
                    HttpUtil.sendErrorResponse(exchange, 500, "Internal server error: " + e.getMessage(), "INTERNAL_ERROR", port);
                } catch (IOException ioEx) {
                    Msg.error(this, "Failed to send error for /", ioEx);
                }
            }
        });
    }

    // ----------------------------------------------------------------------------------
    // Core Plugin Methods
    // ----------------------------------------------------------------------------------

    /**
     * Gets the current program from the Ghidra tool
     * @return The current program or null if no program is loaded
     */
    public Program getCurrentProgram() {
        if (tool == null) {
            Msg.debug(this, "Tool is null when trying to get current program");
            return null;
        }
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) {
            Msg.debug(this, "ProgramManager service is not available");
            return null;
        }
        return ProgramAccess.getCurrentProgram(tool);
    }

}
