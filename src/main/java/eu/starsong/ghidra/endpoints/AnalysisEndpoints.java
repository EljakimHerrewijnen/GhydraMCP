package eu.starsong.ghidra.endpoints;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.starsong.ghidra.api.ResponseBuilder;
import eu.starsong.ghidra.util.ApiAnalysis;
import ghidra.program.model.listing.Program;
import ghidra.framework.plugintool.PluginTool;
import ghidra.util.Msg;

import java.io.IOException;
import java.util.*;

public class AnalysisEndpoints extends AbstractEndpoint {

    private PluginTool tool;
    
    public AnalysisEndpoints(Program program, int port) {
        super(program, port);
    }
    
    public AnalysisEndpoints(Program program, int port, PluginTool tool) {
        super(program, port);
        this.tool = tool;
    }
    
    @Override
    protected PluginTool getTool() {
        return tool;
    }

    @Override
    public void registerEndpoints(HttpServer server) {
        server.createContext("/analysis/status", this::handleAnalysisStatus);
        server.createContext("/analysis/run", this::handleAnalysisRun);
        server.createContext("/analysis", exchange -> {
            if (!exchange.getRequestURI().getPath().matches("/analysis/?")) {
                sendErrorResponse(exchange, 404, "Analysis resource not found", "RESOURCE_NOT_FOUND");
            } else if ("GET".equals(exchange.getRequestMethod())) {
                handleAnalysisStatus(exchange);
            } else {
                handleAnalysisRun(exchange);
            }
        });

        // NOTE: The callgraph endpoint is now registered in ProgramEndpoints
        // This comment is to avoid confusion during future maintenance
    }

    /**
     * Handle GET /analysis/status - Get analysis status for current program
     */
    public void handleAnalysisStatus(HttpExchange exchange) throws IOException {
        try {
            if (!"GET".equals(exchange.getRequestMethod())) {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                return;
            }

            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
                return;
            }

            Map<String, Object> status = ApiAnalysis.status(program);

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(status);

            builder.addLink("self", "/analysis/status");
            builder.addLink("run", "/analysis/run", "POST");
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 200);

        } catch (Exception e) {
            Msg.error(this, "Error in /analysis/status endpoint", e);
            sendErrorResponse(exchange, 500, "Internal server error: " + e.getMessage());
        }
    }

    /**
     * Handle POST /analysis/run - Trigger analysis on current program
     */
    public void handleAnalysisRun(HttpExchange exchange) throws IOException {
        try {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                return;
            }

            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
                return;
            }

            Map<String, String> params = parseJsonPostParams(exchange);
            if (params.containsKey("options") && !"{}".equals(params.get("options"))) {
                sendErrorResponse(exchange, 400, "Per-request analyzer options are unsupported; use the program's stored configuration", "UNSUPPORTED_OPTIONS");
                return;
            }
            boolean background = Boolean.parseBoolean(params.getOrDefault("background", "true"));

            try {
                ApiAnalysis.start(program, background);
            } catch (IllegalStateException e) {
                String code = e.getMessage().split(":", 2)[0];
                sendErrorResponse(exchange, 409, e.getMessage(), code);
                return;
            }

            Map<String, Object> result = new HashMap<>();
            result.put("started", true);
            result.put("background", background);
            result.put("message", "Analysis started on program: " + program.getName());
            result.putAll(ApiAnalysis.status(program));

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(result);

            builder.addLink("self", "/analysis/run");
            builder.addLink("status", "/analysis/status");
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 200);

        } catch (Exception e) {
            Msg.error(this, "Error in /analysis/run endpoint", e);
            sendErrorResponse(exchange, 500, "Internal server error: " + e.getMessage());
        }
    }
}
