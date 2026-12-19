package eu.starsong.ghidra.endpoints;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import eu.starsong.ghidra.api.ResponseBuilder;
import eu.starsong.ghidra.util.HttpUtil;
import eu.starsong.ghidra.documents.*;
import ghidra.framework.model.*;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import javax.swing.SwingUtilities;

/** Project-resident JSON documents, protected by compare-and-swap revisions. */
public final class ProjectDocumentsEndpoints extends AbstractEndpoint {
    private final PluginTool tool;
    private final Supplier<Project> projects;

    public ProjectDocumentsEndpoints(Program program, int port, PluginTool tool) {
        super(program, port);
        this.tool = tool;
        this.projects = tool::getProject;
    }

    ProjectDocumentsEndpoints(int port, Supplier<Project> projects) {
        super(null, port);
        this.tool = null;
        this.projects = projects;
    }

    @Override protected PluginTool getTool() { return tool; }
    @Override protected boolean requiresProgram() { return false; }
    @Override public void registerEndpoints(HttpServer server) {
        server.createContext("/project/documents", this::handleDocuments);
    }

    private void handleDocuments(HttpExchange exchange) throws IOException {
        try {
            Project project = projects.get();
            if (project == null) throw new ApiException(503, "NO_PROJECT_OPEN", "Open a project first");
            String method = exchange.getRequestMethod();
            if (!method.equals("GET") && !method.equals("PUT")) {
                throw new ApiException(405, "METHOD_NOT_ALLOWED", "Use GET or PUT");
            }
            JsonObject body = method.equals("PUT")
                ? JsonParser.parseString(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)).getAsJsonObject()
                : null;
            String path = validPath(method.equals("GET") ? parseQueryParams(exchange).get("path")
                : body.get("path").getAsString(), false);
            JsonObject content = body != null ? body.getAsJsonObject("content") : null;
            if (body != null && content == null) throw new IllegalArgumentException("content must be a JSON object");
            String expected = body == null || !body.has("expected_revision") || body.get("expected_revision").isJsonNull()
                ? null : body.get("expected_revision").getAsString();
            Map<String, Object> result = onSwing(() -> {
                synchronized (project.getProjectData()) {
                    return document(project, path, content, expected);
                }
            });
            sendDocumentResponse(exchange, result, port);
        } catch (ApiException exception) {
            sendErrorResponse(exchange, exception.status, exception.getMessage(), exception.code);
        } catch (IllegalArgumentException | IllegalStateException | NullPointerException exception) {
            sendErrorResponse(exchange, 400, exception.getMessage(), "INVALID_DOCUMENT");
        } catch (Exception exception) {
            sendErrorResponse(exchange, 500, exception.toString(), "DOCUMENT_ERROR");
        }
    }

    Map<String, Object> document(Project project, String path, JsonObject content,
            String expected) throws Exception {
        DomainFile file = project.getProjectData().getFile(path);
        if (file == null && content == null) throw new ApiException(404, "DOCUMENT_NOT_FOUND", path);
        if (file != null && !JsonDocumentContentHandler.CONTENT_TYPE.equals(file.getContentType())) {
            throw new ApiException(409, "CONTENT_TYPE_CONFLICT", "Target is not a JSON document");
        }
        Object consumer = new Object();
        JsonDocumentDB document = null;
        try {
            if (file != null) {
                document = (JsonDocumentDB) (content == null
                    ? file.getReadOnlyDomainObject(consumer, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY)
                    : file.getDomainObject(consumer, false, false, TaskMonitor.DUMMY));
            }
            if (content != null) {
                String revision = document == null ? null : document.getRevision();
                if (!Objects.equals(revision, expected)) {
                    throw new ApiException(409, "REVISION_CONFLICT", "Read the current revision before replacing the document");
                }
                if (document == null) {
                    document = new JsonDocumentDB(path.substring(path.lastIndexOf('/') + 1), content.toString(), consumer);
                    DomainFolder folder = ensureFolder(project, path.substring(0, path.lastIndexOf('/')));
                    folder.createFile(document.getName(), document, TaskMonitor.DUMMY);
                } else {
                    document.setContent(content.toString());
                    document.save("Update JSON document", TaskMonitor.DUMMY);
                }
            }
            return Map.of("path", path, "content", JsonParser.parseString(document.getContent()),
                          "revision", document.getRevision(), "content_type", JsonDocumentContentHandler.CONTENT_TYPE);
        } finally {
            if (document != null) document.release(consumer);
        }
    }

    /** Preserve explicit null bases in documents and import records. */
    static void sendDocumentResponse(HttpExchange exchange, Object result, int port) throws IOException {
        Gson json = new GsonBuilder().serializeNulls().create();
        JsonObject response = new ResponseBuilder(exchange, port).success(true).build();
        response.add("result", json.toJsonTree(result));
        byte[] bytes = json.toJson(response).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        HttpUtil.addCorsHeaders(exchange);
        exchange.sendResponseHeaders(200, bytes.length);
        try (var output = exchange.getResponseBody()) { output.write(bytes); }
    }

    static String validName(String name) {
        if (name == null || name.isBlank() || name.equals(".") || name.equals("..")
                || name.contains("/") || name.contains("\\") || name.contains(":") || name.indexOf(0) >= 0) {
            throw new IllegalArgumentException("Invalid project name component");
        }
        return name;
    }

    static String validPath(String path, boolean allowRoot) {
        if (path == null || !path.startsWith("/")) throw new IllegalArgumentException("Expected an absolute project path");
        if (path.equals("/") && allowRoot) return path;
        for (String part : path.substring(1).split("/", -1)) validName(part);
        return path;
    }

    static DomainFolder ensureFolder(Project project, String path) throws Exception {
        DomainFolder folder = project.getProjectData().getRootFolder();
        if (path.isEmpty() || path.equals("/")) return folder;
        validPath(path, true);
        for (String part : path.substring(1).split("/")) {
            DomainFolder next = folder.getFolder(part);
            folder = next == null ? folder.createFolder(part) : next;
        }
        return folder;
    }

    static <T> T onSwing(Callable<T> operation) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) return operation.call();
        AtomicReference<T> value = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try { value.set(operation.call()); } catch (Exception exception) { failure.set(exception); }
        });
        if (failure.get() != null) throw failure.get();
        return value.get();
    }

    static final class ApiException extends Exception {
        final int status;
        final String code;
        ApiException(int status, String code, String message) {
            super(message); this.status = status; this.code = code;
        }
    }
}
