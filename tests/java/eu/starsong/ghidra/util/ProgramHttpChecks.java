package eu.starsong.ghidra.util;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;
import eu.starsong.ghidra.endpoints.ProgramEndpoints;
import eu.starsong.ghidra.endpoints.ProjectManagementEndpoints;
import eu.starsong.ghidra.endpoints.AnalysisEndpoints;
import eu.starsong.ghidra.endpoints.AutomationEndpoints;
import eu.starsong.ghidra.endpoints.DataEndpoints;
import eu.starsong.ghidra.endpoints.MemoryEndpoints;
import eu.starsong.ghidra.endpoints.FunctionEndpoints;
import eu.starsong.ghidra.endpoints.VariableEndpoints;
import eu.starsong.ghidra.endpoints.ClassEndpoints;
import eu.starsong.ghidra.endpoints.NamespaceEndpoints;
import eu.starsong.ghidra.endpoints.DataTypeEndpoints;
import eu.starsong.ghidra.endpoints.StructEndpoints;
import eu.starsong.ghidra.endpoints.SymbolEndpoints;
import eu.starsong.ghidra.endpoints.SegmentEndpoints;
import eu.starsong.ghidra.endpoints.XrefsEndpoints;
import eu.starsong.ghidra.endpoints.InstanceEndpoints;
import ghidra.app.util.viewer.listingpanel.PropertyBasedBackgroundColorModel;
import ghidra.app.services.ProgramManager;
import ghidra.base.project.GhidraProject;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import org.junit.BeforeClass;
import org.junit.Test;

import javax.swing.SwingUtilities;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.TimeUnit;

import static eu.starsong.ghidra.util.ProgramPersistenceChecks.proxy;
import static org.junit.Assert.*;

/** HTTP routing and real database checks with a stub GUI service. No live project is touched. */
public class ProgramHttpChecks {
    @BeforeClass public static void initialize() throws Exception { ProgramDatabaseChecks.initializeGhidra(); }

    private static class StubTool extends PluginTool {
        private final Project project;
        private final ProgramManager manager;
        StubTool(Project project, ProgramManager manager) { this.project = project; this.manager = manager; }
        @Override public Project getProject() { return project; }
        @Override public <T> T getService(Class<T> service) {
            return service == ProgramManager.class ? service.cast(manager) : null;
        }
    }

    private String base;
    private final HttpClient client = HttpClient.newHttpClient();

    private HttpResponse<String> request(String method, String path, String body) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(10))
            .header("Content-Type", "application/json")
            .method(method, HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private JsonObject result(HttpResponse<String> response, int expectedStatus) {
        assertEquals(response.body(), expectedStatus, response.statusCode());
        return JsonParser.parseString(response.body()).getAsJsonObject().getAsJsonObject("result");
    }

    private void checkMemoryWrites(Program program) throws Exception {
        int size = 2 * 1024 * 1024;
        result(request("POST", "/memory/blocks", """
            {"name":"scratch","address":"0x4000","size":%d,"initialized":false,"writable":false}
            """.formatted(size)), 201);
        var memory = program.getMemory();
        assertFalse(memory.getBlock("scratch").isInitialized());
        JsonObject first = result(request("PATCH", "/memory/0x4000", "{\"bytes\":\"abcd\"}"), 200);
        assertTrue(first.get("autoMadeWritable").getAsBoolean());
        assertTrue(memory.getBlock("scratch").isInitialized());
        assertFalse(memory.getBlock("scratch").isWrite());
        result(request("PUT", "/memory/0x4002", "{\"bytes\":\"ef01\"}"), 200);
        JsonObject read = result(request("GET", "/memory?address=0x4000&length=4", ""), 200);
        assertEquals("ABCDEF01", read.get("hexBytes").getAsString());

        byte[] bytes = new byte[size];
        for (int i = 0; i < size; i++) bytes[i] = (byte) i;
        String encoded = java.util.Base64.getEncoder().encodeToString(bytes);
        JsonObject write = result(request("POST", "/memory/write", """
            {"address":"0x4000","format":"base64","bytes":"%s"}
            """.formatted(encoded)), 200);
        assertEquals(size, write.get("bytesWritten").getAsInt());
        byte[] actual = new byte[size];
        assertEquals(size, memory.getBytes(memory.getBlock("scratch").getStart(), actual));
        assertArrayEquals(bytes, actual);
        assertFalse(memory.getBlock("scratch").isWrite());
        result(request("DELETE", "/memory/blocks/scratch", ""), 200);
        assertNull(memory.getBlock("scratch"));
    }

    private void checkDataAndComments(Program program) throws Exception {
        var address = program.getAddressFactory().getAddress("1010");
        result(request("POST", "/data/0x1010", "{\"type\":\"byte\"}"), 200);
        result(request("PATCH", "/data/0x1010", "{\"name\":\"sample_value\"}"), 200);
        assertEquals("sample_value", program.getSymbolTable().getPrimarySymbol(address).getName());
        result(request("PATCH", "/data/0x1010/type", "{\"type\":\"int\"}"), 200);
        assertEquals(4, program.getListing().getDefinedDataAt(address).getLength());
        result(request("DELETE", "/data/0x1010", ""), 200);
        assertNull(program.getListing().getDefinedDataAt(address));
        for (String type : List.of("plate", "pre", "post", "eol", "repeatable")) {
            String path = "/memory/0x1000/comments/" + type;
            result(request("POST", path, "{\"comment\":\"" + type + " sample\"}"), 200);
            assertEquals(type + " sample", result(request("GET", path, ""), 200).get("comment").getAsString());
        }
    }

    @Test public void backgroundSelectionAndSaveAllUseActualHttpRoutes() throws Exception {
        Path directory = Files.createTempDirectory("ghydra-http-check-");
        GhidraProject project = GhidraProject.createProject(directory.toString(), "check", true);
        Object owner = new Object();
        List<Program> open = new CopyOnWriteArrayList<>();
        List<Program> guiConsumers = new CopyOnWriteArrayList<>();
        AtomicReference<Program> gui = new AtomicReference<>();
        ProgramManager manager = proxy(ProgramManager.class, (p, m, args) -> switch (m.getName()) {
            case "getCurrentProgram" -> gui.get();
            case "getAllOpenPrograms" -> open.toArray(Program[]::new);
            case "isVisible" -> open.contains(args[0]);
            case "openProgram" -> {
                assertTrue("Registration belongs on EDT", SwingUtilities.isEventDispatchThread());
                assertTrue("Never use the interactive file opener", args[0] instanceof Program);
                Program program = (Program) args[0];
                if (!open.contains(program)) { program.addConsumer(owner); open.add(program); }
                if ((Integer) args[1] == ProgramManager.OPEN_CURRENT) gui.set(program);
                yield null;
            }
            default -> throw new AssertionError("Unexpected GUI operation: " + m.getName());
        });
        StubTool tool = new StubTool(project.getProject(), manager);
        HttpServer server = new ApiHttpServer(HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0));
        new ProgramEndpoints(null, 0, tool).registerEndpoints(server);
        new ProjectManagementEndpoints(null, 0, tool).registerEndpoints(server);
        new MemoryEndpoints(null, 0, tool).registerEndpoints(server);
        new DataEndpoints(null, 0, tool).registerEndpoints(server);
        new AnalysisEndpoints(null, 0, tool).registerEndpoints(server);
        new AutomationEndpoints(null, 0, tool, null).registerEndpoints(server);
        List.of(new FunctionEndpoints(null, 0, tool), new VariableEndpoints(null, 0, tool),
            new ClassEndpoints(null, 0, tool), new NamespaceEndpoints(null, 0, tool),
            new DataTypeEndpoints(null, 0, tool), new StructEndpoints(null, 0, tool),
            new SymbolEndpoints(null, 0, tool), new SegmentEndpoints(null, 0, tool),
            new XrefsEndpoints(null, 0, tool), new InstanceEndpoints(null, 0, java.util.Map.of()))
            .forEach(endpoint -> endpoint.registerEndpoints(server));
        base = "http://127.0.0.1:" + server.getAddress().getPort();
        server.start();
        try {
            result(request("POST", "/programs", "{\"name\":\"manual\",\"activate\":true,\"languageId\":\"x86:LE:64:default\"}"), 201);
            Program manual = gui.get();
            assertNotNull(manual);
            manual.addConsumer(tool);
            guiConsumers.add(manual);
            JsonObject created = result(request("POST", "/programs", "{\"name\":\"api + image\",\"folder\":\"/nested\",\"languageId\":\"x86:LE:64:default\"}"), 201);
            String id = created.get("programId").getAsString();
            String encoded = URLEncoder.encode(id, StandardCharsets.UTF_8).replace("+", "%20");
            assertFalse(created.get("activated").getAsBoolean());
            assertSame("Background load must preserve the GUI selection", manual, gui.get());
            assertEquals(id, result(request("GET", "/program", ""), 200).get("programId").getAsString());
            Program api = ProgramAccess.getCurrentProgram(tool);
            assertNotSame(manual, api);
            assertFalse("API programs must not be attached to the GUI", ProgramAccess.isInGui(api));
            assertEquals("Only explicit activation may register a GUI program", 1, open.size());
            assertFalse(result(request("GET", "/program", ""), 200).get("analysisComplete").getAsBoolean());
            assertEquals(id, result(request("GET", "/programs/" + encoded, ""), 200).get("programId").getAsString());
            HttpResponse<String> listed = request("GET", "/programs", "");
            assertEquals(200, listed.statusCode());
            assertEquals(2, JsonParser.parseString(listed.body()).getAsJsonObject().getAsJsonArray("result").size());

            JsonObject analyzed = result(request("POST", "/analysis/run", "{\"background\":false}"), 200);
            assertFalse(analyzed.toString(), analyzed.has("error"));
            assertFalse(analyzed.get("isAnalyzing").getAsBoolean());
            assertTrue(analyzed.get("analysisComplete").getAsBoolean());
            assertSame(manual, gui.get());
            result(request("POST", "/programs/" + encoded + "/analysis/run", "{}"), 200);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            JsonObject analysisStatus;
            do {
                analysisStatus = result(request("GET", "/programs/" + encoded + "/analysis/status", ""), 200);
                if (System.nanoTime() > deadline) fail("Background analysis did not finish: " + analysisStatus);
            } while (analysisStatus.get("isAnalyzing").getAsBoolean());
            assertFalse(analysisStatus.toString(), analysisStatus.has("error"));
            assertEquals(405, request("GET", "/programs/" + encoded + "/analysis/run", "").statusCode());
            assertEquals(405, request("POST", "/programs/" + encoded + "/analysis/status", "{}").statusCode());

            result(request("POST", "/memory/blocks", "{\"name\":\"api_data\",\"address\":\"0x1000\",\"size\":256,\"initialized\":true}"), 201);
            result(request("POST", "/data/ensure", "{\"address\":\"0x1000\",\"type\":\"byte\",\"label\":\"api_label\"}"), 201);
            checkDataAndComments(api);
            checkMemoryWrites(api);
            result(request("POST", "/memory/0x1000/background-color", "{\"color\":\"#123456\"}"), 200);
            String colorProperty = PropertyBasedBackgroundColorModel.COLOR_PROPERTY_NAME;
            assertEquals(Integer.valueOf(0xff123456), api.getIntRangeMap(colorProperty).getValue(api.getAddressFactory().getAddress("1000")));
            assertNull("Coloring the API target must not change the GUI program", manual.getIntRangeMap(colorProperty));
            result(request("POST", "/memory/background-colors", "{\"addresses\":[\"0x1001\",\"0x1002\"],\"color\":\"#abcdef\"}"), 200);
            result(request("DELETE", "/memory/0x1001/background-color", ""), 200);
            assertNull(api.getIntRangeMap(colorProperty).getValue(api.getAddressFactory().getAddress("1001")));
            result(request("DELETE", "/memory/background-colors", ""), 200);
            assertTrue(api.getIntRangeMap(colorProperty).getAddressSet().isEmpty());
            result(request("POST", "/folders", "{\"path\":\"/background/folder\"}"), 201);
            assertSame(manual, gui.get());

            String batch = "{\"ops\":[{\"op\":\"ensure_memory_block\",\"name\":\"batch_data\",\"address\":\"0x2000\",\"size\":16}," +
                "{\"op\":\"ensure_data\",\"address\":\"0x2000\",\"type\":\"does_not_exist\"}]}";
            JsonObject rolledBack = result(request("POST", "/transactions/run-batch", batch), 409);
            assertTrue(rolledBack.get("rolledBack").getAsBoolean());
            assertNull(api.getMemory().getBlock("batch_data"));
            assertSame(manual, gui.get());
            JsonObject partialBatch = result(request("POST", "/transactions/run-batch", batch.replace("{\"ops\"", "{\"rollback_on_error\":false,\"ops\"")), 200);
            assertFalse(partialBatch.get("rolledBack").getAsBoolean());
            assertNotNull(api.getMemory().getBlock("batch_data"));

            for (String path : List.of("/functions", "/variables", "/classes", "/namespaces", "/datatypes",
                    "/structs", "/symbols", "/symbols/imports", "/symbols/exports", "/segments", "/instances",
                    "/data", "/strings", "/xrefs?to_addr=0x1000", "/analysis/status", "/address")) {
                HttpResponse<String> read = request("GET", path, "");
                assertEquals(path + ": " + read.body(), 200, read.statusCode());
                assertSame("Read endpoint must not switch GUI program: " + path, manual, gui.get());
            }

            int userEdit = api.startTransaction("simulated concurrent edit");
            try {
                HttpResponse<String> refused = request("POST", "/data/ensure", "{\"address\":\"0x1003\",\"type\":\"byte\"}");
                assertTrue(refused.body().contains("PROGRAM_BUSY"));
                assertNull(api.getListing().getDefinedDataAt(api.getAddressFactory().getAddress("1003")));
            } finally { api.endTransaction(userEdit, false); }

            int tx = api.startTransaction("write persisted marker");
            try { api.getOptions(Program.PROGRAM_INFO).setString("HTTP Save Check", "persisted"); }
            finally { api.endTransaction(tx, true); }
            assertEquals("saved", result(request("POST", "/programs/" + encoded + "/save", "{}"), 200).get("status").getAsString());
            assertEquals("unchanged", result(request("POST", "/program/save", "{}"), 200).get("status").getAsString());

            int busy = manual.startTransaction("user edit in progress");
            try {
                tx = api.startTransaction("more changes");
                try { api.getOptions(Program.PROGRAM_INFO).setString("HTTP Save Check", "second save"); }
                finally { api.endTransaction(tx, true); }
                JsonObject partial = result(request("POST", "/programs/saveall", "{}"), 207);
                assertEquals(1, partial.get("failed").getAsInt());
                assertEquals(1, partial.get("saved").getAsInt());
            } finally { manual.endTransaction(busy, false); }
            assertEquals(0, result(request("POST", "/programs/saveall", "{}"), 200).get("failed").getAsInt());

            result(request("POST", "/project/open", "{\"path\":\"/manual\"}"), 200);
            assertSame(manual, ProgramAccess.getCurrentProgram(tool));
            assertEquals(409, request("POST", "/analysis/run", "{}").statusCode());
            String guiComment = "{\"comment\":\"explicit GUI edit\"}";
            assertEquals(409, request("POST", "/memory/0x1000/comments/eol", guiComment).statusCode());
            result(request("POST", "/memory/0x1000/comments/eol?allowGui=true", guiComment), 200);
            assertEquals("GUI permission must not leak to the next HTTP request", 409,
                request("POST", "/memory/0x1000/comments/eol", guiComment).statusCode());
            assertEquals(409, request("DELETE", "/programs/check%3A%2Fmanual", "").statusCode());
            assertNotNull(project.getProjectData().getFile("/manual"));
            result(request("POST", "/program", "{\"programId\":\"" + id + "\"}"), 200);
            assertSame(api, ProgramAccess.getCurrentProgram(tool));
            assertSame(manual, gui.get());

            result(request("POST", "/programs", "{\"name\":\"delete_me\",\"languageId\":\"x86:LE:64:default\"}"), 201);
            result(request("DELETE", "/programs/check%3A%2Fdelete_me", ""), 200);
            assertNull(project.getProjectData().getFile("/delete_me"));
            assertSame(manual, gui.get());
            result(request("POST", "/program", "{\"programId\":\"current\"}"), 200);
            assertSame(manual, ProgramAccess.getCurrentProgram(tool));
            assertEquals(405, request("GET", "/program/save", "").statusCode());
            assertEquals(405, request("GET", "/programs/saveall", "").statusCode());
            assertEquals(400, request("POST", "/programs/not-an-id/save", "{}").statusCode());

            JsonObject copied = result(request("POST", "/programs/copy", "{\"sourceProgramId\":\"" + id +
                "\",\"name\":\"copy\",\"folder\":\"/copies\",\"open\":true}"), 201);
            assertTrue(copied.get("open").getAsBoolean());
            assertFalse(copied.get("activated").getAsBoolean());
            assertSame(manual, gui.get());

            ProgramAccess.select(tool, api);
            ProgramAccess.release(tool, api);
            assertNull("Closing the API target must not redirect writes to the user's tab", ProgramAccess.getCurrentProgram(tool));
        } finally {
            server.stop(0);
            ProgramAccess.dispose(tool);
            for (Program program : guiConsumers) program.release(tool);
            for (Program program : open) program.release(owner);
            project.close();
            Files.deleteIfExists(directory);
        }
    }
}
