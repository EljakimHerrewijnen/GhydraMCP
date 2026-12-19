package eu.starsong.ghidra.util;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;
import eu.starsong.ghidra.endpoints.FunctionEndpoints;
import eu.starsong.ghidra.endpoints.ProgramEndpoints;
import ghidra.base.project.GhidraProject;
import ghidra.framework.model.DomainFile;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import org.junit.BeforeClass;
import org.junit.Test;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

import static org.junit.Assert.*;

/** Uses an isolated project and real ARM database; never accesses an active user project. */
public class FunctionAnnotationChecks {
    @BeforeClass public static void initialize() throws Exception { ProgramDatabaseChecks.initializeGhidra(); }

    @Test public void propertiesAndSignatureFlagsPersistThroughHttpAndSave() throws Exception {
        Path directory = Files.createTempDirectory("ghydra-function-check-");
        GhidraProject project = GhidraProject.createProject(directory.toString(), "check", true);
        Object consumer = new Object();
        Language language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("ARM:LE:32:Cortex"));
        Program program = new ProgramDB("firmware", language, language.getDefaultCompilerSpec(), consumer);
        HttpServer server = new ApiHttpServer(HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0));
        try {
            Address address = program.getAddressFactory().getAddress("1000");
            int tx = program.startTransaction("fixture");
            try {
                program.getMemory().createInitializedBlock("text", address, 16, (byte)0, TaskMonitor.DUMMY, false);
                Function function = program.getFunctionManager().createFunction("log_message", address,
                    new AddressSet(address, address.add(1)), SourceType.USER_DEFINED);
                function.setCallingConvention(program.getCompilerSpec().getDefaultCallingConvention().getName());
            } finally { program.endTransaction(tx, true); }
            new FunctionEndpoints(program, 0, null).registerEndpoints(server);
            new ProgramEndpoints(program, 0, null).registerEndpoints(server);
            server.start();
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            checkFunctionQueries(base);
            String convention = program.getFunctionManager().getFunctionAt(address).getCallingConventionName();

            JsonObject signature = result(request(base, "PATCH", "/functions/1000",
                "{\"signature\":\"int log_message(char * format, ...)\"}"), 200);
            assertTrue(signature.get("variadic").getAsBoolean());
            assertTrue(signature.get("signature").getAsString().contains("..."));
            assertEquals("Unspecified convention must not become unknown", convention,
                signature.get("callingConvention").getAsString());
            assertFalse(signature.get("externalEntryPoint").getAsBoolean());

            JsonObject properties = result(request(base, "PATCH", "/functions/1000/properties",
                "{\"external_entry_point\":true,\"calling_convention\":\"default\"}"), 200);
            assertTrue(properties.get("externalEntryPoint").getAsBoolean());
            assertTrue("Omitted varargs must be preserved", properties.get("variadic").getAsBoolean());
            assertFalse("Native entry is not an imported function", properties.get("isExternal").getAsBoolean());
            assertEquals(convention, properties.get("callingConvention").getAsString());

            for (String invalid : new String[] {
                "{\"external_entry_point\":false,\"variadic\":\"maybe\"}",
                "{\"external_entry_point\":false,\"variadic\":null}",
                "{\"external_entry_point\":false,\"variadic\":false,\"calling_convention\":\"invalid-convention\"}",
                "{\"external_entry_point\":false,\"typo\":true}", "{}"
            }) {
                HttpResponse<String> rejected = request(base, "PATCH", "/functions/1000/properties", invalid);
                assertEquals(rejected.body(), 400, rejected.statusCode());
                JsonObject unchanged = result(request(base, "GET", "/functions/1000", ""), 200);
                assertTrue(unchanged.get("externalEntryPoint").getAsBoolean());
                assertTrue(unchanged.get("variadic").getAsBoolean());
            }
            assertEquals(404, request(base, "PATCH", "/functions/2000/properties", "{\"variadic\":true}").statusCode());
            assertEquals(405, request(base, "POST", "/functions/1000/properties", "{\"variadic\":true}").statusCode());

            JsonObject fixed = result(request(base, "PATCH", "/functions/by-name/log_message",
                "{\"signature\":\"int log_message(char * format)\"}"), 200);
            assertFalse("Fixed signature must clear varargs", fixed.get("variadic").getAsBoolean());
            assertTrue(fixed.get("externalEntryPoint").getAsBoolean());
            JsonObject cleared = result(request(base, "PATCH", "/functions/by-name/log_message/properties",
                "{\"variadic\":true,\"external_entry_point\":false}"), 200);
            assertTrue(cleared.get("variadic").getAsBoolean());
            assertFalse(cleared.get("externalEntryPoint").getAsBoolean());
            result(request(base, "PATCH", "/functions/1000/properties", "{\"external_entry_point\":true}"), 200);

            DomainFile file = project.getRootFolder().createFile("firmware", program, TaskMonitor.DUMMY);
            server.stop(0);
            program.release(consumer);
            program = null;
            Program reopened = (Program)file.getDomainObject(consumer, false, false, TaskMonitor.DUMMY);
            try {
                Function function = reopened.getFunctionManager().getFunctionAt(address);
                assertTrue(function.hasVarArgs());
                assertTrue(reopened.getSymbolTable().isExternalEntryPoint(address));
                assertEquals(convention, function.getCallingConventionName());
                assertEquals("log_message", function.getName());
            } finally { reopened.release(consumer); }
        } finally {
            server.stop(0);
            if (program != null) program.release(consumer);
            project.close();
        }
    }

    private static void checkFunctionQueries(String base) throws Exception {
        var response = request(base, "GET", "/functions?name=log_message&offset=0&limit=1", "");
        assertEquals(response.body(), 200, response.statusCode());
        var page = JsonParser.parseString(response.body()).getAsJsonObject();
        assertTrue(page.get("success").getAsBoolean());
        assertTrue(page.has("id") && page.has("instance"));
        assertTrue(page.getAsJsonObject("_links").has("self"));
        assertEquals(1, page.get("size").getAsInt());
        assertEquals(1, page.get("limit").getAsInt());
        assertEquals(0, page.get("offset").getAsInt());
        assertEquals("log_message", page.getAsJsonArray("result").get(0).getAsJsonObject().get("name").getAsString());
        var variables = result(request(base, "GET", "/functions/by-name/log_message/variables", ""), 200);
        assertTrue(variables.get("variables").isJsonArray());
        for (String query : new String[] {"address=1000", "name=log_message"}) {
            var graph = result(request(base, "GET", "/analysis/callgraph?" + query, ""), 200);
            assertEquals("log_message", graph.get("root").getAsString());
            assertTrue(graph.get("nodes").isJsonArray());
            assertTrue(graph.get("edges").isJsonArray());
        }
    }

    private static HttpResponse<String> request(String base, String method, String path, String body) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(base + path))
            .timeout(Duration.ofSeconds(10)).header("Content-Type", "application/json")
            .method(method, HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static JsonObject result(HttpResponse<String> response, int status) {
        assertEquals(response.body(), status, response.statusCode());
        JsonObject object = JsonParser.parseString(response.body()).getAsJsonObject();
        assertTrue(response.body(), object.get("success").getAsBoolean());
        return object.getAsJsonObject("result");
    }
}
