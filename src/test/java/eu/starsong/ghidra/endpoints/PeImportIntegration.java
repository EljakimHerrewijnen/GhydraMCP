package eu.starsong.ghidra.endpoints;

import com.google.gson.*;
import com.sun.net.httpserver.HttpServer;
import ghidra.GhidraApplicationLayout;
import ghidra.base.project.GhidraProject;
import ghidra.framework.*;
import ghidra.framework.model.*;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Real PE loader and HTTP integration, isolated from user projects. */
public final class PeImportIntegration {
    private static void check(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
    private static HttpResponse<String> post(HttpClient client, URI uri, JsonObject body) throws Exception {
        return client.send(HttpRequest.newBuilder(uri).POST(HttpRequest.BodyPublishers.ofString(body.toString()))
            .header("Content-Type", "application/json").build(), HttpResponse.BodyHandlers.ofString());
    }
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])), new HeadlessGhidraApplicationConfiguration());
        Files.createDirectories(Path.of(args[1]));
        GhidraProject opened = GhidraProject.createProject(args[1], "PeImportTest", false);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            Project project = opened.getProject();
            new PeImportEndpoints(0, () -> project).registerEndpoints(server); server.start();
            HttpClient client = HttpClient.newHttpClient();
            URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/programs/import/pe");
            JsonArray cases = JsonParser.parseString(Files.readString(Path.of(args[2]))).getAsJsonArray();
            JsonObject first = null, second = null;
            int count = 0;
            for (JsonElement value : cases) {
                JsonObject item = value.getAsJsonObject();
                byte[] bytes = Files.readAllBytes(Path.of(item.get("source_path").getAsString()));
                JsonObject body = new JsonObject();
                body.addProperty("project", "PeImportTest"); body.addProperty("folder", "/imports");
                body.addProperty("name", "case-" + count++);
                body.addProperty("sha256", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)));
                body.addProperty("bytes", Base64.getEncoder().encodeToString(bytes)); body.add("metadata", item);
                var response = post(client, uri, body);
                check(response.statusCode() == 200, response.body());
                var result = JsonParser.parseString(response.body()).getAsJsonObject().getAsJsonObject("result");
                check(result.get("status").getAsString().equals("created"), "not created");
                check(result.get("mapped_bytes_verified").getAsBoolean(), "not verified");
                DomainFile file = project.getProjectData().getFile("/imports/" + body.get("name").getAsString());
                Object consumer = new Object();
                Program program = (Program) file.getReadOnlyDomainObject(consumer, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
                try {
                    check(program.getExecutableSHA256().equals(body.get("sha256").getAsString()), "original bytes hash lost");
                    check(program.getFunctionManager().getFunctionCount() > 0, "entry function missing");
                } finally { program.release(consumer); }
                response = post(client, uri, body);
                check(response.statusCode() == 200 && response.body().contains("unchanged"), response.body());
                if (first == null) first = body.deepCopy(); else if (second == null) second = body.deepCopy();
            }
            JsonObject bad = first.deepCopy(); bad.addProperty("name", "bad-hash"); bad.addProperty("sha256", "0".repeat(64));
            check(post(client, uri, bad).statusCode() == 400, "bad hash accepted");
            bad = first.deepCopy(); bad.addProperty("project", "WrongProject");
            check(post(client, uri, bad).statusCode() == 409, "wrong project accepted");
            bad = first.deepCopy(); bad.addProperty("folder", "/imports/../escape");
            check(post(client, uri, bad).statusCode() == 400, "path escape accepted");
            byte[] compressed = {31, -117, 8, 0}; bad = first.deepCopy(); bad.addProperty("name", "compressed");
            bad.addProperty("bytes", Base64.getEncoder().encodeToString(compressed));
            bad.addProperty("sha256", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(compressed)));
            check(post(client, uri, bad).statusCode() == 400, "compressed bytes accepted");
            bad = second.deepCopy(); bad.addProperty("name", first.get("name").getAsString());
            check(post(client, uri, bad).statusCode() == 409, "different existing bytes overwritten");
            check(project.getProjectData().getFolder("/imports").getFiles().length == count, "failed request left files");
            check(post(client, uri, first).body().contains("unchanged"), "conflict changed original");
            // Relocation must keep the actual database file and saved user analysis.
            DomainFile original = project.getProjectData().getFile("/imports/case-0");
            String originalID = original.getFileID();
            Object owner = new Object();
            Program edited = (Program) original.getDomainObject(owner, false, false, TaskMonitor.DUMMY);
            int tx = edited.startTransaction("User analysis sentinel");
            edited.getFunctionManager().getFunctions(true).next().setName("preserved_user_function", ghidra.program.model.symbol.SourceType.USER_DEFINED);
            edited.endTransaction(tx, true); edited.save("User analysis", TaskMonitor.DUMMY);
            URI moveURI = URI.create(uri.toString() + "/relocate");
            JsonObject move = first.deepCopy(); move.addProperty("source", "/imports/case-0");
            move.addProperty("folder", "/canonical/samples"); move.addProperty("file_id", originalID);
            check(post(client, moveURI, move).statusCode() == 409, "open program moved");
            edited.release(owner);
            JsonObject stale = move.deepCopy(); stale.addProperty("file_id", "wrong-id");
            check(post(client, moveURI, stale).statusCode() == 409, "stale identity accepted");
            move.remove("bytes"); // Use the immutable original input retained by Ghidra.
            var moved = post(client, moveURI, move);
            check(moved.statusCode() == 200, moved.body());
            check(project.getProjectData().getFile("/imports/case-0") == null, "source remains");
            DomainFile canonical = project.getProjectData().getFile("/canonical/samples/case-0");
            check(canonical.getFileID().equals(originalID), "file identity lost");
            Program saved = (Program) canonical.getReadOnlyDomainObject(owner, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
            try { check(saved.getFunctionManager().getFunctions(true).next().getName().equals("preserved_user_function"), "user analysis lost"); }
            finally { saved.release(owner); }
            check(post(client, moveURI, move).body().contains("unchanged"), "move rerun not idempotent");
            JsonObject collision = second.deepCopy(); collision.addProperty("source", "/imports/case-1");
            collision.addProperty("folder", "/canonical/samples"); collision.addProperty("name", "case-0");
            collision.addProperty("file_id", project.getProjectData().getFile("/imports/case-1").getFileID());
            check(post(client, moveURI, collision).statusCode() == 400, "rename accepted");
            project.getProjectData().getRootFolder().createFolder("empty").createFolder("child");
            URI pruneURI = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/project/folders/prune-empty");
            JsonObject prune = new JsonObject(); prune.addProperty("project", project.getName());
            prune.addProperty("path", "/empty"); prune.addProperty("recursive", true);
            check(post(client, pruneURI, prune).statusCode() == 200, "empty folder prune failed");
            check(project.getProjectData().getFolder("/empty") == null, "empty folder remains");
            prune.addProperty("path", "/canonical");
            check(post(client, pruneURI, prune).statusCode() == 200, "occupied folder check failed");
            check(project.getProjectData().getFile("/canonical/samples/case-0").getFileID().equals(originalID), "prune changed program");
            prune.addProperty("path", "/");
            check(post(client, pruneURI, prune).statusCode() == 400, "project root prune accepted");
            System.out.println("PASS " + count + " PE imports, saved-byte verification, idempotence, conflict, invalid-input rejection, relocation, analysis preservation and empty-folder pruning");
        } finally { server.stop(0); opened.close(); }
        System.exit(0); // Ghidra leaves application threads alive in standalone tests.
    }
}
