package eu.starsong.ghidra.endpoints;

import com.google.gson.*;
import eu.starsong.ghidra.documents.*;
import eu.starsong.ghidra.util.DecompilerCache;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import java.math.BigInteger;
import ghidra.GhidraApplicationLayout;
import ghidra.base.project.GhidraProject;
import ghidra.framework.*;
import ghidra.framework.model.*;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.nio.file.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Standalone headless integration suite. Run with tests/run_binary_loader_integration.py. */
public final class BinaryLoaderIntegration {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("java.awt.headless", "true");
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        // JSON ContentHandlers are permanent Ghidra extension classes, not reloadable backend classes.
        Class<?> loaderType = Class.forName("eu.starsong.ghidra.reload.BackendClassLoader");
        var constructor = loaderType.getDeclaredConstructor(Path.class);
        constructor.setAccessible(true);
        try (var backendLoader = (java.net.URLClassLoader) constructor.newInstance(Path.of(args[3]))) {
            check(backendLoader.loadClass(JsonDocumentDB.class.getName()) == JsonDocumentDB.class,
                "Backend JSON document class was not delegated to the stable loader");
            check(backendLoader.loadClass("eu.starsong.ghidra.backend.GhydraBackend").getClassLoader() == backendLoader,
                "Backend implementation escaped its isolated artifact");
        }
        try (var jar = new java.util.jar.JarFile(args[3])) {
            check(jar.getJarEntry("eu/starsong/ghidra/documents/JsonDocumentDB.class") == null,
                "Stable JSON document class was duplicated in the backend JAR");
        }
        Path fixtures = Path.of(args[1]);
        Path projects = Path.of(args[2]);
        Files.createDirectories(projects);
        GhidraProject opened = GhidraProject.createProject(projects.toString(), "BinaryLoaderTest", false);
        String revision;
        int imported = 0;
        try {
            Project project = opened.getProject();
            ProjectDocumentsEndpoints documents = new ProjectDocumentsEndpoints(0, () -> project);
            JsonObject content = JsonParser.parseString(Files.readString(fixtures.resolve("device.json"))).getAsJsonObject();
            var saved = documents.document(project, "/firmware/device.json", content, null);
            revision = (String) saved.get("revision");
            check(project.getProjectData().getFile("/firmware/device.json").getContentType()
                .equals(JsonDocumentContentHandler.CONTENT_TYPE), "Document must not be a Program");
            check(saved.get("content").toString().contains("null"), "Explicit null bases lost");
            try {
                documents.document(project, "/firmware/device.json", content, null);
                throw new AssertionError("Replacement without revision accepted");
            } catch (ProjectDocumentsEndpoints.ApiException expected) {
                check(expected.code.equals("REVISION_CONFLICT"), "Wrong conflict code");
            }
            content.addProperty("manual_note", "preserve firmware corrections");
            saved = documents.document(project, "/firmware/device.json", content, revision);
            revision = (String) saved.get("revision");
            JsonArray cases = JsonParser.parseString(Files.readString(fixtures.resolve("imports.json"))).getAsJsonArray();
            checkHttp(project, fixtures, cases.get(0).getAsJsonObject());
            for (JsonElement element : cases) {
                JsonObject item = element.getAsJsonObject();
                JsonObject descriptor = item.getAsJsonObject("descriptor");
                String folder = item.get("folder").getAsString();
                byte[] bytes = Files.readAllBytes(fixtures.resolve(item.get("bytes_file").getAsString()));
                String fp = item.get("fingerprint").getAsString();
                JsonObject record = BinaryImportEndpoints.importProgram(project, folder, descriptor, bytes, fp, false, null);
                String id = record.get("program_id").getAsString();
                check(BinaryImportEndpoints.readImport(project, id).get("fingerprint").getAsString().equals(fp), "Import record not saved");
                DomainFile file = project.getProjectData().getFile(id.substring(id.indexOf(':')+1));
                Object consumer = new Object();
                Program program = (Program) file.getReadOnlyDomainObject(consumer, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
                try {
                    long base = Long.parseUnsignedLong(descriptor.get("image_base").getAsString().substring(2),16);
                    check(program.getImageBase().getOffset() == base, "Incorrect image base");
                    check(record.get("source_sha256").equals(descriptor.get("source_sha256")), "Source hash differs");
                    check(record.get("runtime").equals(descriptor.get("runtime")), "Runtime metadata differs");
                    check(record.get("address_view").equals(descriptor.get("address_view")), "Analysis view differs");
                    for (JsonElement context : descriptor.getAsJsonArray("memory")) {
                        JsonObject expected = context.getAsJsonObject();
                        var address = program.getAddressFactory().getDefaultAddressSpace().getAddress(
                            Long.parseUnsignedLong(expected.get("address").getAsString().substring(2),16));
                        var block = program.getMemory().getBlock(address);
                        check(block != null && block.getStart().equals(address), "Context address differs");
                        check(block.getSize() == Long.parseLong(expected.get("size").getAsString().substring(2),16), "Context size differs");
                        check(!block.isInitialized(), "Context unexpectedly contains bytes");
                        check(block.isRead() == expected.get("readable").getAsBoolean()
                            && block.isWrite() == expected.get("writable").getAsBoolean()
                            && block.isExecute() == expected.get("executable").getAsBoolean(), "Context permissions differ");
                    }
                    if (descriptor.get("format").getAsString().equals("raw")) {
                        byte[] actual = new byte[bytes.length];
                        program.getMemory().getBytes(program.getImageBase(), actual);
                        check(Arrays.equals(actual, bytes), "Raw image bytes differ");
                    }
                    if (item.has("expected_language")) {
                        check(program.getLanguageID().toString().equals(item.get("expected_language").getAsString()),
                            "Explicit ELF language was not honored");
                        var entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(
                            Long.parseUnsignedLong(item.get("expected_thumb_entry").getAsString().substring(2), 16));
                        check(program.getSymbolTable().isExternalEntryPoint(entry), "Thumb entry was not normalized");
                        check(BigInteger.ONE.equals(program.getProgramContext().getValue(program.getRegister("TMode"), entry, false)),
                            "Cortex entry does not have Thumb context");
                        int tx = program.startTransaction("Verify Cortex Thumb disassembly");
                        try {
                            check(new DisassembleCommand(entry, null, true).applyTo(program), "Thumb disassembly failed");
                            var instruction = program.getListing().getInstructionAt(entry);
                            check(instruction != null, "Cortex Thumb reset did not disassemble");
                            if (item.has("expected_mnemonic")) {
                                check(instruction.getMnemonicString().equalsIgnoreCase(item.get("expected_mnemonic").getAsString()),
                                    "Cortex entry did not decode the expected Thumb instruction");
                            }
                        } finally { program.endTransaction(tx, false); }
                    }
                    if (item.has("check_elf_bytes")) {
                        for (JsonElement loadSegment : descriptor.getAsJsonObject("image").getAsJsonArray("segments")) {
                            JsonObject segment = loadSegment.getAsJsonObject();
                            int offset = Integer.parseInt(segment.get("file_offset").getAsString().substring(2), 16);
                            int size = Integer.parseInt(segment.get("file_size").getAsString().substring(2), 16);
                            var start = program.getAddressFactory().getDefaultAddressSpace().getAddress(
                                Long.parseUnsignedLong(segment.get("address").getAsString().substring(2), 16));
                            byte[] actual = new byte[size];
                            program.getMemory().getBytes(start, actual);
                            check(Arrays.equals(actual, Arrays.copyOfRange(bytes, offset, offset + size)),
                                "ELF segment bytes changed during import");
                        }
                    }
                    if (item.has("relocation_offset")) {
                        long offset = Long.parseLong(item.get("relocation_offset").getAsString().substring(2),16);
                        long relocated = program.getMemory().getLong(program.getImageBase().add(offset));
                        check(relocated == base + 0x100, "AArch64 relative relocation was not applied");
                    }
                } finally { program.release(consumer); }
                if (descriptor.has("language_override")) {
                    for (String wrong : List.of("AARCH64:LE:64:v8A", "ARM:BE:32:v8", "x86:LE:32:default", "missing:language")) {
                        JsonObject invalidLanguage = descriptor.deepCopy();
                        invalidLanguage.addProperty("name", "incompatible-language.elf");
                        invalidLanguage.addProperty("language_override", wrong);
                        invalidLanguage.addProperty("language", wrong);
                        invalidLanguage.getAsJsonObject("image").addProperty("language", wrong);
                        try {
                            BinaryImportEndpoints.importProgram(project, folder, invalidLanguage, bytes, fp, false, null);
                            throw new AssertionError("Incompatible ELF language accepted: " + wrong);
                        } catch (IllegalArgumentException expected) {
                            check(project.getProjectData().getFile(folder + "/incompatible-language.elf") == null,
                                "Rejected language published a program");
                        }
                    }
                    for (String field : List.of("elf_machine", "elf_class")) {
                        JsonObject invalidHeader = descriptor.deepCopy();
                        invalidHeader.addProperty("name", "incompatible-header.elf");
                        invalidHeader.getAsJsonObject("image").addProperty(field, field.equals("elf_machine") ? 183 : 2);
                        try {
                            BinaryImportEndpoints.importProgram(project, folder, invalidHeader, bytes, fp, false, null);
                            throw new AssertionError("ELF metadata/header mismatch accepted: " + field);
                        } catch (IllegalArgumentException expected) {
                            check(project.getProjectData().getFile(folder + "/incompatible-header.elf") == null,
                                "Rejected ELF metadata published a program");
                        }
                    }
                    JsonObject noOverride = descriptor.deepCopy();
                    noOverride.remove("language_override");
                    try (var provider = new ghidra.app.util.bin.ByteArrayProvider("default.elf", bytes)) {
                        check(BinaryImportEndpoints.loadSpecChooser("elf", noOverride, provider)
                            == ghidra.app.util.importer.LoadSpecChooser.CHOOSE_THE_FIRST_PREFERRED,
                            "Absent override changed existing ELF selection");
                    }
                }
                try {
                    BinaryImportEndpoints.importProgram(project, folder, descriptor, bytes, fp, false, null);
                    throw new AssertionError("Existing program silently replaced");
                } catch (ProjectDocumentsEndpoints.ApiException expected) {
                    check(expected.code.equals("ALREADY_EXISTS"), "Wrong existing-program code");
                }
                // Failure after native loading must not publish a replacement or a staging file.
                JsonObject invalid = descriptor.deepCopy();
                JsonObject overlap = new JsonObject();
                overlap.addProperty("name", "overlap"); overlap.addProperty("address", descriptor.get("image_base").getAsString());
                overlap.addProperty("size", "0x10"); overlap.addProperty("readable", true);
                overlap.addProperty("writable", true); overlap.addProperty("executable", false);
                invalid.getAsJsonArray("memory").add(overlap);
                try {
                    BinaryImportEndpoints.importProgram(project, folder, invalid, bytes, fp, true, null);
                    throw new AssertionError("Overlapping context accepted");
                } catch (IllegalArgumentException expected) {
                    check(BinaryImportEndpoints.readImport(project,id).get("fingerprint").getAsString().equals(fp), "Failed overwrite lost previous program");
                }
                invalid.addProperty("name", "failed-new-import.bin");
                try {
                    BinaryImportEndpoints.importProgram(project, folder, invalid, bytes, fp, false, null);
                    throw new AssertionError("Invalid new import accepted");
                } catch (IllegalArgumentException expected) {
                    check(project.getProjectData().getFile(folder + "/failed-new-import.bin") == null,
                        "Failed import published a program");
                }
                BinaryImportEndpoints.importProgram(project, folder, descriptor, bytes, fp, true, null);
                for (DomainFile f : project.getProjectData().getFolder(folder).getFiles()) {
                    check(!f.getName().startsWith("__binary_"), "Staging/backup file left after import");
                }
                imported++;
            }
        } finally { opened.close(); }
        opened = GhidraProject.openProject(projects.toString(), "BinaryLoaderTest", true);
        try {
            var saved = new ProjectDocumentsEndpoints(0, () -> null).document(opened.getProject(), "/firmware/device.json", null, null);
            check(revision.equals(saved.get("revision")), "Document changed across project reopen");
            check(saved.get("content").toString().contains("preserve firmware corrections"), "Document edit not persistent");
        } finally { opened.close(); }
        System.out.println("PASS: HTTP documents/imports, JSON persistence/CAS, " + imported + " raw/ELF imports, read-back, relocation, overwrite and failed-import rollback");
        System.exit(0);
    }

    private static JsonObject request(HttpClient client, String base, String method, String path,
            JsonObject body, int expectedStatus) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path));
        request.header("Content-Type", "application/json");
        request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
            : HttpRequest.BodyPublishers.ofString(body.toString()));
        HttpResponse<String> response = client.send(request.build(), HttpResponse.BodyHandlers.ofString());
        check(response.statusCode() == expectedStatus, method + " " + path + ": " + response.body());
        return JsonParser.parseString(response.body()).getAsJsonObject();
    }

    private static void checkHttp(Project project, Path fixtures, JsonObject item) throws Exception {
        var server = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        new ProjectDocumentsEndpoints(port, () -> project).registerEndpoints(server);
        new BinaryImportEndpoints(port, () -> project, () -> null).registerEndpoints(server);
        new AutomationEndpoints(null, port, null, new DecompilerCache()).registerEndpoints(server);
        server.start();
        try (HttpClient client = HttpClient.newHttpClient()) {
            String base = "http://127.0.0.1:" + port;
            JsonObject features = request(client, base, "GET", "/capabilities", null, 200)
                .getAsJsonObject("result").getAsJsonObject("features");
            for (String capability : List.of("project_json_documents", "saved_binary_import", "elf_language_override")) {
                check(features.get(capability).getAsBoolean(), "Missing import capability: " + capability);
            }
            request(client, base, "GET", "/project/documents?path=/http/device.json", null, 404);
            JsonObject content = new JsonObject(); content.add("unknown_base", JsonNull.INSTANCE);
            JsonObject body = new JsonObject(); body.addProperty("path", "/http/device.json");
            body.add("content", content); body.add("expected_revision", JsonNull.INSTANCE);
            JsonObject result = request(client, base, "PUT", "/project/documents", body, 200).getAsJsonObject("result");
            check(result.getAsJsonObject("content").has("unknown_base")
                && result.getAsJsonObject("content").get("unknown_base").isJsonNull(), "HTTP dropped null base");
            JsonObject read = request(client, base, "GET", "/project/documents?path=/http/device.json", null, 200).getAsJsonObject("result");
            check(read.equals(result), "HTTP document round trip changed content/revision");
            request(client, base, "PUT", "/project/documents", body, 409);
            body.add("expected_revision", result.get("revision"));
            content.addProperty("corrected_base", "0x0");
            request(client, base, "PUT", "/project/documents", body, 200);
            JsonObject importBody = new JsonObject();
            importBody.addProperty("folder", "/http/samples");
            importBody.add("descriptor", item.get("descriptor"));
            importBody.add("fingerprint", item.get("fingerprint"));
            importBody.addProperty("bytes", Base64.getEncoder().encodeToString(
                Files.readAllBytes(fixtures.resolve(item.get("bytes_file").getAsString()))));
            JsonObject imported = request(client, base, "POST", "/programs/import", importBody, 200).getAsJsonObject("result");
            String id = imported.get("program_id").getAsString();
            JsonObject stored = request(client, base, "GET", "/programs/import?programId="
                + URLEncoder.encode(id, StandardCharsets.UTF_8), null, 200).getAsJsonObject("result");
            check(stored.equals(imported), "HTTP import record not persisted");
            request(client, base, "POST", "/programs/import", importBody, 409);
            importBody.addProperty("overwrite", true);
            JsonObject unmapped = item.getAsJsonObject("descriptor").deepCopy();
            unmapped.getAsJsonObject("runtime").add(unmapped.get("address_view").getAsString() + "_base", JsonNull.INSTANCE);
            importBody.add("descriptor", unmapped);
            request(client, base, "POST", "/programs/import", importBody, 400);
            importBody.add("descriptor", item.get("descriptor"));
            importBody.addProperty("bytes", "invalid base64");
            request(client, base, "POST", "/programs/import", importBody, 400);
            check(BinaryImportEndpoints.readImport(project, id).equals(imported), "Invalid HTTP import changed saved program");
        } finally { server.stop(0); }
    }
}
