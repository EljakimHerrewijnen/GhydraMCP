package eu.starsong.ghidra.endpoints;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import eu.starsong.ghidra.api.ResponseBuilder;
import eu.starsong.ghidra.util.HttpUtil;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.*;
import ghidra.app.util.opinion.*;
import ghidra.framework.model.*;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.function.Supplier;

/** Save extracted AArch64 PE executables without changing GUI tabs or existing programs. */
public final class PeImportEndpoints extends AbstractEndpoint {
    private static final String OPTIONS = "PE Import";
    private final PluginTool tool;
    private final Supplier<Project> projects;

    public PeImportEndpoints(Program program, int port, PluginTool tool) {
        super(program, port); this.tool = tool; this.projects = tool::getProject;
    }
    PeImportEndpoints(int port, Supplier<Project> projects) {
        super(null, port); this.tool = null; this.projects = projects;
    }
    @Override protected PluginTool getTool() { return tool; }
    @Override protected boolean requiresProgram() { return false; }
    @Override public void registerEndpoints(HttpServer server) {
        server.createContext("/programs/import/pe", this::handleImport);
        server.createContext("/programs/import/pe/relocate", this::handleRelocate);
        server.createContext("/project/folders/prune-empty", this::handlePruneEmpty);
    }
    private void handleImport(HttpExchange exchange) throws IOException {
        try {
            if (!exchange.getRequestMethod().equals("POST")) {
                sendErrorResponse(exchange, 405, "Use POST", "METHOD_NOT_ALLOWED"); return;
            }
            Project project = projects.get();
            if (project == null) { sendErrorResponse(exchange, 503, "Open a project first", "NO_PROJECT_OPEN"); return; }
            JsonObject request = JsonParser.parseString(new String(exchange.getRequestBody().readAllBytes(),
                StandardCharsets.UTF_8)).getAsJsonObject();
            JsonObject result;
            // File notifications are handled by Ghidra. Import work stays off the Swing event thread.
            synchronized (project.getProjectData()) { result = importPe(project, request); }
            HttpUtil.sendJsonResponse(exchange, new ResponseBuilder(exchange, port).success(true).result(result).build(), 200, port);
        } catch (Conflict exception) {
            sendErrorResponse(exchange, 409, exception.getMessage(), "IMPORT_CONFLICT");
        } catch (IllegalArgumentException | IndexOutOfBoundsException | NullPointerException exception) {
            sendErrorResponse(exchange, 400, exception.toString(), "INVALID_PE_IMPORT");
        } catch (Exception exception) {
            sendErrorResponse(exchange, 500, exception.toString(), "PE_IMPORT_ERROR");
        }
    }
    private void handlePruneEmpty(HttpExchange exchange) throws IOException {
        try {
            if (!exchange.getRequestMethod().equals("POST")) {
                sendErrorResponse(exchange, 405, "Use POST", "METHOD_NOT_ALLOWED"); return;
            }
            JsonObject request = JsonParser.parseString(new String(exchange.getRequestBody().readAllBytes(),
                StandardCharsets.UTF_8)).getAsJsonObject();
            Project project = projects.get();
            if (project == null || !project.getName().equals(field(request, "project"))) throw new Conflict("Unexpected open project");
            String path = folder(field(request, "path"));
            if (path.equals("/")) throw new IllegalArgumentException("Project root cannot be pruned");
            boolean recursive = request.has("recursive") && request.get("recursive").getAsBoolean();
            JsonArray removed = new JsonArray();
            synchronized (project.getProjectData()) {
                pruneEmpty(project.getProjectData().getFolder(path), recursive, removed);
            }
            JsonObject result = new JsonObject(); result.add("removed", removed);
            HttpUtil.sendJsonResponse(exchange, new ResponseBuilder(exchange, port).success(true).result(result).build(), 200, port);
        } catch (Conflict exception) {
            sendErrorResponse(exchange, 409, exception.getMessage(), "PROJECT_CONFLICT");
        } catch (IllegalArgumentException | NullPointerException exception) {
            sendErrorResponse(exchange, 400, exception.toString(), "INVALID_FOLDER");
        } catch (Exception exception) {
            sendErrorResponse(exchange, 500, exception.toString(), "FOLDER_PRUNE_ERROR");
        }
    }
    private static void pruneEmpty(DomainFolder folder, boolean recursive, JsonArray removed) throws IOException {
        if (folder == null) return;
        if (recursive) for (DomainFolder child : folder.getFolders()) pruneEmpty(child, true, removed);
        if (folder.getFiles().length == 0 && folder.getFolders().length == 0) {
            String path = folder.getPathname(); folder.delete(); removed.add(path);
        }
    }
    private void handleRelocate(HttpExchange exchange) throws IOException {
        try {
            if (!exchange.getRequestMethod().equals("POST")) {
                sendErrorResponse(exchange, 405, "Use POST", "METHOD_NOT_ALLOWED"); return;
            }
            Project project = projects.get();
            if (project == null) throw new Conflict("Open a project first");
            JsonObject request = JsonParser.parseString(new String(exchange.getRequestBody().readAllBytes(),
                StandardCharsets.UTF_8)).getAsJsonObject();
            JsonObject result;
            synchronized (project.getProjectData()) { result = relocatePe(project, request); }
            HttpUtil.sendJsonResponse(exchange, new ResponseBuilder(exchange, port).success(true).result(result).build(), 200, port);
        } catch (Conflict exception) {
            sendErrorResponse(exchange, 409, exception.getMessage(), "RELOCATION_CONFLICT");
        } catch (IllegalArgumentException | IndexOutOfBoundsException | NullPointerException exception) {
            sendErrorResponse(exchange, 400, exception.toString(), "INVALID_RELOCATION");
        } catch (Exception exception) {
            sendErrorResponse(exchange, 500, exception.toString(), "RELOCATION_ERROR");
        }
    }
    static JsonObject relocatePe(Project project, JsonObject request) throws Exception {
        if (!project.getName().equals(field(request, "project"))) throw new Conflict("Unexpected open project");
        String sourcePath = folder(field(request, "source"));
        String directory = folder(field(request, "folder"));
        String filename = name(field(request, "name"));
        if (!sourcePath.endsWith("/" + filename)) throw new IllegalArgumentException("Relocation must preserve the filename");
        String target = directory.equals("/") ? "/" + filename : directory + "/" + filename;
        if (target.equals(sourcePath)) throw new IllegalArgumentException("Source and destination are identical");
        ProjectData data = project.getProjectData();
        DomainFile source = data.getFile(sourcePath), destination = data.getFile(target);
        boolean resumed = source == null;
        if (source != null && destination != null) throw new Conflict("Destination exists; both programs preserved");
        DomainFile file = source != null ? source : destination;
        if (file == null) throw new Conflict("Source is missing");
        if (!file.getFileID().equals(field(request, "file_id"))) throw new Conflict("File identity changed");
        if (file.isOpen() || file.isChanged()) throw new Conflict("Open or modified program preserved; close it before relocation");
        byte[] bytes;
        if (request.has("bytes")) {
            bytes = Base64.getDecoder().decode(field(request, "bytes"));
        } else {
            Object reader = new Object();
            Program saved = (Program) file.getReadOnlyDomainObject(reader, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
            try {
                var originals = saved.getMemory().getAllFileBytes();
                if (originals.size() != 1) throw new Conflict("Provide original bytes for this program");
                var original = originals.get(0);
                if (original.getSize() <= 0 || original.getSize() > 64 * 1024 * 1024 || original.getFileOffset() != 0)
                    throw new Conflict("Original file bytes unavailable or too large");
                bytes = new byte[(int) original.getSize()];
                if (original.getOriginalBytes(0, bytes) != bytes.length) throw new IOException("Incomplete original bytes");
            } finally { saved.release(reader); }
        }
        String hash = sha256(bytes);
        if (!hash.equals(field(request, "sha256"))) throw new IllegalArgumentException("SHA-256 mismatch");
        Image image = parse(bytes);
        JsonObject record = verifySaved(file, image, bytes, hash);
        if (source != null) {
            DomainFolder parent = data.getRootFolder();
            if (!directory.equals("/")) for (String part : directory.substring(1).split("/")) {
                DomainFolder next = parent.getFolder(part);
                parent = next == null ? parent.createFolder(part) : next;
            }
            file = source.moveTo(parent);
        }
        if (!file.getFileID().equals(field(request, "file_id"))) throw new IOException("Moved file identity changed");
        Object consumer = new Object();
        Program program = (Program) file.getDomainObject(consumer, false, false, TaskMonitor.DUMMY);
        try {
            JsonObject updated = record.deepCopy();
            updated.addProperty("program_id", project.getName() + ":" + target);
            updated.addProperty("relocated_from", sourcePath);
            if (request.has("metadata")) updated.add("metadata", request.get("metadata").deepCopy());
            if (!updated.equals(record)) {
                int tx = program.startTransaction("Update import location and provenance");
                boolean commit = false;
                try { program.getOptions(OPTIONS).setString("record", updated.toString()); commit = true; }
                finally { program.endTransaction(tx, commit); }
                program.save("Relocate saved PE program", TaskMonitor.DUMMY);
            }
        } finally { program.release(consumer); }
        record = verifySaved(file, image, bytes, hash);
        record.addProperty("status", resumed ? "unchanged" : "moved");
        record.addProperty("file_id", file.getFileID());
        record.addProperty("mapped_bytes_verified", true);
        return record;
    }
    static final class Conflict extends IOException { Conflict(String message) { super(message); } }
    private record Section(String name, long rva, int offset, int size) {}
    private record Image(long base, long entry, int headers, List<Section> sections) {}

    private static String field(JsonObject object, String key) { return object.get(key).getAsString(); }
    private static String name(String value) {
        if (value.isBlank() || value.equals(".") || value.equals("..") || value.contains("/")
                || value.contains("\\") || value.contains(":") || value.indexOf(0) >= 0)
            throw new IllegalArgumentException("Invalid name");
        return value;
    }
    private static String folder(String value) {
        if (!value.startsWith("/")) throw new IllegalArgumentException("Expected absolute project folder");
        if (!value.equals("/")) for (String part : value.substring(1).split("/", -1)) name(part);
        return value;
    }
    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
    private static Image parse(byte[] bytes) {
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if (bytes.length < 64 || b.getShort(0) != 0x5a4d) throw new IllegalArgumentException("Not an extracted PE image");
        int pe = b.getInt(0x3c);
        if (pe < 0 || pe > bytes.length - 264 || b.getInt(pe) != 0x4550
                || Short.toUnsignedInt(b.getShort(pe + 4)) != 0xaa64 || b.getShort(pe + 24) != 0x20b)
            throw new IllegalArgumentException("Expected AArch64 PE32+");
        int optional = Short.toUnsignedInt(b.getShort(pe + 20));
        if (optional < 240 || pe + 24L + optional > bytes.length) throw new IllegalArgumentException("Truncated PE header");
        int headers = b.getInt(pe + 24 + 60);
        int count = Short.toUnsignedInt(b.getShort(pe + 6));
        long table = pe + 24L + optional;
        if (headers < table + count * 40L || headers > bytes.length) throw new IllegalArgumentException("Invalid headers size");
        List<Section> sections = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            int pos = (int) table + i * 40, size = b.getInt(pos + 16), offset = b.getInt(pos + 20);
            if (size < 0 || offset < 0 || offset > bytes.length - size) throw new IllegalArgumentException("Truncated PE section");
            String sectionName = new String(bytes, pos, 8, StandardCharsets.US_ASCII).replace("\0", "");
            sections.add(new Section(sectionName, Integer.toUnsignedLong(b.getInt(pos + 12)), offset, size));
        }
        return new Image(b.getLong(pe + 24 + 24), Integer.toUnsignedLong(b.getInt(pe + 24 + 16)), headers, sections);
    }
    private static void compare(Program program, Address address, byte[] bytes, int offset, int size) throws Exception {
        byte[] actual = new byte[size];
        if (program.getMemory().getBytes(address, actual) != size
                || !Arrays.equals(actual, Arrays.copyOfRange(bytes, offset, offset + size)))
            throw new IOException("Mapped bytes differ at " + address);
    }
    private static void verify(Program program, Image image, byte[] bytes) throws Exception {
        if (!program.getExecutableFormat().equals("Portable Executable (PE)")
                || !program.getLanguageID().toString().equals("AARCH64:LE:64:v8A")
                || program.getImageBase().getOffset() != image.base()) throw new IOException("Incorrect PE mapping");
        Address base = program.getImageBase();
        compare(program, base, bytes, 0, image.headers());
        for (Section section : image.sections()) {
            if (section.size() == 0) continue;
            Address address = base.add(section.rva());
            compare(program, address, bytes, section.offset(), section.size());
            var block = program.getMemory().getBlock(address);
            if (block == null || !block.isRead() || (section.name().equals(".text") && !block.isExecute()))
                throw new IOException("Incorrect PE permissions");
        }
        if (!program.getSymbolTable().isExternalEntryPoint(base.add(image.entry()))) throw new IOException("PE entry missing");
    }
    private static JsonObject verifySaved(DomainFile file, Image image, byte[] bytes, String hash) throws Exception {
        Object consumer = new Object();
        if (!"Program".equals(file.getContentType())) throw new Conflict("Destination is not a Program");
        Program program = (Program) file.getReadOnlyDomainObject(consumer, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
        try {
            String value = program.getOptions(OPTIONS).getString("record", null);
            if (value == null) throw new Conflict("Existing unmanaged program preserved");
            JsonObject record = JsonParser.parseString(value).getAsJsonObject();
            if (!field(record, "sha256").equals(hash)) throw new Conflict("Existing different bytes preserved");
            verify(program, image, bytes);
            return record;
        } finally { program.release(consumer); }
    }
    static JsonObject importPe(Project project, JsonObject request) throws Exception {
        if (!project.getName().equals(field(request, "project"))) throw new Conflict("Unexpected open project");
        String directory = folder(field(request, "folder")), filename = name(field(request, "name"));
        String target = directory.equals("/") ? "/" + filename : directory + "/" + filename;
        byte[] bytes = Base64.getDecoder().decode(field(request, "bytes"));
        String hash = sha256(bytes);
        if (!hash.equals(field(request, "sha256"))) throw new IllegalArgumentException("SHA-256 mismatch");
        Image image = parse(bytes);
        DomainFile existing = project.getProjectData().getFile(target);
        if (existing != null) {
            JsonObject record = verifySaved(existing, image, bytes, hash);
            record.addProperty("status", "unchanged"); record.addProperty("mapped_bytes_verified", true);
            return record;
        }
        Object consumer = new Object();
        LoadResults<Program> loaded = null;
        DomainFile staged = null;
        JsonObject record = new JsonObject();
        record.addProperty("program_id", project.getName() + ":" + target);
        record.addProperty("sha256", hash);
        record.addProperty("address_basis", "PE preferred base; runtime placement unverified");
        if (request.has("metadata")) record.add("metadata", request.get("metadata").deepCopy());
        try (ByteArrayProvider provider = new ByteArrayProvider(filename, bytes)) {
            loaded = AutoImporter.importFresh(provider, null, directory, consumer, new MessageLog(), TaskMonitor.DUMMY,
                loader -> loader instanceof PeLoader, LoadSpecChooser.CHOOSE_THE_FIRST_PREFERRED, filename,
                (options, addressFactory) -> {
                    for (var option : options)
                        if (option.getName().equals(AbstractLibrarySupportLoader.LOAD_LIBRARY_OPTION_NAME)
                                || option.getName().equals(AbstractLibrarySupportLoader.LINK_EXISTING_OPTION_NAME)) option.setValue(false);
                    return options;
                });
            int count = 0; for (var ignored : loaded) count++;
            if (count != 1) throw new IOException("PE import produced unexpected additional programs");
            Program program = loaded.getPrimaryDomainObject();
            verify(program, image, bytes);
            int transaction = program.startTransaction("Record PE provenance and entry point");
            boolean commit = false;
            try {
                FlatProgramAPI api = new FlatProgramAPI(program, TaskMonitor.DUMMY);
                Address entry = program.getImageBase().add(image.entry());
                api.disassemble(entry); api.createFunction(entry, null);
                record.addProperty("language_id", program.getLanguageID().toString());
                record.addProperty("image_base", "0x" + Long.toUnsignedString(image.base(), 16));
                record.addProperty("entry_point", entry.toString());
                record.addProperty("entry_functions", program.getFunctionManager().getFunctionCount());
                record.addProperty("auto_analysis", false);
                program.getOptions(OPTIONS).setString("record", record.toString());
                commit = true;
            } finally { program.endTransaction(transaction, commit); }
            DomainFolder destination = project.getProjectData().getRootFolder();
            if (!directory.equals("/")) for (String part : directory.substring(1).split("/")) {
                DomainFolder next = destination.getFolder(part);
                destination = next == null ? destination.createFolder(part) : next;
            }
            staged = destination.createFile("__pe_import_" + UUID.randomUUID().toString().replace("-", ""), program, TaskMonitor.DUMMY);
            loaded.release(consumer); loaded = null;
            verifySaved(staged, image, bytes, hash);
            staged.setName(filename); staged = null;
            record.addProperty("status", "created"); record.addProperty("mapped_bytes_verified", true);
            return record;
        } finally {
            if (loaded != null) loaded.release(consumer);
            if (staged != null) staged.delete();
        }
    }
}
