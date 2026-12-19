package eu.starsong.ghidra.endpoints;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import eu.starsong.ghidra.api.ResponseBuilder;
import ghidra.app.services.ProgramManager;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.format.elf.ElfHeader;
import ghidra.app.util.bin.format.elf.ElfException;
import ghidra.app.util.importer.*;
import ghidra.app.util.opinion.*;
import ghidra.framework.model.*;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.*;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.function.Supplier;
import static eu.starsong.ghidra.endpoints.ProjectDocumentsEndpoints.*;

/** Saved binary imports, independent of the tool's current program. */
public final class BinaryImportEndpoints extends AbstractEndpoint {
    private static final String OPTIONS = "Binary Import";
    private final PluginTool tool;
    private final Supplier<Project> projects;
    private final Supplier<ProgramManager> managers;

    public BinaryImportEndpoints(Program program, int port, PluginTool tool) {
        super(program, port); this.tool = tool;
        this.projects = tool::getProject;
        this.managers = () -> tool.getService(ProgramManager.class);
    }
    BinaryImportEndpoints(int port, Supplier<Project> projects, Supplier<ProgramManager> managers) {
        super(null, port); this.tool = null;
        this.projects = projects;
        this.managers = managers;
    }
    @Override protected PluginTool getTool() { return tool; }
    @Override protected boolean requiresProgram() { return false; }
    @Override public void registerEndpoints(HttpServer server) {
        server.createContext("/programs/import", this::handleImport);
    }

    private void handleImport(HttpExchange exchange) throws IOException {
        try {
            Project project = projects.get();
            if (project == null) throw new ApiException(503, "NO_PROJECT_OPEN", "Open a project first");
            JsonObject result;
            if (exchange.getRequestMethod().equals("GET")) {
                String id = parseQueryParams(exchange).get("programId");
                result = onSwing(() -> readImport(project, id));
            } else if (exchange.getRequestMethod().equals("POST")) {
                JsonObject body = JsonParser.parseString(new String(exchange.getRequestBody().readAllBytes(),
                    StandardCharsets.UTF_8)).getAsJsonObject();
                String folder = validPath(body.get("folder").getAsString(), true);
                JsonObject descriptor = body.getAsJsonObject("descriptor");
                byte[] bytes = Base64.getDecoder().decode(body.get("bytes").getAsString());
                String fingerprint = body.get("fingerprint").getAsString();
                boolean overwrite = body.has("overwrite") && body.get("overwrite").getAsBoolean();
                result = onSwing(() -> {
                    synchronized (project.getProjectData()) {
                        return importProgram(project, folder, descriptor, bytes, fingerprint, overwrite,
                            managers.get());
                    }
                });
            } else {
                throw new ApiException(405, "METHOD_NOT_ALLOWED", "Use GET or POST");
            }
            sendDocumentResponse(exchange, result, port);
        } catch (ApiException exception) {
            sendErrorResponse(exchange, exception.status, exception.getMessage(), exception.code);
        } catch (IllegalArgumentException | IllegalStateException | NullPointerException exception) {
            sendErrorResponse(exchange, 400, exception.getMessage(), "INVALID_IMPORT");
        } catch (Exception exception) {
            sendErrorResponse(exchange, 500, exception.toString(), "IMPORT_ERROR");
        }
    }

    static boolean isProgram(DomainFile file) {
        String type = file.getContentType();
        return "Program".equals(type) || Program.class.getName().equals(type);
    }

    static JsonObject readImport(Project project, String id) throws Exception {
        String prefix = project.getName() + ":";
        if (id == null || !id.startsWith(prefix)) throw new IllegalArgumentException("Invalid project program id");
        String path = validPath(id.substring(prefix.length()), false);
        DomainFile file = project.getProjectData().getFile(path);
        if (file == null) throw new ApiException(404, "PROGRAM_NOT_FOUND", path);
        if (!isProgram(file)) throw new ApiException(409, "CONTENT_TYPE_CONFLICT", "Target is not a program");
        Object consumer = new Object();
        Program program = (Program) file.getReadOnlyDomainObject(consumer, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
        try {
            String text = program.getOptions(OPTIONS).getString("record", null);
            if (text != null) return JsonParser.parseString(text).getAsJsonObject();
            JsonObject unmanaged = new JsonObject();
            unmanaged.addProperty("program_id", id);
            unmanaged.addProperty("managed", false);
            return unmanaged;
        } finally {
            program.release(consumer);
        }
    }

    /** Build entirely in memory, save to a staging domain file, then publish under the final name. */
    static JsonObject importProgram(Project project, String folderPath, JsonObject descriptor,
            byte[] bytes, String fingerprint, boolean overwrite, ProgramManager manager) throws Exception {
        String name = validName(descriptor.get("name").getAsString());
        String targetPath = folderPath.equals("/") ? "/" + name : folderPath + "/" + name;
        DomainFile existing = project.getProjectData().getFile(targetPath);
        if (existing != null && !isProgram(existing)) {
            throw new ApiException(409, "CONTENT_TYPE_CONFLICT", "Target is not a program");
        }
        if (existing != null && !overwrite) throw new ApiException(409, "ALREADY_EXISTS", targetPath);
        if (fingerprint == null || !fingerprint.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("fingerprint must be a SHA-256 string");
        }
        if (bytes.length == 0 || !sha256(bytes).equals(descriptor.get("mapped_sha256").getAsString())) {
            throw new IllegalArgumentException("Empty bytes or mapped_sha256 mismatch");
        }
        String format = descriptor.get("format").getAsString();
        if (!format.equals("raw") && !format.equals("elf")) throw new IllegalArgumentException("Use raw or elf");
        BigInteger base = unsigned(descriptor.get("image_base").getAsString());
        String view = descriptor.get("address_view").getAsString();
        if (!view.equals("physical") && !view.equals("virtual")) {
            throw new IllegalArgumentException("address_view must be physical or virtual");
        }
        JsonElement configuredBase = descriptor.getAsJsonObject("runtime").get(view + "_base");
        if (configuredBase == null || configuredBase.isJsonNull()
                || !base.equals(unsigned(configuredBase.getAsString()))) {
            throw new IllegalArgumentException("image_base must match a configured runtime base");
        }
        Object consumer = new Object();
        LoadResults<Program> loaded = null;
        DomainFile staged = null;
        DomainFile backup = null;
        JsonObject record;
        try (ByteArrayProvider provider = new ByteArrayProvider(name, bytes)) {
            LoadSpecChooser chooser = loadSpecChooser(format, descriptor, provider);
            MessageLog log = new MessageLog();
            loaded = AutoImporter.importFresh(provider, null, folderPath, consumer, log, TaskMonitor.DUMMY,
                loader -> format.equals("raw") ? loader instanceof BinaryLoader : loader instanceof ElfLoader,
                chooser, name, (choices, addressFactory) -> {
                    for (var option : choices) {
                        if (option.getName().equals("Image Base") && format.equals("elf")) {
                            option.setValue(base.toString(16));
                        }
                        if (option.getName().equals(AbstractLibrarySupportLoader.LOAD_LIBRARY_OPTION_NAME)
                                || option.getName().equals(AbstractLibrarySupportLoader.LINK_EXISTING_OPTION_NAME)) {
                            option.setValue(false);
                        }
                        if (option.getName().equals(BinaryLoader.OPTION_NAME_BLOCK_NAME) && format.equals("raw")) {
                            option.setValue("image");
                        }
                    }
                    return choices;
                });
            int count = 0;
            for (var ignored : loaded) count++;
            if (count != 1) throw new IllegalArgumentException("Import must produce exactly one program");
            Program program = loaded.getPrimaryDomainObject();
            int transaction = program.startTransaction("Configure binary and context");
            boolean commit = false;
            try {
                Address imageBase = addr(program, base);
                if (format.equals("raw")) {
                    // BinaryLoader loads at zero. Rebase the raw image once, before adding absolute context.
                    program.setImageBase(imageBase, true);
                    MemoryBlock image = program.getMemory().getBlock(imageBase);
                    if (image == null || image.getSize() != bytes.length) {
                        throw new IllegalArgumentException("Raw image was clipped or not loaded completely");
                    }
                    image.setRead(true); image.setWrite(false); image.setExecute(true);
                } else {
                    JsonObject image = descriptor.getAsJsonObject("image");
                    int expectedBits = image.get("elf_class").getAsInt() == 1 ? 32 : 64;
                    if (program.getLanguage().isBigEndian()
                            || program.getAddressFactory().getDefaultAddressSpace().getSize() != expectedBits) {
                        throw new IllegalArgumentException("ELF processor does not match the prepared file");
                    }
                    if (!program.getImageBase().equals(imageBase)) {
                        throw new IllegalArgumentException("ELF importer did not apply the requested base");
                    }
                    if (descriptor.has("language_override") && !program.getLanguageID().toString()
                            .equals(descriptor.get("language_override").getAsString())) {
                        throw new IllegalArgumentException("ELF importer did not apply the explicit language");
                    }
                }
                for (JsonElement element : descriptor.getAsJsonObject("image").getAsJsonArray("segments")) {
                    JsonObject segment = element.getAsJsonObject();
                    Address start = addr(program, unsigned(segment.get("address").getAsString()));
                    long size = positiveSize(segment.get("size").getAsString());
                    if (!program.getMemory().contains(start, start.addNoWrap(size - 1))) {
                        throw new IllegalArgumentException("Imported image does not cover its planned PT_LOAD extent");
                    }
                }
                for (JsonElement element : descriptor.getAsJsonArray("memory")) {
                    JsonObject region = element.getAsJsonObject();
                    String regionName = validName(region.get("name").getAsString());
                    Address start = addr(program, unsigned(region.get("address").getAsString()));
                    long size = positiveSize(region.get("size").getAsString());
                    if (program.getMemory().intersects(start, start.addNoWrap(size - 1))) {
                        throw new IllegalArgumentException("Context overlaps imported memory: " + regionName);
                    }
                    MemoryBlock block = program.getMemory().createUninitializedBlock(regionName, start, size, false);
                    block.setRead(region.get("readable").getAsBoolean());
                    block.setWrite(region.get("writable").getAsBoolean());
                    block.setExecute(region.get("executable").getAsBoolean());
                }
                JsonElement entry = descriptor.getAsJsonObject("image").get("entry_point");
                if (format.equals("raw") && entry != null && !entry.isJsonNull()) {
                    Address start = addr(program, unsigned(entry.getAsString()));
                    if (!program.getMemory().contains(start)) throw new IllegalArgumentException("Entry outside image");
                    program.getSymbolTable().addExternalEntryPoint(start);
                    program.getSymbolTable().createLabel(start, "entry", SourceType.IMPORTED);
                }
                GhidraProgramUtilities.markProgramNotToAskToAnalyze(program);
                record = snapshot(program, project.getName() + ":" + targetPath, descriptor, fingerprint);
                program.getOptions(OPTIONS).setString("record", record.toString());
                commit = true;
            } finally {
                program.endTransaction(transaction, commit);
            }
            DomainFolder folder = ensureFolder(project, folderPath);
            staged = folder.createFile("__binary_import_" + UUID.randomUUID().toString().replace("-", ""),
                program, TaskMonitor.DUMMY);
            loaded.release(consumer);
            loaded = null;
            if (existing != null) {
                if (manager != null) {
                    for (Program open : manager.getAllOpenPrograms()) {
                        if (existing.equals(open.getDomainFile()) && !manager.closeProgram(open, true)) {
                            throw new IOException("Could not close target program for overwrite");
                        }
                    }
                }
                backup = existing.setName("__binary_previous_" + UUID.randomUUID().toString().replace("-", ""));
            }
            try {
                staged.setName(name);
                staged = null;
            } catch (Exception failure) {
                if (backup != null) { backup.setName(name); backup = null; }
                throw failure;
            }
            if (backup != null) {
                // Publication succeeded. A cleanup error must not report the completed import as failed.
                try { backup.delete(); } catch (IOException cleanup) {
                    record.addProperty("cleanup_warning", "Old program retained at " + backup.getPathname());
                }
            }
            return record;
        } finally {
            if (loaded != null) loaded.release(consumer);
            if (staged != null) staged.delete();
        }
    }

    /** Preserve default ELF opinions unless an explicitly compatible language is requested. */
    static LoadSpecChooser loadSpecChooser(String format, JsonObject descriptor,
            ByteArrayProvider provider) throws Exception {
        if (!descriptor.has("language_override")) {
            if (!format.equals("raw")) return LoadSpecChooser.CHOOSE_THE_FIRST_PREFERRED;
            Language language = DefaultLanguageService.getLanguageService().getLanguage(
                new LanguageID(descriptor.get("language").getAsString()));
            return new LcsHintLoadSpecChooser(language, null);
        }
        JsonElement requested = descriptor.get("language_override");
        if (!format.equals("elf") || !requested.isJsonPrimitive()
                || !requested.getAsJsonPrimitive().isString() || requested.getAsString().isBlank()) {
            throw new IllegalArgumentException("language_override requires an ELF language ID string");
        }
        String languageId = requested.getAsString();
        JsonObject image = descriptor.getAsJsonObject("image");
        if (!languageId.equals(descriptor.get("language").getAsString())
                || !languageId.equals(image.get("language").getAsString())) {
            throw new IllegalArgumentException("Explicit ELF language must match descriptor and image");
        }
        ElfHeader header;
        try { header = new ElfHeader(provider, null); }
        catch (ElfException invalid) {
            throw new IllegalArgumentException("Cannot parse ELF header for explicit language", invalid);
        }
        Language language;
        try {
            language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageId));
        } catch (LanguageNotFoundException missing) {
            throw new IllegalArgumentException("Unknown explicit ELF language: " + languageId, missing);
        }
        validateElfLanguage(header, image, language);
        return explicitElfChooser(language);
    }

    static void validateElfLanguage(ElfHeader header, JsonObject image, Language language) {
        int machine = Short.toUnsignedInt(header.e_machine());
        int elfClass = header.is32Bit() ? 1 : 2;
        int bits = header.is32Bit() ? 32 : 64;
        String processor = machine == 40 && bits == 32 ? "ARM"
            : machine == 183 && bits == 64 ? "AARCH64" : null;
        if (processor == null || header.isBigEndian()
                || (!header.isExecutable() && !header.isSharedObject())
                || image.get("elf_class").getAsInt() != elfClass
                || image.get("elf_machine").getAsInt() != machine) {
            throw new IllegalArgumentException("Explicit language requires a matching little-endian ARM ELF executable");
        }
        if (!language.getProcessor().toString().equals(processor) || language.isBigEndian()
                || language.getLanguageDescription().getSize() != bits) {
            throw new IllegalArgumentException("Explicit language does not match the actual ELF processor/endian/width");
        }
    }

    static LoadSpecChooser explicitElfChooser(Language language) {
        LanguageCompilerSpecPair selected = new LanguageCompilerSpecPair(language.getLanguageID(),
            language.getDefaultCompilerSpec().getCompilerSpecID());
        return new LoadSpecChooser() {
            @Override public LoadSpec choose(LoaderMap loaders) {
                for (var entry : loaders.entrySet()) {
                    if (!(entry.getKey() instanceof ElfLoader) || entry.getValue().isEmpty()) continue;
                    for (LoadSpec spec : entry.getValue()) {
                        LanguageCompilerSpecPair pair = spec.getLanguageCompilerSpec();
                        if (pair != null && pair.equals(selected)) return spec;
                    }
                    // ARM ELF opinions omit Cortex-M. The actual ELF header and requested
                    // language above have already been checked, unlike an unrestricted LCS hint.
                    LoadSpec nativeSpec = entry.getValue().iterator().next();
                    return new LoadSpec(entry.getKey(), nativeSpec.getDesiredImageBase(), selected, false);
                }
                throw new IllegalArgumentException("No native ELF load specification is available");
            }
        };
    }

    private static JsonObject snapshot(Program program, String id, JsonObject descriptor, String fingerprint) {
        JsonObject result = new JsonObject();
        result.addProperty("program_id", id);
        result.addProperty("managed", true);
        result.addProperty("fingerprint", fingerprint);
        for (String key : List.of("source_sha256", "mapped_sha256", "source_path", "source_root", "source_size", "runtime", "address_view")) {
            result.add(key, descriptor.get(key).deepCopy());
        }
        result.addProperty("language", program.getLanguageID().toString());
        result.addProperty("image_base", hex(program.getImageBase()));
        result.addProperty("format", descriptor.get("format").getAsString());
        JsonArray blocks = new JsonArray();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            JsonObject item = new JsonObject();
            item.addProperty("name", block.getName());
            item.addProperty("address", hex(block.getStart()));
            item.addProperty("address_space", block.getStart().getAddressSpace().getName());
            item.addProperty("size", "0x" + Long.toHexString(block.getSize()));
            item.addProperty("initialized", block.isInitialized());
            item.addProperty("readable", block.isRead());
            item.addProperty("writable", block.isWrite());
            item.addProperty("executable", block.isExecute());
            blocks.add(item);
        }
        result.add("segments", blocks);
        JsonArray entries = new JsonArray();
        var iterator = program.getSymbolTable().getExternalEntryPointIterator();
        while (iterator.hasNext()) entries.add(hex(iterator.next()));
        result.add("entry_points", entries);
        if (descriptor.get("format").getAsString().equals("elf")) {
            Long original = ElfLoader.getElfOriginalImageBase(program);
            if (original != null) {
                BigInteger initial = new BigInteger(Long.toUnsignedString(original));
                BigInteger rebased = new BigInteger(Long.toUnsignedString(program.getImageBase().getOffset()));
                result.addProperty("load_bias", (rebased.compareTo(initial) < 0 ? "-0x" : "0x")
                    + rebased.subtract(initial).abs().toString(16));
            }
        }
        return result;
    }

    static BigInteger unsigned(String value) {
        if (value == null || !value.matches("0x[0-9a-fA-F]+")) throw new IllegalArgumentException("Expected a hexadecimal address");
        BigInteger number = new BigInteger(value.substring(2), 16);
        if (number.bitLength() > 64) throw new IllegalArgumentException("Address exceeds 64 bits");
        return number;
    }

    private static long positiveSize(String value) {
        BigInteger size = unsigned(value);
        if (size.signum() == 0 || size.bitLength() > 63) throw new IllegalArgumentException("Invalid memory size");
        return size.longValue();
    }

    private static Address addr(Program program, BigInteger value) {
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        if (value.bitLength() > space.getSize()) throw new IllegalArgumentException("Address exceeds processor space");
        return space.getAddress(value.longValue());
    }

    private static String hex(Address address) { return "0x" + Long.toUnsignedString(address.getOffset(), 16); }
    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}
