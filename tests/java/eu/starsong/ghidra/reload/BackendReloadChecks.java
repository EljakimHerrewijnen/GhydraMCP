package eu.starsong.ghidra.reload;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.ProgramManager;
import ghidra.base.project.GhidraProject;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import eu.starsong.ghidra.util.ProgramDatabaseChecks;
import eu.starsong.ghidra.util.TransactionHelper;
import org.junit.*;
import org.junit.rules.TemporaryFolder;

import javax.swing.SwingUtilities;
import javax.tools.ToolProvider;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.jar.*;

import static org.junit.Assert.*;

/** Real sockets, isolated classloaders and Ghidra databases; never uses a live CodeBrowser. */
public class BackendReloadChecks {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();
    private final List<BackendManager> managers = new ArrayList<>();
    private final HttpClient client = HttpClient.newHttpClient();
    private static Path first;
    private static Path second;
    private static Path broken;
    private static Path fixtures;

    public static final class Hooks {
        public static volatile CountDownLatch entered = new CountDownLatch(1);
        public static volatile CountDownLatch release = new CountDownLatch(1);
        public static final AtomicBoolean analysisBusy = new AtomicBoolean();
        public static final List<String> closed = new CopyOnWriteArrayList<>();
        public static final AtomicInteger retired = new AtomicInteger();
        public static volatile int failPort = -1;
    }

    private static class StubTool extends PluginTool {
        final Project project;
        final ProgramManager programManager;
        StubTool() { this(null, null); }
        StubTool(Project project, ProgramManager manager) { this.project = project; programManager = manager; }
        @Override public Project getProject() { return project; }
        @Override public <T> T getService(Class<T> service) {
            return service == ProgramManager.class ? service.cast(programManager) : null;
        }
    }

    @BeforeClass public static void initialize() throws Exception {
        ProgramDatabaseChecks.initializeGhidra();
        fixtures = Files.createTempDirectory("ghydra-fixture-backends-");
        first = fixture(fixtures, "first");
        second = fixture(fixtures, "second");
        broken = fixture(fixtures, "broken");
    }

    @AfterClass public static void removeFixtures() throws Exception {
        if (fixtures == null) return;
        try (var paths = Files.walk(fixtures)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
        }
    }

    @Before public void reset() {
        Hooks.entered = new CountDownLatch(1);
        Hooks.release = new CountDownLatch(1);
        Hooks.analysisBusy.set(false);
        Hooks.closed.clear(); Hooks.retired.set(0); Hooks.failPort = -1;
    }
    @After public void cleanup() {
        Hooks.release.countDown(); Hooks.analysisBusy.set(false);
        for (BackendManager manager : managers) manager.close();
    }

    private BackendManager manager(Path directory, Path bundled) {
        BackendManager result = new BackendManager(directory, bundled);
        managers.add(result);
        return result;
    }
    private int attach(BackendManager manager, PluginTool tool) throws Exception {
        return manager.attach(tool, 0, true).get(20, TimeUnit.SECONDS);
    }
    private HttpResponse<String> request(int port, String method, String path, String body, String... headers) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
            .timeout(Duration.ofSeconds(15)).header("Content-Type", "application/json")
            .method(method, HttpRequest.BodyPublishers.ofString(body));
        if (headers.length != 0) builder.headers(headers);
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
    private JsonObject result(HttpResponse<String> response, int status) {
        assertEquals(response.body(), status, response.statusCode());
        return JsonParser.parseString(response.body()).getAsJsonObject().getAsJsonObject("result");
    }
    private String token(BackendManager manager) throws Exception {
        return Files.readString(Path.of((String) manager.status().get("tokenFile")));
    }
    private void update(BackendManager manager, int port, Path artifact, int seconds) throws Exception {
        String body = new com.google.gson.Gson().toJson(Map.of("path", artifact.toString(),
            "sha256", BackendStore.sha256(artifact), "waitSeconds", seconds));
        result(request(port, "POST", "/plugin/update", body, "X-GhydraMCP-Update-Token", token(manager)), 202);
    }
    private Map<?, ?> finished(BackendManager manager, String expected) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        while (true) {
            Map<?, ?> job = (Map<?, ?>) manager.status().get("job");
            if (job != null && job.containsKey("finished")) {
                assertEquals(job.toString(), expected, job.get("state"));
                return job;
            }
            if (System.nanoTime() > deadline) fail("Update did not finish: " + manager.status());
            Thread.sleep(10);
        }
    }
    private void draining(BackendManager manager) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!Boolean.TRUE.equals(manager.status().get("paused"))) {
            if (System.nanoTime() > deadline) fail("Update never paused: " + manager.status());
            Thread.sleep(5);
        }
    }
    private void marker(int port, String expected) throws Exception {
        assertEquals(expected, request(port, "GET", "/", "").body());
    }

    @Test public void updatesAllInstancesRollsBackAndPersistsAcrossRestart() throws Exception {
        Path directory = temporary.newFolder().toPath();
        BackendManager manager = manager(directory, first);
        int a = attach(manager, new StubTool()), b = attach(manager, new StubTool());
        marker(a, "first"); marker(b, "first");
        update(manager, a, second, 1);
        finished(manager, "succeeded");
        marker(a, "second"); marker(b, "second");
        assertEquals(List.of(a, b), manager.status().get("ports"));
        assertEquals(2, Hooks.closed.stream().filter("first"::equals).count());
        assertEquals(1, Hooks.retired.get());
        update(manager, a, second, 1);
        assertEquals("unchanged", finished(manager, "succeeded").get("phase"));
        Object generation = ((Map<?, ?>) manager.status().get("active")).get("generation");
        String force = new com.google.gson.Gson().toJson(Map.of("path", second.toString(), "sha256", BackendStore.sha256(second), "force", true));
        result(request(a, "POST", "/plugin/update", force, "X-GhydraMCP-Update-Token", token(manager)), 202);
        assertEquals("complete", finished(manager, "succeeded").get("phase"));
        assertNotEquals(generation, ((Map<?, ?>) manager.status().get("active")).get("generation"));
        assertEquals("first", ((Map<?, ?>) manager.status().get("previous")).get("build"));
        manager.close();
        BackendManager restarted = manager(directory, first);
        int c = attach(restarted, new StubTool());
        marker(c, "second");
        result(request(c, "POST", "/plugin/rollback", "{}", "X-GhydraMCP-Update-Token", token(restarted)), 202);
        finished(restarted, "succeeded");
        marker(c, "first");
        assertEquals("second", ((Map<?, ?>) restarted.status().get("previous")).get("build"));
    }

    @Test public void mcpStdioSessionSurvivesUpdateAndRollback() throws Exception {
        String python = System.getProperty("ghydramcp.testPython");
        Assume.assumeNotNull(python);
        BackendManager manager = manager(temporary.newFolder().toPath(), first);
        int port = attach(manager, new StubTool());
        Path log = temporary.newFile("mcp-session.log").toPath();
        Process process = new ProcessBuilder(python, "scripts/check_mcp_reload_session.py", Integer.toString(port),
            second.toString(), manager.status().get("tokenFile").toString()).redirectErrorStream(true)
            .redirectOutput(log.toFile()).start();
        if (!process.waitFor(30, TimeUnit.SECONDS)) { process.destroyForcibly(); fail("MCP session timed out: " + Files.readString(log)); }
        assertEquals(Files.readString(log), 0, process.exitValue());
        marker(port, "first");
        for (List<String> arguments : List.of(List.of("--status"), List.of(second.toString()), List.of("--rollback"))) {
            List<String> command = new ArrayList<>(List.of("bash", Path.of("reload_plugin.sh").toAbsolutePath().toString(), "--port", Integer.toString(port)));
            command.addAll(arguments);
            ProcessBuilder helper = new ProcessBuilder(command).directory(temporary.getRoot())
                .redirectErrorStream(true).redirectOutput(log.toFile());
            helper.environment().put("GHYDRAMCP_PYTHON", python);
            helper.environment().put("GHYDRAMCP_UPDATE_TOKEN_FILE", manager.status().get("tokenFile").toString());
            helper.environment().put("GHIDRA_HYDRA_HOST", "127.0.0.1");
            helper.environment().remove("GHYDRAMCP_UPDATE_TOKEN");
            Process shell = helper.start();
            if (!shell.waitFor(15, TimeUnit.SECONDS)) { shell.destroyForcibly(); fail("Shell helper timed out"); }
            assertEquals(Files.readString(log), 0, shell.exitValue());
            assertTrue(Files.readString(log), JsonParser.parseString(Files.readString(log)).getAsJsonObject().get("success").getAsBoolean());
        }
        marker(port, "first");
    }

    @Test public void packagedLoaderContainsNoBackendImplementationClasses() throws Exception {
        try (JarFile loader = new JarFile("target/GhydraMCP.jar"); JarFile backend = new JarFile("target/GhydraMCP-backend.jar")) {
            assertNotNull(loader.getJarEntry("eu/starsong/ghidra/GhydraMCPPlugin.class"));
            assertNotNull(backend.getJarEntry(BackendStore.ENTRY_POINT.replace('.', '/') + ".class"));
            for (JarEntry entry : Collections.list(loader.entries())) {
                if (!entry.getName().endsWith(".class")) continue;
                assertTrue(entry.getName(), entry.getName().startsWith("eu/starsong/ghidra/reload/") ||
                    entry.getName().startsWith("eu/starsong/ghidra/documents/") ||
                    entry.getName().startsWith("eu/starsong/ghidra/GhydraMCPPlugin"));
            }
            for (JarEntry entry : Collections.list(backend.entries())) {
                assertFalse(entry.getName(), entry.getName().startsWith("eu/starsong/ghidra/reload/"));
                assertFalse(entry.getName(), entry.getName().startsWith("eu/starsong/ghidra/documents/"));
                assertFalse(entry.getName(), entry.getName().startsWith("eu/starsong/ghidra/GhydraMCPPlugin"));
            }
        }
    }

    @Test public void blockedRequestTimesOutWithoutCancellationAndGuiRemainsResponsive() throws Exception {
        BackendManager manager = manager(temporary.newFolder().toPath(), first);
        int port = attach(manager, new StubTool());
        var blocked = client.sendAsync(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/block"))
            .build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(Hooks.entered.await(5, TimeUnit.SECONDS));
        update(manager, port, second, 1);
        draining(manager);
        assertEquals(200, request(port, "GET", "/plugin/status", "").statusCode());
        assertEquals(503, request(port, "GET", "/", "").statusCode());
        String retry = new com.google.gson.Gson().toJson(Map.of("path", second.toString(), "sha256", BackendStore.sha256(second)));
        assertEquals(409, request(port, "POST", "/plugin/update", retry, "X-GhydraMCP-Update-Token", token(manager)).statusCode());
        CompletableFuture<Boolean> swing = new CompletableFuture<>();
        SwingUtilities.invokeLater(() -> swing.complete(true));
        assertTrue(swing.get(1, TimeUnit.SECONDS));
        assertTrue(finished(manager, "failed").get("error").toString().contains("UPDATE_BUSY"));
        assertFalse(blocked.isDone());
        Hooks.release.countDown();
        assertEquals("first", blocked.get(5, TimeUnit.SECONDS).body());
        marker(port, "first");
        update(manager, port, second, 1); finished(manager, "succeeded"); marker(port, "second");
    }

    @Test public void backgroundAnalysisMustDrainEvenAfterItsRequestEnds() throws Exception {
        BackendManager manager = manager(temporary.newFolder().toPath(), first);
        int port = attach(manager, new StubTool());
        Hooks.analysisBusy.set(true);
        update(manager, port, second, 0);
        assertTrue(finished(manager, "failed").get("error").toString().contains("UPDATE_BUSY"));
        marker(port, "first");
        update(manager, port, second, 5); draining(manager);
        assertEquals(0, manager.status().get("activeRequests"));
        assertEquals(503, request(port, "GET", "/", "").statusCode());
        Hooks.analysisBusy.set(false);
        finished(manager, "succeeded"); marker(port, "second");
    }

    @Test public void failedPreparationInSecondToolLeavesEveryOldInstanceRunning() throws Exception {
        BackendManager manager = manager(temporary.newFolder().toPath(), first);
        int a = attach(manager, new StubTool()), b = attach(manager, new StubTool());
        Hooks.failPort = b;
        update(manager, a, broken, 1);
        assertTrue(finished(manager, "failed").get("error").toString().contains("fixture registration failure"));
        marker(a, "first"); marker(b, "first");
        assertEquals(0, Hooks.closed.stream().filter("first"::equals).count());
        assertEquals(2, Hooks.closed.stream().filter("broken"::equals).count());
        assertNull(manager.status().get("previous"));
        assertFalse((Boolean) manager.status().get("paused"));
    }

    @Test public void controlsRejectUnauthenticatedBrowserAndBadArtifacts() throws Exception {
        BackendManager manager = manager(temporary.newFolder().toPath(), first);
        int port = attach(manager, new StubTool());
        assertEquals(403, request(port, "POST", "/plugin/update", "{}").statusCode());
        assertEquals(403, request(port, "GET", "/plugin/status", "", "Origin", "http://localhost").statusCode());
        assertEquals(405, request(port, "GET", "/plugin/update", "").statusCode());
        assertEquals(404, request(port, "GET", "/plugin/unknown", "").statusCode());
        assertEquals(400, request(port, "POST", "/plugin/update", "{}", "X-GhydraMCP-Update-Token", token(manager)).statusCode());
        assertEquals(400, request(port, "POST", "/plugin/update", "{", "X-GhydraMCP-Update-Token", token(manager)).statusCode());
        String mismatch = new com.google.gson.Gson().toJson(Map.of("path", second.toString(), "sha256", "0".repeat(64)));
        result(request(port, "POST", "/plugin/update", mismatch, "X-GhydraMCP-Update-Token", token(manager)), 202);
        assertTrue(finished(manager, "failed").get("error").toString().contains("SHA256_MISMATCH"));
        update(manager, port, Path.of("target/GhydraMCP.jar").toAbsolutePath(), 1);
        assertTrue(finished(manager, "failed").get("error").toString().contains("LOADER_INCOMPATIBLE"));
        marker(port, "first");
        Path dependent = rewrite(first, temporary.newFile("dependent.jar").toPath(), "dependent", "1", null);
        update(manager, port, dependent, 1);
        assertTrue(finished(manager, "failed").get("error").toString().contains("Class-Path"));
        marker(port, "first");
        Path incompatible = rewrite(first, temporary.newFile("incompatible.jar").toPath(), "future", "999", null);
        update(manager, port, incompatible, 1);
        assertTrue(finished(manager, "failed").get("error").toString().contains("LOADER_INCOMPATIBLE"));
        marker(port, "first");
    }

    @Test public void removingToolOnSwingDrainsItsRequestsAndLeavesOtherInstancesUsable() throws Exception {
        BackendManager manager = manager(temporary.newFolder().toPath(), first);
        StubTool tool = new StubTool();
        int a = attach(manager, tool), b = attach(manager, new StubTool());
        var blocked = client.sendAsync(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + a + "/block"))
            .build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(Hooks.entered.await(5, TimeUnit.SECONDS));
        AtomicReference<CompletableFuture<Void>> disposed = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> disposed.set(manager.detach(tool)));
        assertFalse(disposed.get().isDone());
        marker(b, "first");
        Hooks.release.countDown();
        assertEquals("first", blocked.get(5, TimeUnit.SECONDS).body());
        disposed.get().get(5, TimeUnit.SECONDS);
        assertEquals(List.of(b), manager.status().get("ports"));
        assertEquals(0, Hooks.retired.get());
        update(manager, b, second, 1); finished(manager, "succeeded"); marker(b, "second");
        int reattached = attach(manager, tool);
        marker(reattached, "second");
    }

    @Test public void corruptPersistedArtifactFallsBackToBundledBackend() throws Exception {
        Path directory = temporary.newFolder().toPath();
        BackendManager manager = manager(directory, first);
        int port = attach(manager, new StubTool());
        update(manager, port, second, 1); finished(manager, "succeeded");
        Path active = Path.of((String) ((Map<?, ?>) manager.status().get("active")).get("path"));
        manager.close();
        Files.writeString(active, "corrupt");
        BackendManager restarted = manager(directory, first);
        int next = attach(restarted, new StubTool());
        marker(next, "first");
        assertTrue(restarted.status().get("warning").toString().contains("SHA-256 mismatch"));
    }

    @Test public void realBackendReplacementPreservesUnsavedProgramSelectionAndNativeDecompiler() throws Exception {
        Path directory = temporary.newFolder().toPath();
        GhidraProject project = GhidraProject.createProject(directory.toString(), "reload", true);
        Object manualOwner = new Object();
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        Program manual = new ProgramDB("manual", language, language.getDefaultCompilerSpec(), manualOwner);
        AtomicReference<Program> gui = new AtomicReference<>(manual);
        ProgramManager service = (ProgramManager) java.lang.reflect.Proxy.newProxyInstance(
            ProgramManager.class.getClassLoader(), new Class<?>[] {ProgramManager.class}, (p, method, args) -> switch (method.getName()) {
            case "getCurrentProgram" -> gui.get();
            case "getAllOpenPrograms" -> new Program[] {manual};
            default -> throw new AssertionError("Unexpected GUI operation: " + method.getName());
        });
        StubTool tool = new StubTool(project.getProject(), service);
        manual.addConsumer(tool);
        BackendManager manager = manager(temporary.newFolder().toPath(), Path.of("target/GhydraMCP-backend.jar"));
        try {
            int port = attach(manager, tool);
            JsonObject created = result(request(port, "POST", "/programs", "{\"name\":\"image\",\"languageId\":\"x86:LE:64:default\"}"), 201);
            String id = created.get("programId").getAsString();
            Program program = ProgramState.current(tool);
            assertNotNull(program);
            TransactionHelper.executeInTransaction(program, "unsaved code", () -> {
                var address = program.getAddressFactory().getAddress("1000");
                byte[] bytes = {(byte) 0xb8, 42, 0, 0, 0, (byte) 0xc3};
                program.getMemory().createInitializedBlock("code", address, new ByteArrayInputStream(bytes), bytes.length, TaskMonitor.DUMMY, false).setExecute(true);
                assertTrue(new DisassembleCommand(address, null, true).applyTo(program));
                program.getFunctionManager().createFunction("answer", address, new AddressSet(address, address.add(5)), SourceType.USER_DEFINED);
                return null;
            });
            assertTrue(program.isChanged());
            String undo = program.getUndoName();
            assertDecompiledAnswer(port);
            ClassLoader oldLoader = program.getConsumerList().stream().filter(c -> c.getClass().getSimpleName().equals("DecompilerCache"))
                .findFirst().orElseThrow().getClass().getClassLoader();
            assertTrue(oldLoader instanceof BackendClassLoader);
            Path replacement = rewrite(Path.of("target/GhydraMCP-backend.jar"), temporary.newFile("real-next.jar").toPath(), "real-next", "1", "test02");
            update(manager, port, replacement, 5); finished(manager, "succeeded");
            assertEquals("test02", result(request(port, "GET", "/plugin-version", ""), 200).get("plugin_version").getAsString());
            assertSame(program, ProgramState.current(tool));
            assertSame("API load and updates must preserve the existing GUI selection", manual, gui.get());
            assertTrue("Reload must not implicitly save", program.isChanged());
            assertEquals(undo, program.getUndoName());
            assertEquals(id, result(request(port, "GET", "/program", ""), 200).get("programId").getAsString());
            assertTrue(program.getConsumerList().stream().noneMatch(c -> c.getClass().getClassLoader() == oldLoader));
            assertDecompiledAnswer(port);
            result(request(port, "POST", "/analysis/run", "{\"background\":true}"), 200);
            result(request(port, "POST", "/plugin/rollback", "{}", "X-GhydraMCP-Update-Token", token(manager)), 202);
            finished(manager, "succeeded");
            assertSame(program, ProgramState.current(tool));
            result(request(port, "POST", "/program/save", "{}"), 200);
            assertFalse(program.isChanged());
            manager.close();
            assertTrue("Closing the final listener releases all backend consumers", program.isClosed());
            Object owner = new Object();
            Program reopened = (Program) project.getRootFolder().getFile("image").getDomainObject(owner, false, false, TaskMonitor.DUMMY);
            try { assertEquals("answer", reopened.getFunctionManager().getFunctions(true).next().getName()); }
            finally { reopened.release(owner); }
        } finally { manager.close(); manual.release(tool); manual.release(manualOwner); project.close(); }
    }

    private void assertDecompiledAnswer(int port) throws Exception {
        String code = result(request(port, "GET", "/functions/0x1000/decompile", ""), 200).get("decompiled").getAsString();
        assertTrue(code, code.contains("42") || code.contains("0x2a"));
    }

    private static Path fixture(Path root, String marker) throws Exception {
        Path directory = Files.createDirectories(root.resolve(marker));
        Path source = directory.resolve("GhydraBackend.java");
        Files.writeString(source, """
            package eu.starsong.ghidra.backend;
            import eu.starsong.ghidra.reload.*;
            import eu.starsong.ghidra.reload.BackendReloadChecks.Hooks;
            import com.sun.net.httpserver.*;
            public final class GhydraBackend implements Backend {
                final BackendContext context;
                public GhydraBackend(BackendContext context) { this.context = context; }
                public void register(HttpServer routes) {
                    if ("%1$s".equals("broken") && context.port() == Hooks.failPort)
                        throw new IllegalStateException("fixture registration failure");
                    HttpHandler normal = exchange -> {
                        byte[] bytes = "%1$s".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(200, bytes.length);
                        exchange.getResponseBody().write(bytes);
                    };
                    routes.createContext("/", normal);
                    routes.createContext("/plugin-version", normal);
                    routes.createContext("/block", exchange -> {
                        Hooks.entered.countDown();
                        try { Hooks.release.await(); } catch (InterruptedException e) { throw new java.io.IOException(e); }
                        normal.handle(exchange);
                    });
                }
                public boolean isIdle() { return !Hooks.analysisBusy.get(); }
                public void close() { Hooks.closed.add("%1$s"); }
                public void retireGeneration() { Hooks.retired.incrementAndGet(); }
            }
            """.formatted(marker));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp",
            System.getProperty("java.class.path"), "-d", directory.toString(), source.toString()));
        Manifest manifest = manifest(marker, "1");
        Path jar = root.resolve(marker + ".jar");
        try (JarOutputStream output = new JarOutputStream(Files.newOutputStream(jar), manifest)) {
            output.putNextEntry(new JarEntry(BackendStore.ENTRY_POINT.replace('.', '/') + ".class"));
            output.write(Files.readAllBytes(directory.resolve(BackendStore.ENTRY_POINT.replace('.', '/') + ".class")));
            output.closeEntry();
        }
        return jar;
    }

    private static Manifest manifest(String build, String protocol) {
        Manifest result = new Manifest();
        var values = result.getMainAttributes();
        values.putValue("Manifest-Version", "1.0"); values.putValue("Implementation-Version", build);
        values.putValue("Ghydra-Loader-Protocol", protocol); values.putValue("Ghydra-API-Version", "2020");
        values.putValue("Ghydra-Backend-Class", BackendStore.ENTRY_POINT);
        if (build.equals("dependent")) values.putValue("Class-Path", "mutable-dependency.jar");
        return result;
    }

    private static Path rewrite(Path source, Path destination, String build, String protocol, String version) throws Exception {
        try (JarFile input = new JarFile(source.toFile());
                JarOutputStream output = new JarOutputStream(Files.newOutputStream(destination), manifest(build, protocol))) {
            for (JarEntry entry : Collections.list(input.entries())) {
                if (entry.getName().equals("META-INF/MANIFEST.MF")) continue;
                output.putNextEntry(new JarEntry(entry.getName()));
                byte[] bytes = input.getInputStream(entry).readAllBytes();
                if (version != null && entry.getName().equals(BackendStore.ENTRY_POINT.replace('.', '/') + ".class")) {
                    byte[] before = "v2.3.0".getBytes(StandardCharsets.US_ASCII), after = version.getBytes(StandardCharsets.US_ASCII);
                    assertEquals(before.length, after.length);
                    int replaced = 0;
                    for (int i = 0; i <= bytes.length - before.length; i++) {
                        if (Arrays.equals(bytes, i, i + before.length, before, 0, before.length)) {
                            System.arraycopy(after, 0, bytes, i, after.length); replaced++;
                        }
                    }
                    assertEquals(1, replaced);
                }
                output.write(bytes); output.closeEntry();
            }
        }
        return destination;
    }
}
