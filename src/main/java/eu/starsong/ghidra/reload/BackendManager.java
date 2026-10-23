package eu.starsong.ghidra.reload;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import ghidra.framework.plugintool.PluginTool;
import ghidra.util.Msg;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.*;

/** One coordinator per JVM: listeners and program ownership survive backend replacement. */
public final class BackendManager implements AutoCloseable {
    private static final Gson JSON = new Gson();
    private final Object gate = new Object();
    private final BackendStore store;
    private final Map<Integer, Host> hosts = new LinkedHashMap<>();
    private final Set<PluginTool> departing = Collections.newSetFromMap(new IdentityHashMap<>());
    private final ExecutorService lifecycle = Executors.newSingleThreadExecutor(r -> worker(r, "GhydraMCP-loader"));
    private Generation active;
    private BackendStore.Artifact previous;
    private boolean paused;
    private boolean initialized;
    private boolean closed;
    private String warning;
    private Job job;

    public BackendManager(Path directory, Path bundledBackend) { store = new BackendStore(directory, bundledBackend); }

    private static Thread worker(Runnable runnable, String name) {
        Thread thread = new Thread(null, runnable, name, 4 * 1024 * 1024);
        thread.setDaemon(true);
        thread.setContextClassLoader(Backend.class.getClassLoader());
        return thread;
    }

    private static final class Host {
        final PluginTool tool;
        final int port;
        final boolean base;
        final HttpServer server;
        final ExecutorService requests = Executors.newCachedThreadPool(r -> worker(r, "GhydraMCP-handler"));
        volatile boolean closing;
        int inFlight;
        Host(PluginTool tool, int port, boolean base) throws IOException {
            this.tool = tool;
            this.base = base;
            server = HttpServer.create(new InetSocketAddress(port), 0);
            this.port = server.getAddress().getPort();
        }
    }

    private record Loaded(Backend backend, RouteTable routes) {}

    private static final class Generation implements AutoCloseable {
        final String id = UUID.randomUUID().toString();
        final BackendStore.Artifact artifact;
        final BackendClassLoader loader;
        final Map<Integer, Loaded> instances = new LinkedHashMap<>();
        int inFlight;
        Generation(BackendStore.Artifact artifact) throws IOException {
            this.artifact = artifact;
            loader = new BackendClassLoader(artifact.path());
        }
        Loaded prepare(Host host) throws Exception {
            Class<?> entry = loader.loadClass(BackendStore.ENTRY_POINT);
            Backend backend = entry.asSubclass(Backend.class).getConstructor(BackendContext.class)
                .newInstance(new BackendContext(host.tool, host.port, host.base));
            try {
                RouteTable routes = new RouteTable();
                backend.register(routes);
                routes.seal();
                return new Loaded(backend, routes);
            } catch (Exception | LinkageError failure) {
                backend.close();
                throw failure;
            }
        }
        boolean idle() { return instances.values().stream().allMatch(value -> value.backend().isIdle()); }
        @Override public void close() {
            Backend representative = instances.values().stream().findFirst().map(Loaded::backend).orElse(null);
            try {
                for (Loaded value : instances.values()) {
                    try { value.backend().close(); } catch (RuntimeException failure) { Msg.error(this, "Backend cleanup failed", failure); }
                }
                if (representative != null) representative.retireGeneration();
            } finally {
                instances.clear();
                try { loader.close(); } catch (IOException failure) { Msg.error(this, "Classloader cleanup failed", failure); }
            }
        }
    }

    /** Binding and backend initialization run on a loader worker, never Swing. */
    public CompletableFuture<Integer> attach(PluginTool tool, int port, boolean base) {
        return CompletableFuture.supplyAsync(() -> {
            Host host = null;
            boolean listening = false;
            try {
                synchronized (gate) {
                    if (closed || departing.contains(tool)) throw new IllegalStateException("Ghidra tool is closing");
                }
                host = new Host(tool, port, base);
                Host listener = host;
                host.server.setExecutor(host.requests);
                host.server.createContext("/plugin/", exchange -> control(listener, exchange));
                host.server.createContext("/", exchange -> dispatch(listener, exchange));
                synchronized (gate) {
                    if (closed || departing.contains(tool)) throw new IllegalStateException("Ghidra tool is closing");
                    hosts.put(host.port, host);
                }
                host.server.start();
                listening = true;
                initialize();
                if (active == null) {
                    BackendStore.Selection selection;
                    try { selection = store.selection(); }
                    catch (Exception failure) {
                        synchronized (gate) { warning = "Startup selection rejected: " + message(failure); }
                        selection = new BackendStore.Selection(store.stageBundled(), null);
                    }
                    Generation generation;
                    try { generation = prepare(selection.active()); }
                    catch (Exception | LinkageError failure) {
                        synchronized (gate) { warning = "Startup backend rejected: " + message(failure); }
                        selection = new BackendStore.Selection(store.stageBundled(), null);
                        generation = prepare(selection.active());
                    }
                    try { store.select(generation.artifact, selection.previous()); }
                    catch (Exception failure) { generation.close(); throw failure; }
                    synchronized (gate) { active = generation; previous = selection.previous(); }
                } else {
                    Loaded loaded = active.prepare(host);
                    synchronized (gate) { active.instances.put(host.port, loaded); }
                }
                return host.port;
            } catch (Exception | LinkageError failure) {
                synchronized (gate) { warning = "Backend initialization failed: " + message(failure); }
                Msg.error(this, "GhydraMCP initialization failed", failure);
                // Keep a bound control listener available so a valid artifact can repair startup.
                synchronized (gate) {
                    if (listening && !closed && !departing.contains(tool)) return host.port;
                    if (host != null) hosts.remove(host.port, host);
                }
                if (host != null) { host.server.stop(0); host.requests.shutdown(); }
                throw new CompletionException(failure);
            }
        }, lifecycle);
    }

    private void initialize() throws IOException {
        if (!initialized) {
            store.initialize();
            synchronized (gate) { initialized = true; }
        }
    }

    private Generation prepare(BackendStore.Artifact artifact) throws Exception {
        Generation generation = new Generation(artifact);
        try {
            List<Host> targets;
            synchronized (gate) { targets = hosts.values().stream().filter(host -> !host.closing).toList(); }
            if (targets.isEmpty()) throw new IllegalStateException("No active Ghidra tools");
            for (Host host : targets) generation.instances.put(host.port, generation.prepare(host));
            return generation;
        } catch (Exception | LinkageError failure) {
            generation.close();
            throw failure;
        }
    }

    private void dispatch(Host host, HttpExchange exchange) throws IOException {
        Generation generation;
        Loaded loaded;
        boolean unavailable;
        boolean updating;
        synchronized (gate) {
            generation = active;
            loaded = generation == null ? null : generation.instances.get(host.port);
            updating = paused;
            unavailable = paused || closed || host.closing || loaded == null;
            if (!unavailable) {
                generation.inFlight++;
                host.inFlight++;
            }
        }
        if (unavailable) {
            try {
                exchange.getResponseHeaders().set("Retry-After", "1");
                reply(exchange, 503, null, "PLUGIN_UNAVAILABLE", updating ? "Backend update is draining active work" : "Backend is not ready");
            } finally { exchange.close(); }
            return;
        }
        Thread thread = Thread.currentThread();
        ClassLoader before = thread.getContextClassLoader();
        try {
            thread.setContextClassLoader(generation.loader);
            loaded.routes().handle(exchange);
        } catch (Exception | LinkageError failure) {
            Msg.error(this, "Backend request failed", failure);
            if (exchange.getResponseCode() < 0) reply(exchange, 500, null, "BACKEND_ERROR", message(failure));
        } finally {
            exchange.close();
            thread.setContextClassLoader(before);
            synchronized (gate) { generation.inFlight--; host.inFlight--; gate.notifyAll(); }
        }
    }

    /** Controls are outside backend routing, so status and recovery work during a swap. */
    private void control(Host host, HttpExchange exchange) throws IOException {
        try {
            if (!exchange.getRemoteAddress().getAddress().isLoopbackAddress() ||
                    exchange.getRequestHeaders().containsKey("Origin")) {
                reply(exchange, 403, null, "LOCAL_CONTROL_ONLY", "Update controls require a local non-browser client");
                return;
            }
            String path = exchange.getRequestURI().getPath();
            if (path.equals("/plugin/status") && exchange.getRequestMethod().equals("GET")) {
                reply(exchange, 200, status(), null, null);
                return;
            }
            if (!path.equals("/plugin/update") && !path.equals("/plugin/rollback")) {
                reply(exchange, 404, null, "NOT_FOUND", "Unknown plugin control endpoint");
                return;
            }
            if (!exchange.getRequestMethod().equals("POST")) {
                reply(exchange, 405, null, "METHOD_NOT_ALLOWED", "Use POST");
                return;
            }
            if (!store.authorized(exchange.getRequestHeaders().getFirst("X-GhydraMCP-Update-Token"))) {
                reply(exchange, 403, null, "UPDATE_AUTH_REQUIRED", "A valid local update token is required");
                return;
            }
            byte[] bytes = exchange.getRequestBody().readNBytes(8193);
            if (bytes.length > 8192) {
                reply(exchange, 413, null, "REQUEST_TOO_LARGE", "Update request exceeds 8 KiB");
                return;
            }
            JsonObject body = JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8)).getAsJsonObject();
            int waitSeconds = body.has("waitSeconds") ? body.get("waitSeconds").getAsInt() : 30;
            if (waitSeconds < 0 || waitSeconds > 300) throw new IllegalArgumentException("waitSeconds must be between 0 and 300");
            boolean rollback = path.equals("/plugin/rollback");
            boolean force = body.has("force") && body.get("force").getAsBoolean();
            Path artifact = rollback ? null : Path.of(body.get("path").getAsString());
            String hash = rollback ? null : body.get("sha256").getAsString();
            if (!rollback && (!artifact.isAbsolute() || !hash.matches("(?i)[0-9a-f]{64}"))) {
                throw new IllegalArgumentException("Provide an absolute backend JAR path and its SHA-256");
            }
            Map<String, Object> accepted = submit(artifact, hash, waitSeconds, rollback, force);
            reply(exchange, 202, accepted, null, null);
        } catch (BusyException failure) {
            reply(exchange, 409, null, "UPDATE_IN_PROGRESS", failure.getMessage());
        } catch (IllegalArgumentException | NullPointerException | IllegalStateException | JsonParseException failure) {
            reply(exchange, 400, null, "INVALID_UPDATE_REQUEST", message(failure));
        } finally { exchange.close(); }
    }

    private static final class BusyException extends RuntimeException {
        BusyException(String message) { super(message); }
    }

    private static final class Job {
        final String id = UUID.randomUUID().toString();
        final String operation;
        final long started = System.currentTimeMillis();
        String state = "queued";
        String phase = "queued";
        String error;
        Long finished;
        Job(boolean rollback) { operation = rollback ? "rollback" : "update"; }
        Map<String, Object> info() {
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("id", id); result.put("operation", operation); result.put("state", state);
            result.put("phase", phase); result.put("started", started);
            if (error != null) result.put("error", error);
            if (finished != null) result.put("finished", finished);
            return result;
        }
    }

    private Map<String, Object> submit(Path source, String hash, int waitSeconds, boolean rollback, boolean force) {
        synchronized (gate) {
            if (closed || !initialized) throw new IllegalStateException("Loader is not ready");
            if (job != null && job.finished == null) throw new BusyException("An update is already queued or running");
            if (rollback && previous == null) throw new IllegalArgumentException("No previous backend is available");
            Job accepted = new Job(rollback);
            job = accepted;
            BackendStore.Artifact rollbackTarget = previous;
            lifecycle.execute(() -> update(accepted, source, hash, waitSeconds, rollback ? rollbackTarget : null, force));
            return accepted.info();
        }
    }

    private void phase(Job running, String phase) {
        synchronized (gate) { running.state = "running"; running.phase = phase; }
    }

    private void update(Job running, Path source, String hash, int waitSeconds, BackendStore.Artifact rollback, boolean force) {
        Generation candidate = null;
        try {
            phase(running, "staging");
            BackendStore.Artifact artifact = rollback == null ? store.stage(source, hash) : store.stage(rollback.path(), rollback.sha256());
            Generation old;
            synchronized (gate) { old = active; }
            boolean sameArtifact = old != null && artifact.sha256().equals(old.artifact.sha256());
            if (sameArtifact && !force) {
                synchronized (gate) { running.phase = "unchanged"; running.state = "succeeded"; }
                return;
            }
            phase(running, "preparing");
            candidate = prepare(artifact);
            phase(running, "draining");
            synchronized (gate) { paused = true; }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(waitSeconds);
            synchronized (gate) {
                while (old != null && (old.inFlight != 0 || !old.idle())) {
                    long remaining = deadline - System.nanoTime();
                    if (remaining <= 0) throw new IOException("UPDATE_BUSY: active requests or analysis did not finish; current backend retained");
                    gate.wait(Math.max(1, Math.min(50, TimeUnit.NANOSECONDS.toMillis(remaining))));
                }
                if (closed || hosts.values().stream().anyMatch(host -> host.closing)) {
                    throw new IOException("Ghidra tool closed during update; current backend retained");
                }
            }
            phase(running, "activating");
            // No new backend request can run before the startup pointer and generation agree.
            BackendStore.Artifact rollbackPoint = old == null ? null : sameArtifact ? previous : old.artifact;
            store.select(artifact, rollbackPoint);
            synchronized (gate) {
                active = candidate;
                previous = rollbackPoint;
                candidate = null;
                paused = false;
                gate.notifyAll();
            }
            phase(running, "retiring");
            if (old != null) {
                try { old.close(); }
                catch (RuntimeException failure) { synchronized (gate) { warning = "Retired backend cleanup: " + message(failure); } }
            }
            synchronized (gate) { running.phase = "complete"; running.state = "succeeded"; }
        } catch (Exception | LinkageError failure) {
            synchronized (gate) { running.state = "failed"; running.error = message(failure); }
        } finally {
            try { if (candidate != null) candidate.close(); }
            catch (RuntimeException failure) { synchronized (gate) { warning = "Candidate cleanup: " + message(failure); } }
            synchronized (gate) { paused = false; running.finished = System.currentTimeMillis(); gate.notifyAll(); }
        }
    }

    public Map<String, Object> status() {
        synchronized (gate) {
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("loaderProtocol", BackendStore.PROTOCOL);
            result.put("apiVersion", BackendStore.API_VERSION);
            result.put("ready", initialized && active != null && !closed);
            result.put("paused", paused);
            result.put("scope", "all GhydraMCP instances in this Ghidra JVM");
            result.put("tokenFile", store.tokenFile.toString());
            result.put("ports", new ArrayList<>(hosts.keySet()));
            result.put("activeRequests", active == null ? 0 : active.inFlight);
            if (active == null) result.put("active", null);
            else {
                Map<String, Object> artifact = new LinkedHashMap<>(active.artifact.info());
                artifact.put("generation", active.id);
                result.put("active", artifact);
            }
            result.put("previous", previous == null ? null : previous.info());
            result.put("job", job == null ? null : job.info());
            if (warning != null) result.put("warning", warning);
            return result;
        }
    }

    /** Removal only marks the tool on Swing; draining and disposal happen on the worker. */
    public CompletableFuture<Void> detach(PluginTool tool) {
        synchronized (gate) {
            departing.add(tool);
            hosts.values().stream().filter(host -> host.tool == tool).forEach(host -> host.closing = true);
            gate.notifyAll();
        }
        return CompletableFuture.runAsync(() -> {
            List<Host> removed;
            synchronized (gate) { removed = hosts.values().stream().filter(host -> host.tool == tool).toList(); }
            for (Host host : removed) {
                host.closing = true;
                try {
                    synchronized (gate) { while (host.inFlight != 0) gate.wait(50); }
                    Loaded loaded;
                    Generation last = null;
                    synchronized (gate) {
                        // The last instance still owns the generation's analysis workers.
                        // Check them before removing its idle predicate from the map.
                        if (hosts.size() == 1) {
                            while (active != null && !active.idle()) gate.wait(50);
                        }
                        loaded = active == null ? null : active.instances.remove(host.port);
                        hosts.remove(host.port);
                        if (hosts.isEmpty()) {
                            last = active;
                            active = null;
                        }
                    }
                    if (loaded != null) {
                        try { loaded.backend().close(); }
                        catch (RuntimeException failure) { synchronized (gate) { warning = "Instance cleanup: " + message(failure); } }
                        if (last != null) {
                            try { loaded.backend().retireGeneration(); }
                            catch (RuntimeException failure) { synchronized (gate) { warning = "Generation cleanup: " + message(failure); } }
                        }
                    }
                    if (last != null) last.close();
                    ProgramState.dispose(tool);
                } catch (InterruptedException failure) { Thread.currentThread().interrupt(); }
                finally { host.server.stop(0); host.requests.shutdown(); }
            }
            synchronized (gate) { departing.remove(tool); }
        }, lifecycle);
    }

    @Override public void close() {
        List<PluginTool> tools;
        synchronized (gate) {
            closed = true;
            tools = hosts.values().stream().map(host -> host.tool).distinct().toList();
        }
        for (PluginTool tool : tools) detach(tool).join();
        lifecycle.shutdown();
    }

    private static String message(Throwable failure) {
        while (failure.getCause() != null && failure.getCause() != failure) failure = failure.getCause();
        String text = failure.getMessage();
        return failure.getClass().getSimpleName() + (text == null ? "" : ": " + text);
    }

    private static void reply(HttpExchange exchange, int status, Object result, String code, String message) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", status < 400);
        if (result != null) body.put("result", result);
        if (code != null) body.put("error", Map.of("code", code, "message", message));
        byte[] bytes = JSON.toJson(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }
}
