package eu.starsong.ghidra.reload;

import com.sun.net.httpserver.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.*;
import java.util.concurrent.Executor;

/** An unbound HTTP routing table, prepared before a backend is published. */
final class RouteTable extends HttpServer {
    private final Map<String, Context> contexts = new HashMap<>();
    private boolean sealed;

    void seal() {
        if (!contexts.containsKey("/") || !contexts.containsKey("/plugin-version")) {
            throw new IllegalStateException("Backend must register / and /plugin-version");
        }
        if (contexts.values().stream().anyMatch(context -> context.handler == null)) {
            throw new IllegalStateException("Every backend route must have a handler");
        }
        sealed = true;
    }

    void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        Context context = contexts.values().stream().filter(c -> path.startsWith(c.path))
            .max(Comparator.comparingInt(c -> c.path.length())).orElseThrow();
        new Filter.Chain(List.copyOf(context.filters), context.handler).doFilter(exchange);
    }

    @Override public HttpContext createContext(String path, HttpHandler handler) {
        if (sealed) throw new IllegalStateException("Routes are sealed");
        if (path == null || !path.startsWith("/") || contexts.containsKey(path)) {
            throw new IllegalArgumentException("Invalid or duplicate context: " + path);
        }
        Context context = new Context(path, handler);
        contexts.put(path, context);
        return context;
    }
    @Override public HttpContext createContext(String path) { return createContext(path, null); }
    @Override public void removeContext(String path) {
        if (sealed) throw new IllegalStateException("Routes are sealed");
        if (contexts.remove(path) == null) throw new IllegalArgumentException(path);
    }
    @Override public void removeContext(HttpContext context) { removeContext(context.getPath()); }
    @Override public void bind(InetSocketAddress address, int backlog) { throw unbound(); }
    @Override public void start() { throw unbound(); }
    @Override public void stop(int delay) { throw unbound(); }
    @Override public void setExecutor(Executor executor) { throw unbound(); }
    @Override public Executor getExecutor() { return null; }
    @Override public InetSocketAddress getAddress() { return null; }
    private UnsupportedOperationException unbound() { return new UnsupportedOperationException("Loader owns the HTTP listener"); }

    private final class Context extends HttpContext {
        final String path;
        HttpHandler handler;
        final Map<String, Object> attributes = new HashMap<>();
        final List<Filter> filters = new ArrayList<>();
        Context(String path, HttpHandler handler) { this.path = path; this.handler = handler; }
        @Override public HttpHandler getHandler() { return handler; }
        @Override public void setHandler(HttpHandler value) {
            if (sealed || handler != null) throw new IllegalStateException("Handler already set");
            handler = Objects.requireNonNull(value);
        }
        @Override public String getPath() { return path; }
        @Override public HttpServer getServer() { return RouteTable.this; }
        @Override public Map<String, Object> getAttributes() { return attributes; }
        @Override public List<Filter> getFilters() { return filters; }
        @Override public Authenticator getAuthenticator() { return null; }
        @Override public Authenticator setAuthenticator(Authenticator value) {
            if (value != null) throw new UnsupportedOperationException("Authentication belongs in loader controls");
            return null;
        }
    }
}
