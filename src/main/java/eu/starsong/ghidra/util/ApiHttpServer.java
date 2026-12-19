package eu.starsong.ghidra.util;

import com.sun.net.httpserver.Filter;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.concurrent.Executor;

/** Applies GUI mutation policy to every endpoint, including legacy handlers. */
public final class ApiHttpServer extends HttpServer {
    private static final ThreadLocal<Boolean> allowGui = new ThreadLocal<>();
    private final HttpServer delegate;
    private final eu.starsong.ghidra.workbench.WorkbenchRuntime runtime;

    public ApiHttpServer(HttpServer delegate) { this(delegate, null); }
    public ApiHttpServer(HttpServer delegate, eu.starsong.ghidra.workbench.WorkbenchRuntime runtime) { this.delegate = delegate; this.runtime = runtime; }

    public static boolean allowsGuiChanges() { return eu.starsong.ghidra.workbench.RequestContext.current() != null ? eu.starsong.ghidra.workbench.RequestContext.current().allowGuiEdits : Boolean.TRUE.equals(allowGui.get()); }

    private HttpContext scoped(HttpContext context) {
        context.getFilters().add(new Filter() {
            @Override public String description() { return "Isolate API GUI mutation permission per request"; }
            @Override public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                try {
                    if (runtime != null) runtime.authorize(exchange);
                    allowGui.set(eu.starsong.ghidra.workbench.RequestContext.current() != null ? eu.starsong.ghidra.workbench.RequestContext.current().allowGuiEdits : Boolean.parseBoolean(HttpUtil.parseQueryParams(exchange).getOrDefault("allowGui", "false")));
                    chain.doFilter(exchange);
                } catch (eu.starsong.ghidra.workbench.WorkbenchRuntime.Failure failure) {
                    HttpUtil.sendErrorResponse(exchange, failure.status, failure.getMessage(), failure.code, delegate.getAddress().getPort());
                } finally {
                    if (runtime != null) runtime.releaseRequest();
                    allowGui.remove();
                }
            }
        });
        return context;
    }

    @Override public HttpContext createContext(String path, HttpHandler handler) {
        return scoped(delegate.createContext(path, handler));
    }
    @Override public HttpContext createContext(String path) { return scoped(delegate.createContext(path)); }
    @Override public void bind(InetSocketAddress address, int backlog) throws IOException { delegate.bind(address, backlog); }
    @Override public void start() { delegate.start(); }
    @Override public void stop(int delay) { delegate.stop(delay); }
    @Override public void setExecutor(Executor executor) { delegate.setExecutor(executor); }
    @Override public Executor getExecutor() { return delegate.getExecutor(); }
    @Override public InetSocketAddress getAddress() { return delegate.getAddress(); }
    @Override public void removeContext(String path) { delegate.removeContext(path); }
    @Override public void removeContext(HttpContext context) { delegate.removeContext(context); }
}
