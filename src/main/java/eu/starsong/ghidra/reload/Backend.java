package eu.starsong.ghidra.reload;

import com.sun.net.httpserver.HttpServer;

/** The versioned boundary between the installed loader and replaceable API code. */
public interface Backend extends AutoCloseable {
    void register(HttpServer routes) throws Exception;
    boolean isIdle();
    @Override void close();
    /** Called once after every instance has closed and all generation work has drained. */
    default void retireGeneration() {}
}
