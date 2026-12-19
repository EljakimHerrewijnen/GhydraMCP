package eu.starsong.ghidra.workbench;

import ghidra.program.model.listing.Program;

/** Strictly request-local: never inherited by worker threads or shared with GUI selection. */
public final class RequestContext {
    private static final ThreadLocal<WorkbenchRuntime.Context> current = new ThreadLocal<>();
    private RequestContext() {}
    public static WorkbenchRuntime.Context current() { return current.get(); }
    public static Program program() { return current.get() == null ? null : current.get().program; }
    public static void enter(WorkbenchRuntime.Context context) { current.set(context); }
    public static void clear() { current.remove(); }
}
