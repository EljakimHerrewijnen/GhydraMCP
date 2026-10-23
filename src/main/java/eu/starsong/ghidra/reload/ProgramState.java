package eu.starsong.ghidra.reload;

import ghidra.app.services.ProgramManager;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;

import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;

/** Program consumers and selection outlive every backend generation. No GUI actions here. */
public final class ProgramState {
    private static final Map<PluginTool, Context> contexts = new WeakHashMap<>();
    private static final class Context {
        Program target;
        boolean pinned;
        final Map<Program, Object> consumers = new IdentityHashMap<>();
    }
    private ProgramState() {}

    public static synchronized Program current(PluginTool tool) {
        Context context = contexts.get(tool);
        if (context != null && context.pinned) {
            return context.target.isClosed() ? null : context.target;
        }
        ProgramManager manager = tool.getService(ProgramManager.class);
        return manager == null ? null : manager.getCurrentProgram();
    }

    public static synchronized void select(PluginTool tool, Program program) {
        Context context = contexts.computeIfAbsent(tool, key -> new Context());
        context.target = program;
        context.pinned = true;
    }

    public static synchronized void followGui(PluginTool tool) {
        Context context = contexts.get(tool);
        if (context != null) { context.target = null; context.pinned = false; }
    }

    public static Program[] programs(PluginTool tool) {
        LinkedHashSet<Program> result = new LinkedHashSet<>();
        ProgramManager manager = tool.getService(ProgramManager.class);
        if (manager != null) result.addAll(List.of(manager.getAllOpenPrograms()));
        synchronized (ProgramState.class) {
            Context context = contexts.get(tool);
            if (context != null) result.addAll(context.consumers.keySet());
        }
        result.removeIf(Program::isClosed);
        return result.toArray(Program[]::new);
    }

    public static synchronized Program[] ownedPrograms(PluginTool tool) {
        Context context = contexts.get(tool);
        return context == null ? new Program[0] : context.consumers.keySet().toArray(Program[]::new);
    }

    /** Adopts an existing consumer, returning false when this program was already retained. */
    public static synchronized boolean adopt(PluginTool tool, Program program, Object consumer) {
        Context context = contexts.computeIfAbsent(tool, key -> new Context());
        boolean adopted = !context.consumers.containsKey(program);
        if (adopted) context.consumers.put(program, consumer);
        context.target = program;
        context.pinned = true;
        return adopted;
    }

    public static void release(PluginTool tool, Program program) {
        Object consumer;
        synchronized (ProgramState.class) {
            Context context = contexts.get(tool);
            consumer = context == null ? null : context.consumers.remove(program);
        }
        if (consumer != null) program.release(consumer);
    }

    /** Only called after a tool's backend has drained, never during a live update. */
    public static void dispose(PluginTool tool) {
        Context context;
        synchronized (ProgramState.class) { context = contexts.remove(tool); }
        if (context != null) context.consumers.forEach(Program::release);
    }
}
