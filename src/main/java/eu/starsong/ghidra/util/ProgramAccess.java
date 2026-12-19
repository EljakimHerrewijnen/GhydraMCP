package eu.starsong.ghidra.util;

import eu.starsong.ghidra.reload.ProgramState;
import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.task.TaskMonitor;

import javax.swing.SwingUtilities;
import java.io.IOException;

/** API programs have their own consumers and are attached to the GUI only on request. */
public final class ProgramAccess {
    private ProgramAccess() {}

    public static Program getCurrentProgram(PluginTool tool) { return eu.starsong.ghidra.workbench.RequestContext.current() == null ? ProgramState.current(tool) : eu.starsong.ghidra.workbench.RequestContext.program(); }
    public static void select(PluginTool tool, Program program) { ProgramState.select(tool, program); }
    public static void followGui(PluginTool tool) { ProgramState.followGui(tool); }
    public static Program[] getOpenPrograms(PluginTool tool) { return ProgramState.programs(tool); }

    public static Program open(PluginTool tool, DomainFile file, boolean activate) throws Exception {
        if (!Program.class.isAssignableFrom(file.getDomainObjectClass())) {
            throw new IOException("File is not a program: " + file.getPathname());
        }
        if (SwingUtilities.isEventDispatchThread()) {
            throw new IOException("Program loading must run off the Swing thread");
        }
        Object consumer = new Object();
        Program program = (Program) file.getDomainObject(consumer, false, false, TaskMonitor.DUMMY);
        boolean retained = false;
        try {
            if (activate) {
                ProgramManager manager = tool.getService(ProgramManager.class);
                if (manager == null) throw new IOException("ProgramManager service not available");
                if (program.isChangeable() && GhidraProgramUtilities.shouldAskToAnalyze(program)) {
                    TransactionHelper.executeInTransaction(program, "Suppress initial analysis prompt", () -> {
                        GhidraProgramUtilities.markProgramNotToAskToAnalyze(program);
                        return null;
                    }, true);
                }
                SwingUtilities.invokeAndWait(() -> manager.openProgram(program, ProgramManager.OPEN_CURRENT));
            }
            // A hidden ProgramManager entry still has GUI consumers. Those capture cursor
            // and focus state and can restore it on rollback. Background API programs stay
            // outside ProgramManager altogether.
            retained = ProgramState.adopt(tool, program, consumer);
            return program;
        } finally {
            if (!retained) program.release(consumer);
        }
    }

    public static boolean isInGui(Program program) {
        return program.getConsumerList().stream().anyMatch(consumer -> consumer instanceof PluginTool);
    }

    public static void release(PluginTool tool, Program program) { ProgramState.release(tool, program); }

    public static void dispose(PluginTool tool) {
        for (Program program : ProgramState.ownedPrograms(tool)) ApiAnalysis.cancel(program);
        ProgramState.dispose(tool);
    }
}
