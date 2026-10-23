package eu.starsong.ghidra.util;

import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.util.LinkedHashMap;
import java.util.Map;

/** Noninteractive saves: never force transactions, check out files, or invoke Save As. */
public final class ProgramPersistence {
    private ProgramPersistence() {}

    public static Map<String, Object> save(Program program, String projectName) {
        Map<String, Object> result = new LinkedHashMap<>();
        DomainFile file = program.getDomainFile();
        result.put("programId", projectName + ":" + file.getPathname());
        result.put("name", program.getName());
        result.put("path", file.getPathname());
        try {
            if (program.isClosed()) {
                return failure(result, "PROGRAM_CLOSED", "Program has been closed");
            }
            if (program.getCurrentTransactionInfo() != null) {
                return failure(result, "PROGRAM_BUSY", "Program has an active transaction; retry after it finishes");
            }
            if (!program.isChanged()) {
                result.put("status", "unchanged");
                result.put("saved", false);
                return result;
            }
            if (!file.isInWritableProject() || !program.canSave()) {
                return failure(result, "NOT_WRITABLE", "Program cannot be saved to its existing project file");
            }
            // The database acquires its own lock atomically and rejects concurrent transactions.
            program.save("Saved by GhydraMCP", TaskMonitor.DUMMY);
            result.put("status", "saved");
            result.put("saved", true);
            result.put("changed", program.isChanged());
        } catch (Exception e) {
            return failure(result, "SAVE_FAILED", e.getMessage());
        }
        return result;
    }

    private static Map<String, Object> failure(Map<String, Object> result, String code, String message) {
        result.put("status", "failed");
        result.put("saved", false);
        result.put("error", Map.of("code", code, "message", message == null ? code : message));
        return result;
    }
}
