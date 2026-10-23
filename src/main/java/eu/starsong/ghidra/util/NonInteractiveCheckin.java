package eu.starsong.ghidra.util;

import ghidra.framework.data.CheckinHandler;
import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/** Ghidra's ordinary checkin can open a modal merge manager. Only use its fast path. */
public final class NonInteractiveCheckin {
    private NonInteractiveCheckin() {}

    public static void checkin(DomainFile file, CheckinHandler handler, TaskMonitor monitor) throws Exception {
        validate(file);
        file.checkin(handler, monitor);
    }

    public static void validate(DomainFile file) throws Exception {
        // An exclusive checkout prevents a concurrent repository update from making
        // Ghidra fall back to its interactive merge after our preflight check.
        if (!file.isCheckedOutExclusive()) {
            throw new IllegalStateException("EXCLUSIVE_CHECKOUT_REQUIRED: silent checkin requires an exclusive checkout");
        }
        if (!file.isLatestVersion() || file.canMerge()) {
            throw new IllegalStateException("MERGE_REQUIRED: resolve repository changes in Ghidra before checking in through the API");
        }
        if (!DomainObjectAdapterDB.class.isAssignableFrom(file.getDomainObjectClass())) {
            throw new IllegalStateException("NONINTERACTIVE_CHECKIN_UNSUPPORTED: file type does not support database checkin");
        }
        Object consumer = new Object();
        DomainObject open = file.getOpenedDomainObject(consumer);
        if (open != null) {
            try {
                if (open instanceof Program && ProgramAccess.isInGui((Program) open) && !ApiHttpServer.allowsGuiChanges()) {
                    throw new IllegalStateException("PROGRAM_IN_GUI: close the GUI program or explicitly pass allowGui=true");
                }
                if (open.isLocked() || open.getCurrentTransactionInfo() != null) {
                    throw new IllegalStateException("PROGRAM_BUSY: cannot check in during an active transaction");
                }
            } finally {
                open.release(consumer);
            }
        }
    }
}
