package eu.starsong.ghidra.util;

import ghidra.framework.model.DomainFile;
import ghidra.program.database.ProgramDB;
import ghidra.util.task.TaskMonitor;
import org.junit.Test;
import java.util.concurrent.atomic.AtomicBoolean;

import static eu.starsong.ghidra.util.ProgramPersistenceChecks.proxy;
import static org.junit.Assert.*;

public class CheckinChecks {
    private void check(boolean exclusive, boolean latest, String expectedError) throws Exception {
        AtomicBoolean called = new AtomicBoolean();
        DomainFile file = proxy(DomainFile.class, (p, method, args) -> switch (method.getName()) {
            case "isCheckedOutExclusive" -> exclusive;
            case "isLatestVersion" -> latest;
            case "canMerge" -> !latest;
            case "getDomainObjectClass" -> ProgramDB.class;
            case "getOpenedDomainObject" -> null;
            case "checkin" -> { called.set(true); yield null; }
            default -> throw new AssertionError("Unexpected file operation: " + method.getName());
        });
        try {
            NonInteractiveCheckin.checkin(file, null, TaskMonitor.DUMMY);
            assertNull(expectedError);
        } catch (IllegalStateException e) {
            assertNotNull(expectedError);
            assertTrue(e.getMessage(), e.getMessage().startsWith(expectedError));
        }
        assertEquals(expectedError == null, called.get());
    }

    @Test public void nonexclusiveCheckinCannotOpenMergeUi() throws Exception { check(false, true, "EXCLUSIVE_CHECKOUT_REQUIRED"); }
    @Test public void outOfDateCheckinCannotOpenMergeUi() throws Exception { check(true, false, "MERGE_REQUIRED"); }
    @Test public void exclusiveCurrentDatabaseUsesFastCheckin() throws Exception { check(true, true, null); }
}
