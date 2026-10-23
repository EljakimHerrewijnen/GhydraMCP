package eu.starsong.ghidra.util;

import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import org.junit.Test;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static eu.starsong.ghidra.util.ProgramPersistenceChecks.proxy;
import static org.junit.Assert.*;

/** Run with scripts/test_program_lifecycle.py against a complete Ghidra runtime. */
public class ProgramAccessChecks {
    private static class StubTool extends PluginTool {
        private final ProgramManager manager;
        StubTool(ProgramManager manager) { this.manager = manager; }
        @Override public <T> T getService(Class<T> service) {
            return service == ProgramManager.class ? service.cast(manager) : null;
        }
    }
    private void checkOpen(boolean activate, boolean attachFails) throws Exception {
        AtomicBoolean released = new AtomicBoolean();
        AtomicInteger state = new AtomicInteger(-1);
        Program program = proxy(Program.class, (p, m, args) -> switch (m.getName()) {
            case "isChangeable" -> false;
            case "release" -> { released.set(true); yield null; }
            default -> throw new AssertionError("Unexpected program operation: " + m.getName());
        });
        DomainFile file = proxy(DomainFile.class, (p, m, args) -> switch (m.getName()) {
            case "getDomainObjectClass" -> Program.class;
            case "getDomainObject" -> {
                assertFalse("Disk loading must stay off the EDT", SwingUtilities.isEventDispatchThread());
                assertEquals(false, args[1]); // no automatic upgrade
                assertEquals(false, args[2]); // no recovery
                yield program;
            }
            default -> throw new AssertionError("Unexpected file operation: " + m.getName());
        });
        ProgramManager manager = proxy(ProgramManager.class, (p, m, args) -> {
            assertEquals("openProgram", m.getName());
            assertEquals("Must attach an already loaded program", 2, args.length);
            assertSame(program, args[0]);
            assertTrue(SwingUtilities.isEventDispatchThread());
            state.set((Integer) args[1]);
            if (attachFails) throw new IllegalStateException("attach failed");
            return null;
        });
        StubTool tool = new StubTool(manager);
        try {
            assertSame(program, ProgramAccess.open(tool, file, activate));
            assertFalse(attachFails);
        } catch (java.lang.reflect.InvocationTargetException e) {
            if (!attachFails) throw e;
        }
        if (activate && attachFails) assertTrue("Failed opens release their consumer", released.get());
        else assertFalse("API owns its loaded program until disposal", released.get());
        ProgramAccess.dispose(tool);
        assertTrue("Disposal releases the API consumer", released.get());
        assertEquals(activate ? ProgramManager.OPEN_CURRENT : -1, state.get());
    }

    @Test public void backgroundOpenNeverActivatesGui() throws Exception { checkOpen(false, false); }
    @Test public void activationIsExplicit() throws Exception { checkOpen(true, false); }
    @Test public void attachmentFailureReleasesConsumer() throws Exception { checkOpen(true, true); }

    @Test public void versionFailureNeverInvokesInteractiveOpen() throws Exception {
        DomainFile file = proxy(DomainFile.class, (p, m, args) -> switch (m.getName()) {
            case "getDomainObjectClass" -> Program.class;
            case "getDomainObject" -> throw new IOException("upgrade required");
            default -> null;
        });
        ProgramManager manager = proxy(ProgramManager.class, (p, m, args) -> {
            throw new AssertionError("Interactive opener must never run");
        });
        try {
            ProgramAccess.open(new StubTool(manager), file, false);
            fail("Expected load failure");
        } catch (IOException e) {
            assertEquals("upgrade required", e.getMessage());
        }
    }
}
