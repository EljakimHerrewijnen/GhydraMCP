package eu.starsong.ghidra.util;

import ghidra.program.model.listing.Program;
import org.junit.Test;

import javax.swing.SwingUtilities;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static eu.starsong.ghidra.util.ProgramPersistenceChecks.proxy;
import static org.junit.Assert.*;

public class TransactionChecks {
    private final AtomicInteger starts = new AtomicInteger();
    private final AtomicReference<Boolean> committed = new AtomicReference<>();

    private Program program(boolean locked) {
        return proxy(Program.class, (p, method, args) -> switch (method.getName()) {
            case "isClosed" -> false;
            case "isChangeable" -> true;
            case "isLocked" -> locked;
            case "getConsumerList" -> java.util.List.of();
            case "addConsumer" -> true;
            case "release" -> null;
            case "getCurrentTransactionInfo" -> null;
            case "startTransaction" -> { starts.incrementAndGet(); yield 1; }
            case "endTransaction" -> { committed.set((Boolean) args[1]); yield args[1]; }
            default -> throw new AssertionError("Unexpected operation: " + method.getName());
        });
    }

    @Test public void longMutationLeavesGuiEventThreadResponsive() throws Exception {
        Program program = program(false);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch finish = new CountDownLatch(1);
        var executor = Executors.newSingleThreadExecutor();
        try {
            var future = executor.submit(() -> TransactionHelper.executeInTransaction(program, "long edit", () -> {
                assertFalse(SwingUtilities.isEventDispatchThread());
                started.countDown();
                assertTrue(finish.await(5, TimeUnit.SECONDS));
                return "done";
            }));
            assertTrue(started.await(5, TimeUnit.SECONDS));
            CountDownLatch heartbeat = new CountDownLatch(1);
            SwingUtilities.invokeLater(heartbeat::countDown);
            assertTrue("The GUI must handle events while API work runs", heartbeat.await(2, TimeUnit.SECONDS));
            try {
                TransactionHelper.executeInTransaction(program, "second request", () -> failOperation());
                fail("Expected contention failure");
            } catch (TransactionHelper.TransactionException expected) {
                assertTrue(expected.getMessage().contains("PROGRAM_BUSY"));
            }
            finish.countDown();
            assertEquals("done", future.get(5, TimeUnit.SECONDS));
            assertEquals(Boolean.TRUE, committed.get());
        } finally {
            finish.countDown();
            executor.shutdownNow();
        }
    }

    private Object failOperation() { throw new AssertionError("Busy operation must not run"); }

    @Test public void nestedOperationsShareOneTransaction() throws Exception {
        Program program = program(false);
        assertEquals("nested", TransactionHelper.executeInTransaction(program, "outer", () ->
            TransactionHelper.executeInTransaction(program, "inner", () -> "nested")));
        assertEquals(1, starts.get());
        assertEquals(Boolean.TRUE, committed.get());
    }

    @Test public void failedOperationRollsBackAndPreservesCause() throws Exception {
        try {
            TransactionHelper.executeInTransaction(program(false), "bad edit", () -> { throw new IllegalArgumentException("bad data"); });
            fail("Expected operation error");
        } catch (TransactionHelper.TransactionException e) {
            assertEquals("bad data", e.getCause().getMessage());
        }
        assertEquals(Boolean.FALSE, committed.get());
    }

    @Test public void lockedProgramFailsBeforeStartingTransaction() throws Exception {
        try {
            TransactionHelper.executeInTransaction(program(true), "locked edit", () -> failOperation());
            fail("Expected busy error");
        } catch (TransactionHelper.TransactionException e) {
            assertTrue(e.getMessage().contains("PROGRAM_BUSY"));
        }
        assertEquals(0, starts.get());
    }

    @Test public void accidentalGuiThreadMutationFailsImmediately() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                TransactionHelper.executeInTransaction(program(false), "GUI edit", () -> failOperation());
                fail("Expected thread error");
            } catch (TransactionHelper.TransactionException expected) {
                assertTrue(expected.getMessage().contains("Swing thread"));
            }
        });
        assertEquals(0, starts.get());
    }
}
