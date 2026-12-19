package eu.starsong.ghidra.util;

import ghidra.program.model.listing.Program;

import javax.swing.SwingUtilities;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.locks.ReentrantLock;

/** Database work runs on the request worker, never on the GUI thread. */
public final class TransactionHelper {
    private static final Map<Program, ReentrantLock> locks = new WeakHashMap<>();
    private static final ThreadLocal<Map<Program, Boolean>> active =
        ThreadLocal.withInitial(IdentityHashMap::new);

    private TransactionHelper() {}

    @FunctionalInterface
    public interface GhidraSupplier<T> {
        T get() throws Exception;
    }

    public static <T> T executeInTransaction(Program program, String name, GhidraSupplier<T> operation)
            throws TransactionException {
        return executeInTransaction(program, name, operation, ApiHttpServer.allowsGuiChanges());
    }

    static <T> T executeInTransaction(Program program, String name, GhidraSupplier<T> operation, boolean allowGui)
            throws TransactionException {
        if (program == null) throw new IllegalArgumentException("Program cannot be null for transaction");
        if (SwingUtilities.isEventDispatchThread()) {
            throw new TransactionException("API database operations must run off the Swing thread");
        }
        Map<Program, Boolean> running = active.get();
        if (running.containsKey(program)) {
            try {
                return operation.get();
            } catch (Exception e) {
                throw new TransactionException("Operation failed: " + e.getMessage(), e);
            }
        }
        ReentrantLock lock;
        synchronized (locks) {
            lock = locks.computeIfAbsent(program, p -> new ReentrantLock());
        }
        if (!lock.tryLock()) throw new TransactionException("PROGRAM_BUSY: another API mutation is running");
        int tx = -1;
        boolean commit = false;
        Object consumer = new Object();
        boolean retained = false;
        try {
            if (program.isClosed()) throw new TransactionException("PROGRAM_CLOSED");
            retained = program.addConsumer(consumer);
            if (!retained) throw new TransactionException("PROGRAM_CLOSED");
            if (!allowGui && ProgramAccess.isInGui(program)) {
                throw new TransactionException("PROGRAM_IN_GUI: use a background program or explicitly pass allowGui=true in the request query");
            }
            if (!program.isChangeable()) throw new TransactionException("NOT_WRITABLE");
            if (program.isLocked() || program.getCurrentTransactionInfo() != null) {
                throw new TransactionException("PROGRAM_BUSY: program has an active transaction or lock");
            }
            tx = program.startTransaction(name);
            if (tx < 0) throw new TransactionException("Failed to start transaction: " + name);
            running.put(program, true);
            T result = operation.get();
            commit = true;
            return result;
        } catch (TransactionException e) {
            throw e;
        } catch (Exception e) {
            throw new TransactionException("Operation failed: " + e.getMessage(), e);
        } finally {
            try {
                if (tx >= 0 && !program.endTransaction(tx, commit) && commit) {
                    throw new TransactionException("Transaction did not commit: " + name);
                }
                if (tx >= 0 && commit && eu.starsong.ghidra.workbench.RequestContext.current() != null &&
                        eu.starsong.ghidra.workbench.RequestContext.current().write) {
                    try { program.save("Workbench local edit", ghidra.util.task.TaskMonitor.DUMMY); }
                    catch (Exception failure) { throw new TransactionException("LOCAL_SAVE_FAILED: edit remains in memory; save explicitly before closing", failure); }
                }
            } finally {
                running.remove(program);
                if (running.isEmpty()) active.remove();
                lock.unlock();
                if (retained) program.release(consumer);
            }
        }
    }

    public static class TransactionException extends Exception {
        public TransactionException(String message) { super(message); }
        public TransactionException(String message, Throwable cause) { super(message, cause); }
    }
}
