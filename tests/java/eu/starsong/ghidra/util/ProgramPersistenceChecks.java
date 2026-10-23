package eu.starsong.ghidra.util;

import ghidra.framework.model.DomainFile;
import ghidra.framework.model.TransactionInfo;
import ghidra.program.model.listing.Program;
import org.junit.Test;

import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

/** Run with scripts/test_program_lifecycle.py against a complete Ghidra runtime. */
public class ProgramPersistenceChecks {
    static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (p, method, args) -> {
            if (method.getDeclaringClass() == Object.class) {
                return switch (method.getName()) {
                    case "hashCode" -> System.identityHashCode(p);
                    case "equals" -> p == args[0];
                    case "toString" -> type.getSimpleName() + " stub";
                    default -> null;
                };
            }
            return handler.invoke(p, method, args);
        }));
    }

    private final AtomicInteger saves = new AtomicInteger();

    private Program program(boolean changed, boolean writable, boolean busy, boolean fail) {
        DomainFile file = proxy(DomainFile.class, (p, m, args) -> switch (m.getName()) {
            case "getPathname" -> "/folder/image";
            case "isInWritableProject" -> writable;
            default -> null;
        });
        return proxy(Program.class, (p, m, args) -> switch (m.getName()) {
            case "getDomainFile" -> file;
            case "getName" -> "image";
            case "isClosed" -> false;
            case "getCurrentTransactionInfo" -> busy ? proxy(TransactionInfo.class, (q, n, a) -> null) : null;
            case "isChanged" -> changed && saves.get() == 0;
            case "canSave" -> writable;
            case "save" -> {
                saves.incrementAndGet();
                if (fail) throw new IOException("disk full");
                yield null;
            }
            default -> throw new AssertionError("Unexpected program operation: " + m.getName());
        });
    }

    @Test public void savesChangedProgramToExistingDatabase() {
        Map<String, Object> result = ProgramPersistence.save(program(true, true, false, false), "project");
        assertEquals("saved", result.get("status"));
        assertEquals("project:/folder/image", result.get("programId"));
        assertEquals(false, result.get("changed"));
        assertEquals(1, saves.get());
    }

    @Test public void cleanProgramNeedsNoWriteEvenIfReadOnly() {
        assertEquals("unchanged", ProgramPersistence.save(program(false, false, false, false), "p").get("status"));
        assertEquals(0, saves.get());
    }

    @Test public void refusesActiveTransactionWithoutSaving() {
        Map<?, ?> error = (Map<?, ?>) ProgramPersistence.save(program(true, true, true, false), "p").get("error");
        assertEquals("PROGRAM_BUSY", error.get("code"));
        assertEquals(0, saves.get());
    }

    @Test public void reportsReadOnlyChanges() {
        Map<?, ?> error = (Map<?, ?>) ProgramPersistence.save(program(true, false, false, false), "p").get("error");
        assertEquals("NOT_WRITABLE", error.get("code"));
        assertEquals(0, saves.get());
    }

    @Test public void preservesSaveFailure() {
        Map<?, ?> error = (Map<?, ?>) ProgramPersistence.save(program(true, true, false, true), "p").get("error");
        assertEquals("SAVE_FAILED", error.get("code"));
        assertEquals("disk full", error.get("message"));
    }
}
