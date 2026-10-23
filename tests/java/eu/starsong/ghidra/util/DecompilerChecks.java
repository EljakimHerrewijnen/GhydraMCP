package eu.starsong.ghidra.util;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.*;

public class DecompilerChecks {
    @BeforeClass public static void initialize() throws Exception { ProgramDatabaseChecks.initializeGhidra(); }

    private Program program(String name, byte value, Object owner) throws Exception {
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        Program program = new ProgramDB(name, language, language.getDefaultCompilerSpec(), owner);
        TransactionHelper.executeInTransaction(program, "test function", () -> {
            var start = program.getAddressFactory().getAddress("1000");
            byte[] bytes = {(byte) 0xb8, value, 0, 0, 0, (byte) 0xc3}; // mov eax, immediate; ret
            program.getMemory().createInitializedBlock("code", start, new ByteArrayInputStream(bytes), bytes.length, TaskMonitor.DUMMY, false).setExecute(true);
            assertTrue(new DisassembleCommand(start, null, true).applyTo(program));
            program.getFunctionManager().createFunction("test", start, new AddressSet(start, start.add(5)), SourceType.USER_DEFINED);
            return null;
        });
        return program;
    }

    @Test public void concurrentProgramSwitchesKeepResultsAndConsumersSeparate() throws Exception {
        Object owner = new Object();
        Program first = program("first", (byte) 42, owner);
        Program second = program("second", (byte) 99, owner);
        DecompilerCache cache = new DecompilerCache();
        var executor = Executors.newFixedThreadPool(2);
        try {
            Function a = first.getFunctionManager().getFunctions(true).next();
            Function b = second.getFunctionManager().getFunctions(true).next();
            CountDownLatch start = new CountDownLatch(1);
            var aResult = executor.submit(() -> { start.await(); return cache.getDecompileResults(a, 10); });
            var bResult = executor.submit(() -> { start.await(); return cache.getDecompileResults(b, 10); });
            start.countDown();
            var firstResult = aResult.get(15, TimeUnit.SECONDS);
            var secondResult = bResult.get(15, TimeUnit.SECONDS);
            assertNotNull(firstResult);
            assertNotNull(secondResult);
            assertTrue(firstResult.getErrorMessage(), firstResult.decompileCompleted());
            assertTrue(secondResult.getErrorMessage(), secondResult.decompileCompleted());
            assertSame(first, firstResult.getFunction().getProgram());
            assertSame(second, secondResult.getFunction().getProgram());
            assertTrue(cache.getDecompileResults(a, 10).decompileCompleted());
            assertTrue("Cache must hold a program consumer", first.isUsedBy(cache));
            assertFalse("Switching programs must release the previous consumer", second.isUsedBy(cache));
            assertTrue(cache.releaseProgramIfIdle(first));
            assertFalse("An idle program must be releasable for deletion", first.isUsedBy(cache));
        } finally {
            executor.shutdownNow();
            cache.dispose();
            first.release(owner);
            second.release(owner);
        }
        assertTrue(first.isClosed());
        assertTrue(second.isClosed());
    }
}
