package eu.starsong.ghidra.util;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import eu.starsong.ghidra.reload.Backend;

/** Explicit analysis jobs without tool background commands, task dialogs, or error popups. */
public final class ApiAnalysis {
    private static final Map<Program, Job> jobs = new WeakHashMap<>();
    private static final ExecutorService workers = Executors.newCachedThreadPool(task -> {
        Thread thread = new Thread(null, task, "GhydraMCP-analysis", 4 * 1024 * 1024);
        thread.setDaemon(true);
        thread.setContextClassLoader(Backend.class.getClassLoader());
        return thread;
    });

    private static final class Job {
        final TaskMonitor monitor = new TaskMonitorAdapter(true);
        volatile boolean running = true;
        volatile String error;
    }

    private ApiAnalysis() {}

    public static boolean isIdle() {
        synchronized (jobs) { return jobs.values().stream().noneMatch(job -> job.running); }
    }

    public static void shutdown() {
        if (!isIdle()) throw new IllegalStateException("Analysis is still running");
        workers.shutdown();
        try {
            if (!workers.awaitTermination(5, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Analysis worker did not terminate");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while retiring analysis workers", e);
        }
    }

    public static void start(Program program, boolean background) throws Exception {
        if (ProgramAccess.isInGui(program)) {
            throw new IllegalStateException("PROGRAM_IN_GUI: analysis requires a background program; use a background copy of this program");
        }
        Job job = new Job();
        synchronized (jobs) {
            Job previous = jobs.get(program);
            if (previous != null && previous.running) throw new IllegalStateException("ANALYSIS_RUNNING");
            if (AutoAnalysisManager.getAnalysisManager(program).isAnalyzing()) {
                throw new IllegalStateException("ANALYSIS_RUNNING");
            }
            if (program.isLocked() || program.getCurrentTransactionInfo() != null) {
                throw new IllegalStateException("PROGRAM_BUSY");
            }
            if (!program.addConsumer(job)) throw new IllegalStateException("PROGRAM_CLOSED");
            jobs.put(program, job);
        }
        Runnable work = () -> {
            try {
                if (ProgramAccess.isInGui(program)) throw new IllegalStateException("PROGRAM_IN_GUI");
                AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
                // This manager has no GUI owners. Propagate analyzer exceptions to job status
                // instead of AutoAnalysisManager's default Msg.showError dialog.
                manager.setDebug(true);
                TransactionHelper.executeInTransaction(program, "API auto-analysis", () -> {
                    manager.reAnalyzeAll(null);
                    manager.startAnalysis(job.monitor, false);
                    job.monitor.checkCancelled();
                    GhidraProgramUtilities.markProgramAnalyzed(program);
                    return null;
                });
            } catch (Exception e) {
                job.error = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            } finally {
                job.running = false;
                program.release(job);
            }
        };
        if (background) workers.execute(work);
        else {
            work.run();
            if (job.error != null) throw new java.io.IOException("Analysis failed: " + job.error);
        }
    }

    public static Map<String, Object> status(Program program) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("programName", program.getName());
        synchronized (jobs) {
            Job job = jobs.get(program);
            result.put("isAnalyzing", (job != null && job.running) ||
                AutoAnalysisManager.getAnalysisManager(program).isAnalyzing());
            if (job != null && job.error != null) result.put("error", job.error);
        }
        result.put("analysisComplete", GhidraProgramUtilities.isAnalyzed(program));
        return result;
    }

    public static void cancel(Program program) {
        synchronized (jobs) {
            Job job = jobs.get(program);
            if (job != null && job.running) job.monitor.cancel();
        }
    }

    public static boolean isRunning(Program program) {
        synchronized (jobs) {
            Job job = jobs.get(program);
            return job != null && job.running;
        }
    }
}
