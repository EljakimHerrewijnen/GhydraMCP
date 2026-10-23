package eu.starsong.ghidra.util;

import ghidra.GhidraApplicationLayout;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.model.DomainFile;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.task.TaskMonitor;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.Assert.*;

/** Real database persistence, using an isolated temporary project. */
public class ProgramDatabaseChecks {
    @BeforeClass public static void initializeGhidra() throws Exception {
        if (!Application.isInitialized()) {
            System.setProperty("java.protocol.handler.pkgs", "ghidra.framework.protocol");
            Application.initializeApplication(new GhidraApplicationLayout(new File(System.getenv("GHIDRA_HOME"))),
                new HeadlessGhidraApplicationConfiguration());
        }
    }

    @Test public void savedChangesAndPromptPreferenceSurviveReopen() throws Exception {
        Path directory = Files.createTempDirectory("ghydra-save-check-");
        GhidraProject project = GhidraProject.createProject(directory.toString(), "check", true);
        Object consumer = new Object();
        try {
            Language language = DefaultLanguageService.getLanguageService()
                .getLanguage(new LanguageID("x86:LE:64:default"));
            Program program = new ProgramDB("image", language, language.getDefaultCompilerSpec(), consumer);
            DomainFile file;
            try {
                file = project.getRootFolder().createFile("image", program, TaskMonitor.DUMMY);
                GhidraProgramUtilities.markProgramNotToAskToAnalyze(program);
                int tx = program.startTransaction("write marker");
                try {
                    program.getOptions(Program.PROGRAM_INFO).setString("Ghydra Save Check", "persisted");
                } finally {
                    program.endTransaction(tx, true);
                }
                assertFalse(GhidraProgramUtilities.isAnalyzed(program));
                assertEquals("saved", ProgramPersistence.save(program, "check").get("status"));
            } finally {
                program.release(consumer);
            }
            Program reopened = (Program) file.getDomainObject(consumer, false, false, TaskMonitor.DUMMY);
            try {
                assertEquals("persisted", reopened.getOptions(Program.PROGRAM_INFO).getString("Ghydra Save Check", ""));
                assertFalse(GhidraProgramUtilities.shouldAskToAnalyze(reopened));
                assertFalse("Disabling a prompt must not claim completed analysis", GhidraProgramUtilities.isAnalyzed(reopened));
            } finally {
                reopened.release(consumer);
            }
        } finally {
            project.close();
            Files.deleteIfExists(directory);
        }
    }
}
