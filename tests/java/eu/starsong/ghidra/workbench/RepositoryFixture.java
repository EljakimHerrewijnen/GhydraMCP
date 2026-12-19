package eu.starsong.ghidra.workbench;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.*;
import ghidra.server.RepositoryManager;
import java.io.File;
public final class RepositoryFixture {
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),new HeadlessGhidraApplicationConfiguration());
        RepositoryManager manager=new RepositoryManager(new File(args[1]),true,0,false);
        manager.getUserManager().addUser("fixture");
        manager.createRepository("fixture","FixtureRepo");
        manager.dispose();
    }
}
