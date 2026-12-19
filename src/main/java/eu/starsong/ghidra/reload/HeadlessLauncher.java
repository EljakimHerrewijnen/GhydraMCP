package eu.starsong.ghidra.reload;

import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import java.nio.file.Path;

/** Stable entrypoint for support/launch.sh; backend remains outside Ghidra's classpath. */
public final class HeadlessLauncher implements GhidraLaunchable {
    @Override public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        Path shell=Path.of(HeadlessLauncher.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        Path artifact=shell.getParent().getParent().resolve("backend/GhydraMCP-backend.jar");
        try(BackendClassLoader loader=new BackendClassLoader(artifact)) {
            try {
                loader.loadClass("eu.starsong.ghidra.workbench.HeadlessMain")
                    .getMethod("run",GhidraApplicationLayout.class,String[].class).invoke(null,layout,args);
            } catch(java.lang.reflect.InvocationTargetException failure) {
                if(failure.getCause() instanceof Exception cause) throw cause;
                throw failure;
            }
        }
    }
}
