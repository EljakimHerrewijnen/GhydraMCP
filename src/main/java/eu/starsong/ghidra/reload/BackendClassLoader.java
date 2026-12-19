package eu.starsong.ghidra.reload;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;

/** Backend classes must come from this artifact, even in development classpaths. */
final class BackendClassLoader extends URLClassLoader {
    BackendClassLoader(Path artifact) throws IOException {
        super(new URL[] {artifact.toUri().toURL()}, Backend.class.getClassLoader());
    }
    @Override protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        boolean implementation = name.startsWith("eu.starsong.ghidra.") &&
            !name.startsWith("eu.starsong.ghidra.reload.") &&
            !name.startsWith("eu.starsong.ghidra.documents.") &&
            !name.equals("eu.starsong.ghidra.GhydraMCPPlugin") &&
            !name.startsWith("eu.starsong.ghidra.GhydraMCPPlugin$");
        if (!implementation) return super.loadClass(name, resolve);
        synchronized (getClassLoadingLock(name)) {
            Class<?> type = findLoadedClass(name);
            if (type == null) type = findClass(name);
            if (resolve) resolveClass(type);
            return type;
        }
    }
}
