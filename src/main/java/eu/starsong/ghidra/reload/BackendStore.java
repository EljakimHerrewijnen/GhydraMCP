package eu.starsong.ghidra.reload;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.jar.JarFile;

/** Immutable staged JARs and an atomically replaced startup selection. */
final class BackendStore {
    static final int PROTOCOL = 1;
    static final int API_VERSION = 2020;
    static final String ENTRY_POINT = "eu.starsong.ghidra.backend.GhydraBackend";
    static final long MAX_BYTES = 64L * 1024 * 1024;
    private static final String PREFIX = "eu/starsong/ghidra/";
    final Path directory;
    final Path bundled;
    final Path tokenFile;
    private volatile String token;

    record Artifact(Path path, String sha256, String build) {
        Map<String, Object> info() { return Map.of("path", path.toString(), "sha256", sha256, "build", build); }
    }
    record Selection(Artifact active, Artifact previous) {}

    BackendStore(Path directory, Path bundled) {
        this.directory = directory.toAbsolutePath().normalize();
        this.bundled = bundled.toAbsolutePath().normalize();
        tokenFile = this.directory.resolve("update.token");
    }

    void initialize() throws IOException {
        Files.createDirectories(directory);
        privatePermissions(directory, "rwx------");
        if (!Files.exists(tokenFile)) {
            byte[] bytes = new byte[32];
            new SecureRandom().nextBytes(bytes);
            Path temporary = Files.createTempFile(directory, "token-", ".tmp");
            try {
                privatePermissions(temporary, "rw-------");
                Files.writeString(temporary, HexFormat.of().formatHex(bytes), StandardCharsets.US_ASCII);
                // Another loader process may have created its token already.
                try { Files.move(temporary, tokenFile); } catch (FileAlreadyExistsException ignored) {}
            } finally { Files.deleteIfExists(temporary); }
        }
        if (Files.isSymbolicLink(tokenFile)) throw new IOException("Update token must be a regular private file");
        privatePermissions(tokenFile, "rw-------");
        token = Files.readString(tokenFile, StandardCharsets.US_ASCII).strip();
        if (!token.matches("[0-9a-f]{64}")) throw new IOException("Invalid update token file");
    }

    boolean authorized(String supplied) {
        return token != null && supplied != null && supplied.length() == 64 && MessageDigest.isEqual(
            token.getBytes(StandardCharsets.US_ASCII), supplied.getBytes(StandardCharsets.US_ASCII));
    }

    Artifact stage(Path source, String expectedHash) throws Exception {
        if (expectedHash == null || !expectedHash.matches("(?i)[0-9a-f]{64}")) {
            throw new IllegalArgumentException("sha256 must contain exactly 64 hexadecimal characters");
        }
        if (!Files.isRegularFile(source)) throw new IOException("Backend artifact is not a regular file");
        Path temporary = Files.createTempFile(directory, "backend-", ".tmp");
        try {
            privatePermissions(temporary, "rw-------");
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            long size = 0;
            try (InputStream input = Files.newInputStream(source); OutputStream output = Files.newOutputStream(temporary)) {
                byte[] buffer = new byte[65536];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    size += count;
                    if (size > MAX_BYTES) throw new IOException("Backend exceeds 64 MiB");
                    digest.update(buffer, 0, count);
                    output.write(buffer, 0, count);
                }
            }
            String hash = HexFormat.of().formatHex(digest.digest());
            if (!hash.equalsIgnoreCase(expectedHash)) throw new IOException("SHA256_MISMATCH");
            Artifact checked = inspect(temporary, hash);
            Path destination = directory.resolve(hash + ".jar");
            if (Files.exists(destination)) {
                if (!sha256(destination).equals(hash)) throw new IOException("Staged backend was modified");
            } else {
                Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE);
            }
            return new Artifact(destination, hash, checked.build());
        } finally { Files.deleteIfExists(temporary); }
    }

    Artifact stageBundled() throws Exception { return stage(bundled, sha256(bundled)); }

    Selection selection() throws Exception {
        Path file = directory.resolve("selection.properties");
        if (!Files.exists(file)) return new Selection(stageBundled(), null);
        Properties properties = new Properties();
        try (InputStream stream = Files.newInputStream(file)) { properties.load(stream); }
        Artifact active = stored(properties.getProperty("active"));
        String previous = properties.getProperty("previous");
        return new Selection(active, previous == null ? null : stored(previous));
    }

    private Artifact stored(String hash) throws Exception {
        if (hash == null || !hash.matches("[0-9a-f]{64}")) throw new IOException("Invalid startup backend digest");
        Path path = directory.resolve(hash + ".jar");
        if (!sha256(path).equals(hash)) throw new IOException("Stored backend SHA-256 mismatch");
        return inspect(path, hash);
    }

    void select(Artifact active, Artifact previous) throws IOException {
        Properties properties = new Properties();
        properties.setProperty("active", active.sha256());
        if (previous != null) properties.setProperty("previous", previous.sha256());
        Path temporary = Files.createTempFile(directory, "selection-", ".tmp");
        try {
            privatePermissions(temporary, "rw-------");
            try (OutputStream output = Files.newOutputStream(temporary)) { properties.store(output, "GhydraMCP backend selection"); }
            Files.move(temporary, directory.resolve("selection.properties"),
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally { Files.deleteIfExists(temporary); }
    }

    static String sha256(Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream stream = Files.newInputStream(path)) {
            byte[] bytes = new byte[65536];
            int count;
            while ((count = stream.read(bytes)) != -1) digest.update(bytes, 0, count);
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static Artifact inspect(Path path, String hash) throws IOException {
        try (JarFile jar = new JarFile(path.toFile(), true)) {
            if (jar.getManifest() == null) throw new IOException("Missing backend manifest");
            var attrs = jar.getManifest().getMainAttributes();
            if (attrs.getValue("Class-Path") != null) {
                throw new IOException("Backend Class-Path dependencies are unsupported; supply a self-contained backend JAR");
            }
            if (!Integer.toString(PROTOCOL).equals(attrs.getValue("Ghydra-Loader-Protocol"))) {
                throw new IOException("LOADER_INCOMPATIBLE: reinstall the loader for this backend");
            }
            if (!Integer.toString(API_VERSION).equals(attrs.getValue("Ghydra-API-Version"))) {
                throw new IOException("API_INCOMPATIBLE: backend requires a different MCP bridge API");
            }
            if (!ENTRY_POINT.equals(attrs.getValue("Ghydra-Backend-Class")) ||
                    jar.getJarEntry(ENTRY_POINT.replace('.', '/') + ".class") == null) {
                throw new IOException("Invalid backend entry point");
            }
            String build = attrs.getValue("Implementation-Version");
            if (build == null || build.isBlank()) throw new IOException("Missing backend build identifier");
            Set<String> names = new HashSet<>();
            long unpacked = 0;
            for (var entry : Collections.list(jar.entries())) {
                String name = entry.getName();
                if (!names.add(name)) throw new IOException("Duplicate JAR entry");
                if (entry.getSize() < 0 || (unpacked += entry.getSize()) > MAX_BYTES) {
                    throw new IOException("Backend expands beyond 64 MiB");
                }
                if (name.endsWith(".class") && (!name.startsWith(PREFIX) ||
                        name.startsWith(PREFIX + "reload/") || name.startsWith(PREFIX + "GhydraMCPPlugin"))) {
                    throw new IOException("Backend contains loader or external classes; supply the backend JAR");
                }
            }
            return new Artifact(path, hash, build);
        }
    }

    private static void privatePermissions(Path path, String permissions) throws IOException {
        if (Files.getFileStore(path).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions));
        }
    }
}
