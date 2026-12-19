package eu.starsong.ghidra.documents;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import db.DBHandle;
import ghidra.framework.data.DomainObjectAdapterDB;

/** A project document containing JSON text, without processor or Program semantics. */
public final class JsonDocumentDB extends DomainObjectAdapterDB {
    private static final String OPTIONS = "JSON Document";
    private final boolean readOnly;

    public JsonDocumentDB(String name, String content, Object consumer) throws IOException {
        this(new DBHandle(), name, consumer, false, false);
        setContent(content);
    }

    public JsonDocumentDB(DBHandle handle, String name, Object consumer, boolean readOnly)
            throws IOException {
        this(handle, name, consumer, readOnly, true);
    }

    private JsonDocumentDB(DBHandle handle, String name, Object consumer, boolean readOnly,
            boolean existing) throws IOException {
        super(handle, name, 500, consumer);
        this.readOnly = readOnly;
        if (existing && getOptions(OPTIONS).getInt("version", -1) != 1) {
            throw new IOException("Unsupported JSON document storage version");
        }
    }

    public String getContent() {
        return getOptions(OPTIONS).getString("content", "{}");
    }

    public void makeImmutable() { setImmutable(); }

    public String getRevision() {
        return revision(getContent());
    }

    public static String revision(String content) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(content.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
    }

    public void setContent(String content) {
        if (readOnly) {
            throw new IllegalStateException("Document is read-only");
        }
        int transaction = startTransaction("Update JSON document");
        boolean commit = false;
        try {
            getOptions(OPTIONS).setInt("version", 1);
            getOptions(OPTIONS).setString("content", content);
            setChanged(true);
            commit = true;
        } finally {
            endTransaction(transaction, commit);
        }
    }

    @Override public boolean isChangeable() { return !readOnly; }
    @Override public String getDescription() { return "JSON document"; }
}
