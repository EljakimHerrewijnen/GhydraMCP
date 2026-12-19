package eu.starsong.ghidra.documents;

import java.io.IOException;
import javax.swing.Icon;
import generic.theme.GIcon;
import db.DBHandle;
import db.buffers.ManagedBufferFile;
import ghidra.framework.data.*;
import ghidra.framework.model.*;
import ghidra.framework.store.*;
import ghidra.util.InvalidNameException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.VersionException;
import ghidra.util.task.TaskMonitor;

/** Discovered by Ghidra's ContentHandler extension search. */
public final class JsonDocumentContentHandler extends DBContentHandler<JsonDocumentDB> {
    public static final String CONTENT_TYPE = "JSON Document";
    private static final Icon DOCUMENT_ICON = new GIcon("icon.fsbrowser.file.extension.txt");

    @Override
    public long createFile(FileSystem fs, FileSystem userfs, String path, String name,
            DomainObject object, TaskMonitor monitor)
            throws IOException, InvalidNameException, CancelledException {
        if (!(object instanceof JsonDocumentDB document)) {
            throw new IOException("Expected a JSON document");
        }
        return createFile(document, CONTENT_TYPE, fs, path, name, monitor);
    }

    private JsonDocumentDB open(FolderItem item, Object consumer, int version,
            int minChangeVersion, Long checkout, boolean recover, TaskMonitor monitor)
            throws IOException, CancelledException {
        if (!CONTENT_TYPE.equals(item.getContentType()) || !(item instanceof DatabaseItem db)) {
            throw new IOException("Not a JSON document");
        }
        ManagedBufferFile file = checkout != null ? db.openForUpdate(checkout)
            : minChangeVersion >= 0 ? db.open(version, minChangeVersion) : db.open(version);
        DBHandle handle = null;
        try {
            handle = checkout != null ? new DBHandle(file, recover, monitor) : new DBHandle(file);
            return new JsonDocumentDB(handle, item.getName(), consumer, checkout == null);
        } catch (IOException | RuntimeException exception) {
            if (handle != null) handle.close();
            file.dispose();
            throw exception;
        }
    }

    @Override
    public JsonDocumentDB getImmutableObject(FolderItem item, Object consumer, int version,
            int minChangeVersion, TaskMonitor monitor)
            throws IOException, VersionException, CancelledException {
        JsonDocumentDB document = open(item, consumer, version, minChangeVersion, null, false, monitor);
        document.makeImmutable();
        return document;
    }

    @Override
    public JsonDocumentDB getReadOnlyObject(FolderItem item, int version, boolean upgrade,
            Object consumer, TaskMonitor monitor)
            throws IOException, VersionException, CancelledException {
        return open(item, consumer, version, -1, null, false, monitor);
    }

    @Override
    public JsonDocumentDB getDomainObject(FolderItem item, FileSystem userfs, long checkout,
            boolean upgrade, boolean recover, Object consumer, TaskMonitor monitor)
            throws IOException, VersionException, CancelledException {
        return open(item, consumer, -1, -1, checkout, recover, monitor);
    }

    @Override public String getContentType() { return CONTENT_TYPE; }
    @Override public String getContentTypeDisplayString() { return CONTENT_TYPE; }
    @Override public Class<JsonDocumentDB> getDomainObjectClass() { return JsonDocumentDB.class; }
    @Override public Icon getIcon() { return DOCUMENT_ICON; }
    @Override public String getDefaultToolName() { return null; }
    @Override public boolean isPrivateContentType() { return false; }
    @Override public LinkHandler<?> getLinkHandler() { return null; }
    @Override public boolean canResetDBSourceFile() { return false; }
    @Override public void resetDBSourceFile(FolderItem item, DomainObjectAdapterDB object) {
        throw new UnsupportedOperationException("JSON document source reset is unsupported");
    }
    @Override public ChangeSet getChangeSet(FolderItem item, int from, int to) { return null; }
    @Override public DomainObjectMergeManager getMergeManager(DomainObject result,
            DomainObject source, DomainObject original, DomainObject latest) { return null; }
}
