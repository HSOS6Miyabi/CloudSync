package com.cloudsync.wps.nio;

import com.cloudsync.wps.Wps365Client;
import com.cloudsync.wps.Wps365Config;
import com.cloudsync.wps.Wps365Exception;
import com.cloudsync.wps.WpsApiException;
import com.cloudsync.wps.WpsIntegrityException;
import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.model.WpsFile;
import com.cloudsync.wps.model.WpsSpace;

import java.io.IOException;
import java.net.URI;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.AccessMode;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemAlreadyExistsException;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystemNotFoundException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.ProviderMismatchException;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.attribute.FileTime;
import java.nio.file.spi.FileSystemProvider;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;

/**
 * NIO provider for {@code wps365://}. Installed through
 * {@code META-INF/services/java.nio.file.spi.FileSystemProvider}; obtain a
 * filesystem with {@link Wps365FileSystems#installDefault(Wps365Config)} or
 * {@code FileSystems.newFileSystem(URI.create("wps365:///"), env)}.
 */
public final class Wps365FileSystemProvider extends FileSystemProvider {
    public static final String SCHEME = "wps365";

    private final Wps365Client client;
    private final Wps365Config config;
    private final long fixedGroupId;
    private final long fixedRootFolderId;

    /** ServiceLoader constructor for the installed provider (no client until newFileSystem). */
    public Wps365FileSystemProvider() {
        this.client = null;
        this.config = null;
        this.fixedGroupId = 0;
        this.fixedRootFolderId = 0;
    }

    private Wps365FileSystemProvider(Wps365Client client, Wps365Config config, long fixedGroupId, long fixedRootFolderId) {
        this.client = client;
        this.config = config;
        this.fixedGroupId = fixedGroupId;
        this.fixedRootFolderId = fixedRootFolderId;
    }

    static final class Resolved {
        final WpsFile node;
        final long groupId;
        final long fileId;
        final long parentId;
        final String name;
        final boolean root;
        final boolean groupRoot;
        final boolean directory;
        final long size;
        final long ctime;
        final long mtime;
        final long fver;
        final String sha1;
        final String type;
        final String fileKey;

        Resolved(WpsFile node, long groupId, long fileId, long parentId, String name, boolean root,
                 boolean groupRoot, boolean directory, long size, long ctime, long mtime, long fver,
                 String sha1, String type, String fileKey) {
            this.node = node;
            this.groupId = groupId;
            this.fileId = fileId;
            this.parentId = parentId;
            this.name = name;
            this.root = root;
            this.groupRoot = groupRoot;
            this.directory = directory;
            this.size = size;
            this.ctime = ctime;
            this.mtime = mtime;
            this.fver = fver;
            this.sha1 = sha1 == null ? "" : sha1;
            this.type = type == null ? "" : type;
            this.fileKey = fileKey;
        }

        boolean virtualRoot() {
            return root && groupId == 0;
        }
    }

    Wps365Client client() {
        if (client == null) throw new IllegalStateException("wps365 provider is not attached to a filesystem");
        return client;
    }

    long fixedGroupId() {
        return fixedGroupId;
    }

    long fixedRootFolderId() {
        return fixedRootFolderId;
    }

    @Override
    public String getScheme() {
        return SCHEME;
    }

    @Override
    public FileSystem newFileSystem(URI uri, Map<String, ?> env) throws IOException {
        checkUri(uri);
        String uriPath = uri.getPath();
        if (uriPath != null && !uriPath.isEmpty() && !uriPath.equals("/")) {
            throw new IllegalArgumentException("wps365 filesystem URI must not contain a path: " + uri);
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("wps365 filesystem URI must not contain query/fragment: " + uri);
        }
        Wps365Config cfg = Wps365Config.fromEnvironment(env == null ? Map.of() : env);
        long gid = cfg.groupId() == null ? 0 : cfg.groupId();
        if (gid == 0 && cfg.rootFolderId() != 0) {
            throw new IllegalArgumentException("rootFolderId requires groupId in the wps365 filesystem configuration");
        }
        Wps365Client c = new Wps365Client(cfg);
        Wps365FileSystemProvider p = new Wps365FileSystemProvider(c, cfg, gid, cfg.rootFolderId());
        Wps365FileSystem fs = new Wps365FileSystem(p, cfg);
        Wps365FileSystems.register(fs);
        return fs;
    }

    @Override
    public FileSystem getFileSystem(URI uri) {
        checkUri(uri);
        return Wps365FileSystems.defaultFileSystem();
    }

    @Override
    public Path getPath(URI uri) {
        checkUri(uri);
        return Wps365FileSystems.defaultFileSystem().provider().pathFromUri(uri);
    }

    private Wps365Path pathFromUri(URI uri) {
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("wps365 path URI must not contain query/fragment: " + uri);
        }
        String path = uri.getPath();
        if (path == null || path.isEmpty()) path = "/";
        String authority = uri.getAuthority();
        if (authority != null && !authority.isEmpty() && !authority.equalsIgnoreCase("localhost")) {
            if (fixedGroupId != 0) {
                if (!authority.equals(Long.toString(fixedGroupId))) {
                    throw new IllegalArgumentException("URI authority must be empty or the fixed group id (" + fixedGroupId + ")");
                }
            } else {
                path = "/" + authority + (path.equals("/") ? "" : path);
            }
        }
        if (!path.startsWith("/")) path = "/" + path;
        Wps365FileSystem fs = owner();
        return (Wps365Path) fs.getPath(path);
    }

    private Wps365FileSystem owner() {
        Wps365FileSystem active = Wps365FileSystems.activeOrNull();
        if (active == null) throw new FileSystemNotFoundException("wps365 filesystem is not installed");
        return active;
    }

    private static void checkUri(URI uri) {
        if (uri == null) throw new NullPointerException("uri");
        if (!SCHEME.equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("URI scheme is not " + SCHEME + ": " + uri);
        }
    }

    void close() {
        // The JDK HttpClient owns only daemon resources; nothing external to close.
    }

    // -------------------------------------------------------------- resolve

    private Wps365Path absolute(Path path) {
        if (!(path instanceof Wps365Path p)) throw new ProviderMismatchException("not a wps365 path: " + path);
        Wps365FileSystem wfs = (Wps365FileSystem) p.getFileSystem();
        if (wfs.provider() != this) throw new ProviderMismatchException("path belongs to a different wps365 provider");
        if (!wfs.isOpen()) throw new java.nio.file.ClosedFileSystemException();
        return (Wps365Path) p.toAbsolutePath().normalize();
    }

    boolean exists(Path path) throws IOException {
        Wps365Path abs = absolute(path);
        try {
            resolveResolved(abs);
            return true;
        } catch (NoSuchFileException e) {
            return false;
        }
    }

    private Resolved resolveResolved(Wps365Path abs) throws IOException {return resolveResolved(abs,false);}
    private Resolved resolveResolved(Wps365Path abs, boolean verified) throws IOException {
        String[] segs = abs.rawNames();
        if (fixedGroupId != 0) {
            if (segs.length == 0) {
                return new Resolved(null, fixedGroupId, fixedRootFolderId, 0, "/", true, false, true,
                        0, 0, 0, 0, "", "folder", "wps365:root:" + fixedGroupId + ":" + fixedRootFolderId);
            }
            long parent = fixedRootFolderId;
            WpsFile node = null;
            for (int i = 0; i < segs.length; i++) {
                node = findChild(fixedGroupId, parent, segs[i], abs,verified);
                if (node == null) throw new NoSuchFileException(abs.toString());
                if (i < segs.length - 1 && !node.isFolder()) {
                    throw new NoSuchFileException(abs.toString(), null, "Not a directory: " + node.name());
                }
                parent = node.id();
            }
            return fromNode(node, fixedGroupId);
        }
        if (segs.length == 0) {
            return new Resolved(null, 0, 0, 0, "/", true, false, true, 0, 0, 0, 0, "", "folder", "wps365:root");
        }
        WpsSpace space = null;
        for (WpsSpace s : listSpaces(abs)) {
            if (s.name().equals(segs[0])) {
                space = s;
                break;
            }
        }
        if (space == null) throw new NoSuchFileException(abs.toString());
        if (segs.length == 1) {
            return new Resolved(null, space.groupId(), space.rootFolderId(), 0, space.name(), false, true, true,
                    0, 0, 0, 0, "", "folder", "wps365:group:" + space.groupId() + ":" + space.rootFolderId());
        }
        long parent = space.rootFolderId();
        WpsFile node = null;
        for (int i = 1; i < segs.length; i++) {
            node = findChild(space.groupId(), parent, segs[i], abs,verified);
            if (node == null) throw new NoSuchFileException(abs.toString());
            if (i < segs.length - 1 && !node.isFolder()) {
                throw new NoSuchFileException(abs.toString(), null, "Not a directory: " + node.name());
            }
            parent = node.id();
        }
        return fromNode(node, space.groupId());
    }

    private static Resolved fromNode(WpsFile node, long groupId) {
        long gid = node.groupId() == 0 ? groupId : node.groupId();
        return new Resolved(node, gid, node.id(), node.parentId(), node.name(), false, false, node.isFolder(),
                node.size(), node.ctime(), node.mtime(), node.fver(), node.sha1(), node.type(),
                "wps365:" + gid + ":" + node.id());
    }

    private Resolved resolve(Path path) throws IOException {
        return resolveResolved(absolute(path));
    }

    private WpsFile findChild(long groupId, long parentId, String name, Wps365Path abs,boolean verified) throws IOException {
        for (WpsFile f : listChildren(groupId, parentId, abs,verified)) {
            if (f.name().equals(name)) return f;
        }
        return null;
    }

    private List<WpsFile> listChildren(long groupId, long parentId, Wps365Path abs,boolean verified) throws IOException {
        try {
            return verified?client().listFilesVerified(groupId,parentId):client().listFiles(groupId,parentId);
        } catch (Wps365Exception e) {
            throw asIOException(abs, e);
        }
    }

    private List<WpsSpace> listSpaces(Wps365Path abs) throws IOException {
        try {
            return client().listSpaces();
        } catch (Wps365Exception e) {
            throw asIOException(abs, e);
        }
    }

    static IOException asIOException(Path path, Wps365Exception e) {
        String p = path == null ? "" : path.toString();
        IOException out;
        if (e instanceof WpsApiException api && api.isNotFound()) {
            out = new NoSuchFileException(p, null, e.getMessage());
        } else {
            out = new FileSystemException(p, null, e.getMessage());
        }
        out.initCause(e);
        return out;
    }

    private Resolved tryResolve(Wps365Path abs) throws IOException {return tryResolve(abs,true);}
    private Resolved tryResolve(Wps365Path abs,boolean verified) throws IOException {
        try {
            return resolveResolved(abs,verified);
        } catch (NoSuchFileException e) {
            return null;
        }
    }

    // ---------------------------------------------------------- attr views

    @Override
    public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options) throws IOException {
        if (type == null) throw new NullPointerException("type");
        Resolved r = resolve(path);
        Wps365FileAttributes attrs = new Wps365FileAttributes(r);
        if (type == BasicFileAttributes.class || type == Wps365FileAttributes.class) return type.cast(attrs);
        throw new UnsupportedOperationException("Unsupported attribute type: " + type.getName());
    }

    @Override
    public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options) throws IOException {
        if (attributes == null) throw new NullPointerException("attributes");
        Resolved r = resolve(path);
        Wps365FileAttributes a = new Wps365FileAttributes(r);
        String view = "basic";
        String names = attributes;
        int colon = attributes.indexOf(':');
        if (colon >= 0) {
            view = attributes.substring(0, colon);
            names = attributes.substring(colon + 1);
        }
        if (!view.equals("basic") && !view.equals("wps365")) {
            throw new UnsupportedOperationException("Attribute view '" + view + "' is not available; supported: basic, wps365");
        }
        Map<String, Object> all = new LinkedHashMap<>();
        if (view.equals("basic")) {
            all.put("lastModifiedTime", a.lastModifiedTime());
            all.put("lastAccessTime", a.lastAccessTime());
            all.put("creationTime", a.creationTime());
            all.put("size", a.size());
            all.put("isRegularFile", a.isRegularFile());
            all.put("isDirectory", a.isDirectory());
            all.put("isSymbolicLink", a.isSymbolicLink());
            all.put("isOther", a.isOther());
            all.put("fileKey", a.fileKey());
        } else {
            all.put("groupId", a.groupId());
            all.put("fileId", a.fileId());
            all.put("parentId", a.parentId());
            all.put("fver", a.fver());
            all.put("sha1", a.sha1());
            all.put("name", a.name());
            all.put("type", a.wpsType());
            all.put("size", a.size());
            all.put("isDirectory", a.isDirectory());
            all.put("fileKey", a.fileKey());
        }
        if (names.equals("*") || names.isEmpty()) return all;
        Map<String, Object> out = new LinkedHashMap<>();
        for (String raw : names.split(",")) {
            String n = raw.trim();
            if (n.isEmpty()) continue;
            if (!all.containsKey(n)) throw new IllegalArgumentException("Invalid attribute name '" + n + "' for view " + view);
            out.put(n, all.get(n));
        }
        return out;
    }

    @Override
    @SuppressWarnings("unchecked")
    public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
        if (type == null) throw new NullPointerException("type");
        if (type == BasicFileAttributeView.class) {
            BasicFileAttributeView view = new BasicFileAttributeView() {
                @Override
                public String name() {
                    return "basic";
                }

                @Override
                public BasicFileAttributes readAttributes() throws IOException {
                    return Wps365FileSystemProvider.this.readAttributes(path, BasicFileAttributes.class, options);
                }

                @Override
                public void setTimes(FileTime lastModifiedTime, FileTime lastAccessTime, FileTime createTime) {
                    throw new UnsupportedOperationException("Setting WPS timestamps is not supported");
                }
            };
            return (V) view;
        }
        return null;
    }

    @Override
    public void setAttribute(Path path, String attribute, Object value, LinkOption... options) throws IOException {
        resolve(path);
        throw new UnsupportedOperationException("Setting wps365 attributes is not supported: " + attribute);
    }

    @Override
    public void checkAccess(Path path, AccessMode... modes) throws IOException {
        resolve(path);
    }

    @Override
    public boolean isHidden(Path path) throws IOException {
        resolve(path);
        return false;
    }

    @Override
    public boolean isSameFile(Path path, Path path2) throws IOException {
        if (path == null || path2 == null) throw new NullPointerException();
        if (path.equals(path2)) return true;
        Resolved a = resolve(path);
        Resolved b = resolve(path2);
        if (a.root || b.root || a.groupRoot || b.groupRoot) {
            return a.root == b.root && a.groupRoot == b.groupRoot && a.groupId == b.groupId && a.fileId == b.fileId;
        }
        return a.groupId == b.groupId && a.fileId == b.fileId;
    }

    @Override
    public FileStore getFileStore(Path path) throws IOException {
        Wps365Path abs = absolute(path);
        resolveResolved(abs);
        return new Wps365FileStore((Wps365FileSystem) abs.getFileSystem());
    }

    // ------------------------------------------------------------ directory

    private List<Path> childPaths(Resolved r, Wps365Path dir) throws IOException {return childPaths(r,dir,false);}
    private List<Path> childPaths(Resolved r, Wps365Path dir,boolean verified) throws IOException {
        List<Path> out = new ArrayList<>();
        if (r.virtualRoot()) {
            for (WpsSpace s : listSpaces(dir)) out.add(dir.resolve(s.name()));
            return out;
        }
        if (!r.directory) throw new NotDirectoryException(dir.toString());
        for (WpsFile f : listChildren(r.groupId, r.fileId, dir,verified)) {
            if (f.name().isEmpty() || f.name().equals(".") || f.name().equals("..")) continue;
            out.add(dir.resolve(f.name()));
        }
        return out;
    }

    @Override
    public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter) throws IOException {
        Wps365Path abs = absolute(dir);
        Resolved r = resolveResolved(abs);
        List<Path> kids = childPaths(r, abs);
        if (filter != null) {
            List<Path> filtered = new ArrayList<>(kids.size());
            for (Path p : kids) if (filter.accept(p)) filtered.add(p);
            kids = filtered;
        }
        final List<Path> entries = List.copyOf(kids);
        return new DirectoryStream<>() {
            private boolean closed;
            private final Iterator<Path> it = entries.iterator();

            @Override
            public Iterator<Path> iterator() {
                if (closed) throw new IllegalStateException("DirectoryStream is closed");
                return new Iterator<>() {
                    @Override
                    public boolean hasNext() {
                        return it.hasNext();
                    }

                    @Override
                    public Path next() {
                        if (!it.hasNext()) throw new NoSuchElementException();
                        return it.next();
                    }
                };
            }

            @Override
            public void close() {
                closed = true;
            }
        };
    }

    private void validateNewName(String name, Wps365Path abs) throws IOException {
        if (name == null || name.isEmpty() || name.equals(".") || name.equals("..")) {
            throw new FileSystemException(abs.toString(), null, "Invalid WPS name");
        }
        if (name.indexOf('/') >= 0 || name.indexOf('\\') >= 0 || name.indexOf('\0') >= 0) {
            throw new FileSystemException(abs.toString(), null, "WPS name must not contain path separators");
        }
        if (name.startsWith(".")) {
            throw new FileSystemException(abs.toString(), null, "WPS does not reliably support names beginning with '.'");
        }
        if (name.length() > 255) throw new FileSystemException(abs.toString(), null, "WPS name is too long");
    }

    private Resolved resolveParent(Wps365Path abs) throws IOException {return resolveParent(abs,true);}
    private Resolved resolveParent(Wps365Path abs,boolean verified) throws IOException {
        Path parent = abs.getParent();
        if (parent == null) throw new FileSystemException(abs.toString(), null, "The filesystem root has no parent");
        Resolved p = resolveResolved((Wps365Path) parent,verified);
        if (!p.directory) throw new NoSuchFileException(abs.toString(), null, "Parent is not a directory");
        return p;
    }

    private boolean isEmptyDirectory(Resolved r, Wps365Path abs) throws IOException {
        if (!r.directory) return false;
        return childPaths(r, abs,true).isEmpty();
    }

    @Override
    public void createDirectory(Path dir, FileAttribute<?>... attrs) throws IOException {
        Wps365Path abs = absolute(dir);
        if (abs.getNameCount() == 0) throw new FileAlreadyExistsException(abs.toString());
        Resolved parent = resolveParent(abs);
        String name = abs.getFileName().toString();
        validateNewName(name, abs);
        if (tryResolve(abs) != null) throw new FileAlreadyExistsException(abs.toString());
        try {
            client().mkdir(parent.groupId, parent.fileId, name);
        } catch (Wps365Exception e) {
            throw asIOException(abs, e);
        }
    }

    @Override
    public void delete(Path path) throws IOException {
        Wps365Path abs = absolute(path);
        Resolved r = resolveResolved(abs,true);
        if (r.root) throw new FileSystemException(abs.toString(), null, "Cannot delete the wps365 filesystem root");
        if (r.groupRoot) {
            if (!isEmptyDirectory(r, abs)) throw new DirectoryNotEmptyException(abs.toString());
            throw new FileSystemException(abs.toString(), null, "Cannot delete a WPS space root; delete its contents instead");
        }
        if (r.directory && !childPaths(r, abs,true).isEmpty()) throw new DirectoryNotEmptyException(abs.toString());
        try {
            client().delete(r.groupId, r.fileId);
        } catch (Wps365Exception e) {
            throw asIOException(abs, e);
        }
    }

    // ------------------------------------------------------------- channels

    @Override
    public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs) throws IOException {
        Wps365Path abs = absolute(path);
        boolean read = false, write = false, append = false, truncate = false, create = false, createNew = false, deleteOnClose = false;
        if (options != null) {
            for (OpenOption o : options) {
                if (o == StandardOpenOption.READ) read = true;
                else if (o == StandardOpenOption.WRITE) write = true;
                else if (o == StandardOpenOption.APPEND) { append = true; write = true; }
                else if (o == StandardOpenOption.TRUNCATE_EXISTING) truncate = true;
                else if (o == StandardOpenOption.CREATE) create = true;
                else if (o == StandardOpenOption.CREATE_NEW) { create = true; createNew = true; }
                else if (o == StandardOpenOption.DELETE_ON_CLOSE) deleteOnClose = true;
                else if (o == StandardOpenOption.SYNC || o == StandardOpenOption.DSYNC || o == StandardOpenOption.SPARSE) {
                    // no-op durability hints
                } else if (o == LinkOption.NOFOLLOW_LINKS) {
                    // no symlinks
                } else {
                    throw new UnsupportedOperationException("Unsupported open option: " + o);
                }
            }
        }
        if (!read && !write) read = true;
        if (append && truncate) throw new IllegalArgumentException("APPEND and TRUNCATE_EXISTING are incompatible");
        Resolved target = tryResolve(abs,write&&deleteOnClose);
        if(write&&target==null)target=tryResolve(abs,true); // absence-sensitive creation
        if (read && !write) {
            if (target == null) throw new NoSuchFileException(abs.toString());
            if (target.directory) throw new FileSystemException(abs.toString(), null, "Is a directory");
            byte[] data = downloadChecked(target, abs);
            return Wps365ByteChannel.fromOwnedInitial(this, abs, null, target.node, data, true, false, false, false, deleteOnClose);
        }
        if (abs.getNameCount() == 0) throw new FileSystemException(abs.toString(), null, "Cannot open the filesystem root as a file");
        Resolved parent = resolveParent(abs,target==null||deleteOnClose);
        String name = abs.getFileName().toString();
        validateNewName(name, abs);
        if (target != null && target.directory) throw new FileSystemException(abs.toString(), null, "Is a directory");
        // CREATE_NEW checks the observed path at open; the provider has no verified atomic remote create-if-absent precondition.
        if (target != null && createNew) throw new FileAlreadyExistsException(abs.toString());
        if (target == null && !create && !createNew) throw new NoSuchFileException(abs.toString());
        byte[] initial = new byte[0];
        if (target != null && !truncate) {
            initial = downloadChecked(target, abs);
        }
        boolean modified = target == null || truncate;
        return Wps365ByteChannel.fromOwnedInitial(this, abs, parent, target == null ? null : target.node, initial,
                read, write, append, modified, deleteOnClose);
    }

    byte[] downloadChecked(Resolved r, Wps365Path abs) throws IOException {
        if (r.directory) throw new FileSystemException(abs.toString(), null, "Is a directory");
        try {
            byte[] data = client().downloadFile(r.groupId, r.fileId);
            if (data.length != r.size) {
                throw new WpsIntegrityException("WPS download size mismatch for " + abs + ": expected " + r.size + ", got " + data.length);
            }
            if (r.sha1.length() == 40) {
                String actual = Checksums.sha1Hex(data);
                if (!actual.equalsIgnoreCase(r.sha1)) {
                    throw new WpsIntegrityException("WPS download SHA-1 mismatch for " + abs);
                }
            }
            return data;
        } catch (Wps365Exception e) {
            throw asIOException(abs, e);
        }
    }

    WpsFile uploadChannel(Wps365Path abs, Resolved parent, String name, byte[] data, WpsFile existing) throws IOException {
        try {
            return client().uploadFile(parent.groupId, parent.fileId, name, data, existing);
        } catch (Wps365Exception e) {
            throw asIOException(abs, e);
        }
    }

    void deleteChannel(Wps365Path abs, Resolved parent, WpsFile uploadedOrExisting) throws IOException {
        if (uploadedOrExisting == null) return;
        long group = uploadedOrExisting.groupId() != 0 ? uploadedOrExisting.groupId()
                : (parent == null ? 0 : parent.groupId);
        long id = uploadedOrExisting.id();
        if (id == 0 || group == 0) return;
        try {
            client().delete(group, id);
        } catch (Wps365Exception e) {
            throw asIOException(abs, e);
        }
    }

    // ------------------------------------------------------------ copy/move

    private static boolean hasOption(CopyOption[] options, CopyOption wanted) {
        if (options != null) for (CopyOption o : options) if (o == wanted) return true;
        return false;
    }

    private static void checkCopyOptions(CopyOption[] options) {
        if (options == null) return;
        for (CopyOption o : options) {
            if (o == StandardCopyOption.REPLACE_EXISTING || o == StandardCopyOption.COPY_ATTRIBUTES
                    || o == StandardCopyOption.ATOMIC_MOVE || o == LinkOption.NOFOLLOW_LINKS) continue;
            throw new UnsupportedOperationException("Unsupported copy/move option: " + o);
        }
    }

    @Override
    public void copy(Path source, Path target, CopyOption... options) throws IOException {
        checkCopyOptions(options);
        Wps365Path srcAbs = absolute(source);
        Wps365Path tgtAbs = absolute(target);
        boolean replace = hasOption(options, StandardCopyOption.REPLACE_EXISTING);
        Resolved src = resolveResolved(srcAbs,true);
        if (src.root || src.groupRoot) throw new FileSystemException(srcAbs.toString(), null, "Cannot copy a space/filesystem root");
        if (srcAbs.equals(tgtAbs)) return;
        if (src.directory && tgtAbs.startsWith(srcAbs) && !tgtAbs.equals(srcAbs)) {
            throw new FileSystemException(tgtAbs.toString(), srcAbs.toString(), "Cannot copy a directory into itself");
        }
        Resolved targetExisting = tryResolve(tgtAbs);
        if (targetExisting != null && !replace) throw new FileAlreadyExistsException(tgtAbs.toString());
        Resolved parent = resolveParent(tgtAbs);
        String name = tgtAbs.getFileName().toString();
        validateNewName(name, tgtAbs);
        if (targetExisting != null) {
            if (targetExisting.directory) {
                if (!isEmptyDirectory(targetExisting, tgtAbs)) throw new FileAlreadyExistsException(tgtAbs.toString());
            }
            delete(tgtAbs);
        }
        if (src.directory) {
            try {
                client().mkdir(parent.groupId, parent.fileId, name);
            } catch (Wps365Exception e) {
                throw asIOException(tgtAbs, e);
            }
            return;
        }
        byte[] data = downloadChecked(src, srcAbs);
        try {
            client().uploadFile(parent.groupId, parent.fileId, name, data, null);
        } catch (Wps365Exception e) {
            throw asIOException(tgtAbs, e);
        }
    }

    @Override
    public void move(Path source, Path target, CopyOption... options) throws IOException {
        checkCopyOptions(options);
        Wps365Path srcAbs = absolute(source);
        Wps365Path tgtAbs = absolute(target);
        // Even a rename needs separate path-to-ID lookups; WPS cannot condition the move on both paths.
        if (hasOption(options, StandardCopyOption.ATOMIC_MOVE)) {
            throw new AtomicMoveNotSupportedException(srcAbs.toString(), tgtAbs.toString(),
                    "WPS does not support atomic path moves");
        }
        boolean replace = hasOption(options, StandardCopyOption.REPLACE_EXISTING);
        Resolved src = resolveResolved(srcAbs,true);
        if (src.root || src.groupRoot) throw new FileSystemException(srcAbs.toString(), null, "Cannot move a space/filesystem root");
        if (srcAbs.equals(tgtAbs)) return;
        if (src.directory && tgtAbs.startsWith(srcAbs) && !tgtAbs.equals(srcAbs)) {
            throw new FileSystemException(tgtAbs.toString(), srcAbs.toString(), "Cannot move a directory into itself");
        }
        Resolved targetExisting = tryResolve(tgtAbs);
        if (targetExisting != null && !replace) throw new FileAlreadyExistsException(tgtAbs.toString());
        Resolved parent = resolveParent(tgtAbs);
        String targetName = tgtAbs.getFileName().toString();
        validateNewName(targetName, tgtAbs);
        if (targetExisting != null) {
            if (targetExisting.directory) {
                if (!isEmptyDirectory(targetExisting, tgtAbs)) throw new DirectoryNotEmptyException(tgtAbs.toString());
            }
            delete(tgtAbs);
        }
        try {
            client().move(src.groupId, src.fileId, parent.groupId, parent.fileId);
            if (!src.name.equals(targetName) || src.groupId != parent.groupId) {
                client().rename(parent.groupId, src.fileId, targetName);
            }
        } catch (Wps365Exception e) {
            throw asIOException(tgtAbs, e);
        }
    }
}
