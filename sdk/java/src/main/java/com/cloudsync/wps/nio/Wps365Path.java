package com.cloudsync.wps.nio;

import java.io.File;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.FileSystem;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;

/** Immutable absolute/relative path in a {@link Wps365FileSystem}. */
public final class Wps365Path implements Path {
    private final Wps365FileSystem fs;
    private final boolean absolute;
    private final String[] names;

    Wps365Path(Wps365FileSystem fs, boolean absolute, List<String> names) {
        this.fs = fs;
        this.absolute = absolute;
        this.names = names.toArray(new String[0]);
    }

    static Wps365Path parse(Wps365FileSystem fs, String path) {
        if (path == null) throw new NullPointerException("path");
        if (path.indexOf('\0') >= 0) throw new InvalidPathException(path, "Nul character not allowed");
        boolean absolute = path.startsWith("/");
        List<String> names = new ArrayList<>();
        int i = 0;
        while (i < path.length()) {
            while (i < path.length() && path.charAt(i) == '/') i++;
            if (i >= path.length()) break;
            int start = i;
            while (i < path.length() && path.charAt(i) != '/') i++;
            names.add(path.substring(start, i));
        }
        return new Wps365Path(fs, absolute, names);
    }

    @Override
    public FileSystem getFileSystem() {
        return fs;
    }

    @Override
    public boolean isAbsolute() {
        return absolute;
    }

    @Override
    public Path getRoot() {
        return absolute ? fs.rootPath() : null;
    }

    @Override
    public Path getFileName() {
        return names.length == 0 ? null : new Wps365Path(fs, false, List.of(names[names.length - 1]));
    }

    @Override
    public Path getParent() {
        if (names.length == 0) return null;
        if (names.length == 1) return absolute ? fs.rootPath() : null;
        return new Wps365Path(fs, absolute, Arrays.asList(names).subList(0, names.length - 1));
    }

    @Override
    public int getNameCount() {
        return names.length;
    }

    @Override
    public Path getName(int index) {
        if (index < 0 || index >= names.length) throw new IllegalArgumentException("name index out of range: " + index);
        return new Wps365Path(fs, false, List.of(names[index]));
    }

    @Override
    public Path subpath(int beginIndex, int endIndex) {
        if (beginIndex < 0 || beginIndex >= names.length || endIndex > names.length || beginIndex >= endIndex) {
            throw new IllegalArgumentException("invalid subpath range " + beginIndex + ".." + endIndex);
        }
        return new Wps365Path(fs, false, Arrays.asList(names).subList(beginIndex, endIndex));
    }

    @Override
    public boolean startsWith(Path other) {
        Objects.requireNonNull(other, "other");
        if (!(other instanceof Wps365Path o)) return false;
        if (o.fs != fs) return false;
        // Prefixes must have the same root kind; relative names are not rooted prefixes.
        if (o.absolute != absolute) return false;
        if (o.names.length > names.length) return false;
        for (int i = 0; i < o.names.length; i++) if (!names[i].equals(o.names[i])) return false;
        return true;
    }

    @Override
    public boolean startsWith(String other) {
        return startsWith(fs.getPath(other));
    }

    @Override
    public boolean endsWith(Path other) {
        Objects.requireNonNull(other, "other");
        if (!(other instanceof Wps365Path o)) return false;
        if (o.fs != fs) return false;
        // An absolute suffix includes its root, so all names must match.
        if (o.absolute && (!absolute || o.names.length != names.length)) return false;
        if (o.names.length > names.length) return false;
        int offset = names.length - o.names.length;
        for (int i = 0; i < o.names.length; i++) if (!names[offset + i].equals(o.names[i])) return false;
        return true;
    }

    @Override
    public boolean endsWith(String other) {
        return endsWith(fs.getPath(other));
    }

    @Override
    public Path normalize() {
        List<String> out = new ArrayList<>();
        for (String n : names) {
            if (n.isEmpty() || n.equals(".")) continue;
            if (n.equals("..")) {
                if (!out.isEmpty() && !out.get(out.size() - 1).equals("..")) out.remove(out.size() - 1);
                else if (!absolute) out.add("..");
            } else {
                out.add(n);
            }
        }
        return new Wps365Path(fs, absolute, out);
    }

    @Override
    public Path resolve(Path other) {
        Objects.requireNonNull(other, "other");
        if (!(other instanceof Wps365Path o) || o.fs != fs) {
            // Fall back to parsing the string representation in this filesystem.
            return resolve(other.toString());
        }
        if (o.absolute) return o;
        if (o.names.length == 0) return this;
        if (names.length == 0) return new Wps365Path(fs, absolute, Arrays.asList(o.names));
        List<String> joined = new ArrayList<>(names.length + o.names.length);
        joined.addAll(Arrays.asList(names));
        joined.addAll(Arrays.asList(o.names));
        return new Wps365Path(fs, absolute, joined);
    }

    @Override
    public Path resolve(String other) {
        Objects.requireNonNull(other, "other");
        Wps365Path o = parse(fs, other);
        if (o.absolute) return o;
        return resolve(o);
    }

    @Override
    public Path resolveSibling(Path other) {
        Objects.requireNonNull(other, "other");
        Path parent = getParent();
        return parent == null ? other : parent.resolve(other);
    }

    @Override
    public Path resolveSibling(String other) {
        return resolveSibling(fs.getPath(other));
    }

    @Override
    public Path relativize(Path other) {
        Objects.requireNonNull(other, "other");
        if (!(other instanceof Wps365Path o) || o.fs != fs) throw new IllegalArgumentException("different file system");
        if (absolute != o.absolute) throw new IllegalArgumentException("both paths must be absolute or both relative");
        int common = 0;
        while (common < names.length && common < o.names.length && names[common].equals(o.names[common])) common++;
        List<String> out = new ArrayList<>();
        for (int i = common; i < names.length; i++) out.add("..");
        for (int i = common; i < o.names.length; i++) out.add(o.names[i]);
        return new Wps365Path(fs, false, out);
    }

    @Override
    public Path toAbsolutePath() {
        return absolute ? this : new Wps365Path(fs, true, Arrays.asList(names));
    }

    @Override
    public Path toRealPath(LinkOption... options) throws java.io.IOException {
        // No symlinks are modelled by this provider; require the path to exist.
        Wps365Path abs = (Wps365Path) toAbsolutePath().normalize();
        if (!fs.provider().exists(abs)) throw new java.nio.file.NoSuchFileException(abs.toString());
        return abs;
    }

    @Override
    public File toFile() {
        throw new UnsupportedOperationException("wps365 paths cannot be converted to java.io.File");
    }

    @Override
    public WatchKey register(WatchService watcher, WatchEvent.Kind<?>[] events, WatchEvent.Modifier... modifiers) {
        throw new UnsupportedOperationException("wps365 file watching is not supported; use WpsFolderSync");
    }

    @Override
    public URI toUri() {
        Wps365Path abs = (Wps365Path) toAbsolutePath();
        try {
            return new URI(Wps365FileSystemProvider.SCHEME, "", abs.toString(), null);
        } catch (URISyntaxException e) {
            throw new IllegalStateException("cannot build wps365 URI for " + abs, e);
        }
    }

    @Override
    public Iterator<Path> iterator() {
        return new Iterator<>() {
            int index;

            @Override
            public boolean hasNext() {
                return index < names.length;
            }

            @Override
            public Path next() {
                if (!hasNext()) throw new java.util.NoSuchElementException();
                return getName(index++);
            }
        };
    }

    @Override
    public int compareTo(Path other) {
        if (!(other instanceof Wps365Path o)) throw new ClassCastException();
        return toAbsolutePath().toString().compareTo(o.toAbsolutePath().toString());
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (!(obj instanceof Wps365Path o)) return false;
        return fs == o.fs && absolute == o.absolute && Arrays.equals(names, o.names);
    }

    @Override
    public int hashCode() {
        int h = 31 * Boolean.hashCode(absolute) + Arrays.hashCode(names);
        return 31 * h + System.identityHashCode(fs);
    }

    @Override
    public String toString() {
        String joined = String.join("/", names);
        if (absolute) return "/" + joined;
        return joined;
    }

    /** Package-private access to the parsed (unnormalized) names. */
    String[] rawNames() {
        return names.clone();
    }
}
