package com.cloudsync.wps.nio;

import com.cloudsync.wps.Wps365Config;

import java.io.IOException;
import java.net.URI;
import java.nio.file.FileSystemAlreadyExistsException;
import java.nio.file.FileSystemNotFoundException;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;

/**
 * Entry points for creating and installing the wps365 NIO filesystem.
 *
 * <pre>{@code
 * Wps365FileSystem fs = Wps365FileSystems.installDefault(config);
 * Path p = Paths.get(URI.create("wps365:///MoeTeam/docs/readme.txt"));
 * try (InputStream in = Files.newInputStream(p)) { ... }
 * }</pre>
 *
 * Only one active wps365 filesystem is supported per JVM. Close it before
 * installing another configuration.
 */
public final class Wps365FileSystems {
    static final String SCHEME = "wps365";
    private static volatile Wps365FileSystem active;

    private Wps365FileSystems() {}

    /** Create and register a filesystem from a configuration. */
    public static Wps365FileSystem newFileSystem(Wps365Config config) {
        try {
            return newFileSystem(URI.create("wps365:///"), config.toEnvironment());
        } catch (IOException e) {
            throw new com.cloudsync.wps.Wps365Exception("Cannot create wps365 filesystem: " + e.getMessage(), e);
        }
    }

    /**
     * Create and register the filesystem used by {@link Paths#get(URI)} and
     * {@code Paths.get("wps365:///...")}. Equivalent to {@link #newFileSystem}.
     */
    public static Wps365FileSystem installDefault(Wps365Config config) {
        return newFileSystem(config);
    }

    /** Create and register a filesystem exactly like {@code FileSystems.newFileSystem}. */
    public static Wps365FileSystem newFileSystem(URI uri, Map<String, ?> env) throws IOException {
        return (Wps365FileSystem) new Wps365FileSystemProvider().newFileSystem(uri, env == null ? Map.of() : env);
    }

    /** Close the active filesystem if any. */
    public static void uninstallDefault() {
        Wps365FileSystem fs = active;
        if (fs != null) {
            try {
                fs.close();
            } catch (IOException ignored) {
                // no external resources beyond the in-memory HTTP client
            }
        }
    }

    /** Return the active filesystem, or {@code null} when none is installed. */
    public static Wps365FileSystem activeOrNull() {
        Wps365FileSystem fs = active;
        return fs != null && fs.isOpen() ? fs : null;
    }

    /** Return the active filesystem or throw {@link FileSystemNotFoundException}. */
    public static Wps365FileSystem defaultFileSystem() {
        Wps365FileSystem fs = activeOrNull();
        if (fs == null) throw new FileSystemNotFoundException("wps365 filesystem is not installed; call Wps365FileSystems.installDefault(config)");
        return fs;
    }

    static synchronized void register(Wps365FileSystem fs) {
        Wps365FileSystem current = active;
        if (current != null && current != fs && current.isOpen()) {
            throw new FileSystemAlreadyExistsException("wps365:/// is already installed; close the active filesystem first");
        }
        active = fs;
    }

    static synchronized void unregister(Wps365FileSystem fs) {
        if (active == fs) active = null;
    }
}
