package com.cloudsync.wps.nio;

public final class WpsNioPathPrefixTest {
    private static void require(boolean condition, String label) {
        if (!condition) throw new AssertionError(label);
    }
    public static void main(String[] args) {
        // Pure lexical contract: no remote client, credential or filesystem installation.
        var fs = new Wps365FileSystem(new Wps365FileSystemProvider(), null);
        var other = new Wps365FileSystem(new Wps365FileSystemProvider(), null);
        var absolute = fs.getPath("/a/b");
        var relative = fs.getPath("a/b");
        require(absolute.startsWith("/a"), "absolute prefix");
        require(absolute.startsWith("/"), "absolute root prefix");
        require(!absolute.startsWith("a"), "relative prefix cannot match absolute root");
        require(!relative.startsWith("/a"), "absolute prefix cannot match relative root");
        require(relative.startsWith("a"), "relative prefix");
        require(!absolute.startsWith("/ab"), "whole name prefix");
        require(absolute.endsWith("b"), "relative suffix of absolute path");
        require(relative.endsWith("b"), "relative suffix of relative path");
        require(absolute.endsWith("/a/b"), "matching absolute suffix");
        require(!absolute.endsWith("/b"), "absolute suffix requires complete root and names");
        require(!absolute.endsWith("/"), "root not suffix of descendant");
        require(fs.getPath("/").endsWith("/"), "root suffix of itself");
        require(!relative.endsWith("/a/b"), "absolute suffix cannot match relative path");
        require(!absolute.startsWith(other.getPath("/a")), "different filesystem prefix");
        require(!absolute.endsWith(other.getPath("b")), "different filesystem suffix");
        System.out.println("PASS 15 Java WPS NIO lexical prefix/suffix checks");
    }
}
