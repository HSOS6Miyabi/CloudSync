package examples;

import com.cloudsync.wps.Wps365Config;
import com.cloudsync.wps.nio.Wps365FileAttributes;
import com.cloudsync.wps.nio.Wps365FileSystem;
import com.cloudsync.wps.nio.Wps365FileSystems;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.stream.Stream;

/**
 * java.nio.file walkthrough over a fixed group/folder. Set WPS365_GROUP_ID (and
 * optionally WPS365_ROOT_FOLDER_ID) together with a cookie; the example creates
 * a temporary folder under that root and removes its files afterwards.
 */
public final class NioFileSystemExample {
    public static void main(String[] args) throws Exception {
        Wps365Config base = Wps365Config.fromEnvironment();
        if (base.groupId() == null) {
            throw new IllegalArgumentException("Set WPS365_GROUP_ID to a group id for this fixed-root NIO example");
        }
        Wps365FileSystem fs = Wps365FileSystems.installDefault(base);
        try {
            Path root = fs.getPath("/");
            System.out.println("wps365 root: " + root + " -> " + fs);
            try (Stream<Path> listing = Files.list(root)) {
                System.out.println("Current entries: " + listing.map(p -> p.getFileName().toString()).sorted().toList());
            }
            Path dir = root.resolve("wps365-nio-example-" + (System.currentTimeMillis() / 1000L));
            Files.createDirectory(dir);
            try {
                Path file = dir.resolve("note.txt");
                Files.writeString(file, "hello over java.nio.file\n");
                Files.writeString(file, "appended line\n", StandardOpenOption.APPEND);
                System.out.println("Read: " + Files.readString(file).trim());
                Wps365FileAttributes attrs = Files.readAttributes(file, Wps365FileAttributes.class);
                System.out.println("WPS attrs: groupId=" + attrs.groupId() + ", fileId=" + attrs.fileId()
                        + ", fver=" + attrs.fver() + ", sha1=" + attrs.sha1());
                Path moved = dir.resolve("renamed.txt");
                Files.move(file, moved);
                Path copy = dir.resolve("copy.txt");
                Files.copy(moved, copy);
                System.out.println("Directory stream: " + Files.list(dir).map(p -> p.getFileName().toString()).sorted().toList());
                Files.delete(copy);
                Files.delete(moved);
            } finally {
                Files.deleteIfExists(dir);
            }
        } finally {
            fs.close();
        }
    }
}
