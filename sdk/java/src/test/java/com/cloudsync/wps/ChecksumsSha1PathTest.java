package com.cloudsync.wps;

import com.cloudsync.wps.internal.Checksums;
import java.nio.file.Files;
import java.nio.file.Path;

/** Regression coverage for local sync's SHA-1-only file hashing path. */
public final class ChecksumsSha1PathTest {
    private ChecksumsSha1PathTest() {}

    public static void run() throws Exception {
        Path dir = Files.createTempDirectory("wps-sha1-path-");
        try {
            Path file = dir.resolve("payload.bin");
            byte[] payload = new byte[1024 * 1024 + 37];
            int state = 0x13579bdf;
            for (int i = 0; i < payload.length; i++) {
                state ^= state << 13;
                state ^= state >>> 17;
                state ^= state << 5;
                payload[i] = (byte) state;
            }
            Files.write(file, payload);

            require(Checksums.sha1Hex(file).equals(Checksums.sha1Hex(payload)),
                    "SHA-1-only path helper matches in-memory SHA-1 across read buffers");
            Checksums.Digests all = Checksums.digest(file);
            require(all.sha1().equals(Checksums.sha1Hex(file)), "multi-digest path keeps matching SHA-1");
            require(all.md5().equals(Checksums.md5Hex(payload)), "multi-digest path keeps MD5 contract");
            require(all.sha256().equals(Checksums.sha256Hex(payload)), "multi-digest path keeps SHA-256 contract");
            Checksums.Digests uploadWithoutRapid = Checksums.uploadDigests(file, false);
            require(uploadWithoutRapid.md5().isEmpty(), "ordinary upload skips full-file MD5 when rapid lookup is disabled");
            require(uploadWithoutRapid.sha1().equals(all.sha1()), "ordinary upload keeps protocol SHA-1");
            require(uploadWithoutRapid.sha256().equals(all.sha256()), "ordinary upload keeps ticket SHA-256");
            require(uploadWithoutRapid.blake3().equals(Checksums.blake3Hex(payload)), "ordinary upload computes internal BLAKE3 in same pass");
            Checksums.Digests uploadWithRapid = Checksums.uploadDigests(payload, true);
            require(uploadWithRapid.md5().equals(all.md5()), "rapid lookup retains full-file MD5");
            require(uploadWithRapid.blake3().equals(uploadWithoutRapid.blake3()), "rapid and ordinary upload identities agree");
            Checksums.Digests blockWithoutRapid = Checksums.uploadDigests(file, false, false);
            require(blockWithoutRapid.md5().isEmpty() && blockWithoutRapid.sha256().isEmpty(),
                    "ordinary block upload skips unused whole-file MD5 and SHA-256");
            require(blockWithoutRapid.sha1().equals(all.sha1()) && blockWithoutRapid.blake3().equals(all.blake3()),
                    "block upload retains commit SHA-1 and BLAKE3 tamper identity");

            Files.write(file, new byte[0]);
            require(Checksums.sha1Hex(file).equals(Checksums.sha1Hex(new byte[0])),
                    "empty file SHA-1 matches the empty input digest");
        } finally {
            Files.deleteIfExists(dir.resolve("payload.bin"));
            Files.deleteIfExists(dir);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
