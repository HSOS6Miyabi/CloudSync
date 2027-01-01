package com.cloudsync.wps;

import com.cloudsync.wps.internal.Checksums;
import java.nio.file.Files;
import java.nio.file.Path;

/** BLAKE3 vectors and streaming identity checks for local sync state. */
public final class Blake3IdentityTest {
    private Blake3IdentityTest() {}

    public static void run() throws Exception {
        require(Checksums.blake3Hex(new byte[0]).equals(
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
                "official BLAKE3 empty-input vector");
        require(Checksums.blake3Hex("abc".getBytes(java.nio.charset.StandardCharsets.UTF_8)).equals(
                "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
                "official BLAKE3 abc vector");

        byte[] payload = new byte[1024 * 1024 + 37];
        int state = 0x13579bdf;
        for (int i = 0; i < payload.length; i++) {
            state ^= state << 13;
            state ^= state >>> 17;
            state ^= state << 5;
            payload[i] = (byte) state;
        }
        Path file = Files.createTempFile("wps-blake3-identity-", ".bin");
        try {
            Files.write(file, payload);
            Checksums.ContentDigests memory = Checksums.contentDigests(payload);
            Checksums.ContentDigests path = Checksums.contentDigests(file);
            require(path.blake3().equals(memory.blake3()), "path and byte-array BLAKE3 agree across buffers");
            require(path.sha1().equals(memory.sha1()), "protocol SHA-1 stays available in the same scan");
            require(Checksums.blake3Hex(file).equals(memory.blake3()), "BLAKE3-only path helper agrees");
        } finally {
            Files.deleteIfExists(file);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
