package com.cloudsync.wps;

import com.cloudsync.wps.internal.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * Test-only fake of the native image-captcha helper, following the same
 * pattern as {@link FakeEmailHelper}: a generated Node script behind a
 * {@code .cmd}/{@code .sh} wrapper. It records every invocation and the image
 * bytes it was asked to recognize, and can return a sequence of answers or
 * simulate a non-zero exit / malformed JSON / invalid answer.
 */
final class FakeYoloHelper implements AutoCloseable {
    private final Path dir;
    private final Path helper;
    private final Path log;
    private final Path counter;
    private final List<String> answers;

    FakeYoloHelper(String mode, String... answers) throws IOException {
        boolean windows = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
        this.answers = answers.length == 0 ? List.of(MockWpsServer.NWAFU_IMAGE_ANSWER) : List.of(answers);
        this.dir = Files.createTempDirectory("wps365-fake-yolo-helper-");
        this.log = dir.resolve("invocations.jsonl");
        this.counter = dir.resolve("counter.txt");
        Path script = dir.resolve("fake-yolo-helper.mjs");
        this.helper = dir.resolve(windows ? "fake-yolo-helper.cmd" : "fake-yolo-helper.sh");
        String node = String.join("\n",
                "import fs from 'node:fs';",
                "import crypto from 'node:crypto';",
                "const answers = " + Json.stringify(this.answers) + ";",
                "const mode = " + Json.stringify(mode) + ";",
                "const logFile = " + Json.stringify(log.toString()) + ";",
                "const counterFile = " + Json.stringify(counter.toString()) + ";",
                "const args = process.argv.slice(2);",
                "let count = 0;",
                "try { count = Number(fs.readFileSync(counterFile, 'utf8')) || 0; } catch {}",
                "count++;",
                "fs.writeFileSync(counterFile, String(count));",
                "const image = args[0] || '';",
                "let imageSha256 = null; let imageSize = 0;",
                "try { const b = fs.readFileSync(image); imageSize = b.length;",
                "  imageSha256 = crypto.createHash('sha256').update(b).digest('hex'); } catch {}",
                "const pi = args.indexOf('--provider');",
                "const provider = pi >= 0 && pi + 1 < args.length ? args[pi + 1] : null;",
                "fs.appendFileSync(logFile, JSON.stringify({count, args, provider,",
                "  envProvider: process.env.NWAFU_CAPTCHA_YOLO_PROVIDER || null,",
                "  imageSha256, imageSize}) + '\\n');",
                "if (mode === 'fail') { console.error('fake yolo helper failed: mock inference error'); process.exit(3); }",
                "if (mode === 'badjson') { console.log('not json'); process.exit(0); }",
                "if (mode === 'invalid') { console.log(JSON.stringify({text: 'ab-1', confidence: 0.5})); process.exit(0); }",
                "if (mode === 'missing_text') { console.log(JSON.stringify({confidence: 0.5})); process.exit(0); }",
                "const answer = answers[Math.min(count - 1, answers.length - 1)];",
                "console.log(JSON.stringify({text: answer, confidence: 0.9123,",
                "  provider_used: provider || 'cpu', provider_requested: provider || 'auto'}));",
                "process.exit(0);",
                "");
        Files.writeString(script, node, StandardCharsets.UTF_8);
        if (windows) {
            String wrapper = "@echo off\r\nnode \"" + script + "\" %*\r\n";
            Files.writeString(helper, wrapper, StandardCharsets.US_ASCII);
        } else {
            String wrapper = "#!/bin/sh\nexec node \"" + script + "\" \"$@\"\n";
            Files.writeString(helper, wrapper, StandardCharsets.UTF_8);
            helper.toFile().setExecutable(true);
        }
    }

    Path path() {
        return helper;
    }

    int count() {
        try {
            return (int) Files.readAllLines(log, StandardCharsets.UTF_8).stream().filter(l -> !l.isBlank()).count();
        } catch (IOException e) {
            return 0;
        }
    }

    List<Map<String, Object>> calls() {
        List<Map<String, Object>> out = new ArrayList<>();
        try {
            if (Files.exists(log)) {
                for (String line : Files.readAllLines(log, StandardCharsets.UTF_8)) {
                    if (!line.isBlank()) out.add(Json.parseObject(line));
                }
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
        return out;
    }

    Map<String, Object> lastCall() {
        List<Map<String, Object>> all = calls();
        if (all.isEmpty()) throw new AssertionError("fake YOLO helper was not called");
        return all.get(all.size() - 1);
    }

    @Override
    public void close() {
        try (var stream = Files.walk(dir)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }
}
