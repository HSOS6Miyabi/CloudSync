package com.cloudsync.wps;

import com.cloudsync.wps.internal.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Test-only Node helper emulating the browser helper contract: credentials
 * only from env, raw Cookie header written to --cookie-out, one JSON summary on
 * stdout, no secrets in argv. It records every invocation and can simulate
 * failure/timeout/malformed output.
 */
final class FakeEmailHelper implements AutoCloseable {
    static final String EMAIL = "neko@nwafu.edu.cn";
    static final String PASSWORD = "test-only-email-password";

    private final Path dir;
    private final Path helper;
    private final Path log;
    private final Path counter;

    FakeEmailHelper(String mode, String... cookies) throws IOException {
        String email = EMAIL;
        String password = PASSWORD;
        if (cookies.length == 0) cookies = new String[]{"wps_sid=email-sid-1; kso_sid=kso-email-1; exp=3600; nexp=3600"};
        this.dir = Files.createTempDirectory("wps365-fake-email-helper-");
        this.helper = dir.resolve("wps-email-login.mjs");
        this.log = dir.resolve("invocations.jsonl");
        this.counter = dir.resolve("counter.txt");
        String script = String.join("\n",
                "import fs from 'node:fs';",
                "const expectedEmail = " + Json.stringify(email) + ";",
                "const expectedPassword = " + Json.stringify(password) + ";",
                "const cookies = " + Json.stringify(List.of(cookies)) + ";",
                "const mode = " + Json.stringify(mode) + ";",
                "const logFile = " + Json.stringify(log.toString()) + ";",
                "const counterFile = " + Json.stringify(counter.toString()) + ";",
                "const args = process.argv.slice(2);",
                "let count = 0;",
                "try { count = Number(fs.readFileSync(counterFile, 'utf8')) || 0; } catch {}",
                "count++;",
                "fs.writeFileSync(counterFile, String(count));",
                "fs.appendFileSync(logFile, JSON.stringify({count, args,",
                "  emailEnv: process.env.WPS_EMAIL || null,",
                "  passwordMatches: process.env.WPS_PASSWORD === expectedPassword,",
                "  headless: process.env.WPS_HEADLESS || null,",
                "  emailInArgs: args.includes(expectedEmail),",
                "  passwordInArgs: args.includes(expectedPassword)",
                "}) + '\\n');",
                "const oi = args.indexOf('--cookie-out');",
                "const out = oi >= 0 ? args[oi + 1] : '';",
                "if (mode === 'timeout') { console.error('fake helper waiting forever'); setInterval(() => {}, 1000); }",
                "else if (mode === 'fail') { console.error('fake helper failed: Geetest rejected'); process.exit(3); }",
                "else if (mode === 'badjson') { fs.writeFileSync(out, 'wps_sid=x'); console.log('not json'); process.exit(0); }",
                "else if (mode === 'nocookie') { console.log(JSON.stringify({result:'ok', email: expectedEmail, userid: 1662033382})); process.exit(0); }",
                "else if (mode === 'notok') { fs.writeFileSync(out, cookies[0]); console.log(JSON.stringify({result:'failed', msg:'mock captcha failure'})); process.exit(0); }",
                "else { const c = cookies[Math.min(count - 1, cookies.length - 1)]; fs.writeFileSync(out, c);",
                "  console.log(JSON.stringify({result:'ok', email: expectedEmail, userid: 1662033382, loginmode:'email:mock', cookie_bytes: Buffer.byteLength(c)}));",
                "  process.exit(0); }",
                "");
        Files.writeString(helper, script, StandardCharsets.UTF_8);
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
        if (all.isEmpty()) throw new AssertionError("fake email helper was not called");
        return all.get(all.size() - 1);
    }

    @Override
    public void close() {
        try (var stream = Files.walk(dir)) {
            stream.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }
}
