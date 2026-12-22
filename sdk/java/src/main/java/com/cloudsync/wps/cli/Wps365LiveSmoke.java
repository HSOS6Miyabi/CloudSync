package com.cloudsync.wps.cli;

import com.cloudsync.wps.Wps365Client;
import com.cloudsync.wps.Wps365Config;
import com.cloudsync.wps.Wps365Exception;
import com.cloudsync.wps.WpsApiException;
import com.cloudsync.wps.auth.NwafuCredentials;
import com.cloudsync.wps.auth.WpsEmailCredentials;
import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.model.WpsFile;
import com.cloudsync.wps.model.WpsHistory;
import com.cloudsync.wps.model.WpsLoginInfo;
import com.cloudsync.wps.model.WpsSpace;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Read-only live smoke CLI. It reads a Cookie from {@code --cookie-file},
 * {@code --cookie}, {@code WPS365_COOKIE_FILE} or {@code WPS365_COOKIE} and
 * performs only read operations (plus the account session's grant_token
 * refresh, which rotates cookies but does not modify any file):
 * login, list spaces, list a group root, metadata, history list and optionally
 * a file/history download with size+SHA-1 verification.
 *
 * <p>No write operation (mkdir/rename/move/delete/upload/recover) is called.
 * The cookie value is never printed. Exit code is 0 on success, 1 on failure.
 */
public final class Wps365LiveSmoke {
    private Wps365LiveSmoke() {}

    public static void main(String[] args) {
        try {
            int code = run(args);
            System.exit(code);
        } catch (Exception e) {
            System.out.println("FAIL: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            System.exit(1);
        }
    }

    private static int run(String[] args) throws Exception {
        String cookieFile = null;
        String cookie = null;
        String sessionFile = null;
        String driveBase = null;
        String accountBase = null;
        Long groupId = null;
        boolean withDownload = false;
        boolean withHistory = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--cookie-file" -> cookieFile = requireValue(args, ++i, "--cookie-file");
                case "--cookie" -> cookie = requireValue(args, ++i, "--cookie");
                case "--session-file" -> sessionFile = requireValue(args, ++i, "--session-file");
                case "--drive-base" -> driveBase = requireValue(args, ++i, "--drive-base");
                case "--account-base" -> accountBase = requireValue(args, ++i, "--account-base");
                case "--group-id" -> groupId = Long.parseLong(requireValue(args, ++i, "--group-id"));
                case "--with-download" -> withDownload = true;
                case "--with-history" -> withHistory = true;
                case "--help", "-h" -> {
                    printUsage();
                    return 0;
                }
                default -> {
                    System.out.println("Unknown option: " + args[i]);
                    printUsage();
                    return 2;
                }
            }
        }
        cookieFile = firstNonBlank(cookieFile, System.getenv("WPS365_COOKIE_FILE"));
        cookie = firstNonBlank(cookie, System.getenv("WPS365_COOKIE"));
        sessionFile = firstNonBlank(sessionFile, System.getenv("WPS365_SESSION_FILE"));
        Wps365Config.Builder cfg = Wps365Config.builder();
        if (cookie != null) cfg.cookie(cookie);
        else if (cookieFile != null) cfg.cookieFile(Path.of(cookieFile));
        NwafuCredentials campus = null;
        try {
            campus = NwafuCredentials.fromEnvironment();
        } catch (IllegalArgumentException e) {
            System.out.println("FAIL: " + e.getMessage());
            return 2;
        }
        if (campus != null) cfg.nwafuCredentials(campus);
        WpsEmailCredentials email = null;
        try {
            email = WpsEmailCredentials.fromEnvironment();
        } catch (IllegalArgumentException e) {
            System.out.println("FAIL: " + e.getMessage());
            return 2;
        }
        if (email != null) {
            cfg.wpsEmail(email.email()).wpsPassword(email.password());
        }
        String emailHelper = System.getenv("CLOUDSYNC_WPS_EMAIL_HELPER");
        if (emailHelper != null && !emailHelper.isBlank()) cfg.wpsEmailHelper(emailHelper);
        String emailHeadless = System.getenv("CLOUDSYNC_WPS_EMAIL_HEADLESS");
        if (emailHeadless != null && !emailHeadless.isBlank()) {
            String h = emailHeadless.trim().toLowerCase(java.util.Locale.ROOT);
            cfg.wpsEmailHeadless(!(h.equals("0") || h.equals("false") || h.equals("no") || h.equals("off")));
        }
        String emailTimeout = System.getenv("CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS");
        if (emailTimeout != null && !emailTimeout.isBlank()) {
            try {
                cfg.wpsEmailTimeout(java.time.Duration.ofSeconds(Long.parseLong(emailTimeout.trim())));
            } catch (NumberFormatException e) {
                System.out.println("FAIL: CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS must be an integer number of seconds");
                return 2;
            }
        }
        if (cookie == null && cookieFile == null && campus == null && email == null) {
            System.out.println("FAIL: provide --cookie-file/--cookie, WPS_EMAIL/WPS_PASSWORD, or CAMPUS_USERNAME/CAMPUS_PASSWORD/TOTP_SECRET");
            printUsage();
            return 2;
        }
        if (sessionFile != null) cfg.sessionFile(Path.of(sessionFile));
        if (driveBase != null) cfg.driveBase(driveBase);
        if (accountBase != null) cfg.accountBase(accountBase);
        Wps365Client client = new Wps365Client(cfg.build());

        WpsLoginInfo info = client.authenticate();
        System.out.println("PASS login: userId=" + info.userId() + ", companyId=" + info.companyId()
                + ", companyAccount=" + info.companyAccount() + ", plus=" + info.plus());

        List<WpsSpace> spaces = client.listSpaces();
        System.out.println("PASS spaces: " + spaces.size());
        for (WpsSpace s : spaces) {
            System.out.println("  space kind=" + s.kind() + " groupId=" + s.groupId() + " name=" + s.name());
        }
        if (spaces.isEmpty() && groupId == null) {
            System.out.println("PASS read-only smoke (account has no spaces; nothing else to read)");
            return 0;
        }
        long gid = groupId != null ? groupId : spaces.get(0).groupId();
        List<WpsFile> files = client.listFiles(gid, 0);
        System.out.println("PASS listFiles: group=" + gid + ", rootChildren=" + files.size());
        for (int i = 0; i < Math.min(files.size(), 10); i++) {
            WpsFile f = files.get(i);
            System.out.println("  entry id=" + f.id() + " type=" + f.type() + " size=" + f.size()
                    + " fver=" + f.fver() + " name=" + f.name());
        }
        if (files.isEmpty()) {
            System.out.println("PASS read-only smoke (group root empty)");
            return 0;
        }
        WpsFile first = files.get(0);
        WpsFile meta = client.getMetadata(first.id());
        if (meta.id() != first.id()) throw new IllegalStateException("metadata id mismatch");
        System.out.println("PASS metadata: id=" + meta.id() + ", type=" + meta.type() + ", size=" + meta.size()
                + ", fver=" + meta.fver() + ", sha1=" + (meta.sha1().isEmpty() ? "<empty>" : meta.sha1()));

        List<WpsFile> regularFiles = new ArrayList<>();
        for (WpsFile f : files) if (f.isFile()) regularFiles.add(f);
        if (!regularFiles.isEmpty()) {
            WpsFile historyTarget = regularFiles.get(0);
            List<WpsHistory> histories = client.listHistories(gid, historyTarget.id(), 0, 5);
            System.out.println("PASS historyList: file=" + historyTarget.id() + ", entries=" + histories.size());
        } else {
            System.out.println("SKIP historyList: no regular file in group root");
        }
        if (withDownload && !regularFiles.isEmpty()) {
            List<WpsFile> candidates = new ArrayList<>(regularFiles);
            candidates.sort(Comparator.comparingLong(WpsFile::size));
            boolean downloaded = false;
            WpsApiException lastUnsupported = null;
            for (WpsFile target : candidates) {
                try {
                    byte[] data = client.downloadFile(gid, target.id());
                    String sha1 = Checksums.sha1Hex(data);
                    if (data.length != target.size()) {
                        throw new IllegalStateException("download size mismatch: expected " + target.size() + ", got " + data.length);
                    }
                    if (!target.sha1().isEmpty() && !sha1.equalsIgnoreCase(target.sha1())) {
                        throw new IllegalStateException("download SHA-1 mismatch");
                    }
                    System.out.println("PASS download: file=" + target.id() + ", name=" + target.name()
                            + ", bytes=" + data.length + ", sha1=" + sha1);
                    downloaded = true;
                    break;
                } catch (WpsApiException e) {
                    if (!isUnsupported(e)) throw e;
                    lastUnsupported = e;
                    System.out.println("SKIP download candidate file=" + target.id() + " (" + target.name() + "): " + e.result());
                }
            }
            if (!downloaded) {
                System.out.println("SKIP download: every candidate type is unsupported by WPS download: "
                        + (lastUnsupported == null ? "none" : lastUnsupported.result()));
            }
        } else if (withDownload) {
            System.out.println("SKIP download: no regular file in group root");
        }

        if (withHistory) {
            List<WpsFile> historyFiles = new ArrayList<>();
            List<WpsHistory> oldRevisions = new ArrayList<>();
            for (WpsFile f : regularFiles) {
                try {
                    List<WpsHistory> hs = client.listHistories(gid, f.id(), 0, 10);
                    for (WpsHistory h : hs) {
                        if (h.historyId() > 0) {
                            historyFiles.add(f);
                            oldRevisions.add(h);
                        }
                    }
                } catch (WpsApiException e) {
                    System.out.println("SKIP historyList candidate file=" + f.id() + ": " + e.result());
                }
            }
            if (oldRevisions.isEmpty()) {
                System.out.println("SKIP historyDownload: no older revision found among " + regularFiles.size() + " root files");
            } else {
                List<Integer> order = new ArrayList<>();
                for (int i = 0; i < oldRevisions.size(); i++) order.add(i);
                order.sort(Comparator.comparingLong(i -> oldRevisions.get(i).size()));
                boolean done = false;
                WpsApiException lastUnsupported = null;
                for (int idx : order.subList(0, Math.min(order.size(), 20))) {
                    WpsFile f = historyFiles.get(idx);
                    WpsHistory h = oldRevisions.get(idx);
                    try {
                        byte[] data = client.downloadHistory(gid, f.id(), h.historyId());
                        String sha1 = Checksums.sha1Hex(data);
                        System.out.println("PASS historyDownload: file=" + f.id() + ", historyId=" + h.historyId()
                                + ", fver=" + h.fver() + ", bytes=" + data.length + ", sha1=" + sha1);
                        done = true;
                        break;
                    } catch (WpsApiException e) {
                        if (!isUnsupported(e)) throw e;
                        lastUnsupported = e;
                        System.out.println("SKIP historyDownload candidate file=" + f.id() + ": " + e.result());
                    }
                }
                if (!done) {
                    System.out.println("SKIP historyDownload: every historical revision type is unsupported by WPS download: "
                            + (lastUnsupported == null ? "none" : lastUnsupported.result()));
                }
            }
        }
        System.out.println("PASS read-only live smoke completed");
        return 0;
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a;
        if (b != null && !b.isBlank()) return b;
        return null;
    }

    private static boolean isUnsupported(WpsApiException e) {
        String m = e.getMessage();
        return m != null && (m.contains("NotSupport") || m.contains("not support") || m.contains("不支持"));
    }

    private static String requireValue(String[] args, int index, String option) {
        if (index >= args.length) throw new IllegalArgumentException("missing value for " + option);
        return args[index];
    }

    private static void printUsage() {
        System.out.println("""
                Wps365LiveSmoke - read-only WPS 365 live smoke test
                Usage:
                  java -cp <classes> com.cloudsync.wps.cli.Wps365LiveSmoke --cookie-file <path> [options]
                Options:
                  --cookie-file <path>   raw Cookie header file or JSON {"cookie":"..."}; optional if campus credentials are set
                  --cookie <value>       Cookie header value (prefer file/env to avoid shell history)
                  --session-file <path>  optional rotated-session persistence file
                  --group-id <id>        restrict listing to a group/space id (default: first listed space)
                  --with-download        download the smallest root file and verify size/SHA-1
                  --with-history         list histories and download the first older revision found
                  --drive-base <url>     override https://drive.wps.cn (mock/live testing)
                  --account-base <url>   override https://account.wps.cn
                Environment: WPS365_COOKIE_FILE, WPS365_COOKIE, WPS365_SESSION_FILE,
                             CAMPUS_USERNAME, CAMPUS_PASSWORD, TOTP_SECRET (aliases: NWAFU_USERNAME/NWAFU_PASSWORD/NWAFU_TOTP_SECRET)
                             WPS_EMAIL, WPS_PASSWORD, CLOUDSYNC_WPS_EMAIL_HELPER, CLOUDSYNC_WPS_EMAIL_HEADLESS,
                             CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS, CLOUDSYNC_NODE
                With no cookie, login precedence is native WPS email/password (via the Node/Playwright Geetest helper),
                then pure-HTTP NWAFU campus SSO; an expired cookie is re-logged in automatically with the same precedence.
                Only read operations are performed on files; the account login and grant_token cookie rotation are POSTs.
                Use WPS_EMAIL/WPS_PASSWORD only through env; never commit credentials or cookies.
                """);
    }
}
