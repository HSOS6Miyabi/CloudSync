package com.cloudsync.wps;

import com.cloudsync.wps.auth.NwafuLoginClient;
import com.cloudsync.wps.auth.NwafuSliderCaptcha;
import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.internal.Json;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * In-process mock of the WPS endpoints used by the SDK. It models cookie
 * rotation, paginated listing, metadata, v5 ticket/rapid/multipart/block
 * uploads, v3 rename/move/copy/delete, downloads and file history. It is test
 * infrastructure only; no real credentials are used.
 */
final class MockWpsServer implements AutoCloseable {
    static final long COMPANY_ID = 619603640L;
    static final long TEAM_GROUP = 2438391622L;
    static final long PRIVATE_GROUP = 2438412517L;
    static final long USER_ID = 1662033382L;
    static final int PAGE_CAP = 2;
    static final long BLOCK_MIN = 4;

    private final HttpServer server;
    private final String base;
    private final Object lock = new Object();
    private final LinkedHashMap<Long, Node> nodes = new LinkedHashMap<>();
    private final Map<Long, List<HistoryEntry>> histories = new HashMap<>();
    private final Map<String, byte[]> objects = new HashMap<>();
    private final Map<String, RapidBlob> rapidBlobs = new HashMap<>();
    private final Map<String, BlockSession> blocks = new HashMap<>();
    private final Map<String, byte[]> blockParts = new HashMap<>();
    private final List<String> requests = Collections.synchronizedList(new ArrayList<>());
    private long nextNodeId = 602700000000L;
    private long nextHistoryId = 452900000000L;
    private long nextUploadId = 1;
    private final AtomicInteger tokenSeq = new AtomicInteger();
    private String validSid = "seed-sid";
    private final Set<String> allowedSids = new HashSet<>();
    private int rotations;

    // NWAFU pure-HTTP login mock state (dummy test-only credentials; never real ones).
    static final String NWAFU_USERNAME = "20260001";
    static final String NWAFU_PASSWORD = "mock-campus-password";
    static final String NWAFU_TOTP_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    static final String NWAFU_SALT = "1234567890abcdef";
    static final String NWAFU_IMAGE_ANSWER = "Ab3d";
    private static final String NWAFU_SERVICE_PATH = "/permit/ssoafterlogin.html?app_id=GJ20241210MNITVZ&oauth_state=mock-oauth&state=bW9jaw==";
    private boolean nwafuPasswordOk;
    private boolean nwafuMfaSeen;
    private boolean nwafuOtpVerified;
    private boolean nwafuTicketIssued;
    private boolean nwafuRejectFirstOtp;
    private boolean nwafuRejectNextOtp;
    private String nwafuSsid;
    private boolean nwafuCaptchaHint;
    private boolean nwafuCaptchaPostChallenge;
    private boolean nwafuCaptchaPrecheckFails;
    private boolean nwafuSliderVerified;
    private boolean nwafuToSliderSeen;
    private int nwafuSliderCase;
    private int nwafuRejectNextSlider;
    private int nwafuExecutionSeq = 1;
    private String nwafuExecution = "e1s1";
    private String nwafuSalt = NWAFU_SALT;
    private String nwafuLastAcceptedExecution = "";
    // captchaSwitch=1 (legacy 80x30 image captcha) mock state. The configured
    // switch/expected answer persist across logins; counters accumulate so
    // re-login can also be asserted.
    private int nwafuCaptchaSwitch = 2;
    private String nwafuImageExpectedAnswer = NWAFU_IMAGE_ANSWER;
    private final AtomicInteger nwafuImageFetches = new AtomicInteger();
    private final List<String> nwafuCaptchaFields = Collections.synchronizedList(new ArrayList<>());
    private volatile boolean nwafuImageAuthCookieSeen;
    private final Set<String> usedOtpCodes = new HashSet<>();
    private final AtomicInteger nwafuLogins = new AtomicInteger();
    private final AtomicInteger nwafuPasswordPosts = new AtomicInteger();
    private final AtomicInteger nwafuOtpSubmits = new AtomicInteger();
    private final AtomicInteger nwafuOtpRejections = new AtomicInteger();
    private final AtomicInteger nwafuCsrfChecks = new AtomicInteger();
    private final AtomicInteger nwafuSliderOpens = new AtomicInteger();
    private final AtomicInteger nwafuSliderVerifies = new AtomicInteger();
    private final AtomicInteger nwafuSliderRejects = new AtomicInteger();
    private final AtomicInteger nwafuToSliderCalls = new AtomicInteger();
    private volatile boolean nwafuAuthCookieSeen;
    private volatile boolean nwafuPasswordWasPlaintext;
    private volatile boolean nwafuCsrfValid;
    private final AtomicInteger expiredSessions = new AtomicInteger();

    final AtomicInteger storageRequestsWithCookie = new AtomicInteger();
    final AtomicInteger storageRequests = new AtomicInteger();
    final AtomicInteger rapidLookups = new AtomicInteger();
    final AtomicInteger rapidContextTickets = new AtomicInteger();
    final AtomicInteger rapidHits = new AtomicInteger();
    volatile int rapidLookupFault; // owned synthetic only: status, or malformed identity/disagreeing miss
    final AtomicInteger blockMerges = new AtomicInteger();
    final AtomicInteger multipartUploads = new AtomicInteger();
    final AtomicInteger rawPutUploads = new AtomicInteger();
    final AtomicInteger commitCalls = new AtomicInteger();
    volatile int failFirstCommitAfterMutationStatus;
    volatile boolean holdFirstCommitAfterMutation;
    volatile int partialCommitReceipt; // 1 exact ID/version, 2 wrong version for synthetic denial
    volatile boolean omitTerminalOffset,denyMetadata;
    final java.util.concurrent.CountDownLatch commitApplied = new java.util.concurrent.CountDownLatch(1);
    final java.util.concurrent.CountDownLatch releaseCommit = new java.util.concurrent.CountDownLatch(1);

    MockWpsServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "mock-wps-http");
            t.setDaemon(true);
            return t;
        }));
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    String baseUrl() {
        return base;
    }

    String initialCookie() {
        synchronized (lock) {
            return "foo=bar; wps_sid=" + validSid + "; exp=3600; nexp=3600; unrelated=keepme";
        }
    }

    String currentSid() {
        synchronized (lock) {
            return validSid;
        }
    }

    synchronized void expireWpsSession() {
        validSid = "expired-sid-" + expiredSessions.incrementAndGet();
    }

    /** Test hook for email-helper-issued sids: accept exactly these in addition to validSid. */
    synchronized void allowOnlySid(String sid) {
        allowedSids.clear();
        if (sid != null) allowedSids.add(sid);
    }

    synchronized void setValidSidForTests(String sid) {
        validSid = sid;
        allowedSids.clear();
    }

    synchronized void rejectNextOtpOnce() {
        nwafuRejectNextOtp = true;
    }

    /** The mock's alert: {@code checkNeedCaptcha} says true and password POST requires a verified slider. */
    synchronized void requireNwafuCaptcha() {
        nwafuCaptchaHint = true;
        nwafuCaptchaPostChallenge = true;
    }

    /** {@code checkNeedCaptcha} says false, but the first password POST rejects with a captcha-worded 401. */
    synchronized void challengeNwafuCaptchaOnPasswordPost() {
        nwafuCaptchaHint = false;
        nwafuCaptchaPostChallenge = true;
    }

    /** {@code checkNeedCaptcha} returns HTTP 503; the password POST's captcha 401 must drive the retry. */
    synchronized void failNwafuCaptchaPrecheck() {
        nwafuCaptchaHint = false;
        nwafuCaptchaPostChallenge = true;
        nwafuCaptchaPrecheckFails = true;
    }

    synchronized void rejectNextNwafuSlider() {
        nwafuRejectNextSlider = 1;
    }

    /** Switch CAS to the legacy image captcha and require it on the password POST. */
    synchronized void requireNwafuImageCaptcha() {
        nwafuCaptchaSwitch = 1;
        nwafuCaptchaHint = true;
        nwafuCaptchaPostChallenge = true;
    }

    /** Switch to captchaSwitch=1 but let the first password POST reveal it via a captcha-worded 401. */
    synchronized void challengeNwafuImageCaptchaOnPasswordPost() {
        nwafuCaptchaSwitch = 1;
        nwafuCaptchaHint = false;
        nwafuCaptchaPostChallenge = true;
    }

    /** Switch to captchaSwitch=1 with a failing precheck (HTTP 503) so the 401 must drive the retry. */
    synchronized void failNwafuImageCaptchaPrecheck() {
        nwafuCaptchaSwitch = 1;
        nwafuCaptchaHint = false;
        nwafuCaptchaPostChallenge = true;
        nwafuCaptchaPrecheckFails = true;
    }

    synchronized void setNwafuImageExpectedAnswer(String answer) {
        nwafuImageExpectedAnswer = answer;
    }

    int nwafuImageFetches() { return nwafuImageFetches.get(); }
    boolean nwafuImageAuthCookieSeen() { return nwafuImageAuthCookieSeen; }

    List<String> nwafuCaptchaFields() {
        synchronized (nwafuCaptchaFields) {
            return new ArrayList<>(nwafuCaptchaFields);
        }
    }

    int nwafuSliderOpens() { return nwafuSliderOpens.get(); }
    int nwafuSliderVerifies() { return nwafuSliderVerifies.get(); }
    int nwafuSliderRejects() { return nwafuSliderRejects.get(); }
    int nwafuToSliderCalls() { return nwafuToSliderCalls.get(); }
    synchronized String nwafuLastAcceptedExecution() { return nwafuLastAcceptedExecution; }
    synchronized String nwafuCurrentSalt() { return nwafuSalt; }

    int nwafuLogins() { return nwafuLogins.get(); }
    int nwafuPasswordPosts() { return nwafuPasswordPosts.get(); }
    int nwafuOtpSubmits() { return nwafuOtpSubmits.get(); }
    int nwafuOtpRejections() { return nwafuOtpRejections.get(); }
    int nwafuCsrfChecks() { return nwafuCsrfChecks.get(); }
    boolean nwafuAuthCookieSeen() { return nwafuAuthCookieSeen; }
    boolean nwafuPasswordWasPlaintext() { return nwafuPasswordWasPlaintext; }
    boolean nwafuCsrfValid() { return nwafuCsrfValid; }

    int rotations() {
        synchronized (lock) {
            return rotations;
        }
    }

    Wps365Config config() {
        return Wps365Config.builder().cookie(initialCookie()).driveBase(base).accountBase(base).plusBase(base).build();
    }

    // ------------------------------------------------------------ fixtures

    synchronized long seedFolder(long groupId, long parentId, String name) {
        Node n = newNode(groupId, parentId, name, "folder", new byte[0]);
        return n.id;
    }

    synchronized long seedFile(long groupId, long parentId, String name, byte[] data) {
        Node n = newNode(groupId, parentId, name, "file", data.clone());
        return n.id;
    }

    /** Mutate a file behind the client's back (bumps fver/sha1, records history). */
    synchronized long mutateFile(long fileId, byte[] data) {
        Node n = requireNode(fileId);
        pushHistory(n);
        long now = nowSeconds();
        n.data = data.clone();
        n.fver++;
        n.mtime = Math.max(n.mtime + 1, now);
        return n.id;
    }

    synchronized void seedRapid(byte[] data) {
        String sha1 = Checksums.sha1Hex(data);
        String md5 = Checksums.md5Hex(data);
        String key = "rapid-" + sha1;
        rapidBlobs.put(sha1, new RapidBlob(data.clone(), md5, key));
        objects.put(key, data.clone());
    }

    synchronized long fileId(long groupId, long parentId, String name) {
        for (Node n : nodes.values()) {
            if (n.groupId == groupId && n.parentId == parentId && n.name.equals(name)) return n.id;
        }
        return 0;
    }

    synchronized byte[] content(long fileId) {
        Node n = nodes.get(fileId);
        return n == null ? null : n.data.clone();
    }

    synchronized List<String> childNames(long groupId, long parentId) {
        List<String> out = new ArrayList<>();
        for (Node n : nodes.values()) if (n.groupId == groupId && n.parentId == parentId) out.add(n.name);
        return out;
    }

    synchronized boolean hasNode(long fileId) {
        return nodes.containsKey(fileId);
    }

    synchronized int nodeCount() {
        return nodes.size();
    }

    boolean storageRequestsHadCookie() {
        return storageRequestsWithCookie.get() > 0;
    }

    List<String> requestLog() {
        return new ArrayList<>(requests);
    }

    // -------------------------------------------------------------- model

    private static final class Node {
        long id, groupId, parentId;
        String name, type;
        byte[] data;
        long fver, ctime, mtime;
    }

    private record RapidBlob(byte[] data, String etag, String key) {}

    private static final class HistoryEntry {
        long id, fver, mtime, ctime;
        String name;
        byte[] data;
    }

    private static final class BlockSession {
        String uploadId, key, store;
        int count;
        long minPart = BLOCK_MIN, maxPart = 5368709120L, maxParts = 10000;
    }

    private Node requireNode(long id) {
        Node n = nodes.get(id);
        if (n == null) throw new MockHttpError(404, "fileNotExists", "file " + id + " not found");
        return n;
    }

    private Node newNode(long groupId, long parentId, String name, String type, byte[] data) {
        Node n = new Node();
        n.id = nextNodeId++;
        n.groupId = groupId;
        n.parentId = parentId;
        n.name = name;
        n.type = type;
        n.data = data;
        n.fver = 1;
        n.ctime = n.mtime = nowSeconds();
        nodes.put(n.id, n);
        return n;
    }

    private void pushHistory(Node n) {
        if (!"file".equals(n.type)) return;
        HistoryEntry h = new HistoryEntry();
        h.id = nextHistoryId++;
        h.fver = n.fver;
        h.mtime = n.mtime;
        h.ctime = n.ctime;
        h.name = n.name;
        h.data = n.data.clone();
        histories.computeIfAbsent(n.id, k -> new ArrayList<>()).add(h);
    }

    private static long nowSeconds() {
        return System.currentTimeMillis() / 1000L;
    }

    private Map<String, Object> fileJson(Node n) {
        return Json.obj("id", n.id, "groupid", n.groupId, "parentid", n.parentId, "fname", n.name,
                "fsize", "folder".equals(n.type) ? 0L : (long) n.data.length, "ftype", n.type,
                "ctime", n.ctime, "mtime", n.mtime, "fver", n.fver,
                "fsha", "folder".equals(n.type) ? "" : Checksums.sha1Hex(n.data),
                "deleted", false, "file_perms_acl", Json.obj("download", 1));
    }

    private Map<String, Object> historyJson(Node n, HistoryEntry h) {
        return Json.obj("id", h.id, "fileid", n.id, "groupid", n.groupId, "parentid", n.parentId,
                "fname", h.name, "fsize", (long) h.data.length, "ftype", "file", "mtime", h.mtime,
                "ctime", h.ctime, "fver", h.fver, "fsha", Checksums.sha1Hex(h.data), "deleted", false,
                "devicename", "mock", "reason", 0);
    }

    private Node findChild(long groupId, long parentId, String name) {
        for (Node n : nodes.values()) {
            if (n.groupId == groupId && n.parentId == parentId && n.name.equals(name)) return n;
        }
        return null;
    }

    // -------------------------------------------------------------- HTTP

    private void handle(HttpExchange ex) throws IOException {
        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getPath();
        String query = ex.getRequestURI().getRawQuery();
        requests.add(method + " " + path);
        try {
            byte[] body = ("POST".equals(method) || "PUT".equals(method)) ? ex.getRequestBody().readAllBytes() : new byte[0];
            dispatch(ex, method, path, parseQuery(query), body);
        } catch (MockHttpError e) {
            sendJson(ex, e.status, Json.obj("result", e.result, "msg", e.getMessage()));
        } catch (Exception e) {
            e.printStackTrace();
            sendJson(ex, 500, Json.obj("result", "mockError", "msg", e.toString()));
        } finally {
            ex.close();
        }
    }

    private static final class MockHttpError extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final int status;
        final String result;

        MockHttpError(int status, String result, String message) {
            super(message);
            this.status = status;
            this.result = result;
        }
    }

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> out = new HashMap<>();
        if (query == null || query.isEmpty()) return out;
        for (String pair : query.split("&")) {
            int i = pair.indexOf('=');
            String k = i < 0 ? pair : pair.substring(0, i);
            String v = i < 0 ? "" : pair.substring(i + 1);
            out.put(URLDecoder.decode(k, StandardCharsets.UTF_8), URLDecoder.decode(v, StandardCharsets.UTF_8));
        }
        return out;
    }

    private void dispatch(HttpExchange ex, String method, String path, Map<String, String> query, byte[] body) throws IOException {
        Matcher m;
        if (path.equals("/passport/secure/api/grant_token") && method.equals("POST")) {
            handleGrant(ex);
            return;
        }
        if (path.startsWith("/storage/")) {
            handleStorage(ex, method, path, body);
            return;
        }
        if (path.equals("/") && method.equals("GET")) {
            sendHtml(ex, 200, "<html><body>WPS account mock</body></html>");
            return;
        }
        if (path.startsWith("/authserver/") || path.equals("/permit/ssoafterlogin.html")
                || path.equals("/p/oauth/url") || path.equals("/api/v4/oauth/plus/verify_active")
                || path.equals("/api/v3/login/users") || path.equals("/passport/secure/api/login")) {
            handleNwafu(ex, method, path, query, body);
            return;
        }
        requireAuth(ex);
        if (path.equals("/api/v3/islogin") && method.equals("GET")) {
            sendJson(ex, 200, Json.obj("result", "ok", "account_num", 1, "companyid", COMPANY_ID,
                    "current_companyid", COMPANY_ID, "is_company_account", true, "is_plus", true,
                    "loginmode", "plus:", "userid", USER_ID));
            return;
        }
        if (path.equals("/api/v5/groups") && method.equals("GET")) {
            long offset = Long.parseLong(query.getOrDefault("offset", "0"));
            if (offset == 0) {
                sendJson(ex, 200, Json.obj("result", "ok", "groups", List.of(Json.obj("id", TEAM_GROUP,
                        "corpid", COMPANY_ID, "name", "MoeTeam", "type", "normal", "group_type", "corpnormal"))));
            } else {
                sendJson(ex, 200, Json.obj("result", "ok", "groups", List.of()));
            }
            return;
        }
        if (path.matches("/3rd/plus/groups/v1/companies/\\d+/users/self/groups/private") && method.equals("GET")) {
            sendJson(ex, 200, Json.obj("result", "ok", "groups", List.of(Json.obj("group_id", PRIVATE_GROUP,
                    "company_id", COMPANY_ID, "name", "CompanyDocs"))));
            return;
        }
        if (path.equals("/api/v3/groups") && method.equals("GET")) {
            sendJson(ex, 200, Json.obj("result", "ok", "groups", List.of()));
            return;
        }
        if ((m = Pattern.compile("^/api/v5/groups/(\\d+)/files$").matcher(path)).matches() && method.equals("GET")) {
            long gid = Long.parseLong(m.group(1));
            long parent = Long.parseLong(query.getOrDefault("parentid", "0"));
            int offset = Integer.parseInt(query.getOrDefault("offset", "0"));
            int count = Integer.parseInt(query.getOrDefault("count", "200"));
            synchronized (this) {
                List<Node> all = new ArrayList<>();
                for (Node n : nodes.values()) {
                    if (n.groupId == gid && n.parentId == parent) all.add(n);
                }
                all.sort(Comparator.comparingLong(n -> n.id));
                int limit = Math.min(Math.max(count, 1), PAGE_CAP);
                int from = Math.min(Math.max(offset, 0), all.size());
                int to = Math.min(from + limit, all.size());
                List<Object> files = new ArrayList<>();
                for (Node n : all.subList(from, to)) files.add(fileJson(n));
                long next = to < all.size() ? to : -1;
                if(omitTerminalOffset&&next==-1)sendJson(ex,200,Json.obj("result","ok","files",files));
                else sendJson(ex, 200, Json.obj("result", "ok", "files", files, "next_offset", next));
            }
            return;
        }
        if ((m = Pattern.compile("^/api/v5/files/(\\d+)/metadata$").matcher(path)).matches() && method.equals("GET")) {
            synchronized (this) {
                if(denyMetadata)throw new MockHttpError(403,"permissionDenied","synthetic metadata restriction");
                Node n = requireNode(Long.parseLong(m.group(1)));
                sendJson(ex, 200, Json.obj("result", "ok", "fileinfo", fileJson(n)));
            }
            return;
        }
        if (path.equals("/api/v5/files/folder") && method.equals("POST")) {
            Map<String, Object> b = Json.parseObject(new String(body, StandardCharsets.UTF_8));
            long gid = Json.longValue(b, "groupid");
            long parent = Json.longValue(b, "parentid");
            String name = Json.string(b, "name");
            synchronized (this) {
                if (findChild(gid, parent, name) != null) throw new MockHttpError(409, "fileExists", "name already exists: " + name);
                Node folder = newNode(gid, parent, name, "folder", new byte[0]);
                sendJson(ex, 200, Json.obj("result", "ok", "fileinfo", fileJson(folder)));
            }
            return;
        }
        if ((m = Pattern.compile("^/api/v3/groups/(\\d+)/files/(\\d+)$").matcher(path)).matches() && method.equals("PUT")) {
            long gid = Long.parseLong(m.group(1));
            long fid = Long.parseLong(m.group(2));
            Map<String, Object> b = Json.parseObject(new String(body, StandardCharsets.UTF_8));
            String newName = Json.string(b, "fname");
            synchronized (this) {
                Node n = requireNode(fid);
                if (n.groupId != gid) throw new MockHttpError(403, "permissionDenied", "wrong group");
                if (newName.isBlank()) throw new MockHttpError(400, "InvalidArgument", "empty name");
                Node clash = findChild(n.groupId, n.parentId, newName);
                if (clash != null && clash.id != n.id) throw new MockHttpError(409, "fileExists", "name already exists");
                n.name = newName;
                sendJson(ex, 200, Json.obj("result", "ok"));
            }
            return;
        }
        if ((m = Pattern.compile("^/api/v3/groups/(\\d+)/files/batch/(move|copy|delete)$").matcher(path)).matches() && method.equals("POST")) {
            long gid = Long.parseLong(m.group(1));
            String op = m.group(2);
            Map<String, Object> b = Json.parseObject(new String(body, StandardCharsets.UTF_8));
            long targetGroup = Json.longValue(b, "target_groupid");
            long targetParent = Json.longValue(b, "target_parentid");
            synchronized (this) {
                for (Object idObj : Json.list(b, "fileids")) {
                    long fid = idObj instanceof Number n ? n.longValue() : Long.parseLong(String.valueOf(idObj));
                    Node n = requireNode(fid);
                    if (n.groupId != gid) throw new MockHttpError(403, "permissionDenied", "wrong group");
                    if (op.equals("delete")) {
                        deleteSubtree(n);
                    } else if (op.equals("move")) {
                        n.groupId = targetGroup;
                        n.parentId = targetParent;
                    } else {
                        Node copy = copySubtree(n, targetGroup, targetParent, true);
                        if (copy == null) throw new MockHttpError(409, "fileExists", "copy name conflict");
                    }
                }
                sendJson(ex, 200, Json.obj("result", "ok"));
            }
            return;
        }
        if (path.equals("/api/v5/files/rapidupload") && method.equals("GET")) {
            rapidLookups.incrementAndGet();
            if(rapidLookupFault!=0){
                int fault=rapidLookupFault;
                if(fault==1)sendJson(ex,200,Json.obj("result","ok","store","ks3"));
                else if(fault==2)sendJson(ex,403,Json.obj("result","fileNotExists","key","synthetic"));
                else if(fault==3)sendJson(ex,200,Json.obj("result","fileNotExists"));
                else sendJson(ex,fault,Json.obj("result","unavailable"));
                return;
            }
            synchronized (this) {
                String sha1 = query.getOrDefault("sha1", "");
                RapidBlob blob = rapidBlobs.get(sha1);
                if (blob == null) {
                    sendJson(ex, 403, Json.obj("result", "fileNotExists", "msg", "content not found"));
                } else {
                    rapidHits.incrementAndGet();
                    sendJson(ex, 200, Json.obj("result", "ok", "store", "ks3", "etag", "\"" + blob.etag + "\"", "key", blob.key));
                }
            }
            return;
        }
        if (path.equals("/api/v5/files/upload/create_update") && method.equals("PUT")) {
            handleCreateUpload(ex, body);
            return;
        }
        if (path.equals("/api/v5/files/file") && method.equals("POST")) {
            handleCommit(ex, body);
            return;
        }
        if (path.equals("/api/v5/files/upload/block") && method.equals("POST")) {
            handleBlockCreate(ex, body);
            return;
        }
        if (path.equals("/api/v5/files/upload/block") && method.equals("PUT")) {
            handleBlockTicket(ex, body);
            return;
        }
        if (path.equals("/api/v5/files/upload/block/merge") && method.equals("POST")) {
            handleBlockMerge(ex, body);
            return;
        }
        if ((m = Pattern.compile("^/api/v5/groups/(\\d+)/files/(\\d+)/download$").matcher(path)).matches() && method.equals("GET")) {
            long fid = Long.parseLong(m.group(2));
            synchronized (this) {
                Node n = requireNode(fid);
                if ("folder".equals(n.type)) throw new MockHttpError(400, "InvalidArgument", "folder download");
                sendJson(ex, 200, Json.obj("result", "ok", "url", base + "/storage/download/" + fid));
            }
            return;
        }
        if ((m = Pattern.compile("^/api/v3/files/(\\d+)/histories$").matcher(path)).matches() && method.equals("GET")) {
            handleHistoryList(ex, Long.parseLong(m.group(1)), query);
            return;
        }
        if ((m = Pattern.compile("^/api/v3/files/(\\d+)/histories/(\\d+)/download$").matcher(path)).matches() && method.equals("GET")) {
            handleHistoryDownload(ex, Long.parseLong(m.group(1)), Long.parseLong(m.group(2)));
            return;
        }
        if ((m = Pattern.compile("^/api/v3/files/(\\d+)/histories/(\\d+)/recover$").matcher(path)).matches() && method.equals("POST")) {
            handleHistoryRecover(ex, Long.parseLong(m.group(1)), Long.parseLong(m.group(2)));
            return;
        }
        throw new MockHttpError(404, "notFound", method + " " + path + " not implemented by mock");
    }

    private void requireAuth(HttpExchange ex) {
        String cookie = ex.getRequestHeaders().getFirst("Cookie");
        String sid = cookieValue(cookie, "wps_sid");
        synchronized (this) {
            if (sid == null || (!sid.equals(validSid) && !allowedSids.contains(sid))) {
                throw new MockHttpError(401, "TokenInvalid", "mock session is invalid");
            }
        }
    }

    private static String cookieValue(String cookie, String name) {
        if (cookie == null) return null;
        for (String p : cookie.split(";")) {
            int eq = p.indexOf('=');
            if (eq > 0 && p.substring(0, eq).trim().equals(name)) return p.substring(eq + 1).trim();
        }
        return null;
    }

    // ----------------------------------------------------- NWAFU login mock

    private void handleNwafu(HttpExchange ex, String method, String path, Map<String, String> query, byte[] body)
            throws IOException {
        String cookieHeader = ex.getRequestHeaders().getFirst("Cookie");
        if (path.equals("/") && method.equals("GET")) {
            sendHtml(ex, 200, "<html><body>mock account home</body></html>");
            return;
        }
        if (path.equals("/p/oauth/url") && method.equals("GET")) {
            resetNwafuLoginState();
            sendJson(ex, 200, Json.obj("result", "ok", "url", base + "/authserver/login?stage=login"));
            return;
        }
        if (path.equals("/authserver/checkNeedCaptcha.htl") && method.equals("GET")) {
            if (nwafuCaptchaPrecheckFails) {
                sendHtml(ex, 503, "<html><body>mock captcha precheck gateway unavailable</body></html>");
                return;
            }
            sendJson(ex, 200, Json.obj("isNeed", nwafuCaptchaHint));
            return;
        }
        if (path.equals("/authserver/getCaptcha.htl") && method.equals("GET")) {
            boolean switchOne;
            synchronized (this) {
                switchOne = nwafuCaptchaSwitch == 1;
            }
            if (!switchOne) {
                sendHtml(ex, 404, "<html><body>image captcha is not enabled on this CAS mock</body></html>");
                return;
            }
            if (cookieHeader != null && cookieHeader.contains("JSESSIONID=nwafu-cas-session")) {
                nwafuImageAuthCookieSeen = true;
            }
            int index = nwafuImageFetches.getAndIncrement();
            sendBytes(ex, 200, "image/jpeg", nwafuImageFixture(index));
            return;
        }
        if (path.equals("/authserver/common/toSliderCaptcha.htl") && method.equals("GET")) {
            nwafuToSliderCalls.incrementAndGet();
            synchronized (this) {
                nwafuToSliderSeen = true;
            }
            sendHtml(ex, 200, "<html><body><div id=\"sliderDiv\" style=\"width:280px;height:155px\"></div>"
                    + "<script src=\"longbow.slidercaptcha.js\"></script></body></html>");
            return;
        }
        if (path.equals("/authserver/common/openSliderCaptcha.htl") && method.equals("GET")) {
            synchronized (this) {
                if (!nwafuToSliderSeen) {
                    sendHtml(ex, 400, "<html><body>slider page not initialised</body></html>");
                    return;
                }
            }
            int caseNo = (Math.floorMod(nwafuSliderOpens.getAndIncrement(), 3)) + 1;
            byte[] big = nwafuFixture(caseNo, "bigImage.jpg");
            byte[] small = nwafuFixture(caseNo, "smallImage.png");
            synchronized (this) {
                nwafuSliderCase = caseNo;
                nwafuSliderVerified = false;
            }
            sendJson(ex, 200, Json.obj(
                    "bigImage", Base64.getEncoder().encodeToString(big),
                    "smallImage", Base64.getEncoder().encodeToString(small),
                    "tagWidth", 93, "yHeight", 0));
            return;
        }
        if (path.equals("/authserver/common/verifySliderCaptcha.htl") && method.equals("POST")) {
            nwafuSliderVerifies.incrementAndGet();
            Map<String, String> form = parseForm(body);
            boolean payloadOk = false;
            int caseNo;
            synchronized (this) {
                caseNo = nwafuSliderCase;
            }
            try {
                String sign = form.getOrDefault("sign", "");
                byte[] small = nwafuFixture(caseNo, "smallImage.png");
                byte[] key = NwafuSliderCaptcha.safeSecureKey(small);
                String payload = decryptMockSliderSign(sign, key);
                payloadOk = validateMockSliderPayload(payload, caseNo);
            } catch (RuntimeException ignored) {
                // malformed signature/JSON -> captcha rejection below
            }
            boolean rejectOnce;
            synchronized (this) {
                rejectOnce = nwafuRejectNextSlider > 0;
                if (rejectOnce) nwafuRejectNextSlider--;
                if (payloadOk && !rejectOnce) {
                    nwafuSliderVerified = true;
                } else {
                    nwafuSliderVerified = false;
                }
            }
            if (payloadOk && !rejectOnce) {
                sendJson(ex, 200, Json.obj("errorCode", 1, "errorMsg", "success"));
            } else {
                nwafuSliderRejects.incrementAndGet();
                sendJson(ex, 200, Json.obj("errorCode", 0, "errorMsg", "error"));
            }
            return;
        }
        if (path.equals("/authserver/login") && method.equals("GET")) {
            if ("login".equals(query.get("stage"))) {
                resetNwafuLoginState();
                ex.getResponseHeaders().add("Set-Cookie", "JSESSIONID=nwafu-cas-session; Path=/; HttpOnly");
                sendHtml(ex, 200, "<html><body>" + nwafuPasswordPageHtml() + "</body></html>");
                return;
            }
            String service = query.get("service");
            synchronized (this) {
                if (!nwafuOtpVerified || service == null || !service.contains("/permit/ssoafterlogin.html")) {
                    sendHtml(ex, 400, "<html><body>CAS ticket not ready</body></html>");
                    return;
                }
                if (!nwafuTicketIssued) {
                    nwafuTicketIssued = true;
                    String loc = service + (service.contains("?") ? "&" : "?") + "ticket=ST-MOCK-" + (nwafuLogins.get() + 1);
                    ex.getResponseHeaders().set("Location", loc);
                    ex.sendResponseHeaders(302, -1);
                    return;
                }
            }
            sendHtml(ex, 400, "<html><body>ticket already used</body></html>");
            return;
        }
        if (path.equals("/authserver/login") && method.equals("POST")) {
            nwafuPasswordPosts.incrementAndGet();
            Map<String, String> form = parseForm(body);
            if (cookieHeader != null && cookieHeader.contains("JSESSIONID=")) nwafuAuthCookieSeen = true;
            String passwordField = form.getOrDefault("password", "");
            nwafuPasswordWasPlaintext = passwordField.equals(NWAFU_PASSWORD);
            String execution = form.getOrDefault("execution", "");
            String salt;
            String expectedExecution;
            boolean captchaChallenge;
            int captchaSwitch;
            String expectedImageAnswer;
            synchronized (this) {
                salt = nwafuSalt;
                expectedExecution = nwafuExecution;
                captchaChallenge = nwafuCaptchaPostChallenge;
                captchaSwitch = nwafuCaptchaSwitch;
                expectedImageAnswer = nwafuImageExpectedAnswer;
            }
            String captchaField = form.getOrDefault("captcha", "");
            nwafuCaptchaFields.add(captchaField);
            String decrypted = null;
            try {
                decrypted = decryptMockCasPassword(passwordField, salt);
            } catch (RuntimeException ignored) {
                // invalid ciphertext -> password failure below
            }
            boolean passwordOk = NWAFU_USERNAME.equals(form.getOrDefault("username", ""))
                    && decrypted != null && decrypted.endsWith(NWAFU_PASSWORD)
                    && !nwafuPasswordWasPlaintext;
            if (!expectedExecution.equals(execution)) {
                synchronized (this) {
                    rotateNwafuForm();
                }
                sendHtml(ex, 401, "<html><body>" + nwafuErrorHtml("页面已过期，请重新提交") + "</body></html>");
                return;
            }
            if (!passwordOk) {
                synchronized (this) {
                    rotateNwafuForm();
                }
                // Alternate markup (div + class) exercises the error-extraction fallback.
                sendHtml(ex, 401, "<html><body><div class=\"showErrorTip\">账号或密码错误</div>"
                        + nwafuPasswordFormHtml() + "</body></html>");
                return;
            }
            boolean captchaOk;
            synchronized (this) {
                if (captchaSwitch == 1) {
                    captchaOk = !captchaChallenge || expectedImageAnswer.equals(captchaField);
                } else {
                    captchaOk = !captchaChallenge || nwafuSliderVerified;
                }
                if (captchaOk) {
                    nwafuPasswordOk = true;
                    nwafuLastAcceptedExecution = execution;
                } else {
                    nwafuSliderVerified = false;
                    rotateNwafuForm();
                }
            }
            if (!captchaOk) {
                String message = captchaSwitch == 1 ? "验证码错误，请重新输入" : "验证码错误，请拖动滑块";
                sendHtml(ex, 401, "<html><body>" + nwafuErrorHtml(message) + "</body></html>");
                return;
            }
            ex.getResponseHeaders().add("Set-Cookie", "CASTGC=mock-tgt; Path=/; HttpOnly");
            ex.getResponseHeaders().set("Location", "/authserver/reAuthCheck/reAuthLoginView.do?isMultifactor=true");
            ex.sendResponseHeaders(302, -1);
            return;
        }
        if (path.equals("/authserver/reAuthCheck/reAuthLoginView.do") && method.equals("GET")) {
            synchronized (this) {
                if (!nwafuPasswordOk) {
                    sendHtml(ex, 401, "<html><body>password step required</body></html>");
                    return;
                }
                nwafuMfaSeen = true;
            }
            String service = base + NWAFU_SERVICE_PATH;
            Map<String, Object> params = Json.obj("reAuthType", "8", "isMultifactor", "true",
                    "isSleepAccount", "0", "service", service, "pwdEncryptSalt", NWAFU_SALT);
            sendHtml(ex, 200, "<html><body><script>var reAuthParams = " + Json.stringify(params) + ";</script></body></html>");
            return;
        }
        if (path.equals("/authserver/reAuthCheck/changeReAuthType.do") && method.equals("POST")) {
            Map<String, String> form = parseForm(body);
            String service = form.getOrDefault("service", "");
            synchronized (this) {
                if (!nwafuPasswordOk || !"10".equals(form.get("reAuthType")) || !service.contains("/permit/ssoafterlogin.html")) {
                    sendJson(ex, 200, Json.obj("code", "0", "msg", "invalid reAuthType switch"));
                    return;
                }
            }
            sendJson(ex, 200, Json.obj("code", "1", "data", Json.obj("reAuthTypeName", "安全令牌OTP",
                    "reAuthType", "10", "otpIsBind", true)));
            return;
        }
        if (path.equals("/authserver/reAuthCheck/reAuthSubmit.do") && method.equals("POST")) {
            nwafuOtpSubmits.incrementAndGet();
            Map<String, String> form = parseForm(body);
            String otp = form.getOrDefault("otpCode", "");
            String service = form.getOrDefault("service", "");
            boolean valid;
            synchronized (this) {
                valid = nwafuPasswordOk && "10".equals(form.get("reAuthType"))
                        && "false".equals(form.get("skipTmpReAuth"))
                        && service.contains("/permit/ssoafterlogin.html");
                if (valid && nwafuRejectNextOtp) {
                    nwafuRejectNextOtp = false;
                    usedOtpCodes.add(otp);
                    nwafuOtpRejections.incrementAndGet();
                    sendJson(ex, 200, Json.obj("msg", "mock forced OTP rejection", "code", "reAuth_failed"));
                    return;
                }
                boolean matches = false;
                long now = System.currentTimeMillis() / 1000L;
                for (int k = -5; k <= 5 && !matches; k++) {
                    if (otp.equals(NwafuLoginClient.totpCode(NWAFU_TOTP_SECRET, now + k * 30L, 0))) matches = true;
                }
                if (!valid || !matches || otp.isEmpty() || usedOtpCodes.contains(otp)) {
                    if (!otp.isEmpty()) usedOtpCodes.add(otp);
                    nwafuOtpRejections.incrementAndGet();
                    sendJson(ex, 200, Json.obj("msg", "该安全令牌口令已失效", "code", "reAuth_failed"));
                    return;
                }
                usedOtpCodes.add(otp);
                nwafuOtpVerified = true;
            }
            sendJson(ex, 200, Json.obj("msg", "认证成功", "code", "reAuth_success"));
            return;
        }
        if (path.equals("/permit/ssoafterlogin.html") && method.equals("GET")) {
            sendHtml(ex, 200, "<html><body>mock WPS SSO callback ticket=" + query.getOrDefault("ticket", "") + "</body></html>");
            return;
        }
        if (path.equals("/api/v4/oauth/plus/verify_active") && method.equals("POST")) {
            Map<String, String> form = parseForm(body);
            String csrfCookie = cookieValue(cookieHeader, "csrf");
            String csrfForm = form.get("csrfmiddlewaretoken");
            String csrfHeader = ex.getRequestHeaders().getFirst("X-CSRFToken");
            boolean csrfOk = csrfCookie != null && csrfCookie.equals(csrfForm) && csrfCookie.equals(csrfHeader)
                    && csrfCookie.length() == 32;
            nwafuCsrfChecks.incrementAndGet();
            nwafuCsrfValid = csrfOk;
            synchronized (this) {
                if (!csrfOk || !nwafuTicketIssued || !form.getOrDefault("ticket", "").startsWith("ST-MOCK-")) {
                    sendJson(ex, 200, Json.obj("result", "failed", "msg", "mock csrf/ticket check failed"));
                    return;
                }
                nwafuSsid = "ssid-mock-" + (nwafuLogins.get() + 1);
            }
            sendJson(ex, 200, Json.obj("result", "ok", "ssid", nwafuSsid, "bind_list", null,
                    "cb", base + "/v1/verifycallbackapp?lt=applogin&cb="));
            return;
        }
        if (path.equals("/api/v3/login/users") && method.equals("GET")) {
            synchronized (this) {
                if (!query.getOrDefault("ssid", "").equals(nwafuSsid) || nwafuSsid == null) {
                    sendJson(ex, 200, Json.obj("result", "HaveNotVerify", "msg", "mock ssid invalid"));
                    return;
                }
            }
            sendJson(ex, 200, Json.obj("result", "ok", "users", List.of(Json.obj(
                    "userid", USER_ID, "nickname", "Mock Campus User", "company_id", COMPANY_ID,
                    "is_company_account", true, "status", 1, "need_tfa", false, "default_select", true))));
            return;
        }
        if (path.equals("/passport/secure/api/login") && method.equals("POST")) {
            Map<String, Object> bodyJson = Json.parseObject(new String(body, StandardCharsets.UTF_8));
            String csrfCookie = cookieValue(cookieHeader, "csrf");
            String csrfHeader = ex.getRequestHeaders().getFirst("X-CSRFToken");
            synchronized (this) {
                if (csrfCookie == null || !csrfCookie.equals(csrfHeader) || !"none".equals(Json.string(bodyJson, "slv"))
                        || nwafuSsid == null || !nwafuSsid.equals(Json.string(bodyJson, "ssid"))) {
                    sendJson(ex, 200, Json.obj("result", "failed", "msg", "mock passport login validation failed"));
                    return;
                }
                int n = nwafuLogins.incrementAndGet();
                validSid = "nwafu-sid-" + n;
                String sid = validSid;
                Headers h = ex.getResponseHeaders();
                h.add("Set-Cookie", "wps_sid=" + sid + "; Path=/; HttpOnly");
                h.add("Set-Cookie", "kso_sid=kso-" + n + "; Path=/");
                h.add("Set-Cookie", "exp=3600; Path=/");
                h.add("Set-Cookie", "nexp=3600; Path=/");
                h.add("Set-Cookie", "_ku=mock-ku-" + n + "; Path=/");
                h.add("Set-Cookie", "cid=mock-cid-" + n + "; Path=/");
                sendJson(ex, 200, Json.obj("result", "ok", "data", Json.obj("callback", "",
                        "is_company_account", true, "changepwd", false, "jwk", "",
                        "appended_users", List.of(USER_ID))));
            }
            return;
        }
        throw new MockHttpError(404, "notFound", "NWAFU mock route not implemented: " + method + " " + path);
    }

    private synchronized void resetNwafuLoginState() {
        nwafuPasswordOk = false;
        nwafuMfaSeen = false;
        nwafuOtpVerified = false;
        nwafuTicketIssued = false;
        nwafuSsid = null;
        nwafuSliderVerified = false;
        nwafuToSliderSeen = false;
        nwafuSliderCase = 0;
        nwafuExecutionSeq = 1;
        nwafuExecution = "e1s1";
        nwafuSalt = NWAFU_SALT;
        nwafuLastAcceptedExecution = "";
    }

    /** Rotate execution and pwdEncryptSalt on every 401, like the real CAS. */
    private void rotateNwafuForm() {
        nwafuExecutionSeq++;
        nwafuExecution = "e1s" + nwafuExecutionSeq;
        nwafuSalt = (nwafuExecutionSeq % 2 == 0) ? "fedcba0987654321" : NWAFU_SALT;
    }

    private synchronized String nwafuPasswordFormHtml() {
        return "<form id=\"pwdFromId\" action=\"/authserver/login\" method=\"post\">"
                + "<input name=\"execution\" value=\"" + nwafuExecution + "\"/>"
                + "<input name=\"lt\" value=\"\"/>"
                + "<input id=\"pwdEncryptSalt\" value=\"" + nwafuSalt + "\"/>"
                + "<input name=\"passwordText\" type=\"password\"/>"
                + "<input name=\"password\" type=\"hidden\"/></form>";
    }

    private synchronized String nwafuPasswordPageHtml() {
        return "<script>var captchaSwitch = \"" + nwafuCaptchaSwitch + "\";</script>" + nwafuPasswordFormHtml();
    }

    private synchronized String nwafuErrorHtml(String message) {
        return "<span id=\"showErrorTip\"><span>" + message + "</span></span>" + nwafuPasswordPageHtml();
    }

    /**
     * Reproduce the server-side slider check: the random 64-char blind hides
     * the real IV, so decrypt from block 4 using the previous ciphertext block
     * as CBC's IV, then verify the payload shape and detected target.
     */
    private static String decryptMockSliderSign(String sign, byte[] key) {
        try {
            byte[] raw = Base64.getDecoder().decode(sign);
            if (raw.length < 80 || raw.length % 16 != 0) throw new IllegalArgumentException("bad slider signature length");
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(key, "AES"),
                    new javax.crypto.spec.IvParameterSpec(raw, 48, 16));
            return new String(cipher.doFinal(raw, 64, raw.length - 64), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalArgumentException("cannot decrypt mock slider signature", e);
        }
    }

    private static boolean validateMockSliderPayload(String payload, int caseNo) {
        Map<String, Object> obj = Json.parseObject(payload);
        if (Json.longValue(obj, "canvasLength") != 280) return false;
        Object mv = obj.get("moveLength");
        if (!(mv instanceof Number)) return false;
        double moveLength = ((Number) mv).doubleValue();
        byte[] big = nwafuFixture(caseNo, "bigImage.jpg");
        byte[] small = nwafuFixture(caseNo, "smallImage.png");
        NwafuSliderCaptcha.Target target = NwafuSliderCaptcha.detectTarget(big, small);
        if (Math.abs(moveLength - target.moveLength()) > 1e-6) return false;
        List<Object> tracks = Json.list(obj, "tracks");
        int n = tracks.size();
        if (n < 19 || n > 22) return false;
        double previous = -1;
        long total = 0;
        for (int i = 0; i < n; i++) {
            Map<String, Object> t = Json.map(tracks.get(i));
            if (t == null) return false;
            Object av = t.get("a");
            if (!(av instanceof Number)) return false;
            double a = ((Number) av).doubleValue();
            int b = (int) Json.longValue(t, "b");
            long c = Json.longValue(t, "c");
            boolean last = i == n - 1;
            if (last) {
                if (a != moveLength || b != 0 || c < 400 || c > 700) return false;
            } else {
                if (a != Math.rint(a) || a < 0 || a < previous || a > Math.floor(moveLength)) return false;
                if (b < -1 || b > 1) return false;
                int index = i + 1;
                if (index <= 2) {
                    if (c < 45 || c > 85) return false;
                } else if (index >= n - 2) {
                    if (c < 70 || c > 160) return false;
                } else if (c < 28 || c > 38) return false;
            }
            if (a < previous) return false;
            previous = a;
            total += c;
        }
        return total >= 650 && total <= 1800;
    }

    /** Locate the shared Rust SDK captcha fixtures; set -Dcloudsync.java.root or run from sdk/java. */
    static Path nwafuFixtureDir(int caseNo) {
        List<Path> starts = new ArrayList<>();
        String prop = System.getProperty("cloudsync.java.root");
        if (prop != null && !prop.isBlank()) starts.add(Path.of(prop).toAbsolutePath().normalize());
        starts.add(Path.of(System.getProperty("user.dir", ".")).toAbsolutePath().normalize());
        for (Path start : starts) {
            Path dir = start;
            for (int up = 0; up < 4 && dir != null; up++, dir = dir.getParent()) {
                for (Path candidate : new Path[]{
                        dir.resolve("rust/tests/fixtures/nwafu_captcha"),
                        dir.resolve("sdk/rust/tests/fixtures/nwafu_captcha")}) {
                    Path c = candidate.resolve("case" + caseNo);
                    if (Files.isRegularFile(c.resolve("bigImage.jpg")) && Files.isRegularFile(c.resolve("smallImage.png"))) {
                        return c;
                    }
                }
            }
        }
        throw new IllegalStateException("NWAFU captcha fixtures not found; run sdk/java/build.ps1 -Task test "
                + "or pass -Dcloudsync.java.root=<CloudSync/sdk/java>");
    }

    static byte[] nwafuFixture(int caseNo, String name) {
        try {
            return Files.readAllBytes(nwafuFixtureDir(caseNo).resolve(name));
        } catch (IOException e) {
            throw new IllegalStateException("cannot read NWAFU captcha fixture case" + caseNo + "/" + name, e);
        }
    }

    /**
     * Two distinct real 80x30 image-captcha samples from the bundled YOLO
     * dataset; alternate them per fetch so tests can prove a fresh image is
     * downloaded for each retry. Falls back to the slider JPEG fixtures.
     */
    static byte[] nwafuImageFixture(int index) {
        List<Path> starts = new ArrayList<>();
        String prop = System.getProperty("cloudsync.java.root");
        if (prop != null && !prop.isBlank()) starts.add(Path.of(prop).toAbsolutePath().normalize());
        starts.add(Path.of(System.getProperty("user.dir", ".")).toAbsolutePath().normalize());
        for (Path start : starts) {
            Path dir = start;
            for (int up = 0; up < 4 && dir != null; up++, dir = dir.getParent()) {
                for (Path candidate : new Path[]{
                        dir.resolve("captcha-yolo/data/live"), dir.resolve("sdk/captcha-yolo/data/live")}) {
                    Path f = candidate.resolve(String.format("live_%02d.jpg", Math.floorMod(index, 2)));
                    if (Files.isRegularFile(f)) {
                        try {
                            return Files.readAllBytes(f);
                        } catch (IOException e) {
                            throw new IllegalStateException("cannot read NWAFU image captcha sample " + f, e);
                        }
                    }
                }
            }
        }
        return nwafuFixture((Math.floorMod(index, 3)) + 1, "bigImage.jpg");
    }

    private static Map<String, String> parseForm(byte[] body) {
        return parseQuery(new String(body, StandardCharsets.UTF_8));
    }

    private static String decryptMockCasPassword(String encryptedBase64, String salt) {
        try {
            byte[] raw = Base64.getDecoder().decode(encryptedBase64);
            if (raw.length < 32 || raw.length % 16 != 0) throw new IllegalArgumentException("bad ciphertext");
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(salt.getBytes(StandardCharsets.UTF_8), "AES"),
                    new javax.crypto.spec.IvParameterSpec(raw, 0, 16));
            return new String(cipher.doFinal(raw, 16, raw.length - 16), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalArgumentException("cannot decrypt mock CAS password", e);
        }
    }

    private static void sendHtml(HttpExchange ex, int status, String html) throws IOException {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        ex.getResponseHeaders().set("Content-Length", Integer.toString(bytes.length));
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
    }

    private static void sendBytes(HttpExchange ex, int status, String contentType, byte[] bytes) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Content-Length", Integer.toString(bytes.length));
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
    }

    private void handleGrant(HttpExchange ex) throws IOException {
        String cookie = ex.getRequestHeaders().getFirst("Cookie");
        String sid = cookieValue(cookie, "wps_sid");
        synchronized (this) {
            if (sid == null || !sid.equals(validSid)) {
                throw new MockHttpError(401, "InvalidGrant", "cannot refresh mock session");
            }
            rotations++;
            validSid = "rotated-sid-" + rotations;
            Headers h = ex.getResponseHeaders();
            h.add("Set-Cookie", "wps_sid=" + validSid + "; Max-Age=3600; Path=/");
            h.add("Set-Cookie", "exp=3600; Max-Age=3600; Path=/");
            h.add("Set-Cookie", "nexp=3600; Max-Age=3600; Path=/");
            sendJson(ex, 200, Json.obj("result", "ok"));
        }
    }

    private void handleStorage(HttpExchange ex, String method, String path, byte[] body) throws IOException {
        storageRequests.incrementAndGet();
        if (ex.getRequestHeaders().getFirst("Cookie") != null) storageRequestsWithCookie.incrementAndGet();
        Matcher m;
        if ((m = Pattern.compile("^/storage/download/(\\d+)$").matcher(path)).matches() && method.equals("GET")) {
            byte[] data;
            synchronized (this) {
                Node n = requireNode(Long.parseLong(m.group(1)));
                data = n.data.clone();
            }
            ex.getResponseHeaders().set("Content-Type", "application/octet-stream");
            ex.getResponseHeaders().set("Content-Length", Integer.toString(data.length));
            ex.sendResponseHeaders(200, data.length == 0 ? -1 : data.length);
            if (data.length > 0) ex.getResponseBody().write(data);
            return;
        }
        if ((m = Pattern.compile("^/storage/history/(\\d+)/(\\d+)$").matcher(path)).matches() && method.equals("GET")) {
            byte[] data;
            synchronized (this) {
                Node n = requireNode(Long.parseLong(m.group(1)));
                long hid = Long.parseLong(m.group(2));
                HistoryEntry h = findHistory(n.id, hid);
                data = h.data.clone();
            }
            ex.getResponseHeaders().set("Content-Type", "application/octet-stream");
            ex.sendResponseHeaders(200, data.length == 0 ? -1 : data.length);
            if (data.length > 0) ex.getResponseBody().write(data);
            return;
        }
        if ((m = Pattern.compile("^/storage/put/([A-Za-z0-9_-]+)$").matcher(path)).matches() && method.equals("PUT")) {
            if (ex.getRequestHeaders().getFirst("X-Ticket-Token") == null) throw new MockHttpError(403, "forbidden", "missing ticket header");
            rawPutUploads.incrementAndGet();
            byte[] data = body;
            String sha1 = Checksums.sha1Hex(data);
            String md5 = Checksums.md5Hex(data);
            synchronized (this) {
                objects.put(sha1, data.clone());
            }
            storageHeaders(ex, md5, sha1);
            ex.sendResponseHeaders(200, -1);
            return;
        }
        if ((m = Pattern.compile("^/storage/multipart/([A-Za-z0-9_-]+)$").matcher(path)).matches() && method.equals("POST")) {
            multipartUploads.incrementAndGet();
            String boundary = multipartBoundary(ex.getRequestHeaders().getFirst("Content-Type"));
            byte[] data = extractFilePart(body, boundary);
            String sha1 = Checksums.sha1Hex(data);
            String md5 = Checksums.md5Hex(data);
            synchronized (this) {
                objects.put(sha1, data.clone());
            }
            storageHeaders(ex, md5, sha1);
            ex.sendResponseHeaders(200, -1);
            return;
        }
        if ((m = Pattern.compile("^/storage/block/([A-Za-z0-9_-]+)/(\\d+)$").matcher(path)).matches() && method.equals("PUT")) {
            String uploadId = m.group(1);
            int part = Integer.parseInt(m.group(2));
            if (ex.getRequestHeaders().getFirst("X-Part-Token") == null) throw new MockHttpError(403, "forbidden", "missing part token");
            String md5 = Checksums.md5Hex(body);
            synchronized (this) {
                if (!blocks.containsKey(uploadId)) throw new MockHttpError(404, "noSuchUpload", "block session not found");
                blockParts.put(uploadId + ":" + part, body.clone());
            }
            ex.getResponseHeaders().set("ETag", "\"" + md5 + "\"");
            ex.sendResponseHeaders(200, -1);
            return;
        }
        if ((m = Pattern.compile("^/storage/merge/([A-Za-z0-9_-]+)$").matcher(path)).matches() && method.equals("POST")) {
            String uploadId = m.group(1);
            byte[] assembled;
            synchronized (this) {
                BlockSession s = blocks.get(uploadId);
                if (s == null) throw new MockHttpError(404, "noSuchUpload", "block session not found");
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                for (int i = 1; i <= s.count; i++) {
                    byte[] part = blockParts.get(uploadId + ":" + i);
                    if (part == null) throw new MockHttpError(400, "missingPart", "part " + i + " not uploaded");
                    out.write(part);
                }
                assembled = out.toByteArray();
                objects.put(s.key, assembled.clone());
                objects.put(uploadId, assembled.clone());
                blockMerges.incrementAndGet();
                blockParts.keySet().removeIf(k -> k.startsWith(uploadId + ":"));
            }
            String etag = Checksums.md5Hex(assembled);
            byte[] xml = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult><ETag>\"" + etag
                    + "\"</ETag></CompleteMultipartUploadResult>").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/xml");
            ex.sendResponseHeaders(200, xml.length);
            ex.getResponseBody().write(xml);
            return;
        }
        throw new MockHttpError(404, "notFound", "storage " + method + " " + path + " not implemented");
    }

    private static void storageHeaders(HttpExchange ex, String md5, String sha1) {
        ex.getResponseHeaders().set("ETag", "\"" + md5 + "\"");
        ex.getResponseHeaders().set("x-obs-save-key", sha1);
        ex.getResponseHeaders().set("Content-Length", "0");
    }

    private static String multipartBoundary(String contentType) {
        if (contentType == null) throw new MockHttpError(400, "badMultipart", "missing content type");
        for (String part : contentType.split(";")) {
            String p = part.trim();
            if (p.toLowerCase().startsWith("boundary=")) return p.substring("boundary=".length());
        }
        throw new MockHttpError(400, "badMultipart", "missing boundary in " + contentType);
    }

    private static byte[] extractFilePart(byte[] body, String boundary) {
        byte[] marker = ("--" + boundary).getBytes(StandardCharsets.ISO_8859_1);
        int start = -1;
        // find the part whose headers name the "file" field
        for (int i = 0; i + marker.length <= body.length; i++) {
            if (!regionEquals(body, i, marker)) continue;
            int headerStart = i + marker.length;
            while (headerStart < body.length && (body[headerStart] == '\r' || body[headerStart] == '\n')) headerStart++;
            int headerEnd = indexOf(body, new byte[]{'\r', '\n', '\r', '\n'}, headerStart);
            if (headerEnd < 0) break;
            String headers = new String(body, headerStart, headerEnd - headerStart, StandardCharsets.ISO_8859_1);
            int dataStart = headerEnd + 4;
            int next = indexOf(body, marker, dataStart);
            if (next < 0) break;
            if (headers.contains("name=\"file\"")) {
                int dataEnd = next;
                if (dataEnd >= 2 && body[dataEnd - 2] == '\r' && body[dataEnd - 1] == '\n') dataEnd -= 2;
                return Arrays.copyOfRange(body, dataStart, dataEnd);
            }
            i = next - 1;
        }
        throw new MockHttpError(400, "badMultipart", "no file part");
    }

    private static boolean regionEquals(byte[] a, int off, byte[] b) {
        if (off + b.length > a.length) return false;
        for (int i = 0; i < b.length; i++) if (a[off + i] != b[i]) return false;
        return true;
    }

    private static int indexOf(byte[] hay, byte[] needle, int from) {
        outer:
        for (int i = from; i + needle.length <= hay.length; i++) {
            for (int j = 0; j < needle.length; j++) if (hay[i + j] != needle[j]) continue outer;
            return i;
        }
        return -1;
    }

    // ------------------------------------------------------------- uploads

    private void handleCreateUpload(HttpExchange ex, byte[] body) throws IOException {
        Map<String, Object> b = Json.parseObject(new String(body, StandardCharsets.UTF_8));
        if (b.containsKey("with_rapid") || b.containsKey("md5")) rapidContextTickets.incrementAndGet();
        String name = Json.string(b, "name");
        long fileId = Json.longValue(b, "file_id");
        String token = "t" + tokenSeq.incrementAndGet();
        boolean update = fileId != 0;
        synchronized (this) {
            if (update) {
                Node n = requireNode(fileId);
                long expectedFver = Json.longValue(b, "fver");
                if (expectedFver != 0 && n.fver != expectedFver) {
                    throw new MockHttpError(409, "versionConflict", "file version changed");
                }
                if (!n.name.equals(name)) throw new MockHttpError(400, "InvalidArgument", "name/version mismatch");
            }
        }
        Map<String, Object> ticket = new LinkedHashMap<>();
        ticket.put("result", "ok");
        ticket.put("store", "ks3");
        if (update) {
            ticket.put("method", "POST");
            ticket.put("url", base + "/storage/multipart/" + token);
            ticket.put("request", Json.obj("headers", Json.obj("X-Ticket-Token", token),
                    "formData", Json.obj("key", "uploads/" + token, "policy", "mock")));
        } else {
            ticket.put("method", "PUT");
            ticket.put("url", base + "/storage/put/" + token);
            ticket.put("request", Json.obj("headers", Json.obj("X-Ticket-Token", token)));
        }
        ticket.put("response", Json.obj("expect_code", List.of(200), "args_etag", "header.ETag",
                "args_key", "header.x-obs-save-key"));
        sendJson(ex, 200, ticket);
    }

    private void handleCommit(HttpExchange ex, byte[] body) throws IOException {
        int call=commitCalls.incrementAndGet();
        Map<String, Object> b = Json.parseObject(new String(body, StandardCharsets.UTF_8));
        long groupId = Json.longValue(b, "groupid");
        long parentId = Json.longValue(b, "parentid");
        String name = Json.string(b, "name");
        long size = Json.longValue(b, "size");
        String sha1 = Json.string(b, "sha1");
        String key = Json.string(b, "key");
        String storekey = Json.string(b, "storekey");
        String etag = Json.string(b, "etag");
        if (etag.isBlank()) throw new MockHttpError(400, "InvalidArgument", "empty etag");
        byte[] data;
        synchronized (this) {
            data = objects.get(storekey);
            if (data == null) data = objects.get(key);
            if (data == null && key.startsWith("rapid-")) data = objects.get(key);
            if (data == null) throw new MockHttpError(400, "invalidUpload", "uploaded object not found for key " + storekey + "/" + key);
            if (data.length != size) throw new MockHttpError(400, "invalidUpload", "size mismatch commit=" + size + " actual=" + data.length);
            String actualSha1 = Checksums.sha1Hex(data);
            if (!sha1.isEmpty() && !sha1.equalsIgnoreCase(actualSha1)) {
                throw new MockHttpError(400, "invalidUpload", "sha1 mismatch commit=" + sha1 + " actual=" + actualSha1);
            }
            Node target = findChild(groupId, parentId, name);
            long now = nowSeconds();
            if (target != null) {
                if ("folder".equals(target.type)) throw new MockHttpError(409, "fileExists", "target is folder");
                pushHistory(target);
                target.data = data.clone();
                target.fver++;
                target.mtime = Math.max(target.mtime + 1, now);
            } else {
                target = newNode(groupId, parentId, name, "file", data.clone());
            }
            if(call==1&&holdFirstCommitAfterMutation){
                commitApplied.countDown();
                try{releaseCommit.await(5,java.util.concurrent.TimeUnit.SECONDS);}
                catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new IOException("mock interrupted",interrupted);}
            }
            if(call==1&&failFirstCommitAfterMutationStatus!=0){
                int status=failFirstCommitAfterMutationStatus;
                if(status==307){
                    ex.getResponseHeaders().set("Location","/api/v5/files/file");
                    ex.sendResponseHeaders(307,-1);ex.close();
                }else sendJson(ex,status,Json.obj("result",status==429?"apiRateLimitExceede":status==401?"TokenInvalid":"serviceUnavailable"));
                return;
            }
            if(partialCommitReceipt!=0){
                long version=partialCommitReceipt==2?target.fver+1:target.fver;
                sendJson(ex,200,Json.obj("result","ok","fileinfo",Json.obj("fileid",Long.toString(target.id),"fver",Long.toString(version))));
            }else sendJson(ex, 200, Json.obj("result", "ok", "fileinfo", fileJson(target)));
        }
    }

    private void handleBlockCreate(HttpExchange ex, byte[] body) throws IOException {
        Map<String, Object> b = Json.parseObject(new String(body, StandardCharsets.UTF_8));
        String sha1 = Json.string(b, "hash");
        long size = Json.longValue(b, "size");
        if (size < 20 * 1024 * 1024 && size >= 1000) {
            // Production threshold is 20 MiB; tests override the client threshold and may use tiny files.
        }
        BlockSession s = new BlockSession();
        s.uploadId = "upload-" + (nextUploadId++);
        s.key = sha1.isEmpty() ? "content-" + s.uploadId : sha1;
        s.store = "bigks3";
        s.count = 0;
        synchronized (this) {
            blocks.put(s.uploadId, s);
        }
        sendJson(ex, 200, Json.obj("result", "ok", "key", s.key, "store", s.store, "upload_id", s.uploadId,
                "limit", Json.obj("min_part_size", s.minPart, "max_part_size", s.maxPart, "max_parts", s.maxParts)));
    }

    private void handleBlockTicket(HttpExchange ex, byte[] body) throws IOException {
        Map<String, Object> b = Json.parseObject(new String(body, StandardCharsets.UTF_8));
        String uploadId = Json.string(b, "upload_id");
        int part = (int) Json.longValue(b, "part_number");
        String md5 = Json.string(b, "md5");
        String headerMd5 = ex.getRequestHeaders().getFirst("X-Content-MD5");
        if (headerMd5 == null || !headerMd5.equalsIgnoreCase(md5)) {
            throw new MockHttpError(400, "InvalidArgument", "X-Content-MD5 missing or mismatched");
        }
        synchronized (this) {
            BlockSession s = blocks.get(uploadId);
            if (s == null) throw new MockHttpError(404, "noSuchUpload", "unknown block upload");
            if (s.count == 0 || part > s.count) s.count = Math.max(s.count, part);
        }
        sendJson(ex, 200, Json.obj("result", "ok", "method", "PUT",
                "url", base + "/storage/block/" + uploadId + "/" + part,
                "request", Json.obj("headers", Json.obj("X-Part-Token", uploadId + ":" + part)),
                "response", Json.obj("expect_code", List.of(200), "args_etag", "header.ETag")));
    }

    private void handleBlockMerge(HttpExchange ex, byte[] body) throws IOException {
        Map<String, Object> b = Json.parseObject(new String(body, StandardCharsets.UTF_8));
        String uploadId = Json.string(b, "upload_id");
        int partNumber = (int) Json.longValue(b, "part_number");
        synchronized (this) {
            BlockSession s = blocks.get(uploadId);
            if (s == null) throw new MockHttpError(404, "noSuchUpload", "unknown block upload");
            List<Object> infos = Json.list(b, "part_infos");
            if (infos.size() != partNumber) throw new MockHttpError(400, "invalidParts", "part_infos count mismatch");
            for (Object o : infos) {
                Map<String, Object> info = Json.map(o);
                int p = (int) Json.longValue(info, "part_number");
                String etag = Json.string(info, "etag");
                String md5 = Json.string(info, "md5");
                byte[] part = blockParts.get(uploadId + ":" + p);
                if (part == null) throw new MockHttpError(400, "missingPart", "part " + p + " not uploaded");
                if (!Checksums.md5Hex(part).equalsIgnoreCase(etag) || !Checksums.md5Hex(part).equalsIgnoreCase(md5)) {
                    throw new MockHttpError(400, "invalidParts", "part md5/etag mismatch at " + p);
                }
            }
            s.count = partNumber;
        }
        sendJson(ex, 200, Json.obj("result", "ok", "method", "POST",
                "url", base + "/storage/merge/" + uploadId,
                "request", Json.obj("headers", Json.obj("X-Part-Token", uploadId + ":merge"),
                        "body_data", "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>"),
                "response", Json.obj("expect_code", List.of(200), "arg_etag", "body.ETag")));
    }

    // ------------------------------------------------------------- history

    private HistoryEntry findHistory(long fileId, long historyId) {
        for (HistoryEntry h : histories.getOrDefault(fileId, List.of())) if (h.id == historyId) return h;
        throw new MockHttpError(404, "historyNotFound", "history " + historyId + " not found");
    }

    private void handleHistoryList(HttpExchange ex, long fileId, Map<String, String> query) throws IOException {
        int offset = Integer.parseInt(query.getOrDefault("offset", "0"));
        int count = Integer.parseInt(query.getOrDefault("count", "20"));
        synchronized (this) {
            Node n = requireNode(fileId);
            if ("folder".equals(n.type)) throw new MockHttpError(400, "InvalidArgument", "folder history");
            List<Map<String, Object>> all = new ArrayList<>();
            all.add(Json.obj("id", 0L, "fileid", n.id, "groupid", n.groupId, "parentid", n.parentId,
                    "fname", n.name, "fsize", (long) n.data.length, "ftype", "file", "mtime", n.mtime,
                    "ctime", n.ctime, "fver", n.fver, "fsha", Checksums.sha1Hex(n.data), "deleted", false,
                    "devicename", "mock", "reason", 0));
            List<HistoryEntry> old = new ArrayList<>(histories.getOrDefault(n.id, List.of()));
            Collections.reverse(old);
            for (HistoryEntry h : old) all.add(historyJson(n, h));
            List<Object> page = new ArrayList<>();
            for (int i = Math.max(0, offset); i < all.size() && page.size() < Math.max(1, count); i++) page.add(all.get(i));
            sendJson(ex, 200, Json.obj("result", "ok", "histories", page));
        }
    }

    private void handleHistoryDownload(HttpExchange ex, long fileId, long historyId) throws IOException {
        synchronized (this) {
            Node n = requireNode(fileId);
            HistoryEntry h = findHistory(fileId, historyId);
            sendJson(ex, 200, Json.obj("result", "ok", "fileinfo", Json.obj(
                    "url", base + "/storage/history/" + n.id + "/" + h.id,
                    "sha1", Checksums.sha1Hex(h.data), "md5", Checksums.sha1Hex(h.data),
                    "store", "ks3", "size", (long) h.data.length)));
        }
    }

    private void handleHistoryRecover(HttpExchange ex, long fileId, long historyId) throws IOException {
        synchronized (this) {
            Node n = requireNode(fileId);
            HistoryEntry h = findHistory(fileId, historyId);
            String currentSha = Checksums.sha1Hex(n.data);
            String oldSha = Checksums.sha1Hex(h.data);
            if (!currentSha.equals(oldSha)) {
                pushHistory(n);
                n.data = h.data.clone();
                n.fver++;
                n.mtime = Math.max(n.mtime + 1, nowSeconds());
            }
            sendJson(ex, 200, Json.obj("result", "ok", "id", 0L, "fileid", n.id, "groupid", n.groupId,
                    "parentid", n.parentId, "fname", n.name, "fsize", (long) n.data.length, "ftype", "file",
                    "fver", n.fver, "fsha", Checksums.sha1Hex(n.data), "mtime", n.mtime, "ctime", n.ctime,
                    "deleted", false));
        }
    }

    // ---------------------------------------------------------- tree ops

    private void deleteSubtree(Node n) {
        List<Node> children = new ArrayList<>();
        for (Node c : nodes.values()) if (c.groupId == n.groupId && c.parentId == n.id) children.add(c);
        for (Node c : children) deleteSubtree(c);
        nodes.remove(n.id);
    }

    private Node copySubtree(Node src, long targetGroup, long targetParent, boolean nameConflict) {
        String name = src.name;
        if (findChild(targetGroup, targetParent, name) != null) {
            if (nameConflict) {
                String stem = name;
                String ext = "";
                int dot = name.lastIndexOf('.');
                if (dot > 0) {
                    stem = name.substring(0, dot);
                    ext = name.substring(dot);
                }
                int n = 1;
                while (findChild(targetGroup, targetParent, stem + " (" + n + ")" + ext) != null) n++;
                name = stem + " (" + n + ")" + ext;
            }
        }
        List<Node> children = new ArrayList<>();
        for (Node c : nodes.values()) if (c.groupId == src.groupId && c.parentId == src.id) children.add(c);
        Node copy = newNode(targetGroup, targetParent, name, src.type, src.data.clone());
        copy.fver = src.fver;
        copy.ctime = src.ctime;
        copy.mtime = src.mtime;
        if ("folder".equals(src.type)) {
            for (Node c : children) {
                copySubtree(c, targetGroup, copy.id, true);
            }
        }
        return copy;
    }

    private static void sendJson(HttpExchange ex, int status, Map<String, Object> payload) throws IOException {
        byte[] bytes = Json.stringify(payload).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.getResponseHeaders().set("Content-Length", Integer.toString(bytes.length));
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
