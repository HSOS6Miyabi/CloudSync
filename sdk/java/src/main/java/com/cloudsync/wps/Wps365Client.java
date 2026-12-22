package com.cloudsync.wps;

import com.cloudsync.wps.auth.NwafuCredentials;
import com.cloudsync.wps.auth.NwafuLoginClient;
import com.cloudsync.wps.auth.NwafuSession;
import com.cloudsync.wps.auth.WpsEmailCredentials;
import com.cloudsync.wps.auth.WpsEmailLoginClient;
import com.cloudsync.wps.auth.WpsEmailSession;
import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.internal.CookieJar;
import com.cloudsync.wps.internal.Json;
import com.cloudsync.wps.model.WpsFile;
import com.cloudsync.wps.model.WpsHistory;
import com.cloudsync.wps.model.WpsLoginInfo;
import com.cloudsync.wps.model.WpsRapidUpload;
import com.cloudsync.wps.model.WpsSpace;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Direct-call WPS 365 file operations client.
 *
 * <p>All requests use the WPS Cookie session. The session can be renewed with
 * the native {@code grant_token} refresh-token grant; rotated cookies are merged
 * in memory (and optionally persisted to {@link Wps365Config#sessionFile()})
 * and applied only after a successful HTTP/JSON response. File operations
 * follow the WPS v5 listing/upload and v3 mutation/history endpoints recovered
 * from the CloudSync/OpenList protocol work.
 *
 * <p>Instances are safe to use from multiple threads. Cookie renewal is
 * serialized. Large downloads/uploads are buffered in memory by this Java
 * client; uploads at or above {@link Wps365Config#blockThresholdBytes()} use
 * the native block/multipart protocol for new files.
 */
public final class Wps365Client {
    private static final long DEFAULT_RENEWAL_MILLIS = Duration.ofHours(9).toMillis();
    private static final long MIN_RENEWAL_MILLIS = Duration.ofSeconds(30).toMillis();
    private static final long RETRY_RENEWAL_MILLIS = Duration.ofSeconds(30).toMillis();
    private static final String ORIGIN = "https://365.kdocs.cn";
    private static final String REFERER = "https://365.kdocs.cn/";
    private static final int LIST_PAGE_SIZE = 200;
    private static final int MAX_LIST_PAGES = 500;

    private final Wps365Config config;
    private final HttpClient http;
    private volatile CookieJar cookies;
    private final String sourceCookieHash;
    private final ReentrantLock refreshLock = new ReentrantLock();
    private final AtomicLong nextRefreshMillis = new AtomicLong();
    private final NwafuCredentials nwafuCredentials;
    private final NwafuLoginClient nwafuLoginClient;
    private final WpsEmailCredentials wpsEmailCredentials;
    private final WpsEmailLoginClient wpsEmailLoginClient;
    private final boolean autoRelogin;
    private volatile long lastCredentialLoginMillis;

    private record StorageResponse(int status, HttpHeaders headers, byte[] body) {}

    /** Create a client, loading a matching rotated session file when configured. */
    public Wps365Client(Wps365Config config) {
        if (config == null) throw new IllegalArgumentException("config is required");
        this.config = config;
        // Stable session key: cookie mode keys by the configured cookie;
        // credential-only modes key by the account identity + account base
        // (email preferred over NWAFU, matching login precedence). Rotated or
        // credential-issued cookies are persisted under this same key so a new
        // client/process can reuse them without another login.
        String sourceMaterial;
        if (!config.cookie().isEmpty()) {
            sourceMaterial = config.cookie();
        } else if (config.wpsEmailCredentials() != null) {
            sourceMaterial = WpsEmailLoginClient.sessionSource(config.wpsEmailCredentials().email(), config.accountBase());
        } else if (config.nwafuCredentials() != null) {
            sourceMaterial = "nwafu-login-v1:" + config.nwafuCredentials().username() + ":"
                    + config.accountBase().replaceAll("/+$", "");
        } else {
            sourceMaterial = "";
        }
        this.sourceCookieHash = sha256Hex(sourceMaterial);
        String activeCookie = config.cookie();
        Path sessionFile = config.sessionFile();
        if (sessionFile != null && Files.isRegularFile(sessionFile)) {
            try {
                Map<String, Object> saved = Json.parseObject(Files.readString(sessionFile, StandardCharsets.UTF_8));
                String hash = Json.string(saved, "sourceCookieHash");
                String cookie = Json.string(saved, "cookie");
                if (hash.equals(sourceCookieHash) && !cookie.isBlank()) activeCookie = cookie;
            } catch (IOException | RuntimeException ignored) {
                // A missing/corrupt session file falls back to the configured cookie.
            }
        }
        this.cookies = CookieJar.parse(activeCookie);
        this.nwafuCredentials = config.nwafuCredentials();
        this.nwafuLoginClient = nwafuCredentials == null ? null : new NwafuLoginClient(config.effectiveNwafuLoginOptions());
        this.wpsEmailCredentials = config.wpsEmailCredentials();
        this.wpsEmailLoginClient = wpsEmailCredentials == null ? null
                : new WpsEmailLoginClient(config.effectiveWpsEmailLoginOptions());
        this.autoRelogin = config.autoRelogin();
        this.http = HttpClient.newBuilder()
                .connectTimeout(config.connectTimeout())
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        this.nextRefreshMillis.set(cookies.header().isEmpty() ? 0L
                : System.currentTimeMillis() + ttlOrWaitMillis(cookies.ttlSeconds()));
    }

    /** Build a client from a raw Cookie header value. */
    public static Wps365Client fromCookie(String cookie) {
        return new Wps365Client(Wps365Config.fromCookie(cookie));
    }

    /** Build a client from a cookie file (raw header or JSON with a {@code cookie} field). */
    public static Wps365Client fromCookieFile(Path cookieFile) {
        return new Wps365Client(Wps365Config.fromCookieFile(cookieFile));
    }

    /** Build a client from {@code WPS365_COOKIE} / {@code WPS365_COOKIE_FILE}. */
    public static Wps365Client fromEnvironment() {
        return new Wps365Client(Wps365Config.fromEnvironment());
    }

    public Wps365Config config() {
        return config;
    }

    /**
     * Current Cookie request header. Treat it as a secret; the client never
     * prints it. Exposed for callers that need to persist their own session.
     */
    public String cookieHeader() {
        return cookies.header();
    }

    private static long ttlOrWaitMillis(long ttlSeconds) {
        if (ttlSeconds <= 0 || ttlSeconds > 10L * 365 * 24 * 3600) return DEFAULT_RENEWAL_MILLIS;
        return Math.max(MIN_RENEWAL_MILLIS, ttlSeconds * 1000L);
    }

    private static String sha256Hex(String text) {
        try {
            return Checksums.hex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String q(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String appendQuery(String url, String... keyValues) {
        if ((keyValues.length & 1) != 0) throw new IllegalArgumentException("query must be key/value pairs");
        if (keyValues.length == 0) return url;
        StringBuilder sb = new StringBuilder(url);
        sb.append(url.contains("?") ? '&' : '?');
        for (int i = 0; i < keyValues.length; i += 2) {
            if (i > 0) sb.append('&');
            sb.append(q(keyValues[i])).append('=').append(q(keyValues[i + 1]));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ auth

    /**
     * Check login and proactively rotate the session. A failed proactive
     * renewal is non-fatal while the existing cookie still works; if the
     * initial login check fails with an auth error, one renewal is attempted.
     */
    public WpsLoginInfo authenticate() {
        WpsLoginInfo info;
        try {
            info = loginInfo();
        } catch (WpsApiException e) {
            if (!e.isAuthError()) throw e;
            refreshSession();
            info = loginInfo();
        }
        // A just-completed credential login already issued fresh cookies. Avoid
        // an immediate grant_token call (and possible second login) after it.
        if (System.currentTimeMillis() - lastCredentialLoginMillis >= 120_000L) {
            try {
                refreshSession();
            } catch (Wps365Exception e) {
                nextRefreshMillis.set(System.currentTimeMillis() + RETRY_RENEWAL_MILLIS);
            }
        }
        return info;
    }

    /** {@code GET https://account.wps.cn/api/v3/islogin}. */
    public WpsLoginInfo loginInfo() {
        Map<String, Object> v = requestJson("GET", config.accountBase() + "/api/v3/islogin", Map.of(), null);
        WpsLoginInfo info = new WpsLoginInfo(
                Json.string(v, "result"),
                Json.longValue(v, "companyid", "company_id"),
                Json.longValue(v, "current_companyid", "current_company_id"),
                Json.longValue(v, "userid", "user_id"),
                Json.longValue(v, "account_num"),
                Json.bool(v, "is_company_account"),
                Json.bool(v, "is_plus"),
                Json.string(v, "loginmode", "login_mode"));
        if (!"ok".equals(info.result())) throw new WpsApiException(200, "notLogin", "WPS islogin did not return result=ok");
        return info;
    }

    /**
     * Renew the Cookie jar with {@code POST accountBase/passport/secure/api/grant_token}
     * and {@code {"grant_type":"refresh_token"}}. Rotated Set-Cookie values are
     * applied only after HTTP 2xx and JSON {@code result=ok}. Serialized.
     */
    public void refreshSession() {
        refreshLock.lock();
        try {
            if (cookies.header().isEmpty() && credentialLoginConfigured()) {
                reloginWithCredentialsLocked();
                return;
            }
            try {
                refreshGrantLocked();
            } catch (Wps365Exception grantError) {
                if ((grantError instanceof WpsApiException || grantError instanceof WpsAuthException)
                        && credentialLoginConfigured() && autoRelogin) {
                    reloginWithCredentialsLocked();
                } else {
                    throw grantError;
                }
            }
        } finally {
            refreshLock.unlock();
        }
    }

    private void refreshGrantLocked() {
            String url = config.accountBase() + "/passport/secure/api/grant_token";
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(15))
                    .header("Cookie", cookies.header())
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json")
                    .header("Origin", ORIGIN)
                    .header("Referer", REFERER)
                    .header("User-Agent", config.userAgent())
                    .POST(HttpRequest.BodyPublishers.ofString("{\"grant_type\":\"refresh_token\"}", StandardCharsets.UTF_8))
                    .build();
            HttpResponse<byte[]> response = sendRaw(request);
            int status = response.statusCode();
            List<String> setCookies = response.headers().allValues("Set-Cookie");
            String text = new String(response.body(), StandardCharsets.UTF_8);
            Map<String, Object> payload = null;
            try {
                payload = Json.parseObject(text);
            } catch (RuntimeException ignored) {
                // reported below
            }
            String result = payload == null ? "" : Json.string(payload, "result");
            String msg = payload == null ? "" : Json.string(payload, "msg", "message");
            if (status < 200 || status >= 300 || !"ok".equals(result)) {
                throw new WpsApiException(status, result.isEmpty() ? "refreshFailed" : result,
                        msg.isEmpty() ? "WPS grant_token refresh failed" : msg);
            }
            if (setCookies.isEmpty()) throw new WpsAuthException("WPS renewal returned no Set-Cookie headers");
            CookieJar.MergeResult merged = cookies.merge(setCookies);
            nextRefreshMillis.set(System.currentTimeMillis() + ttlOrWaitMillis(cookies.ttlSeconds()));
            if (merged.changed()) saveSessionFile(merged.cookie());
    }

    /**
     * Perform a full credential login and replace the Cookie jar with the newly
     * issued WPS session. Caller must hold {@code refreshLock}. Precedence is
     * email/password over NWAFU when both are configured (an explicit cookie is
     * handled earlier and always wins). The current cookie is replaced only
     * after the credential flow succeeds; fresh cookies are persisted to
     * sessionFile when configured.
     */
    private void reloginWithCredentialsLocked() {
        String cookie;
        if (wpsEmailLoginClient != null && wpsEmailCredentials != null) {
            WpsEmailSession session;
            try {
                session = wpsEmailLoginClient.login(wpsEmailCredentials);
            } catch (Wps365Exception e) {
                throw new WpsAuthException("WPS native email/password automatic login/re-login failed: "
                        + e.getMessage(), e);
            }
            cookie = session.cookie();
        } else if (nwafuLoginClient != null && nwafuCredentials != null) {
            NwafuSession session;
            try {
                session = nwafuLoginClient.login(nwafuCredentials);
            } catch (Wps365Exception e) {
                throw new WpsAuthException("NWAFU automatic login/re-login failed: " + e.getMessage(), e);
            }
            cookie = session.cookie();
        } else {
            throw new WpsAuthException("No WPS email/password or NWAFU credentials are configured for automatic login");
        }
        this.cookies = CookieJar.parse(cookie);
        this.lastCredentialLoginMillis = System.currentTimeMillis();
        nextRefreshMillis.set(System.currentTimeMillis() + ttlOrWaitMillis(cookies.ttlSeconds()));
        saveSessionFile(cookie);
    }

    /** True when NWAFU credentials are configured for automatic login and re-login. */
    public boolean nwafuAutoLoginEnabled() {
        return nwafuLoginClient != null && autoRelogin;
    }

    /** True when native WPS email/password credentials are configured for automatic login and re-login. */
    public boolean wpsEmailAutoLoginEnabled() {
        return wpsEmailLoginClient != null && autoRelogin;
    }

    /** True when automatic initial login / re-login has configured credentials (email preferred over NWAFU). */
    public boolean credentialAutoLoginEnabled() {
        return credentialLoginConfigured() && autoRelogin;
    }

    private boolean credentialLoginConfigured() {
        return wpsEmailLoginClient != null || nwafuLoginClient != null;
    }

    private void saveSessionFile(String cookie) {
        Path path = config.sessionFile();
        if (path == null) return;
        try {
            Path parent = path.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            Path tmp = path.resolveSibling(path.getFileName() + ".tmp-" + UUID.randomUUID());
            Files.writeString(tmp, Json.stringify(Json.obj("sourceCookieHash", sourceCookieHash,
                    "cookie", cookie, "updatedAt", Instant.now().toString())), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            try {
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            throw new Wps365Exception("Failed to persist rotated WPS session to " + path + ": " + e.getMessage(), e);
        }
    }

    private void ensureFresh() {
        if (cookies.header().isEmpty() && credentialLoginConfigured()) {
            // Initial auto-login: propagate failures instead of firing an
            // unauthenticated request that would attempt login a second time.
            refreshSession();
            return;
        }
        if (System.currentTimeMillis() < nextRefreshMillis.get()) return;
        try {
            refreshSession();
        } catch (Wps365Exception e) {
            nextRefreshMillis.set(System.currentTimeMillis() + RETRY_RENEWAL_MILLIS);
        }
    }

    private HttpResponse<byte[]> sendRaw(HttpRequest request) {
        try {
            return http.send(request, HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Wps365Exception("Interrupted while calling WPS", e);
        } catch (IOException e) {
            throw new WpsApiException(0, "transportError", e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    // ------------------------------------------------------------ JSON calls

    private Map<String, Object> requestJson(String method, String url, Map<String, String> query, Object body) {
        return sendJson(method, url, query, body, Map.of());
    }

    private Map<String, Object> sendJson(String method, String url, Map<String, String> query, Object body,
                                         Map<String, String> extraHeaders) {
        ensureFresh();
        String fullUrl = url;
        if (query != null && !query.isEmpty()) {
            String[] kvs = new String[query.size() * 2];
            int i = 0;
            for (Map.Entry<String, String> e : query.entrySet()) {
                kvs[i++] = e.getKey();
                kvs[i++] = e.getValue();
            }
            fullUrl = appendQuery(url, kvs);
        }
        int transientAttempt = 0;
        boolean authRetried = false;
        while (true) {
            HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(fullUrl))
                    .timeout(config.requestTimeout())
                    .header("Cookie", cookies.header())
                    .header("Accept", "application/json")
                    .header("User-Agent", config.userAgent());
            for (Map.Entry<String, String> e : extraHeaders.entrySet()) rb.header(e.getKey(), e.getValue());
            if (body == null) {
                rb.method(method, HttpRequest.BodyPublishers.noBody());
            } else {
                rb.header("Content-Type", "application/json")
                        .header("Origin", ORIGIN)
                        .header("Referer", REFERER)
                        .method(method, HttpRequest.BodyPublishers.ofString(Json.stringify(body), StandardCharsets.UTF_8));
            }
            HttpResponse<byte[]> response = sendRaw(rb.build());
            int status = response.statusCode();
            String text = new String(response.body(), StandardCharsets.UTF_8);
            Map<String, Object> payload = null;
            try {
                Object parsed = Json.parse(text);
                if (parsed instanceof Map<?, ?>) payload = Json.map(parsed);
            } catch (RuntimeException ignored) {
                // treated as non-JSON below
            }
            String result = payload == null ? "" : Json.string(payload, "result");
            String msg = payload == null ? "" : Json.string(payload, "msg", "message");
            boolean successStatus = status >= 200 && status < 300;
            boolean okResult = payload != null && (result.isEmpty() || "ok".equals(result));
            if (successStatus && okResult) return payload;
            String errorResult;
            if (!result.isEmpty()) errorResult = result;
            else if (successStatus) errorResult = payload == null ? "unexpectedResponse" : "apiError";
            else errorResult = "HTTP " + status;
            WpsApiException error = new WpsApiException(status, errorResult,
                    msg.isEmpty() && payload == null ? abbreviate(text) : msg);
            if (!authRetried && error.isAuthError()) {
                authRetried = true;
                try {
                    refreshSession();
                    continue;
                } catch (Wps365Exception refreshError) {
                    // fall through and report the original API error; attach refresh failure context.
                }
            }
            boolean transientError = status == 429 || Set.of("fileTaskDuplicated", "apiRateLimitExceede",
                    "serviceUnavailable", "tryLate").contains(errorResult);
            if (transientError && transientAttempt < config.maxTransientRetries()) {
                transientAttempt++;
                long delay = config.retryBaseMillis() * (1L << Math.min(transientAttempt, 5));
                try {
                    Thread.sleep(Math.min(delay, 10_000L));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new Wps365Exception("Interrupted while retrying WPS request", ie);
                }
                continue;
            }
            throw error;
        }
    }

    private static String abbreviate(String text) {
        if (text == null) return "";
        String oneLine = text.replaceAll("\\s+", " ").trim();
        return oneLine.length() <= 200 ? oneLine : oneLine.substring(0, 200) + "...";
    }

    // ------------------------------------------------------------- discovery

    /** Enumerate the authenticated account's top-level spaces. */
    public List<WpsSpace> listSpaces() {
        WpsLoginInfo info = loginInfo();
        List<WpsSpace> out = new ArrayList<>();
        Set<Long> seen = new LinkedHashSet<>();
        if (info.companyAccount() && info.companyId() != 0) {
            String privateUrl = config.plusBase() + "/3rd/plus/groups/v1/companies/" + info.companyId()
                    + "/users/self/groups/private";
            Map<String, Object> priv = requestJson("GET", privateUrl, Map.of(), null);
            for (Object o : Json.list(priv, "groups")) {
                Map<String, Object> g = Json.map(o);
                long id = Json.longValue(g, "group_id", "groupid", "id");
                if (id == 0 || !seen.add(id)) continue;
                long company = Json.longValue(g, "company_id", "companyid");
                if (company == 0) company = info.companyId();
                String name = Json.string(g, "name", "group_name");
                out.add(new WpsSpace("private", id, company, name.isEmpty() ? "Company space " + id : name, 0));
            }
            long offset = 0;
            for (int page = 0; page < 100; page++) {
                Map<String, String> query = new LinkedHashMap<>();
                query.put("companyid", Long.toString(info.companyId()));
                query.put("with_external_type", "true");
                query.put("offset", Long.toString(offset));
                query.put("count", "100");
                Map<String, Object> p = requestJson("GET", config.driveBase() + "/api/v5/groups", query, null);
                List<Object> groups = Json.list(p, "groups");
                if (groups.isEmpty()) break;
                for (Object o : groups) {
                    Map<String, Object> g = Json.map(o);
                    long id = Json.longValue(g, "id", "group_id", "groupid");
                    if (id == 0 || !seen.add(id)) continue;
                    long company = Json.longValue(g, "corpid", "company_id", "companyid");
                    if (company == 0) company = info.companyId();
                    String name = Json.string(g, "name", "group_name");
                    out.add(new WpsSpace("team", id, company, name.isEmpty() ? "Team " + id : name, 0));
                }
                offset += groups.size();
            }
        } else {
            Map<String, Object> p = requestJson("GET", config.driveBase() + "/api/v3/groups", Map.of(), null);
            for (Object o : Json.list(p, "groups")) {
                Map<String, Object> g = Json.map(o);
                long id = Json.longValue(g, "id", "group_id", "groupid");
                if (id == 0 || !seen.add(id)) continue;
                String name = Json.string(g, "name", "group_name");
                out.add(new WpsSpace("personal", id, 0, name.isEmpty() ? "Personal space " + id : name, 0));
            }
        }
        return List.copyOf(out);
    }

    /**
     * List every child of a group folder. {@code parentId == 0} is the group
     * root. Pagination must end with {@code next_offset < 0}; partial or
     * stalled listings fail closed instead of looking like remote deletions.
     */
    public List<WpsFile> listFiles(long groupId, long parentId) {
        if (groupId <= 0) throw new IllegalArgumentException("groupId must be positive");
        if (parentId < 0) throw new IllegalArgumentException("parentId must be >= 0");
        LinkedHashMap<Long, WpsFile> out = new LinkedHashMap<>();
        Set<Long> seenOffsets = new LinkedHashSet<>();
        long offset = 0;
        for (int page = 0; page < MAX_LIST_PAGES; page++) {
            if (offset < 0) throw new WpsApiException(200, "invalidPagination", "WPS listing returned a negative offset");
            if (!seenOffsets.add(offset)) {
                throw new WpsApiException(200, "invalidPagination",
                        "WPS listing repeated pagination offset " + offset + " under parent " + parentId);
            }
            Map<String, String> query = new LinkedHashMap<>();
            query.put("parentid", Long.toString(parentId));
            query.put("offset", Long.toString(offset));
            query.put("count", Integer.toString(LIST_PAGE_SIZE));
            Map<String, Object> v = requestJson("GET", config.driveBase() + "/api/v5/groups/" + groupId + "/files", query, null);
            if (!v.containsKey("next_offset")) {
                throw new WpsApiException(200, "invalidPagination",
                        "WPS listing for parent " + parentId + " omitted next_offset; refusing a partial snapshot");
            }
            long next = Json.longValue(v, "next_offset");
            List<Object> files = Json.list(v, "files");
            if (files.isEmpty()) {
                if (next >= 0) {
                    throw new WpsApiException(200, "invalidPagination",
                            "WPS listing returned an empty non-terminal page at offset " + offset);
                }
                break;
            }
            for (Object o : files) {
                Map<String, Object> m = Json.map(o);
                WpsFile f = parseFile(m);
                if (f.id() == 0 || f.deleted()) continue;
                WpsFile normalized = new WpsFile(f.id(), f.groupId() == 0 ? groupId : f.groupId(),
                        f.parentId() == 0 ? parentId : f.parentId(), f.name(), f.size(), f.type(),
                        f.ctime(), f.mtime(), f.fver(), f.sha1(), false);
                out.putIfAbsent(normalized.id(), normalized);
            }
            if (next < 0) break;
            if (seenOffsets.contains(next)) {
                throw new WpsApiException(200, "invalidPagination", "WPS listing repeated next_offset " + next);
            }
            if (next <= offset) {
                throw new WpsApiException(200, "invalidPagination",
                        "WPS listing did not advance from offset " + offset + " (next_offset=" + next + ")");
            }
            if (page + 1 == MAX_LIST_PAGES) {
                throw new WpsApiException(200, "invalidPagination", "WPS listing exceeded " + MAX_LIST_PAGES + " pages");
            }
            offset = next;
        }
        return List.copyOf(out.values());
    }

    /** Return a direct child with the exact display name, if present. */
    public Optional<WpsFile> findChild(long groupId, long parentId, String name) {
        for (WpsFile f : listFiles(groupId, parentId)) {
            if (f.name().equals(name)) return Optional.of(f);
        }
        return Optional.empty();
    }

    /** Fetch metadata for a stable file id ({@code include=group}). */
    public WpsFile getMetadata(long fileId) {
        if (fileId <= 0) throw new IllegalArgumentException("fileId must be positive");
        Map<String, String> query = new LinkedHashMap<>();
        query.put("include", "group");
        Map<String, Object> v = requestJson("GET", config.driveBase() + "/api/v5/files/" + fileId + "/metadata", query, null);
        Map<String, Object> info = Json.map(v.get("fileinfo"));
        if (info == null) info = Json.map(v.get("data"));
        if (info == null) info = v;
        WpsFile f = parseFile(info);
        if (f.id() == 0) throw new WpsApiException(200, "invalidResponse", "WPS metadata response has no file id");
        return f;
    }

    private static WpsFile parseFile(Map<String, Object> m) {
        if (m == null) throw new WpsApiException(200, "invalidResponse", "WPS file object is missing");
        long id = Json.longValue(m, "id", "Id");
        if (id == 0) id = Json.longValue(m, "fileid", "fileId", "FileId", "file_id");
        String type = Json.string(m, "ftype", "filetype", "type", "Type");
        if (type.isEmpty()) type = "file";
        return new WpsFile(
                id,
                Json.longValue(m, "groupid", "groupId", "GroupId", "group_id"),
                Json.longValue(m, "parentid", "parentId", "ParentId", "parent_id"),
                Json.string(m, "fname", "name", "Name", "file_name"),
                Json.longValue(m, "fsize", "size", "Size"),
                type,
                Json.longValue(m, "ctime", "CTime", "created_at"),
                Json.longValue(m, "mtime", "MTime", "modified_at"),
                Json.longValue(m, "fver", "version", "Version"),
                Json.string(m, "fsha", "sha1", "hex_sha1", "HexSha1", "file_sha1"),
                Json.bool(m, "deleted", "Deleted"));
    }

    // ---------------------------------------------------------- mutations

    /** Create a folder. Returns the new folder, resolving it from the listing if the response has no id. */
    public WpsFile mkdir(long groupId, long parentId, String name) {
        validateName(name);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("groupid", groupId);
        body.put("parentid", parentId);
        body.put("name", name);
        Map<String, Object> v = requestJson("POST", config.driveBase() + "/api/v5/files/folder", Map.of(), body);
        Map<String, Object> info = Json.map(v.get("fileinfo"));
        if (info == null) info = Json.map(v.get("data"));
        if (info == null) info = v;
        WpsFile f = parseFile(info);
        if (f.id() != 0) {
            return new WpsFile(f.id(), groupId, parentId, f.name().isEmpty() ? name : f.name(), 0, "folder",
                    f.ctime(), f.mtime(), f.fver(), f.sha1(), false);
        }
        return findChild(groupId, parentId, name)
                .orElseThrow(() -> new WpsApiException(200, "invalidResponse",
                        "WPS created folder " + name + " but it was not listed"));
    }

    /** Rename a file or folder in place. */
    public void rename(long groupId, long fileId, String newName) {
        validateName(newName);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("fname", newName);
        requestJson("PUT", config.driveBase() + "/api/v3/groups/" + groupId + "/files/" + fileId, Map.of(), body);
    }

    /** Move one file/folder to another parent (optionally another group/space). */
    public void move(long sourceGroupId, long fileId, long targetGroupId, long targetParentId) {
        move(sourceGroupId, new long[]{fileId}, targetGroupId, targetParentId);
    }

    /** Batch move. Checks per-item failure markers in the batch response. */
    public void move(long sourceGroupId, long[] fileIds, long targetGroupId, long targetParentId) {
        Map<String, Object> body = batchBody(sourceGroupId, fileIds, targetGroupId, targetParentId, false);
        Map<String, Object> v = requestJson("POST",
                config.driveBase() + "/api/v3/groups/" + sourceGroupId + "/files/batch/move", Map.of(), body);
        checkBatchFailures(v, "move", Arrays.toString(fileIds));
    }

    /** Copy one file/folder (WPS {@code duplicated_name_model=1}). */
    public void copy(long sourceGroupId, long fileId, long targetGroupId, long targetParentId) {
        copy(sourceGroupId, new long[]{fileId}, targetGroupId, targetParentId);
    }

    /** Batch copy. Checks per-item failure markers in the batch response. */
    public void copy(long sourceGroupId, long[] fileIds, long targetGroupId, long targetParentId) {
        Map<String, Object> body = batchBody(sourceGroupId, fileIds, targetGroupId, targetParentId, true);
        Map<String, Object> v = requestJson("POST",
                config.driveBase() + "/api/v3/groups/" + sourceGroupId + "/files/batch/copy", Map.of(), body);
        checkBatchFailures(v, "copy", Arrays.toString(fileIds));
    }

    private static Map<String, Object> batchBody(long sourceGroupId, long[] fileIds, long targetGroupId,
                                                 long targetParentId, boolean copy) {
        if (fileIds == null || fileIds.length == 0) throw new IllegalArgumentException("fileIds must not be empty");
        for (long id : fileIds) if (id <= 0) throw new IllegalArgumentException("fileIds must be positive");
        List<Object> ids = new ArrayList<>();
        for (long id : fileIds) ids.add(id);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("fileids", ids);
        if (copy) body.put("groupid", sourceGroupId);
        body.put("target_groupid", targetGroupId);
        body.put("target_parentid", targetParentId);
        if (copy) body.put("duplicated_name_model", 1);
        return body;
    }

    private static void checkBatchFailures(Map<String, Object> v, String operation, String ids) {
        for (String key : new String[]{"failed", "failures", "failed_files", "failed_list"}) {
            List<Object> items = Json.list(v, key);
            if (!items.isEmpty()) {
                throw new WpsApiException(200, "batchPartialFailure",
                        "WPS " + operation + " reported failed items for " + ids + ": " + Json.stringify(items));
            }
        }
        if (v.containsKey("failed_count") && Json.longValue(v, "failed_count") > 0) {
            throw new WpsApiException(200, "batchPartialFailure",
                    "WPS " + operation + " reported " + Json.longValue(v, "failed_count") + " failed item(s) for " + ids);
        }
        Object entries = v.get("fileinfo");
        List<Object> items = new ArrayList<>();
        if (entries instanceof List<?>) items.addAll(Json.list(entries));
        else if (entries instanceof Map<?, ?>) items.add(entries);
        for (Object o : items) {
            Map<String, Object> item = Json.map(o);
            if (item == null) continue;
            if (item.get("success") instanceof Boolean b && !b) {
                throw new WpsApiException(200, "batchPartialFailure", "WPS " + operation + " reported per-item failure: " + Json.stringify(item));
            }
            String status = Json.string(item, "result", "status", "state");
            if (!status.isEmpty() && !Set.of("ok", "success", "succeed", "succeeded", "deleted").contains(status.toLowerCase())) {
                throw new WpsApiException(200, "batchPartialFailure",
                        "WPS " + operation + " reported per-item status " + status + ": " + Json.stringify(item));
            }
            if (item.containsKey("code") && Json.longValue(item, "code") != 0) {
                throw new WpsApiException(200, "batchPartialFailure",
                        "WPS " + operation + " reported per-item code " + Json.longValue(item, "code") + ": " + Json.stringify(item));
            }
        }
    }

    /** Move one file/folder to the WPS recycle bin. */
    public void delete(long groupId, long fileId) {
        delete(groupId, new long[]{fileId});
    }

    /** Batch delete; checks per-item failure markers. */
    public void delete(long groupId, long[] fileIds) {
        if (fileIds == null || fileIds.length == 0) throw new IllegalArgumentException("fileIds must not be empty");
        List<Object> ids = new ArrayList<>();
        for (long id : fileIds) {
            if (id <= 0) throw new IllegalArgumentException("fileIds must be positive");
            ids.add(id);
        }
        Map<String, Object> v = requestJson("POST",
                config.driveBase() + "/api/v3/groups/" + groupId + "/files/batch/delete", Map.of(),
                Json.obj("fileids", ids));
        checkBatchFailures(v, "delete", Arrays.toString(fileIds));
    }

    // ------------------------------------------------------------- download

    /** Resolve a short-lived signed download URL for a current file. */
    public String getDownloadUrl(long groupId, long fileId) {
        Map<String, String> query = new LinkedHashMap<>();
        query.put("support_checksums", "sha1");
        Map<String, Object> v = requestJson("GET",
                config.driveBase() + "/api/v5/groups/" + groupId + "/files/" + fileId + "/download", query, null);
        String url = Json.string(v, "url");
        if (url.isEmpty()) throw new WpsApiException(200, "invalidResponse", "WPS returned an empty download URL for file " + fileId);
        return url;
    }

    /**
     * Download the bytes of a current file. The signed storage request sends no
     * WPS Cookie, only User-Agent/Referer. Retries transient storage errors.
     */
    public byte[] downloadFile(long groupId, long fileId) {
        return downloadFromUrl(getDownloadUrl(groupId, fileId));
    }

    /** Download a signed storage URL without the WPS Cookie header. */
    public byte[] downloadFromUrl(String url) {
        if (url == null || url.isBlank()) throw new IllegalArgumentException("url is required");
        Wps365Exception last = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                        .timeout(config.downloadTimeout())
                        .header("User-Agent", config.userAgent())
                        .header("Referer", config.driveBase() + "/")
                        .header("Accept", "application/octet-stream")
                        .GET().build();
                HttpResponse<byte[]> response = sendRaw(request);
                if (response.statusCode() != 200) {
                    last = new WpsApiException(response.statusCode(), "downloadFailed",
                            "WPS object storage returned HTTP " + response.statusCode());
                } else {
                    long expected = response.headers().firstValueAsLong("Content-Length").orElse(-1L);
                    if (expected >= 0 && expected != response.body().length) {
                        last = new WpsIntegrityException("WPS download was truncated: expected " + expected
                                + " bytes, got " + response.body().length);
                    } else {
                        return response.body();
                    }
                }
            } catch (WpsApiException e) {
                last = e;
            }
            if (attempt < 2) sleepQuietly(250L * (attempt + 1));
        }
        throw last != null ? last : new Wps365Exception("WPS download failed");
    }

    /** Download a current file to {@code output}, creating parent directories. */
    public Path downloadFile(long groupId, long fileId, Path output) {
        byte[] data = downloadFile(groupId, fileId);
        writeAtomically(output, data);
        return output;
    }

    private static void writeAtomically(Path output, byte[] data) {
        try {
            Path abs = output.toAbsolutePath();
            Path parent = abs.getParent();
            if (parent != null) Files.createDirectories(parent);
            Path tmp = abs.resolveSibling(abs.getFileName() + ".wps-tmp-" + UUID.randomUUID());
            Files.write(tmp, data, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            try {
                Files.move(tmp, abs, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                Files.move(tmp, abs, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            throw new Wps365Exception("Failed to write " + output + ": " + e.getMessage(), e);
        }
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // -------------------------------------------------------------- history

    /** List historical revisions, newest first. The current version has {@code historyId == 0}. */
    public List<WpsHistory> listHistories(long groupId, long fileId, int offset, int count) {
        if (fileId <= 0 || groupId <= 0) throw new IllegalArgumentException("WPS history requires positive group and file ids");
        if (offset < 0 || count <= 0) throw new IllegalArgumentException("offset must be >= 0 and count > 0");
        Map<String, String> query = new LinkedHashMap<>();
        query.put("groupid", Long.toString(groupId));
        query.put("offset", Integer.toString(offset));
        query.put("count", Integer.toString(count));
        Map<String, Object> v = requestJson("GET",
                config.driveBase() + "/api/v3/files/" + fileId + "/histories", query, null);
        if (!(v.get("histories") instanceof List<?>)) {
            throw new WpsApiException(200, "invalidResponse", "WPS history response has no histories array");
        }
        List<WpsHistory> out = new ArrayList<>();
        for (Object o : Json.list(v, "histories")) {
            Map<String, Object> h = Json.map(o);
            out.add(new WpsHistory(
                    Json.longValue(h, "id", "Id", "history_id", "historyId"),
                    Json.longValue(h, "fileid", "fileId", "FileId", "file_id"),
                    Json.longValue(h, "groupid", "groupId", "GroupId", "group_id"),
                    Json.longValue(h, "parentid", "parentId", "ParentId", "parent_id"),
                    Json.string(h, "fname", "name", "Name"),
                    Json.longValue(h, "fsize", "size", "Size"),
                    Json.longValue(h, "ctime", "CTime"),
                    Json.longValue(h, "mtime", "MTime"),
                    Json.longValue(h, "fver", "version", "Version"),
                    Json.string(h, "fsha", "sha1", "HexSha1", "hex_sha1"),
                    Json.string(h, "devicename", "deviceName", "device_name"),
                    Json.bool(h, "deleted", "Deleted")));
        }
        return List.copyOf(out);
    }

    /**
     * Download a historical revision and verify its size and SHA-1 against the
     * history listing. {@code historyId == 0} is the current version and is not
     * accepted by the history download endpoint; use {@link #downloadFile}.
     */
    public byte[] downloadHistory(long groupId, long fileId, long historyId) {
        if (historyId <= 0) throw new IllegalArgumentException("historyId must be positive (0 is the current version)");
        WpsHistory entry = null;
        for (WpsHistory h : listHistories(groupId, fileId, 0, 100)) {
            if (h.historyId() == historyId) {
                entry = h;
                break;
            }
        }
        if (entry == null) {
            throw new WpsApiException(404, "historyNotFound", "WPS historical revision " + historyId + " was not found");
        }
        Map<String, String> query = new LinkedHashMap<>();
        query.put("groupid", Long.toString(groupId));
        Map<String, Object> v = requestJson("GET",
                config.driveBase() + "/api/v3/files/" + fileId + "/histories/" + historyId + "/download", query, null);
        Map<String, Object> info = Json.map(v.get("fileinfo"));
        String url = info == null ? "" : Json.string(info, "url");
        if (url.isEmpty()) throw new WpsApiException(200, "invalidResponse", "WPS history download response has no URL");
        byte[] data = downloadFromUrl(url);
        if (entry.size() >= 0 && data.length != entry.size()) {
            throw new WpsIntegrityException("WPS history size mismatch: expected " + entry.size() + ", got " + data.length);
        }
        if (!entry.sha1().isEmpty()) {
            String actual = Checksums.sha1Hex(data);
            if (!actual.equalsIgnoreCase(entry.sha1())) {
                throw new WpsIntegrityException("WPS history SHA-1 mismatch: expected " + entry.sha1() + ", got " + actual);
            }
        }
        return data;
    }

    /** Download a historical revision to a new local file (does not overwrite). */
    public Path downloadHistory(long groupId, long fileId, long historyId, Path output) {
        try {
            if (Files.exists(output)) throw new Wps365Exception("History output path already exists: " + output);
        } catch (SecurityException e) {
            throw new Wps365Exception("Cannot check history output path " + output, e);
        }
        byte[] data = downloadHistory(groupId, fileId, historyId);
        try {
            Path abs = output.toAbsolutePath();
            if (abs.getParent() != null) Files.createDirectories(abs.getParent());
            Files.write(abs, data, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (IOException e) {
            throw new Wps365Exception("Failed to write history output " + output + ": " + e.getMessage(), e);
        }
        return output;
    }

    /**
     * Restore a historical revision. WPS creates a new current revision with the
     * old content rather than deleting history. Returns the server's new file object.
     */
    public WpsFile recoverHistory(long groupId, long fileId, long historyId) {
        if (historyId <= 0) throw new IllegalArgumentException("historyId must be positive (0 is the current version)");
        Map<String, String> query = new LinkedHashMap<>();
        query.put("groupid", Long.toString(groupId));
        Map<String, Object> v = requestJson("POST",
                config.driveBase() + "/api/v3/files/" + fileId + "/histories/" + historyId + "/recover", query, Map.of());
        Map<String, Object> info = Json.map(v.get("fileinfo"));
        if (info == null) info = Json.map(v.get("data"));
        if (info == null) info = v;
        WpsFile f = parseFile(info);
        if (f.id() == 0) throw new WpsApiException(200, "invalidResponse", "WPS history recover response has no file id");
        long gid = f.groupId() == 0 ? groupId : f.groupId();
        long parent = f.parentId();
        if (parent == 0) {
            try {
                WpsFile current = getMetadata(fileId);
                parent = current.parentId();
            } catch (Wps365Exception ignored) {
                // parent is optional metadata
            }
        }
        return new WpsFile(f.id(), gid, parent, f.name(), f.size(), f.type().isEmpty() ? "file" : f.type(),
                f.ctime(), f.mtime(), f.fver(), f.sha1(), false);
    }

    // --------------------------------------------------------------- upload

    private static void validateName(String name) {
        if (name == null || name.isEmpty()) throw new IllegalArgumentException("name must not be empty");
        if (name.equals(".") || name.equals("..")) throw new IllegalArgumentException("invalid name: " + name);
        if (name.indexOf('/') >= 0 || name.indexOf('\\') >= 0 || name.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("name must not contain path separators: " + name);
        }
        if (name.startsWith(".")) {
            throw new IllegalArgumentException("WPS does not reliably support names beginning with '.': " + name);
        }
        if (name.length() > 255) throw new IllegalArgumentException("name is longer than 255 characters");
    }

    /**
     * Upload a new file, or update the existing child with the same name.
     * Existing-file updates are conflict-checked against the version observed
     * during lookup. New files attempt the rapid-upload lookup, then native
     * block/multipart upload at the configured threshold, then ordinary ticket upload.
     */
    public WpsFile uploadFile(long groupId, long parentId, String name, byte[] content) {
        validateName(name);
        if (content == null) throw new IllegalArgumentException("content is required");
        WpsFile existing = findChild(groupId, parentId, name).orElse(null);
        if (existing != null && existing.isFolder()) {
            throw new IllegalArgumentException("A folder named '" + name + "' already exists under parent " + parentId);
        }
        return uploadInternal(groupId, parentId, name, content, null, existing);
    }

    /** Upload with an explicit previously-observed target; {@code existing == null} means create new. */
    public WpsFile uploadFile(long groupId, long parentId, String name, byte[] content, WpsFile existing) {
        validateName(name);
        if (content == null) throw new IllegalArgumentException("content is required");
        if (existing != null && existing.isFolder()) throw new IllegalArgumentException("existing target is a folder");
        return uploadInternal(groupId, parentId, name, content, null, existing);
    }

    /**
     * Upload a local file (new or update by name). Files at or above the block
     * threshold use the native multipart block protocol when creating a new file.
     */
    public WpsFile uploadFile(long groupId, long parentId, String name, Path source) {
        validateName(name);
        if (source == null) throw new IllegalArgumentException("source is required");
        WpsFile existing = findChild(groupId, parentId, name).orElse(null);
        if (existing != null && existing.isFolder()) {
            throw new IllegalArgumentException("A folder named '" + name + "' already exists under parent " + parentId);
        }
        return uploadInternal(groupId, parentId, name, null, source, existing);
    }

    /** Upload a local file against an explicit previously-observed target. */
    public WpsFile uploadFile(long groupId, long parentId, String name, Path source, WpsFile existing) {
        validateName(name);
        if (source == null) throw new IllegalArgumentException("source is required");
        if (existing != null && existing.isFolder()) throw new IllegalArgumentException("existing target is a folder");
        return uploadInternal(groupId, parentId, name, null, source, existing);
    }

    private WpsFile uploadInternal(long groupId, long parentId, String name, byte[] content, Path source, WpsFile existing) {
        if (groupId <= 0) throw new IllegalArgumentException("groupId must be positive");
        if (parentId < 0) throw new IllegalArgumentException("parentId must be >= 0");
        long size;
        Checksums.Digests digests;
        try {
            if (source != null) {
                if (!Files.isRegularFile(source)) throw new Wps365Exception("Upload source is not a regular file: " + source);
                size = Files.size(source);
                digests = Checksums.digest(source);
            } else {
                size = content.length;
                digests = Checksums.digest(content);
            }
        } catch (IOException e) {
            throw new Wps365Exception("Cannot read upload source: " + e.getMessage(), e);
        }
        if (existing != null) {
            verifyUnchanged(existing, "before upload");
        } else {
            Optional<WpsRapidUpload> rapid = rapidUploadLookup(size, digests.md5(), digests.sha1(), digests.sha256());
            if (rapid.isPresent()) {
                // Some deployments expect the rapid-capable ticket context before accepting commit.
                createUploadTicket(groupId, parentId, name, size, digests, null, true);
                Map<String, Object> commit = new LinkedHashMap<>();
                commit.put("etag", rapid.get().etag());
                commit.put("groupid", groupId);
                commit.put("key", rapid.get().key());
                commit.put("name", name);
                commit.put("parentid", parentId);
                commit.put("sha1", digests.sha1());
                commit.put("size", size);
                commit.put("store", rapid.get().store());
                commit.put("storekey", rapid.get().key());
                return postCommit(commit, groupId, parentId, name, size);
            }
            if (size >= config.blockThresholdBytes()) {
                return blockUpload(groupId, parentId, name, source, content, size, digests);
            }
        }
        Map<String, Object> ticket = createUploadTicket(groupId, parentId, name, size, digests, existing, existing == null);
        byte[] bytes;
        try {
            bytes = source == null ? content : Files.readAllBytes(source);
        } catch (IOException e) {
            throw new Wps365Exception("Cannot read upload source: " + e.getMessage(), e);
        }
        return uploadViaTicket(ticket, groupId, parentId, name, size, digests, bytes, existing);
    }

    /** Official rapid-upload lookup; a miss or transient error returns empty. */
    public Optional<WpsRapidUpload> rapidUploadLookup(long size, String md5, String sha1, String sha256) {
        Map<String, String> query = new LinkedHashMap<>();
        query.put("size", Long.toString(size));
        query.put("md5", md5);
        query.put("sha1", sha1);
        query.put("sha256", sha256);
        try {
            Map<String, Object> v = requestJson("GET", config.driveBase() + "/api/v5/files/rapidupload", query, null);
            Map<String, Object> payload = Json.map(v.get("result"));
            if (payload == null) payload = v;
            String store = Json.string(payload, "store");
            String etag = Checksums.normalizeEtag(Json.string(payload, "etag"));
            String key = Json.string(payload, "key");
            if (store.isEmpty() || etag.isEmpty() || key.isEmpty()) return Optional.empty();
            return Optional.of(new WpsRapidUpload(store, etag, key));
        } catch (Wps365Exception e) {
            return Optional.empty();
        }
    }

    private void verifyUnchanged(WpsFile existing, String when) {
        if (existing.id() <= 0) throw new IllegalArgumentException("existing target has no file id");
        WpsFile current = getMetadata(existing.id());
        boolean fverChanged = current.fver() != existing.fver();
        boolean sizeChanged = existing.size() >= 0 && current.size() != existing.size();
        boolean shaChanged = !existing.sha1().isEmpty() && !existing.sha1().equalsIgnoreCase(current.sha1());
        if (fverChanged || sizeChanged || shaChanged) {
            throw new WpsApiException(0, "versionConflict", "WPS target " + existing.id() + " changed " + when
                    + " (fver " + existing.fver() + " -> " + current.fver() + ", size " + existing.size()
                    + " -> " + current.size() + ")");
        }
    }

    private Map<String, Object> createUploadTicket(long groupId, long parentId, String name, long size,
                                                   Checksums.Digests digests, WpsFile existing, boolean rapidContext) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("group_id", Long.toString(groupId));
        body.put("parent_id", Long.toString(parentId));
        body.put("name", name);
        body.put("size", Long.toString(size));
        body.put("sha1", digests.sha1());
        body.put("sha256", digests.sha256());
        if (rapidContext) {
            body.put("md5", digests.md5());
        }
        if (existing != null) {
            body.put("file_id", Long.toString(existing.id()));
            body.put("fileid", Long.toString(existing.id()));
            body.put("file_version", Long.toString(existing.fver()));
            body.put("fver", Long.toString(existing.fver()));
            if (!existing.sha1().isEmpty()) body.put("file_sha1", existing.sha1());
        }
        if (rapidContext) body.put("with_rapid", true);
        Map<String, Object> ticket = requestJson("PUT", config.driveBase() + "/api/v5/files/upload/create_update", Map.of(), body);
        if (Json.string(ticket, "url", "upload_url").isEmpty()) {
            throw new WpsApiException(200, "invalidResponse", "WPS upload ticket did not include a URL");
        }
        return ticket;
    }

    private WpsFile uploadViaTicket(Map<String, Object> ticket, long groupId, long parentId, String name, long size,
                                    Checksums.Digests digests, byte[] bytes, WpsFile existing) {
        String method = Json.string(ticket, "method").trim().toUpperCase(java.util.Locale.ROOT);
        if (method.isEmpty()) method = "PUT";
        String uploadUrl = Json.string(ticket, "url", "upload_url");
        String store = Json.string(ticket, "store").trim();
        if (store.isEmpty()) store = "ks3";
        Map<String, Object> request = Json.map(ticket.get("request"));
        Map<String, Object> headers = request == null ? null : Json.map(request.get("headers"));
        if (headers == null) headers = Json.map(ticket.get("headers"));
        Map<String, Object> formData = request == null ? null : Json.map(request.get("formData"));
        if (formData == null && request != null) formData = Json.map(request.get("form_data"));
        if (formData == null) formData = Map.of();
        Map<String, Object> responseSpec = Json.map(ticket.get("response"));
        if (responseSpec == null) responseSpec = Map.of();
        boolean multipart = method.equals("POST") && !formData.isEmpty();
        String boundary = multipart ? "----Wps365Sdk" + UUID.randomUUID().toString().replace("-", "") : null;
        byte[] payload = multipart ? buildMultipart(formData, "file", name, bytes, boundary) : bytes;
        HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(uploadUrl)).timeout(config.downloadTimeout());
        String contentType = "application/octet-stream";
        if (multipart) contentType = "multipart/form-data; boundary=" + boundary;
        if (headers != null) {
            for (Map.Entry<String, Object> e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase("content-length")) continue;
                if (multipart && e.getKey().equalsIgnoreCase("content-type")) continue;
                if (e.getValue() != null) rb.header(e.getKey(), String.valueOf(e.getValue()));
            }
        }
        if (!multipart && headers != null && headers.keySet().stream().anyMatch(k -> k.equalsIgnoreCase("content-type"))) {
            contentType = null;
        }
        if (contentType != null) rb.header("Content-Type", contentType);
        if (headers == null || headers.keySet().stream().noneMatch(k -> k.equalsIgnoreCase("user-agent"))) {
            rb.header("User-Agent", config.userAgent());
        }
        rb.method(method, HttpRequest.BodyPublishers.ofByteArray(payload));
        HttpResponse<byte[]> response = sendRaw(rb.build());
        int status = response.statusCode();
        if (!expectedStatus(responseSpec, status)) {
            throw new WpsApiException(status, "uploadFailed",
                    "WPS object upload failed with HTTP " + status + ": " + abbreviate(new String(response.body(), StandardCharsets.UTF_8)));
        }
        Map<String, Object> json = tryParseObject(response.body());
        String etag = Checksums.normalizeEtag(resolveArg(Json.string(responseSpec, "args_etag"), json, response.headers()));
        if (etag.isEmpty()) etag = Checksums.normalizeEtag(response.headers().firstValue("ETag").orElse(""));
        String key = resolveArg(Json.string(responseSpec, "args_key"), json, response.headers()).trim();
        if (key.isEmpty()) key = response.headers().firstValue("x-obs-save-key").orElse("").trim();
        String serverSha1 = Json.string(json, "newfilename", "sha1");
        if (serverSha1.isEmpty()) serverSha1 = Checksums.xmlTag(new String(response.body(), StandardCharsets.UTF_8), "ETag");
        if (serverSha1.isEmpty() && key.length() == 40) serverSha1 = key;
        if (serverSha1.isEmpty()) serverSha1 = digests.sha1();
        if (etag.isEmpty() && json != null) etag = Checksums.normalizeEtag(Json.string(json, "md5"));
        if (etag.isEmpty()) throw new WpsApiException(200, "invalidResponse", "WPS object storage returned no ETag");
        String argsKey = Json.string(responseSpec, "args_key");
        String commitKey = argsKey.isEmpty() ? "" : (key.isEmpty() ? serverSha1 : key);
        Map<String, Object> commit = new LinkedHashMap<>();
        commit.put("etag", etag);
        commit.put("groupid", groupId);
        commit.put("key", commitKey);
        commit.put("name", name);
        commit.put("parentid", parentId);
        commit.put("sha1", serverSha1);
        commit.put("size", size);
        commit.put("store", store);
        commit.put("storekey", commitKey);
        if (existing != null) verifyUnchanged(existing, "before commit");
        return postCommit(commit, groupId, parentId, name, size);
    }

    private static byte[] buildMultipart(Map<String, Object> formData, String fileField, String filename, byte[] bytes,
                                         String boundary) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream(bytes.length + 4096);
            for (Map.Entry<String, Object> e : formData.entrySet()) {
                out.write(("--" + boundary + "\r\n").getBytes(StandardCharsets.UTF_8));
                out.write(("Content-Disposition: form-data; name=\"" + e.getKey().replace("\"", "%22") + "\"\r\n\r\n")
                        .getBytes(StandardCharsets.UTF_8));
                out.write(String.valueOf(e.getValue()).getBytes(StandardCharsets.UTF_8));
                out.write("\r\n".getBytes(StandardCharsets.UTF_8));
            }
            out.write(("--" + boundary + "\r\n").getBytes(StandardCharsets.UTF_8));
            String safe = filename.replace("\"", "%22").replace("\r", "").replace("\n", "");
            out.write(("Content-Disposition: form-data; name=\"" + fileField + "\"; filename=\"" + safe + "\"\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.write("Content-Type: application/octet-stream\r\n\r\n".getBytes(StandardCharsets.UTF_8));
            out.write(bytes);
            out.write(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
            return out.toByteArray();
        } catch (IOException e) {
            throw new Wps365Exception("Failed to build multipart upload body", e);
        }
    }

    private static boolean expectedStatus(Map<String, Object> responseSpec, int status) {
        List<Object> codes = Json.list(responseSpec, "expect_code");
        if (codes.isEmpty()) return status >= 200 && status < 300;
        for (Object c : codes) {
            if (c instanceof Number n && n.intValue() == status) return true;
            if (c instanceof String s && s.equals(Integer.toString(status))) return true;
        }
        return false;
    }

    private static Map<String, Object> tryParseObject(byte[] body) {
        if (body == null || body.length == 0) return null;
        try {
            Object parsed = Json.parse(new String(body, StandardCharsets.UTF_8));
            return parsed instanceof Map<?, ?> ? Json.map(parsed) : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String resolveArg(String arg, Map<String, Object> json, HttpHeaders headers) {
        if (arg == null) return "";
        String a = arg.trim();
        if (a.isEmpty()) return "";
        String lower = a.toLowerCase(java.util.Locale.ROOT);
        if (lower.startsWith("header.")) {
            String name = a.substring("header.".length()).trim();
            return headers.firstValue(name).orElse("");
        }
        if (lower.startsWith("body.")) {
            a = a.substring("body.".length()).trim();
        }
        if (json == null || a.isEmpty()) return "";
        try {
            if (a.startsWith("/")) {
                Object cur = json;
                for (String part : a.substring(1).split("/")) {
                    String key = part.replace("~1", "/").replace("~0", "~");
                    if (cur instanceof Map<?, ?> m) cur = m.get(key);
                    else if (cur instanceof List<?> l && !key.isEmpty()) {
                        int idx = Integer.parseInt(key);
                        cur = idx >= 0 && idx < l.size() ? l.get(idx) : null;
                    } else return "";
                }
                return Json.string(cur);
            }
            return Json.string(json, a);
        } catch (RuntimeException e) {
            return "";
        }
    }

    private WpsFile postCommit(Map<String, Object> body, long groupId, long parentId, String name, long size) {
        Map<String, Object> v = requestJson("POST", config.driveBase() + "/api/v5/files/file", Map.of(), body);
        Map<String, Object> info = Json.map(v.get("fileinfo"));
        if (info == null) info = Json.map(v.get("data"));
        if (info == null && (v.containsKey("id") || v.containsKey("fileid"))) info = v;
        WpsFile f = info == null ? null : parseFile(info);
        if (f == null || f.id() == 0) {
            f = findChild(groupId, parentId, name).orElse(null);
        }
        if (f == null || f.id() == 0) {
            throw new WpsApiException(200, "invalidResponse",
                    "WPS commit succeeded but returned no fileinfo for '" + name + "'");
        }
        String type = f.type().isEmpty() ? "file" : f.type();
        String fname = f.name().isEmpty() ? name : f.name();
        return new WpsFile(f.id(), f.groupId() == 0 ? groupId : f.groupId(),
                f.parentId() == 0 ? parentId : f.parentId(), fname, f.size() == 0 ? size : f.size(),
                type, f.ctime(), f.mtime(), f.fver(), f.sha1(), false);
    }

    // ------------------------------------------------------ native block upload

    private WpsFile blockUpload(long groupId, long parentId, String name, Path source, byte[] content,
                                long size, Checksums.Digests digests) {
        Map<String, Object> create = new LinkedHashMap<>();
        create.put("file_id", "0");
        create.put("group_id", Long.toString(groupId));
        create.put("parent_id", Long.toString(parentId));
        create.put("name", name);
        create.put("hash", digests.sha1());
        create.put("size", Long.toString(size));
        create.put("tried_store", List.of());
        Map<String, Object> created = requestJson("POST", config.driveBase() + "/api/v5/files/upload/block", Map.of(), create);
        String key = Json.string(created, "key");
        String store = Json.string(created, "store");
        String uploadId = Json.string(created, "upload_id");
        if (key.isEmpty() || store.isEmpty() || uploadId.isEmpty()) {
            throw new WpsApiException(200, "invalidResponse", "WPS block create response is missing key/store/upload_id");
        }
        Map<String, Object> limit = Json.map(created.get("limit"));
        long minPart = limit == null ? 0 : Json.longValue(limit, "min_part_size");
        long maxPart = limit == null ? 0 : Json.longValue(limit, "max_part_size");
        long maxParts = limit == null ? 0 : Json.longValue(limit, "max_parts");
        if (minPart <= 0) minPart = 5L * 1024 * 1024;
        if (maxPart <= 0) maxPart = 5L * 1024 * 1024 * 1024;
        if (maxParts <= 0) maxParts = 10_000;
        long partSize = config.blockPartSize() > 0 ? config.blockPartSize() : Math.max(minPart, 10L * 1024 * 1024);
        partSize = Math.max(minPart, Math.min(maxPart, partSize));
        long count = (size + partSize - 1) / partSize;
        if (count > maxParts) {
            partSize = Math.max(minPart, Math.min(maxPart, (size + maxParts - 1) / maxParts));
            count = (size + partSize - 1) / partSize;
        }
        if (partSize <= 0 || count < 1 || count > maxParts || partSize > Integer.MAX_VALUE) {
            throw new Wps365Exception("WPS block limits are unusable: partSize=" + partSize + ", parts=" + count + ", max=" + maxParts);
        }
        List<Object> partInfos = new ArrayList<>();
        long lastLen = 0;
        for (long part = 1; part <= count; part++) {
            long offset = (part - 1) * partSize;
            long len = Math.min(partSize, size - offset);
            lastLen = len;
            byte[] data = readPart(source, content, offset, len);
            String md5 = Checksums.md5Hex(data);
            Map<String, Object> ticketReq = new LinkedHashMap<>();
            ticketReq.put("key", key);
            ticketReq.put("store", store);
            ticketReq.put("upload_id", uploadId);
            ticketReq.put("part_number", part);
            ticketReq.put("md5", md5);
            ticketReq.put("part_size", len);
            Map<String, Object> ticket = sendJson("PUT", config.driveBase() + "/api/v5/files/upload/block",
                    Map.of(), ticketReq, Map.of("X-Content-MD5", md5));
            Map<String, Object> responseSpec = Json.map(ticket.get("response"));
            StorageResponse partResponse = executeTicket(ticket, data);
            String etag = Checksums.normalizeEtag(partResponse.headers().firstValue("ETag").orElse(""));
            if (etag.isEmpty()) etag = Checksums.normalizeEtag(resolveArg(Json.string(responseSpec, "args_etag"), null, partResponse.headers()));
            if (etag.isEmpty()) throw new Wps365Exception("WPS block part " + part + " returned no ETag");
            partInfos.add(Json.obj("part_number", part, "etag", etag, "md5", md5));
        }
        Map<String, Object> mergeReq = new LinkedHashMap<>();
        mergeReq.put("group_id", Long.toString(groupId));
        mergeReq.put("parent_id", Long.toString(parentId));
        mergeReq.put("upload_id", uploadId);
        mergeReq.put("part_number", count);
        mergeReq.put("part_size", lastLen);
        mergeReq.put("store", store);
        mergeReq.put("key", key);
        mergeReq.put("part_infos", partInfos);
        Map<String, Object> mergeTicket = requestJson("POST", config.driveBase() + "/api/v5/files/upload/block/merge", Map.of(), mergeReq);
        StorageResponse mergeResponse = executeTicket(mergeTicket, new byte[0]);
        String mergeText = new String(mergeResponse.body(), StandardCharsets.UTF_8);
        String etag = Checksums.normalizeEtag(Checksums.xmlTag(mergeText, "ETag"));
        if (etag.isEmpty()) etag = Checksums.normalizeEtag(mergeResponse.headers().firstValue("ETag").orElse(""));
        if (etag.isEmpty()) throw new Wps365Exception("WPS block merge response has no ETag");
        Map<String, Object> commit = new LinkedHashMap<>();
        commit.put("etag", etag);
        commit.put("groupid", groupId);
        commit.put("key", uploadId);
        commit.put("name", name);
        commit.put("parentid", parentId);
        commit.put("sha1", digests.sha1());
        commit.put("size", size);
        commit.put("store", store);
        commit.put("storekey", key);
        return postCommit(commit, groupId, parentId, name, size);
    }

    private static byte[] readPart(Path source, byte[] content, long offset, long len) {
        if (len > Integer.MAX_VALUE) throw new Wps365Exception("Block part is too large for a Java array: " + len);
        byte[] buf = new byte[(int) len];
        if (source == null) {
            System.arraycopy(content, (int) offset, buf, 0, (int) len);
            return buf;
        }
        try (RandomAccessFile raf = new RandomAccessFile(source.toFile(), "r")) {
            raf.seek(offset);
            raf.readFully(buf);
            return buf;
        } catch (IOException e) {
            throw new Wps365Exception("Failed to read block source " + source + ": " + e.getMessage(), e);
        }
    }

    /** Execute a direct-storage upload ticket without adding WPS cookies. */
    private StorageResponse executeTicket(Map<String, Object> ticket, byte[] bytes) {
        String url = Json.string(ticket, "url");
        if (url.isEmpty()) throw new Wps365Exception("WPS storage ticket has no URL");
        String method = Json.string(ticket, "method").trim().toUpperCase(java.util.Locale.ROOT);
        if (method.isEmpty()) method = "PUT";
        Map<String, Object> request = Json.map(ticket.get("request"));
        Map<String, Object> headers = request == null ? null : Json.map(request.get("headers"));
        byte[] payload = bytes;
        if (request != null && request.get("body_data") instanceof String bodyData) {
            payload = bodyData.getBytes(StandardCharsets.UTF_8);
        }
        HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(url)).timeout(config.downloadTimeout());
        boolean hasUa = false;
        if (headers != null) {
            for (Map.Entry<String, Object> e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase("content-length")) continue;
                if (e.getValue() != null) {
                    rb.header(e.getKey(), String.valueOf(e.getValue()));
                    if (e.getKey().equalsIgnoreCase("user-agent")) hasUa = true;
                }
            }
        }
        if (!hasUa) rb.header("User-Agent", config.userAgent());
        rb.method(method, payload.length == 0 ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(payload));
        HttpResponse<byte[]> response = sendRaw(rb.build());
        Map<String, Object> responseSpec = Json.map(ticket.get("response"));
        if (!expectedStatus(responseSpec == null ? Map.of() : responseSpec, response.statusCode())) {
            throw new WpsApiException(response.statusCode(), "uploadFailed",
                    "WPS storage ticket request failed with HTTP " + response.statusCode() + ": "
                            + abbreviate(new String(response.body(), StandardCharsets.UTF_8)));
        }
        return new StorageResponse(response.statusCode(), response.headers(), response.body());
    }
}
