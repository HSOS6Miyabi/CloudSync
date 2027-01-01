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
import com.cloudsync.wps.model.WpsRecycleEntry;
import com.cloudsync.wps.model.WpsRecycleScan;
import com.cloudsync.wps.model.WpsRecycleTarget;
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
    private final HttpClient heldStorageHttp;
    private final HttpClient commitHttp;
    private volatile CookieJar cookies;
    private final String sourceCookieHash;
    private final ReentrantLock refreshLock = new ReentrantLock();
    private final AtomicLong nextRefreshMillis = new AtomicLong();
    private final AtomicLong refreshSerial = new AtomicLong();
    private final NwafuCredentials nwafuCredentials;
    private final NwafuLoginClient nwafuLoginClient;
    private final WpsEmailCredentials wpsEmailCredentials;
    private final WpsEmailLoginClient wpsEmailLoginClient;
    private final boolean autoRelogin;
    private final boolean enableRapidUpload;
    private volatile long lastCredentialLoginMillis;

    private record StorageResponse(int status, HttpHeaders headers, byte[] body) {}

    /** Create a client, loading a matching rotated session file when configured. */
    public Wps365Client(Wps365Config config) {
        this(config, true);
    }

    /** Select whether automatic upload attempts the WPS rapid lookup; the default constructor remains enabled. */
    public Wps365Client(Wps365Config config, boolean enableRapidUpload) {
        if (config == null) throw new IllegalArgumentException("config is required");
        this.config = config;
        this.enableRapidUpload = enableRapidUpload;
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
        this.heldStorageHttp = HeldStoragePolicy.client(config.connectTimeout());
        // API commit is a distinct non-idempotent business mutation. Never follow its redirect.
        this.commitHttp = HttpClient.newBuilder().connectTimeout(config.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER).build();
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
            refreshSessionLocked();
        } finally {
            refreshLock.unlock();
        }
    }

    private void refreshSessionObserved(long observedSerial, boolean scheduled) {
        refreshLock.lock();
        try {
            if (refreshSerial.get() != observedSerial) {
                return;
            }
            if (scheduled && !(cookies.header().isEmpty() && credentialLoginConfigured())
                    && System.currentTimeMillis() < nextRefreshMillis.get()) {
                return;
            }
            try {
                refreshSessionLocked();
            } catch (Wps365Exception e) {
                if (scheduled) {
                    nextRefreshMillis.set(System.currentTimeMillis() + RETRY_RENEWAL_MILLIS);
                }
                throw e;
            }
        } finally {
            refreshLock.unlock();
        }
    }

    private void refreshSessionLocked() {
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
            refreshSerial.incrementAndGet();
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
        Path tmp = null;
        try {
            Path parent = path.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            tmp = path.resolveSibling(path.getFileName() + ".tmp-" + UUID.randomUUID());
            Files.writeString(tmp, Json.stringify(Json.obj("sourceCookieHash", sourceCookieHash,
                    "cookie", cookie, "updatedAt", Instant.now().toString())), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            try {
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
            }
            tmp = null;
        } catch (IOException e) {
            throw new Wps365Exception("Failed to persist rotated WPS session to " + path + ": " + e.getMessage(), e);
        } finally {
            if (tmp != null) {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                    // best-effort cleanup of temp session file
                }
            }
        }
    }

    private void ensureFresh() {
        if (cookies.header().isEmpty() && credentialLoginConfigured()) {
            // Initial auto-login: propagate failures instead of firing an
            // unauthenticated request that would attempt login a second time.
            long serial = refreshSerial.get();
            refreshSessionObserved(serial, true);
            return;
        }
        if (System.currentTimeMillis() < nextRefreshMillis.get()) return;
        long serial = refreshSerial.get();
        try {
            refreshSessionObserved(serial, true);
        } catch (Wps365Exception e) {
            // Backoff deadline already published under refreshLock by refreshSessionObserved.
        }
    }

    private HttpResponse<byte[]> sendRaw(HttpRequest request) {
        return sendRaw(request, WpsControlResponse.handler());
    }

    private HttpResponse<byte[]> sendRaw(HttpRequest request, HttpResponse.BodyHandler<byte[]> handler) {
        if (Thread.currentThread().isInterrupted())
            throw new Wps365Exception("Interrupted before WPS request");
        try {
            return http.send(request, handler);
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

    private Map<String, Object> requestJsonStrict(String method, String url, Map<String, String> query, Object body) {
        return sendJson(method, url, query, body, Map.of(), false, true, "commitOutcomeUnverified");
    }

    private Map<String, Object> sendJson(String method, String url, Map<String, String> query, Object body,
                                         Map<String, String> extraHeaders) {
        return sendJson(method,url,query,body,extraHeaders,false,false,"commitOutcomeUnverified");
    }

    private Map<String, Object> sendJson(String method, String url, Map<String, String> query, Object body,
                                         Map<String, String> extraHeaders,boolean commitOnce) {
        return sendJson(method, url, query, body, extraHeaders, commitOnce, false, "commitOutcomeUnverified");
    }

    private Map<String, Object> sendJson(String method, String url, Map<String, String> query, Object body,
                                         Map<String, String> extraHeaders,boolean commitOnce,
                                         boolean strictJson, String unverifiedCode) {
        if(commitOnce&&(!"POST".equals(method)||body==null))throw new IllegalArgumentException("Commit requires a POST JSON body");
        if(commitOnce&&Thread.currentThread().isInterrupted())throw new Wps365Exception("Interrupted before WPS commit");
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
            long serialBeforeRequest = refreshSerial.get();
            HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(fullUrl))
                    .timeout(config.requestTimeout())
                    .header("Cookie", cookies.header())
                    .header("Accept", "application/json")
                    .header("User-Agent", config.userAgent());
            for (Map.Entry<String, String> e : extraHeaders.entrySet()) rb.header(e.getKey(), e.getValue());
            if (body == null) {
                rb.method(method, HttpRequest.BodyPublishers.noBody());
            } else {
                String json=Json.stringify(body);
                HttpRequest.BodyPublisher publisher;
                if(commitOnce){
                    byte[] commitBytes=json.getBytes(StandardCharsets.UTF_8);
                    var subscribed=new java.util.concurrent.atomic.AtomicBoolean();
                    publisher=HttpRequest.BodyPublishers.fromPublisher(HttpRequest.BodyPublishers.ofInputStream(
                            ()->subscribed.compareAndSet(false,true)?new java.io.ByteArrayInputStream(commitBytes):null),commitBytes.length);
                }else publisher=HttpRequest.BodyPublishers.ofString(json,StandardCharsets.UTF_8);
                rb.header("Content-Type", "application/json")
                        .header("Origin", ORIGIN)
                        .header("Referer", REFERER)
                        .method(method,publisher);
            }
            HttpResponse<byte[]> response = commitOnce?sendCommitOnce(rb.build(),unverifiedCode):sendRaw(rb.build());
            int status = response.statusCode();
            if (strictJson) {
                long declaredLen;
                try {
                    declaredLen = parseSingleContentLength(response.headers());
                } catch (WpsIntegrityException badLength) {
                    if (commitOnce) throw outcomeUnverified(status, unverifiedCode);
                    throw new WpsApiException(status, "invalidResponse", badLength.getMessage());
                }
                if (declaredLen >= 0 && declaredLen != response.body().length) {
                    if (commitOnce) throw outcomeUnverified(status, unverifiedCode);
                    throw new WpsApiException(status, "invalidResponse",
                            "WPS control response truncated: expected " + declaredLen + " bytes, got " + response.body().length);
                }
            }
            String text = new String(response.body(), StandardCharsets.UTF_8);
            Map<String, Object> payload = null;
            try {
                Object parsed = strictJson ? Json.parseStrict(text) : Json.parse(text);
                if (parsed instanceof Map<?, ?>) payload = Json.map(parsed);
            } catch (RuntimeException ignored) {
                // treated as non-JSON / duplicate-key failure below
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
            boolean transientError = status == 429 || Set.of("fileTaskDuplicated", "apiRateLimitExceede",
                    "serviceUnavailable", "tryLate").contains(errorResult);
            if(commitOnce){
                if(transientError||error.isAuthError()||status>=500||(status>=300&&status<400)||successStatus)
                    throw outcomeUnverified(status,unverifiedCode);
                throw error; // retain non-retryable reported error without automatic replay
            }
            if (!authRetried && error.isAuthError()) {
                authRetried = true;
                try {
                    refreshSessionObserved(serialBeforeRequest, false);
                    continue;
                } catch (Wps365Exception refreshError) {
                    // fall through and report the original API error; attach refresh failure context.
                    error.addSuppressed(refreshError);
                }
            }
            if (transientError && transientAttempt < config.maxTransientRetries()) {
                transientAttempt++;
                long delay = Math.min(config.retryBaseMillis(), 10_000L) * (1L << Math.min(transientAttempt, 5));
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

    private static WpsApiException commitUnverified(int status){
        return outcomeUnverified(status, "commitOutcomeUnverified");
    }

    private static WpsApiException outcomeUnverified(int status, String code) {
        String op = "recycleRecoverOutcomeUnverified".equals(code) ? "recycle recover" : "commit";
        return new WpsApiException(status, code,
                "WPS " + op + " result is unverified; observe the remote object before any further mutation. The SDK did not issue a second request.");
    }

    private HttpResponse<byte[]> sendCommitOnce(HttpRequest request, String unverifiedCode){
        if(Thread.currentThread().isInterrupted())throw new Wps365Exception("Interrupted before WPS single-shot mutation");
        try{return commitHttp.send(request,WpsControlResponse.handler());}
        catch(InterruptedException e){Thread.currentThread().interrupt();throw outcomeUnverified(0,unverifiedCode);}
        catch(IOException e){throw outcomeUnverified(0,unverifiedCode);}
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
     * root. For compatibility, an omitted optional next_offset is treated as
     * the final page. This method alone is not proof of a complete snapshot.
     */
    public List<WpsFile> listFiles(long groupId, long parentId) {
        return listFilesInternal(groupId,parentId,false).items();
    }

    /** Strict observed pagination: requires an explicit terminal marker.
     * This still is not a provider transaction/snapshot across pages.
     */
    public List<WpsFile> listFilesVerified(long groupId,long parentId) {
        return listFilesInternal(groupId,parentId,true).items();
    }

    private record ListObservation(List<WpsFile> items,boolean explicitTerminal) {}
    private ListObservation listFilesInternal(long groupId,long parentId,boolean requireTerminal) {
        if (groupId <= 0) throw new IllegalArgumentException("groupId must be positive");
        if (parentId < 0) throw new IllegalArgumentException("parentId must be >= 0");
        LinkedHashMap<Long, WpsFile> out = new LinkedHashMap<>();
        Map<Long,Map<String,Object>> observedStrict=requireTerminal?new LinkedHashMap<>():null;
        Set<Long> seenOffsets = new LinkedHashSet<>();
        long offset = 0;
        boolean explicitTerminal=false;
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
            WpsResponseContracts.ListPage parsedPage = WpsResponseContracts.listing(v,requireTerminal);
            long next = parsedPage.next();
            if(next<0)explicitTerminal=v.containsKey("next_offset");
            List<?> files = parsedPage.files();
            if (files.isEmpty()) {
                if (next >= 0) {
                    throw new WpsApiException(200, "invalidPagination",
                            "WPS listing returned an empty non-terminal page at offset " + offset);
                }
                break;
            }
            for (Object o : files) {
                Map<String, Object> m = WpsResponseContracts.listedObject(o);
                if(requireTerminal)WpsResponseContracts.verifyListedScope(m,groupId,parentId,observedStrict);
                WpsFile f = parseFile(m);
                if (f.deleted()) continue;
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
        return new ListObservation(List.copyOf(out.values()),explicitTerminal);
    }

    /** Return a direct child with the exact display name, if present. */
    public Optional<WpsFile> findChild(long groupId, long parentId, String name) {
        return findChildInternal(groupId,parentId,name,false);
    }

    /** Lookup from explicitly terminal pagination; suitable for absence-sensitive callers. */
    public Optional<WpsFile> findChildVerified(long groupId,long parentId,String name) {
        return findChildInternal(groupId,parentId,name,true);
    }

    // Preserve an actually observed legacy positive match; a missing optional
    // terminal marker is not evidence that a missing name is safe to create.
    private Optional<WpsFile> findChildForUpload(long groupId,long parentId,String name) {
        ListObservation observation=listFilesInternal(groupId,parentId,false);
        for(WpsFile f:observation.items())if(f.name().equals(name))return Optional.of(f);
        if(!observation.explicitTerminal())throw new WpsApiException(200,"invalidPagination",
                "WPS listing omitted terminal marker; cannot establish target absence for upload");
        return Optional.empty();
    }

    private Optional<WpsFile> findChildInternal(long groupId,long parentId,String name,boolean verified) {
        for(WpsFile f: verified?listFilesVerified(groupId,parentId):listFiles(groupId,parentId)){
            if(f.name().equals(name))return Optional.of(f);
        }
        return Optional.empty();
    }

    /** Fetch metadata for a stable file id ({@code include=group}). */
    public WpsFile getMetadata(long fileId) {
        return parseFile(getMetadataObject(fileId));
    }

    private Map<String,Object> getMetadataObject(long fileId) {
        if (fileId <= 0) throw new IllegalArgumentException("fileId must be positive");
        Map<String, String> query = new LinkedHashMap<>();
        query.put("include", "group");
        Map<String, Object> v = requestJson("GET", config.driveBase() + "/api/v5/files/" + fileId + "/metadata", query, null);
        Map<String,Object> nested=Json.map(v.get("result"));
        boolean top=v.containsKey("fileinfo"),data=v.containsKey("data"),inner=nested!=null&&nested.containsKey("fileinfo");
        if((top?1:0)+(data?1:0)+(inner?1:0)>1)
            throw new WpsApiException(200,"invalidMetadata","WPS metadata response has ambiguous wrappers");
        Map<String,Object> info=top?Json.map(v.get("fileinfo")):data?Json.map(v.get("data")):inner?Json.map(nested.get("fileinfo")):v;
        if(info==null)throw new WpsApiException(200,"invalidMetadata","WPS metadata response is malformed");
        WpsResponseContracts.metadataIdentity(info,fileId);
        return info;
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

    private static Long strictIntegral(Object raw) {
        if (raw instanceof Long l) return l;
        if (raw instanceof Integer i) return i.longValue();
        if (raw instanceof Short s) return s.longValue();
        if (raw instanceof Byte b) return b.longValue();
        if (raw instanceof String s) {
            String trimmed = s.trim();
            if (trimmed.isEmpty()) return null;
            try {
                return Long.parseLong(trimmed);
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static void checkBatchFailures(Map<String, Object> v, String operation, String ids) {
        for (String key : new String[]{"failed", "failures", "failed_files", "failed_list", "faillist"}) {
            if (!v.containsKey(key) || v.get(key) == null) continue;
            Object rawField = v.get(key);
            if (!(rawField instanceof List<?> items)) {
                throw new WpsApiException(200, "batchPartialFailure",
                        "WPS " + operation + " reported malformed " + key + " field for " + ids);
            }
            if (!items.isEmpty()) {
                throw new WpsApiException(200, "batchPartialFailure",
                        "WPS " + operation + " reported failed items for " + ids + ": " + Json.stringify(items));
            }
        }
        if (v.containsKey("failed_count") && v.get("failed_count") != null) {
            Long failedCount = strictIntegral(v.get("failed_count"));
            if (failedCount == null || failedCount != 0L) {
                throw new WpsApiException(200, "batchPartialFailure",
                        "WPS " + operation + " reported invalid or non-zero failed_count for " + ids + ": " + v.get("failed_count"));
            }
        }
        if (!v.containsKey("fileinfo") || v.get("fileinfo") == null) return;
        Object entries = v.get("fileinfo");
        List<Object> items = new ArrayList<>();
        if (entries instanceof List<?>) items.addAll(Json.list(entries));
        else if (entries instanceof Map<?, ?>) items.add(entries);
        else {
            throw new WpsApiException(200, "batchPartialFailure",
                    "WPS " + operation + " reported malformed fileinfo for " + ids);
        }
        for (Object o : items) {
            Map<String, Object> item = Json.map(o);
            if (item == null) {
                throw new WpsApiException(200, "batchPartialFailure",
                        "WPS " + operation + " reported non-object fileinfo entry for " + ids);
            }
            if (item.containsKey("success") && item.get("success") != null) {
                if (!(item.get("success") instanceof Boolean b) || !b) {
                    throw new WpsApiException(200, "batchPartialFailure",
                            "WPS " + operation + " reported per-item failure: " + Json.stringify(item));
                }
            }
            // Generic success and the matching operation-specific status may
            // coexist. A first successful alias must not hide a later failure.
            for (String alias : new String[]{"result", "status", "state"}) {
                Object explicit = item.get(alias);
                if (explicit == null) continue; // legacy optional/null status
                if (!(explicit instanceof String status)) {
                    throw new WpsApiException(200, "batchPartialFailure",
                            "WPS " + operation + " reported malformed per-item " + alias);
                }
                if (status.isEmpty()) continue; // legacy empty status
                String lower = status.toLowerCase(java.util.Locale.ROOT);
                boolean okStatus = switch (lower) {
                    case "ok", "success", "succeed", "succeeded" -> true;
                    case "moved" -> "move".equals(operation);
                    case "copied" -> "copy".equals(operation);
                    case "deleted" -> "delete".equals(operation);
                    case "recovered", "restored" -> "recover".equals(operation);
                    default -> false;
                };
                if (!okStatus) {
                    throw new WpsApiException(200, "batchPartialFailure",
                            "WPS " + operation + " reported per-item status " + status + ": " + Json.stringify(item));
                }
            }
            if (item.containsKey("code") && item.get("code") != null) {
                Long code = strictIntegral(item.get("code"));
                if (code == null || code != 0L) {
                    throw new WpsApiException(200, "batchPartialFailure",
                            "WPS " + operation + " reported per-item code " + item.get("code") + ": " + Json.stringify(item));
                }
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
     * WPS Cookie, only User-Agent/Referer. Retries transient storage errors by
     * requesting a fresh signed download URL on each attempt.
     */
    public byte[] downloadFile(long groupId, long fileId) {
        return downloadWithRetries(() -> getDownloadUrl(groupId, fileId));
    }

    /** Download a signed storage URL without the WPS Cookie header. */
    public byte[] downloadFromUrl(String url) {
        if (url == null || url.isBlank()) throw new IllegalArgumentException("url is required");
        return downloadWithRetries(() -> url);
    }

    private static long parseSingleContentLength(java.net.http.HttpHeaders headers) {
        List<String> values = headers.allValues("Content-Length");
        if (values.isEmpty()) return -1L;
        if (values.size() > 1) {
            throw new WpsIntegrityException("WPS download returned duplicate Content-Length headers");
        }
        String raw = values.get(0);
        String digits = raw.trim();
        if (digits.isEmpty() || !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw new WpsIntegrityException("WPS download returned invalid Content-Length: " + raw);
        }
        try {
            long parsed = Long.parseLong(digits);
            if (parsed < 0) {
                throw new WpsIntegrityException("WPS download returned negative Content-Length: " + raw);
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new WpsIntegrityException("WPS download returned invalid Content-Length: " + raw);
        }
    }

    private static boolean isHistoryRefreshableStatus(int status) {
        return switch (status) {
            case 401, 403, 408, 429, 500, 502, 503, 504 -> true;
            default -> false;
        };
    }

    private byte[] downloadWithRetries(java.util.function.Supplier<String> urlSupplier) {
        return downloadWithRetries(urlSupplier, -1L, false);
    }

    private static HttpResponse.BodyHandler<byte[]> boundedDownloadHandler(
            long expectedSize, java.util.concurrent.atomic.AtomicBoolean oversized) {
        return info -> {
            if (info.statusCode() != 200) {
                return HttpResponse.BodySubscribers.replacing(new byte[0]);
            }
            if (expectedSize < 0) {
                return HttpResponse.BodySubscribers.ofByteArray();
            }
            List<String> cl = info.headers().allValues("Content-Length");
            if (cl.size() == 1) {
                try {
                    long declared = Long.parseLong(cl.get(0).trim());
                    if (declared > expectedSize) {
                        // Avoid buffering oversized declared responses; caller checks declared != expectedSize.
                        return HttpResponse.BodySubscribers.replacing(new byte[0]);
                    }
                } catch (NumberFormatException ignored) {
                    // Caller validates invalid Content-Length via parseSingleContentLength.
                }
            }
            return new HttpResponse.BodySubscriber<>() {
                private final HttpResponse.BodySubscriber<byte[]> delegate = HttpResponse.BodySubscribers.ofByteArray();
                private java.util.concurrent.Flow.Subscription subscription;
                private long received;
                private boolean terminal;

                @Override
                public java.util.concurrent.CompletionStage<byte[]> getBody() {
                    return delegate.getBody();
                }

                @Override
                public void onSubscribe(java.util.concurrent.Flow.Subscription s) {
                    if (subscription != null) {
                        s.cancel();
                        return;
                    }
                    subscription = s;
                    delegate.onSubscribe(s);
                }

                @Override
                public void onNext(List<java.nio.ByteBuffer> buffers) {
                    if (terminal) return;
                    for (java.nio.ByteBuffer b : buffers) {
                        int n = b.remaining();
                        if (n > expectedSize - received) {
                            terminal = true;
                            oversized.set(true);
                            subscription.cancel();
                            delegate.onError(new IOException("WPS download exceeded expected size " + expectedSize));
                            return;
                        }
                        received += n;
                    }
                    delegate.onNext(buffers);
                }

                @Override
                public void onError(Throwable throwable) {
                    if (!terminal) {
                        terminal = true;
                        delegate.onError(throwable);
                    }
                }

                @Override
                public void onComplete() {
                    if (!terminal) {
                        terminal = true;
                        delegate.onComplete();
                    }
                }
            };
        };
    }

    private byte[] downloadWithRetries(java.util.function.Supplier<String> urlSupplier,
                                       long expectedSize, boolean historyMode) {
        if (expectedSize > Integer.MAX_VALUE - 8) {
            throw new WpsIntegrityException("WPS download expected size exceeds in-memory byte[] bound: " + expectedSize);
        }
        Wps365Exception last = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            boolean fatal = false;
            java.util.concurrent.atomic.AtomicBoolean oversized = new java.util.concurrent.atomic.AtomicBoolean();
            try {
                String url = urlSupplier.get();
                if (url == null || url.isBlank()) {
                    throw new WpsApiException(200, "invalidResponse", "WPS returned an empty download URL");
                }
                HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                        .timeout(config.downloadTimeout())
                        .header("User-Agent", config.userAgent())
                        .header("Referer", config.driveBase() + "/")
                        .header("Accept", "application/octet-stream")
                        .GET().build();
                HttpResponse<byte[]> response = sendRaw(request, boundedDownloadHandler(expectedSize, oversized));
                if (response.statusCode() != 200) {
                    last = new WpsApiException(response.statusCode(), "downloadFailed",
                            "WPS object storage returned HTTP " + response.statusCode());
                    if (historyMode && !isHistoryRefreshableStatus(response.statusCode())) {
                        fatal = true;
                    }
                } else {
                    long declared = parseSingleContentLength(response.headers());
                    if (expectedSize >= 0 && declared >= 0 && declared != expectedSize) {
                        last = new WpsIntegrityException((historyMode ? "WPS history size mismatch: expected " : "WPS download size mismatch: expected ")
                                + expectedSize + ", got " + declared);
                        fatal = true;
                    } else if (declared >= 0 && declared != response.body().length) {
                        last = new WpsIntegrityException("WPS download was truncated: expected " + declared
                                + " bytes, got " + response.body().length);
                    } else if (expectedSize >= 0 && response.body().length < expectedSize) {
                        last = new WpsIntegrityException((historyMode ? "WPS history size mismatch: expected " : "WPS download was truncated: expected ")
                                + expectedSize + ", got " + response.body().length);
                    } else if (expectedSize >= 0 && response.body().length > expectedSize) {
                        last = new WpsIntegrityException((historyMode ? "WPS history size mismatch: expected " : "WPS download size mismatch: expected ")
                                + expectedSize + ", got " + response.body().length);
                        fatal = true;
                    } else {
                        return response.body();
                    }
                }
            } catch (WpsApiException | WpsIntegrityException e) {
                if (oversized.get()) {
                    last = new WpsIntegrityException((historyMode ? "WPS history size mismatch: expected " : "WPS download size mismatch: expected ")
                            + expectedSize + ", received more than " + expectedSize + " bytes");
                    fatal = true;
                } else {
                    last = e;
                }
            } catch (IllegalArgumentException e) {
                if (e instanceof NumberFormatException || e.getCause() instanceof NumberFormatException) {
                    last = new WpsIntegrityException("WPS download returned invalid Content-Length: " + e.getMessage());
                } else {
                    throw e;
                }
            }
            if (fatal) break;
            if (attempt < 2) sleepQuietly(250L * (attempt + 1));
        }
        throw last != null ? last : new Wps365Exception("WPS download failed");
    }

    /** Download a current file to {@code output}, creating parent directories. */
    public Path downloadFile(long groupId, long fileId, Path output) {
        // Historical download-only permission path, using the issued signed
        // URL and actual bytes. This does not claim independent metadata proof.
        writeAtomically(output,downloadFile(groupId,fileId));
        return output;
    }

    /** Download with independently compared before/after current metadata and SHA-1/size. */
    public byte[] downloadFileVerified(long groupId,long fileId) {
        Map<String,Object> info=getMetadataObject(fileId);
        WpsFile expected=parseFile(info);
        WpsResponseContracts.admitUpdate(groupId,expected.parentId(),expected.name(),expected);
        WpsResponseContracts.verifyUpdate(info,expected);
        byte[] data=downloadWithRetries(() -> getDownloadUrl(groupId, fileId), expected.size(), false);
        verifyDownloadedBytes(expected,data);
        WpsResponseContracts.verifyUpdate(getMetadataObject(fileId),expected);
        return data;
    }

    /** Strict verified download then the ordinary Path publication contract. */
    public Path downloadFileVerified(long groupId,long fileId,Path output) {
        writeAtomically(output,downloadFileVerified(groupId,fileId));
        return output;
    }

    static void verifyDownloadedBytes(WpsFile expected,byte[] data){
        if(data.length!=expected.size()||!Checksums.sha1Hex(data).equalsIgnoreCase(expected.sha1()))
            throw new WpsIntegrityException("WPS current file bytes do not match the observed metadata");
    }

    @FunctionalInterface interface AtomicMove {
        Path move(Path source,Path target,java.nio.file.CopyOption... options)throws IOException;
    }
    static void writeAtomically(Path output,byte[] data){
        writeAtomically(output,data,Files::move);
    }
    static void writeAtomically(Path output, byte[] data,AtomicMove move) {
        Path abs=output.toAbsolutePath();
        Path parent=abs.getParent();
        Path tmp=abs.resolveSibling(abs.getFileName()+".wps-tmp-"+UUID.randomUUID());
        boolean created=false;
        try {
            if(parent!=null)Files.createDirectories(parent);
            try(var out=Files.newOutputStream(tmp,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
                created=true;
                out.write(data);
            }
            // Legacy Path download supports providers without atomic replacement.
            // Only the documented unsupported-atomic case permits fallback; a
            // generic I/O failure is not evidence that a second replacement is safe.
            try {
                move.move(tmp,abs,StandardCopyOption.REPLACE_EXISTING,StandardCopyOption.ATOMIC_MOVE);
            } catch(java.nio.file.AtomicMoveNotSupportedException unsupported) {
                move.move(tmp,abs,StandardCopyOption.REPLACE_EXISTING);
            }
            created=false;
        } catch(IOException e) {
            if(created)try{Files.deleteIfExists(tmp);}catch(IOException cleanup){e.addSuppressed(cleanup);}
            throw new Wps365Exception("Failed to write "+output+": "+e.getMessage(),e);
        }
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Wps365Exception("Interrupted while waiting to retry WPS download", e);
        }
    }

    /**
     * Read one v5 recycle page. Pass null for the default scope.
     * Retains expire and all original entry fields. A listing alone does
     * not establish the identity needed for an exact restore.
     */
    public Map<String, Object> listRecyclesPage(Long corpId, int offset, int count) {
        if (corpId != null && corpId <= 0) throw new IllegalArgumentException("Company id must be positive");
        if (offset < 0 || count <= 0) throw new IllegalArgumentException("offset must be >= 0 and count > 0");
        Map<String, String> query = new LinkedHashMap<>();
        if (corpId != null) query.put("corpid", corpId.toString());
        query.put("offset", Integer.toString(offset));
        query.put("count", Integer.toString(count));
        query.put("withgroup", "true");
        Map<String, Object> page = requestJsonStrict("GET", config.driveBase() + "/api/v5/recycles", query, null);
        validateTopLevelControlEnvelope(page, "recycleList");
        if (page.containsKey("expire") && page.get("expire") != null) {
            Long expire = strictIntegral(page.get("expire"));
            if (expire == null || expire < 0) {
                throw new WpsApiException(200, "invalidResponse", "Invalid WPS recycle expire metadata: " + page.get("expire"));
            }
        }
        if (!(page.get("recycles") instanceof List<?> entries)
                || entries.size() > count
                || entries.stream().anyMatch(entry -> !(entry instanceof Map<?, ?>))) {
            throw new WpsApiException(200, "invalidResponse", "Invalid WPS recycle listing");
        }
        return Json.deepUnmodifiableMap(page);
    }

    /**
     * Paginate {@code GET /api/v5/recycles} to terminal exhaustion
     * ({@code entries.size() < pageSize}), retaining every raw page and entry,
     * classifying expired entries, and flagging cross-page duplicate identities.
     *
     * <p>Note: {@code observedAtUnixSecs} may be {@code null} when callers only
     * want explicit server flags ({@code expired}/{@code remainingDays}) checked;
     * supply a non-negative Unix timestamp in seconds to evaluate
     * {@code expire_time} and {@code deletedAt + expire} windows deterministically.
     */
    public WpsRecycleScan scanRecycles(Long corpId, int pageSize, int maxPages, Long observedAtUnixSecs) {
        if (corpId != null && corpId <= 0) throw new IllegalArgumentException("Company id must be positive");
        if (pageSize <= 0 || pageSize > 1000) throw new IllegalArgumentException("pageSize must be in 1..1000");
        if (maxPages <= 0 || maxPages > 10_000) throw new IllegalArgumentException("maxPages must be in 1..10000");
        if (observedAtUnixSecs != null && observedAtUnixSecs < 0) {
            throw new IllegalArgumentException("observedAtUnixSecs must be >= 0");
        }
        List<Map<String, Object>> pages = new ArrayList<>();
        List<WpsRecycleEntry> rawParsed = new ArrayList<>();
        Long observedExpire = null;
        int offset = 0;
        boolean terminal = false;

        for (int pageIdx = 0; pageIdx < maxPages; pageIdx++) {
            Map<String, Object> page = listRecyclesPage(corpId, offset, pageSize);
            pages.add(page);
            if (page.containsKey("expire") && page.get("expire") != null) {
                Long pageExpire = strictIntegral(page.get("expire"));
                if (observedExpire != null && !observedExpire.equals(pageExpire)) {
                    throw new WpsApiException(200, "invalidResponse",
                            "Inconsistent WPS recycle expire value across pages: " + observedExpire + " vs " + pageExpire);
                }
                observedExpire = pageExpire;
            }
            List<Object> items = Json.list(page, "recycles");
            Boolean hasMore = parseOptionalBooleanField(page, "has_more", "hasMore");
            Long nextOffset = parseOptionalSignedField(page, "next_offset", "nextOffset");
            if (Boolean.TRUE.equals(hasMore) && items.size() < pageSize) {
                throw new WpsApiException(200, "invalidResponse",
                        "Ambiguous non-terminal short WPS recycle page at offset " + offset);
            }
            if (nextOffset != null && nextOffset >= 0) {
                if (nextOffset <= offset || items.size() < pageSize) {
                    throw new WpsApiException(200, "invalidResponse",
                            "Stalled or contradictory WPS recycle next_offset " + nextOffset + " at offset " + offset);
                }
            }
            for (int i = 0; i < items.size(); i++) {
                Map<String, Object> rawEntry = Json.map(items.get(i));
                rawParsed.add(parseRecycleEntry(pageIdx, i, rawEntry, observedExpire, observedAtUnixSecs));
            }
            if (items.size() < pageSize && !Boolean.TRUE.equals(hasMore) && (nextOffset == null || nextOffset < 0)) {
                terminal = true;
                break;
            }
            // The next request uses an int offset; reject out-of-range provider values
            // as the same typed pagination error, not an unchecked conversion exception.
            if (offset > Integer.MAX_VALUE - pageSize
                    || (nextOffset != null && nextOffset > Integer.MAX_VALUE)) {
                throw new WpsApiException(200, "invalidResponse", "WPS recycle pagination offset overflow");
            }
            offset = nextOffset != null && nextOffset > offset ? Math.toIntExact(nextOffset) : offset + pageSize;
        }
        if (!terminal) {
            throw new WpsApiException(200, "recycleScanIncomplete",
                    "WPS recycle listing exceeded maxPages (" + maxPages + ") without reaching a terminal page");
        }

        Map<String, Integer> objectCounts = new LinkedHashMap<>();
        Map<String, Integer> recordCounts = new LinkedHashMap<>();
        for (WpsRecycleEntry entry : rawParsed) {
            if (entry.hasObjectIdentity()) {
                String key = entry.groupId() + ":" + entry.fileId();
                objectCounts.put(key, objectCounts.getOrDefault(key, 0) + 1);
            }
            if (entry.recordId() != null && !entry.recordId().isEmpty()) {
                recordCounts.put(entry.recordId(), recordCounts.getOrDefault(entry.recordId(), 0) + 1);
            }
        }
        List<WpsRecycleEntry> allEntries = new ArrayList<>(rawParsed.size());
        List<WpsRecycleEntry> activeEntries = new ArrayList<>();
        List<WpsRecycleEntry> expiredEntries = new ArrayList<>();
        List<WpsRecycleEntry> duplicateEntries = new ArrayList<>();
        for (WpsRecycleEntry entry : rawParsed) {
            boolean dupObject = entry.hasObjectIdentity()
                    && objectCounts.getOrDefault(entry.groupId() + ":" + entry.fileId(), 0) > 1;
            boolean dupRecord = entry.recordId() != null && !entry.recordId().isEmpty()
                    && recordCounts.getOrDefault(entry.recordId(), 0) > 1;
            WpsRecycleEntry finalized = entry.withDuplicate(dupObject || dupRecord);
            allEntries.add(finalized);
            if (finalized.expired()) expiredEntries.add(finalized);
            if (finalized.duplicate()) duplicateEntries.add(finalized);
            if (!finalized.expired() && !finalized.duplicate() && finalized.hasObjectIdentity()) {
                activeEntries.add(finalized);
            }
        }
        return new WpsRecycleScan(corpId, pageSize, observedExpire, true,
                pages, allEntries, activeEntries, expiredEntries, duplicateEntries);
    }

    /**
     * Submit at most one non-replaying original-object restore request to
     * {@code POST /api/v3/recycles/batch/recover} for a pre-qualified recycle entry.
     *
     * <p>Returns the full unmodifiable raw JSON response object. Because the native
     * WPS endpoint carries no server-side version/hash/parent CAS guard, an HTTP 200
     * {@code result:"ok"} acknowledgement is NOT proof that the expected original
     * revision now occupies the target path; callers must independently read back
     * live metadata and parent directory state afterwards.
     */
    public Map<String, Object> recoverRecycleEntryOnce(WpsRecycleEntry entry) {
        if (entry == null) throw new IllegalArgumentException("entry is required");
        if (entry.expired()) {
            throw new WpsApiException(410, "recycleTargetExpired", "Cannot recover an expired WPS recycle entry");
        }
        if (entry.duplicate()) {
            throw new WpsApiException(409, "recycleTargetAmbiguous", "Cannot recover an ambiguous duplicate WPS recycle entry");
        }
        if (!entry.hasObjectIdentity()) {
            throw new IllegalArgumentException("Recycle entry lacks positive groupId and fileId");
        }
        return recoverRecycleEntriesOnce(new long[]{entry.groupId()}, new long[]{entry.fileId()});
    }

    /**
     * Submit at most one non-replaying restore request to
     * {@code POST /api/v3/recycles/batch/recover} with parallel 64-bit integer
     * {@code fileids} and {@code groupids} arrays (matching native {@code qingbangong.dll}
     * {@code batchRecoverRecycleFile}). Never retries on transport errors, 5xx, 429,
     * auth refresh, or {@code fileTaskDuplicated}.
     */
    public Map<String, Object> recoverRecycleEntriesOnce(long[] groupIds, long[] fileIds) {
        if (groupIds == null || fileIds == null || groupIds.length == 0 || groupIds.length != fileIds.length) {
            throw new IllegalArgumentException("groupIds and fileIds must be non-empty arrays of equal length");
        }
        List<Object> fids = new ArrayList<>(fileIds.length);
        List<Object> gids = new ArrayList<>(groupIds.length);
        Set<String> seenPairs = new LinkedHashSet<>();
        Set<Long> allowedFileIds = new LinkedHashSet<>();
        for (int i = 0; i < fileIds.length; i++) {
            long gid = groupIds[i];
            long fid = fileIds[i];
            if (gid <= 0 || fid <= 0) {
                throw new IllegalArgumentException("groupIds and fileIds must all be positive");
            }
            if (!seenPairs.add(gid + ":" + fid)) {
                throw new IllegalArgumentException("duplicate (groupId, fileId) pair in recycle recovery request: " + gid + "/" + fid);
            }
            gids.add(gid);
            fids.add(fid);
            allowedFileIds.add(fid);
        }
        // Live drive.wps.cn reserves `groupids` in /api/v3/recycles/batch/recover
        // for deleted teams/groups (`delGroup`); passing an active parent space
        // groupId causes a silent HTTP 200 no-op. File/folder (`delfile`/`delfolder`)
        // recovery must send `"groupids": []`.
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("fileids", fids);
        body.put("groupids", List.of());
        Map<String, Object> v = sendJson("POST",
                config.driveBase() + "/api/v3/recycles/batch/recover",
                Map.of(), body, Map.of(), true, true, "recycleRecoverOutcomeUnverified");
        validateTopLevelControlEnvelope(v, "recover");
        checkBatchFailures(v, "recover", Arrays.toString(fileIds));
        validateBatchRecoveredItems(v, allowedFileIds, fileIds.length);
        return Json.deepUnmodifiableMap(v);
    }

    private static void validateTopLevelControlEnvelope(Map<String, Object> v, String operation) {
        if (!"ok".equals(v.get("result"))) {
            throw new WpsApiException(200, "invalidResponse", "WPS " + operation + " missing exact result=\"ok\"");
        }
        if (v.containsKey("success") && v.get("success") != null) {
            if (!(v.get("success") instanceof Boolean b) || !b) {
                throw new WpsApiException(200, "batchPartialFailure", "WPS " + operation + " reported top-level success=false");
            }
        }
        if (v.containsKey("code") && v.get("code") != null) {
            Long code = strictIntegral(v.get("code"));
            if (code == null || code != 0L) {
                throw new WpsApiException(200, "batchPartialFailure", "WPS " + operation + " reported top-level code=" + v.get("code"));
            }
        }
        checkBatchFailures(v, operation, operation);
    }

    private static void validateBatchRecoveredItems(Map<String, Object> v, Set<Long> requestedFileIds, int maxCount) {
        if (!v.containsKey("fileinfo") || v.get("fileinfo") == null) return;
        Object raw = v.get("fileinfo");
        List<Object> items = raw instanceof List<?> ? Json.list(raw) : List.of(raw);
        if (items.size() > maxCount) {
            throw new WpsApiException(200, "recycleRecoverOutcomeUnverified",
                    "WPS recover returned more fileinfo entries than requested");
        }
        for (Object o : items) {
            Map<String, Object> item = Json.map(o);
            for (String idKey : new String[]{"id", "fileid", "fileId", "file_id"}) {
                if (item.containsKey(idKey) && item.get(idKey) != null) {
                    Long itemId = strictIntegral(item.get(idKey));
                    if (itemId == null || !requestedFileIds.contains(itemId)) {
                        throw new WpsApiException(200, "recycleRecoverOutcomeUnverified",
                                "WPS recover returned unexpected item id in fileinfo: " + Json.stringify(item));
                    }
                }
            }
        }
    }

    private static long recycleExpireWindowSeconds(long rawExpire) {
        if (rawExpire <= 0) return 0L;
        if (rawExpire <= 3650L) return rawExpire * 86_400L;
        return rawExpire;
    }

    private static Boolean parseOptionalBooleanField(Map<String, Object> obj, String... keys) {
        Boolean resolved = null;
        for (String key : keys) {
            if (!obj.containsKey(key) || obj.get(key) == null) continue;
            Object val = obj.get(key);
            if (!(val instanceof Boolean b)) {
                throw new WpsApiException(200, "invalidResponse", "Malformed boolean field " + key + ": " + val);
            }
            if (resolved != null && !resolved.equals(b)) {
                throw new WpsApiException(200, "invalidResponse", "Contradictory boolean aliases for " + key);
            }
            resolved = b;
        }
        return resolved;
    }

    private static Long parseOptionalSignedField(Map<String, Object> obj, String... keys) {
        Long resolved = null;
        for (String key : keys) {
            if (!obj.containsKey(key) || obj.get(key) == null) continue;
            Long val = strictIntegral(obj.get(key));
            if (val == null) {
                throw new WpsApiException(200, "invalidResponse", "Malformed integer field " + key + ": " + obj.get(key));
            }
            if (resolved != null && !resolved.equals(val)) {
                throw new WpsApiException(200, "invalidResponse", "Contradictory integer aliases for " + key);
            }
            resolved = val;
        }
        return resolved;
    }

    private static String parseOptionalStringField(Map<String, Object> obj, String... keys) {
        String resolved = null;
        for (String key : keys) {
            if (!obj.containsKey(key) || obj.get(key) == null) continue;
            Object raw = obj.get(key);
            String val;
            if (raw instanceof String s) val = s;
            else if (raw instanceof Long || raw instanceof Integer || raw instanceof Short || raw instanceof Byte) val = raw.toString();
            else throw new WpsApiException(200, "invalidResponse", "Malformed string field " + key + ": " + raw);
            if (resolved != null && !resolved.equals(val)) {
                throw new WpsApiException(200, "invalidResponse", "Contradictory string aliases for " + key);
            }
            resolved = val;
        }
        return resolved;
    }

    private static WpsRecycleEntry parseRecycleEntry(int pageIdx, int entryIdx, Map<String, Object> raw,
                                                     Long pageExpire, Long observedAtUnixSecs) {
        if (raw == null) {
            throw new WpsApiException(200, "invalidResponse", "Invalid non-object WPS recycle entry");
        }
        Long explicitFileId = parseOptionalSignedField(raw, "fileid", "fileId", "FileId", "file_id");
        String explicitRecordId = parseOptionalStringField(raw, "recycle_id", "recycleId");
        Long genericId = null;
        String genericRecordId = null;
        if (raw.containsKey("id") && raw.get("id") != null) {
            Long parsedId = strictIntegral(raw.get("id"));
            if (explicitFileId != null) {
                genericRecordId = parseOptionalStringField(raw, "id");
            } else if (parsedId != null) {
                genericId = parsedId;
            } else {
                throw new WpsApiException(200, "invalidResponse", "Malformed recycle entry id: " + raw.get("id"));
            }
        }
        Long fileId = explicitFileId != null ? explicitFileId : genericId;
        if (fileId != null && fileId <= 0) {
            throw new WpsApiException(200, "invalidResponse", "WPS recycle entry fileId must be positive: " + fileId);
        }
        String recordId = explicitRecordId != null ? explicitRecordId : genericRecordId;
        if (explicitRecordId != null && genericRecordId != null && !explicitRecordId.equals(genericRecordId)) {
            throw new WpsApiException(200, "invalidResponse", "Contradictory recycle entry record id aliases");
        }

        Long groupId = parseOptionalSignedField(raw, "groupid", "groupId", "GroupId", "group_id");
        if (groupId != null && groupId <= 0) {
            throw new WpsApiException(200, "invalidResponse", "WPS recycle entry groupId must be positive: " + groupId);
        }
        Long parentId = parseOptionalSignedField(raw, "parentid", "parentId", "ParentId", "parent_id");
        if (parentId != null && parentId < 0) {
            throw new WpsApiException(200, "invalidResponse", "WPS recycle entry parentId must be >= 0: " + parentId);
        }
        String name = parseOptionalStringField(raw, "fname", "name", "Name");
        String ftype = parseOptionalStringField(raw, "ftype", "type", "Type");
        Long version = parseOptionalSignedField(raw, "fver", "version", "Version", "cloudVersion");
        if (version != null && version < 0) {
            throw new WpsApiException(200, "invalidResponse", "WPS recycle entry version must be >= 0: " + version);
        }
        Long size = parseOptionalSignedField(raw, "fsize", "size", "Size");
        if (size != null && size < 0) {
            throw new WpsApiException(200, "invalidResponse", "WPS recycle entry size must be >= 0: " + size);
        }
        String sha1 = parseOptionalStringField(raw, "fsha", "sha1", "HexSha1", "hex_sha1");
        Long ctime = parseOptionalSignedField(raw, "ctime", "CTime");
        Long mtime = parseOptionalSignedField(raw, "mtime", "MTime");
        Long dtime = parseOptionalSignedField(raw, "dtime", "delete_time", "deleted_time", "deleted_at", "deleteTime");
        Long deletedAt = dtime != null ? dtime : mtime;
        Long remainingDays = parseOptionalSignedField(raw, "remaining_days", "remainingDays", "left_days");
        Long expireTime = parseOptionalSignedField(raw, "expire_time", "expireTime", "expire_at", "expired_at");
        if (expireTime != null && expireTime < 0) {
            throw new WpsApiException(200, "invalidResponse", "WPS recycle entry expireTime must be >= 0: " + expireTime);
        }
        Boolean deleted = parseOptionalBooleanField(raw, "deleted", "Deleted");
        Boolean explicitExpired = parseOptionalBooleanField(raw, "expired", "is_expired", "isExpired");

        boolean isExpired = false;
        if (Boolean.TRUE.equals(explicitExpired)) {
            isExpired = true;
        } else if (remainingDays != null && remainingDays <= 0) {
            isExpired = true;
        } else if (expireTime != null && expireTime > 0 && observedAtUnixSecs != null && observedAtUnixSecs >= expireTime) {
            isExpired = true;
        } else if (pageExpire != null) {
            if (pageExpire == 0L) {
                isExpired = true;
            } else if (observedAtUnixSecs != null && deletedAt != null && deletedAt > 0 && expireTime == null && remainingDays == null && explicitExpired == null) {
                long deadline = deletedAt + recycleExpireWindowSeconds(pageExpire);
                if (observedAtUnixSecs >= deadline) {
                    isExpired = true;
                }
            }
        }

        return new WpsRecycleEntry(
                pageIdx, entryIdx, recordId, groupId, fileId, parentId,
                name, ftype, version, size, sha1, ctime, mtime, deletedAt,
                remainingDays, expireTime, deleted, isExpired, false, raw);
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
        byte[] data = downloadWithRetries(() -> resolveHistoryDownloadUrl(groupId, fileId, historyId), entry.size(), true);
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

    private String resolveHistoryDownloadUrl(long groupId, long fileId, long historyId) {
        Map<String, String> query = new LinkedHashMap<>();
        query.put("groupid", Long.toString(groupId));
        Map<String, Object> v = requestJson("GET",
                config.driveBase() + "/api/v3/files/" + fileId + "/histories/" + historyId + "/download", query, null);
        Map<String, Object> info = Json.map(v.get("fileinfo"));
        String url = info == null ? "" : Json.string(info, "url");
        if (url.isEmpty()) throw new WpsApiException(200, "invalidResponse", "WPS history download response has no URL");
        return url;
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
        WpsFile existing = findChildForUpload(groupId, parentId, name).orElse(null);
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
        WpsFile existing = findChildForUpload(groupId, parentId, name).orElse(null);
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
        WpsResponseContracts.admitUpdate(groupId,parentId,name,existing);
        // Ordinary positive files on the default filesystem use one held source;
        // other providers retain their previous route.
        if(source!=null&&source.getFileSystem().equals(java.nio.file.FileSystems.getDefault())){
            try{
                var attrs=Files.readAttributes(source,java.nio.file.attribute.BasicFileAttributes.class,java.nio.file.LinkOption.NOFOLLOW_LINKS);
                if(HeldUploadSource.supportsIdentity(attrs)){
                    boolean rapidLookup=enableRapidUpload&&existing==null;
                    boolean needSha256=rapidLookup||existing!=null||attrs.size()<config.blockThresholdBytes();
                    try(HeldUploadSource held=HeldUploadSource.open(source,attrs,rapidLookup,needSha256)){
                        return uploadHeld(groupId,parentId,name,held,existing);
                    }
                }
            }catch(IOException e){throw new Wps365Exception("Cannot qualify held upload source",e);}
        }
        long size;
        Checksums.Digests digests;
        boolean rapidLookup = enableRapidUpload && existing == null;
        try {
            if (source != null) {
                if (!Files.isRegularFile(source)) throw new Wps365Exception("Upload source is not a regular file: " + source);
                size = Files.size(source);
                boolean needSha256 = rapidLookup || existing != null || size < config.blockThresholdBytes();
                digests = Checksums.uploadDigests(source, rapidLookup, needSha256);
            } else {
                size = content.length;
                boolean needSha256 = rapidLookup || existing != null || size < config.blockThresholdBytes();
                digests = Checksums.uploadDigests(content, rapidLookup, needSha256);
            }
        } catch (IOException e) {
            throw new Wps365Exception("Cannot read upload source: " + e.getMessage(), e);
        }
        if (existing != null) {
            verifyUnchanged(existing, "before upload");
        } else {
            Optional<WpsRapidUpload> rapid = enableRapidUpload ? strictUploadRapidLookup(size, digests.md5(), digests.sha1(), digests.sha256()) : Optional.empty();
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
                return postCommit(commit, groupId, parentId, name, size, digests.sha1(), null);
            }
            if (size >= config.blockThresholdBytes()) {
                return blockUpload(groupId, parentId, name, source, content, size, digests, null);
            }
        }
        Map<String, Object> ticket = createUploadTicket(groupId, parentId, name, size, digests, existing, existing == null && enableRapidUpload);
        byte[] bytes;
        try {
            bytes = source == null ? content : Files.readAllBytes(source);
        } catch (IOException e) {
            throw new Wps365Exception("Cannot read upload source: " + e.getMessage(), e);
        }
        return uploadViaTicket(ticket, groupId, parentId, name, size, digests, bytes, null, existing);
    }

    private WpsFile uploadHeld(long groupId,long parentId,String name,HeldUploadSource held,WpsFile existing)throws IOException{
        long size=held.size();Checksums.Digests digests=held.digests();
        if(existing!=null)verifyUnchanged(existing,"before upload");
        else{
            Optional<WpsRapidUpload> rapid=enableRapidUpload?strictUploadRapidLookup(size,digests.md5(),digests.sha1(),digests.sha256()):Optional.empty();
            if(rapid.isPresent()){
                createUploadTicket(groupId,parentId,name,size,digests,null,true);
                held.recheck();
                Map<String,Object> commit=new LinkedHashMap<>();
                commit.put("etag",rapid.get().etag());commit.put("groupid",groupId);commit.put("key",rapid.get().key());
                commit.put("name",name);commit.put("parentid",parentId);commit.put("sha1",digests.sha1());
                commit.put("size",size);commit.put("store",rapid.get().store());commit.put("storekey",rapid.get().key());
                return postCommit(commit,groupId,parentId,name,size,digests.sha1(),null);
            }
            if(size>=config.blockThresholdBytes())
                return blockUpload(groupId,parentId,name,null,null,size,digests,held);
        }
        Map<String,Object> ticket=createUploadTicket(groupId,parentId,name,size,digests,existing,existing==null&&enableRapidUpload);
        return uploadViaTicket(ticket,groupId,parentId,name,size,digests,null,held,existing);
    }

    // Uploads may proceed to a fresh PUT only on the documented explicit miss.
    // Keep the historical public best-effort Optional lookup unchanged.
    private Optional<WpsRapidUpload> strictUploadRapidLookup(long size,String md5,String sha1,String sha256) {
        ensureFresh();
        String url=appendQuery(config.driveBase()+"/api/v5/files/rapidupload",
                "size",Long.toString(size),"md5",md5,"sha1",sha1,"sha256",sha256);
        var request=HttpRequest.newBuilder(URI.create(url)).timeout(config.requestTimeout())
                .header("Cookie",cookies.header()).header("Accept","application/json")
                .header("User-Agent",config.userAgent()).GET().build();
        HttpResponse<byte[]> response;
        try { response=sendRaw(request); }
        catch(Wps365Exception e) { throw new WpsApiException(0,"rapidLookupUnverified","WPS rapid lookup unavailable; object upload not started"); }
        final int status=response.statusCode();
        Map<String,Object> raw;
        try { raw=Json.map(Json.parse(new String(response.body(),StandardCharsets.UTF_8))); }
        catch(RuntimeException e) { throw new WpsApiException(status,"rapidLookupUnverified","WPS rapid response malformed; object upload not started"); }
        if(raw==null)throw new WpsApiException(status,"rapidLookupUnverified","WPS rapid response malformed; object upload not started");
        Object result=raw.get("result");
        boolean outerFields=raw.containsKey("store")||raw.containsKey("etag")||raw.containsKey("key");
        if(status==403&&"fileNotExists".equals(result)&&!outerFields)return Optional.empty();
        if(status!=200||(raw.containsKey("result")&&!"ok".equals(result)&&!(result instanceof Map<?,?>)))
            throw new WpsApiException(status,"rapidLookupUnverified","WPS rapid lookup unavailable; object upload not started");
        Map<String,Object> payload=raw;
        if(result instanceof Map<?,?>){
            if(outerFields)throw new WpsApiException(status,"rapidLookupUnverified","WPS rapid response ambiguous; object upload not started");
            payload=Json.map(result);
        }
        Object store=payload.get("store"),etag=payload.get("etag"),key=payload.get("key");
        if(!(store instanceof String ss)||!(etag instanceof String ee)||!(key instanceof String kk)||
                ss.isEmpty()||ss.length()>8192||ee.isEmpty()||ee.length()>8192||kk.isEmpty()||kk.length()>8192)
            throw new WpsApiException(status,"rapidLookupUnverified","WPS rapid hit identity unavailable; object upload not started");
        String normalized=Checksums.normalizeEtag(ee);
        if(normalized.isEmpty())throw new WpsApiException(status,"rapidLookupUnverified","WPS rapid hit identity unavailable; object upload not started");
        return Optional.of(new WpsRapidUpload(ss,normalized,kk));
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
        WpsResponseContracts.verifyUpdate(getMetadataObject(existing.id()),existing);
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
                                    Checksums.Digests digests, byte[] bytes, HeldUploadSource held, WpsFile existing) {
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
        HttpRequest.BodyPublisher payload;
        if(held!=null){
            try{
                var fileBody=held.publisher();
                payload=multipart?streamMultipart(formData,"file",name,fileBody,boundary):fileBody;
            }catch(IOException e){throw new Wps365Exception("Held upload source changed before storage request",e);}
        }else{
            payload=multipart?snapshotMultipart(formData,"file",name,bytes,boundary)
                    :HttpRequest.BodyPublishers.ofByteArray(bytes);
        }
        URI target = held!=null?HeldStoragePolicy.target(uploadUrl,config.driveBase()):URI.create(uploadUrl);
        HttpRequest.Builder rb = HttpRequest.newBuilder(target).timeout(config.downloadTimeout());
        String contentType = "application/octet-stream";
        if (multipart) contentType = "multipart/form-data; boundary=" + boundary;
        if (headers != null) {
            for (Map.Entry<String, Object> e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase("content-length")) continue;
                if(held!=null&&HeldStoragePolicy.prohibitedHeader(e.getKey()))
                    throw new Wps365Exception("Held storage ticket contains a prohibited session header");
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
        rb.method(method, payload);
        HttpResponse<byte[]> response;
        if(held!=null){
            try{response=heldStorageHttp.send(rb.build(),WpsControlResponse.handler());held.requireVerified();}
            catch(InterruptedException e){Thread.currentThread().interrupt();throw new Wps365Exception("Interrupted held storage request",e);}
            catch(IOException e){throw new Wps365Exception("Held storage request or byte verification failed; no commit was issued",e);}
        }else response=sendRaw(rb.build());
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
        return postCommit(commit, groupId, parentId, name, size, digests.sha1(), existing);
    }

    private static HttpRequest.BodyPublisher streamMultipart(Map<String,Object> formData,String fileField,String filename,
                                                              HttpRequest.BodyPublisher fileBody,String boundary){
        try{
            ByteArrayOutputStream prefix=new ByteArrayOutputStream(4096);
            for(Map.Entry<String,Object> e:formData.entrySet()){
                prefix.write(("--"+boundary+"\r\n").getBytes(StandardCharsets.UTF_8));
                prefix.write(("Content-Disposition: form-data; name=\""+e.getKey().replace("\"","%22")+"\"\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                prefix.write(String.valueOf(e.getValue()).getBytes(StandardCharsets.UTF_8));prefix.write("\r\n".getBytes(StandardCharsets.UTF_8));
            }
            prefix.write(("--"+boundary+"\r\n").getBytes(StandardCharsets.UTF_8));
            String safe=filename.replace("\"","%22").replace("\r","").replace("\n","");
            prefix.write(("Content-Disposition: form-data; name=\""+fileField+"\"; filename=\""+safe+"\"\r\n").getBytes(StandardCharsets.UTF_8));
            prefix.write("Content-Type: application/octet-stream\r\n\r\n".getBytes(StandardCharsets.UTF_8));
            byte[] suffix=("\r\n--"+boundary+"--\r\n").getBytes(StandardCharsets.UTF_8);
            return HttpRequest.BodyPublishers.concat(HttpRequest.BodyPublishers.ofByteArray(prefix.toByteArray()),fileBody,HttpRequest.BodyPublishers.ofByteArray(suffix));
        }catch(IOException e){throw new Wps365Exception("Cannot frame held multipart request",e);}
    }

    // The byte-array compatibility path previously materialized two complete
    // multipart bodies. Keep one private snapshot at the same construction
    // boundary (caller-owned arrays remain mutable), and concatenate only the
    // small framing bytes. Repeatable publisher and exact wire length remain.
    private static HttpRequest.BodyPublisher snapshotMultipart(Map<String,Object> formData,String fileField,
                                                                 String filename,byte[] bytes,String boundary){
        byte[] snapshot=bytes.clone();
        return streamMultipart(formData,fileField,filename,HttpRequest.BodyPublishers.ofByteArray(snapshot),boundary);
    }

    // Private historical framing reference for exact local allocation/bytes regression.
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

    private WpsFile postCommit(Map<String, Object> body, long groupId, long parentId, String name, long size,
                               String expectedSha1, WpsFile existing) {
        Map<String, Object> response = sendJson("POST", config.driveBase() + "/api/v5/files/file", Map.of(), body,Map.of(),true);
        WpsResponseContracts.CommitIdentity identity = WpsResponseContracts.commitIdentity(response);
        WpsResponseContracts.verify(identity, groupId, parentId, name, size, expectedSha1, existing);
        // Native FileInfo does not guarantee all scope/byte fields. The actual
        // positive committed ID and version are mandatory. Obtain any missing
        // evidence from that exact stable ID, never a same-name listing.
        if (identity.needsMetadata()) {
            Map<String,Object> metadata = getMetadataObject(identity.id());
            WpsResponseContracts.CommitIdentity verified = WpsResponseContracts.commitIdentity(Json.obj("fileinfo",metadata));
            WpsResponseContracts.verify(verified, groupId, parentId, name, size, expectedSha1, existing);
            if (verified.id() != identity.id() || verified.version() != identity.version())
                throw new WpsApiException(200, "commitResponseUnverified",
                        "WPS committed revision changed before metadata verification; remote outcome unverified");
            identity = verified;
        }
        return WpsResponseContracts.confirmedFile(identity);
    }

    // ------------------------------------------------------ native block upload

    private WpsFile blockUpload(long groupId, long parentId, String name, Path source, byte[] content,
                                long size, Checksums.Digests digests, HeldUploadSource held) {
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
        maxParts = Math.min(maxParts, 10_000L);
        if(size<=0||minPart>maxPart)throw new Wps365Exception("WPS block limits are inconsistent");
        long partSize = config.blockPartSize() > 0 ? config.blockPartSize() : Math.max(minPart, 10L * 1024 * 1024);
        partSize = Math.max(minPart, Math.min(maxPart, partSize));
        long count = 1+(size-1)/partSize;
        if (count > maxParts) {
            partSize = Math.max(minPart, Math.min(maxPart, 1+(size-1)/maxParts));
            count = 1+(size-1)/partSize;
        }
        if (partSize <= 0 || count < 1 || count > maxParts || count > 10_000 || (held==null&&partSize > Integer.MAX_VALUE-8L)) {
            throw new Wps365Exception("WPS block limits are unusable: partSize=" + partSize + ", parts=" + count + ", max=" + maxParts);
        }
        HeldUploadSource.BlockSequence sequence;
        try{sequence=held==null?null:held.blockSequence();}
        catch(IOException e){throw new Wps365Exception("Cannot begin held block sequence",e);}
        List<Object> partInfos = new ArrayList<>();
        long lastLen = 0;
        for (long part = 1; part <= count; part++) {
            long offset = (part - 1) * partSize;
            long len = Math.min(partSize, size - offset);
            lastLen = len;
            byte[] data = sequence==null?readPart(source, content, offset, len):null;
            HeldUploadSource.BlockSequence.BlockPart heldPart;
            try{heldPart=sequence==null?null:sequence.part(offset,len);}
            catch(IOException e){throw new Wps365Exception("Cannot prepare held block part",e);}
            String md5 = heldPart==null?Checksums.md5Hex(data):heldPart.md5();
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
            StorageResponse partResponse;
            try{
                partResponse=heldPart==null?executeTicket(ticket,data):executeHeldBlockTicket(ticket,heldPart.publisher(),false);
                if(heldPart!=null)sequence.accept(heldPart);
            }catch(IOException e){throw new Wps365Exception("Held block part was not verified; no merge was issued",e);}
            String etag = Checksums.normalizeEtag(partResponse.headers().firstValue("ETag").orElse(""));
            if (etag.isEmpty()) etag = Checksums.normalizeEtag(resolveArg(Json.string(responseSpec, "args_etag"), null, partResponse.headers()));
            if (etag.isEmpty()) throw new Wps365Exception("WPS block part " + part + " returned no ETag");
            partInfos.add(Json.obj("part_number", part, "etag", etag, "md5", md5));
        }
        if(sequence!=null)try{sequence.requireVerified();}
        catch(IOException e){throw new Wps365Exception("Held block sequence was not verified; no merge was issued",e);}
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
        StorageResponse mergeResponse=sequence==null?executeTicket(mergeTicket,new byte[0]):executeHeldBlockTicket(mergeTicket,null,true);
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
        return postCommit(commit, groupId, parentId, name, size, digests.sha1(), null);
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

    /** Held block parts and merge acknowledgements use the isolated storage client. */
    private StorageResponse executeHeldBlockTicket(Map<String,Object> ticket,HttpRequest.BodyPublisher source,boolean merge){
        String url=Json.string(ticket,"url");
        URI target=HeldStoragePolicy.target(url,config.driveBase());
        String method=Json.string(ticket,"method").trim().toUpperCase(java.util.Locale.ROOT);
        if(method.isEmpty())method="PUT";
        if((!merge&&!method.equals("PUT"))||(merge&&!method.equals("PUT")&&!method.equals("POST")))
            throw new Wps365Exception("Unsupported held block storage method");
        Map<String,Object> req=Json.map(ticket.get("request"));
        Map<String,Object> headers=req==null?null:Json.map(req.get("headers"));
        if(!merge&&req!=null&&req.containsKey("body_data"))
            throw new Wps365Exception("Held block ticket cannot replace source bytes");
        if(merge){
            Object value=req==null?null:req.get("body_data");
            if(value!=null&&!(value instanceof String))throw new Wps365Exception("Invalid held block merge body");
            byte[] body=value==null?new byte[0]:((String)value).getBytes(StandardCharsets.UTF_8);
            var once=new java.util.concurrent.atomic.AtomicBoolean();
            source=body.length==0?HttpRequest.BodyPublishers.noBody():HttpRequest.BodyPublishers.fromPublisher(HttpRequest.BodyPublishers.ofInputStream(
                ()->once.compareAndSet(false,true)?new java.io.ByteArrayInputStream(body):null),body.length);
        }
        HttpRequest.Builder rb=HttpRequest.newBuilder(target).timeout(config.downloadTimeout());
        boolean hasUa=false;
        if(headers!=null)for(var e:headers.entrySet()){
            if(e.getKey().equalsIgnoreCase("content-length"))continue;
            if(HeldStoragePolicy.prohibitedHeader(e.getKey()))throw new Wps365Exception("Held block ticket contains prohibited session header");
            if(e.getValue()!=null){rb.header(e.getKey(),String.valueOf(e.getValue()));if(e.getKey().equalsIgnoreCase("user-agent"))hasUa=true;}
        }
        if(!hasUa)rb.header("User-Agent",config.userAgent());
        HttpResponse<byte[]> response;
        try{response=heldStorageHttp.send(rb.method(method,source).build(),WpsControlResponse.handler());}
        catch(InterruptedException e){Thread.currentThread().interrupt();throw new Wps365Exception("Interrupted held block storage request",e);}
        catch(IOException e){throw new Wps365Exception("Held block storage request unverified",e);}
        Map<String,Object> responseSpec=Json.map(ticket.get("response"));
        if(!expectedStatus(responseSpec==null?Map.of():responseSpec,response.statusCode()))
            throw new Wps365Exception("Held block storage request rejected");
        return new StorageResponse(response.statusCode(),response.headers(),response.body());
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
