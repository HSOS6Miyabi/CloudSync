package com.cloudsync.wps.auth;

import com.cloudsync.wps.NwafuLoginException;
import com.cloudsync.wps.Wps365Exception;
import com.cloudsync.wps.internal.CookieJar;
import com.cloudsync.wps.internal.Json;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-HTTP NWAFU campus SSO → WPS login client.
 *
 * <p>Implements the browserless flow from {@code nwafu-login-spec}: WPS
 * 专属账号 initiation ({@code company_code=nwafu}) → university CAS page →
 * AES-128-CBC encrypted password (the CAS {@code encrypt.js} scheme) → MFA
 * OTP tab switch → RFC 6238 TOTP submission → CAS service ticket →
 * {@code verify_active} ({@code ssid}) → account selection → WPS
 * {@code passport/secure/api/login} → {@code islogin} verification.
 *
 * <p>No browser, JavaScript engine, Geetest or ECDSA device signature is
 * required. The jigsaw slider ({@code captchaSwitch=2}) is solved in-process;
 * the legacy 4-character image captcha ({@code captchaSwitch=1}) is passed to
 * the bundled one-shot native ONNX Runtime YOLO helper via
 * {@link NwafuImageCaptcha} (no Python required for the native executable).
 * The password/TOTP secret/cookie values are never logged or included
 * in exception messages. Each 30-second TOTP code is treated as single-use:
 * before a code is submitted the client waits for a safe window, and before a
 * later login/re-login it waits for a counter newer than the last accepted one
 * (important because CAS accepts an accepted code only once).
 *
 * <p>For normal SDK use configure {@link com.cloudsync.wps.Wps365Config} with
 * credentials instead of calling this class directly; {@code Wps365Client} then
 * logs in lazily when the cookie is missing, falls back to re-login when WPS
 * grant-token renewal fails, and retries an auth-failed API request once.
 */
public final class NwafuLoginClient {
    private static final String AES_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678";
    private static final int TOTP_STEP_SECONDS = 30;
    private static final int MAX_REDIRECTS = 8;
    private static final int MAX_PASSWORD_ATTEMPTS = 3;
    private static final Pattern INPUT_TAG = Pattern.compile("(?is)<input\\b[^>]*>");
    private static final Pattern ATTRIBUTE = Pattern.compile(
            "(?is)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')");
    private static final Pattern PASSWORD_FORM = Pattern.compile(
            "(?is)<form\\b[^>]*\\bid\\s*=\\s*[\"']pwdFromId[\"'][^>]*>(.*?)</form>");
    private static final Pattern SCRIPT_START = Pattern.compile("(?is)<script\\b[^>]*>");
    private static final Pattern SCRIPT_END = Pattern.compile("(?is)</script>");
    private static final Pattern ERROR_TIP = Pattern.compile(
            "(?is)<span\\b[^>]*\\bid\\s*=\\s*[\"']showErrorTip[\"'][^>]*>(.*?)</span>\\s*(?:</span>|</div>)");
    private static final Pattern ERROR_TIP_ANY = Pattern.compile(
            "(?is)<(span|div|p)\\b[^>]*(?:id|class)\\s*=\\s*[\"'][^\"']*showErrorTip[^\"']*[\"'][^>]*>(.*?)</\\1>");
    private static final SecureRandom RANDOM = new SecureRandom();

    private final NwafuLoginOptions options;
    private final HttpClient http;
    private final Object loginLock = new Object();
    private long lastAcceptedOtpCounter = Long.MIN_VALUE;
    // Within one JVM, share the last accepted TOTP counter per campus account so
    // a new client instance (e.g. after session-file reuse) does not immediately
    // resubmit a code the same 30-second window already consumed. Across
    // processes the retry-after-next-window path still handles a consumed code.
    private static final Map<String, Long> LAST_ACCEPTED_TOTP_BY_ACCOUNT = new ConcurrentHashMap<>();

    private enum Role { AUTH, WPS }

    private record HttpResult(int status, HttpHeaders headers, byte[] body, String url) {
        String text() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    public NwafuLoginClient() {
        this(NwafuLoginOptions.defaults());
    }

    public NwafuLoginClient(NwafuLoginOptions options) {
        if (options == null) throw new IllegalArgumentException("options is required");
        this.options = options;
        this.http = HttpClient.newBuilder()
                .connectTimeout(options.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public NwafuLoginOptions options() {
        return options;
    }

    /** Clear the in-process single-use TOTP replay cache; intended for tests. */
    public static void resetTotpReplayCacheForTests() {
        LAST_ACCEPTED_TOTP_BY_ACCOUNT.clear();
    }

    /** Sign in with the given campus credentials and return the issued WPS Cookie header. */
    public NwafuSession login(NwafuCredentials credentials) {
        if (credentials == null) throw new IllegalArgumentException("credentials is required");
        synchronized (loginLock) {
            return loginLocked(credentials);
        }
    }

    public NwafuSession login(String username, String password, String totpSecret) {
        return login(new NwafuCredentials(username, password, totpSecret));
    }

    private NwafuSession loginLocked(NwafuCredentials credentials) {
        Browser browser = new Browser();
        // 1. WPS SSO initiation ("专属账号" -> nwafu).
        browser.getFollow(Role.WPS, options.accountBase() + "/", Map.of(), 5);
        String cb = options.accountBase() + "/v1/verifycallbackapp?lt=applogin&cb=";
        Map<String, String> oauthQuery = new LinkedHashMap<>();
        oauthQuery.put("action", "verify");
        oauthQuery.put("utype", "plus");
        oauthQuery.put("lt", "applogin");
        oauthQuery.put("keeponline", "1");
        oauthQuery.put("company_code", "nwafu");
        oauthQuery.put("cb", cb);
        HttpResult oauth = browser.get(Role.WPS, appendQuery(options.accountBase() + "/p/oauth/url", oauthQuery),
                Map.of(), 0);
        Map<String, Object> oauthJson = parseJsonObject(oauth, "WPS oauth/url");
        if (oauth.status() != 200 || !"ok".equals(Json.string(oauthJson, "result"))) {
            throw fail("WPS oauth/url failed (HTTP " + oauth.status() + ", result="
                    + Json.string(oauthJson, "result", "msg") + ")");
        }
        String loginUrl = Json.string(oauthJson, "url");
        if (loginUrl.isEmpty()) throw fail("WPS oauth/url did not return a login URL");

        // 2. Fetch the campus CAS password page. The password form, execution
        // token, pwdEncryptSalt and slider-captcha state all belong to this
        // session. After any failed POST CAS rotates execution/salt and
        // returns the refreshed form in its 401 body, so retries re-parse it.
        // The jigsaw slider (captchaSwitch=2) and the legacy image captcha
        // (captchaSwitch=1, via the native YOLO hook) are solved automatically;
        // the bounded loop mirrors the Rust SDK and never retries a plain
        // wrong-username/password error (to conserve the bad-credential budget).
        HttpResult loginPage = browser.getFollow(Role.AUTH, loginUrl, Map.of(), MAX_REDIRECTS);
        requirePageOk(loginPage, "CAS login page");
        String loginPageUrl = loginPage.url();
        String currentHtml = loginPage.text();
        // NWAFU_CAPTCHA_FORCE=1 (or forceCaptcha(true)) solves a slider even
        // when checkNeedCaptcha says false; useful for self-tests and when a
        // proxy/cache hides the state. A captcha-rejected password POST also
        // sets this for the retry on the refreshed form.
        boolean forceCaptcha = options.forceCaptcha();
        boolean passwordAccepted = false;
        String location = "";
        // Slider login keeps the fixed 3-attempt password budget. The image
        // flow has no server-side verification endpoint (the password POST is
        // what checks the answer), so its fresh-image retries are bounded by
        // the existing configurable captcha budget, sliderMaxAttempts.
        int maxPasswordAttempts = MAX_PASSWORD_ATTEMPTS;
        for (int attempt = 1; attempt <= maxPasswordAttempts; attempt++) {
            Matcher formMatcher = PASSWORD_FORM.matcher(currentHtml);
            if (!formMatcher.find()) {
                throw fail("CAS password form pwdFromId not found; page changed or a risk challenge was shown"
                        + freezeHint(currentHtml));
            }
            String formHtml = formMatcher.group(1);
            Map<String, String> executionInput = findInput(formHtml, "name", "execution");
            Map<String, String> saltInput = findInput(formHtml, "id", "pwdEncryptSalt");
            if (saltInput == null) saltInput = findInput(currentHtml, "id", "pwdEncryptSalt");
            if (executionInput == null) throw fail("CAS password form is missing execution");
            if (saltInput == null) throw fail("CAS password form is missing pwdEncryptSalt");
            String execution = executionInput.getOrDefault("value", "");
            Map<String, String> ltInput = findInput(formHtml, "name", "lt");
            String lt = ltInput == null ? "" : ltInput.getOrDefault("value", "");
            String salt = saltInput.getOrDefault("value", "");
            String encryptedPassword = encryptCasPassword(credentials.password(), salt);

            // checkNeedCaptcha is only a best-effort hint: a transient HTTP/JSON
            // failure degrades to "no captcha known" and the password POST's
            // response decides. A clear wrong-credential error is never retried.
            Boolean precheck = checkNeedCaptcha(browser, credentials.username(), loginPageUrl);
            boolean precheckFailed = precheck == null;
            boolean needsCaptcha = forceCaptcha || Boolean.TRUE.equals(precheck);
            int captchaSwitch = NwafuImageCaptcha.parseSwitch(currentHtml);
            String captchaAnswer = "";
            if (needsCaptcha) {
                if (captchaSwitch == 1) {
                    maxPasswordAttempts = Math.max(attempt, options.sliderMaxAttempts());
                    captchaAnswer = solveImageCaptcha(browser, loginPageUrl);
                } else {
                    if (!options.solveSliderCaptcha()) {
                        throw fail("NWAFU CAS requires a slider captcha but automatic solving is disabled "
                                + "(NwafuLoginOptions.solveSliderCaptcha=false or NWAFU_CAPTCHA_SLIDER=off)");
                    }
                    solveSliderCaptcha(browser, loginPageUrl);
                }
            }

            // 3. Submit the encrypted password; expect a 302 to the MFA page.
            Map<String, String> passwordForm = new LinkedHashMap<>();
            passwordForm.put("_eventId", "submit");
            passwordForm.put("username", credentials.username().trim());
            passwordForm.put("password", encryptedPassword);
            passwordForm.put("captcha", captchaAnswer);
            passwordForm.put("cllt", "userNameLogin");
            passwordForm.put("dllt", "generalLogin");
            passwordForm.put("lt", lt);
            passwordForm.put("execution", execution);
            HttpResult posted = browser.postForm(Role.AUTH, options.authBase() + "/authserver/login", passwordForm,
                    Map.of("Referer", loginPageUrl, "Origin", options.authBase()));
            String redirect = posted.headers().firstValue("Location").orElse("");
            if (posted.status() == 302 && redirect.contains("reAuthLoginView")) {
                location = redirect;
                passwordAccepted = true;
                break;
            }
            String body = posted.text();
            String casError = extractCasError(body);
            if (casError.isEmpty()) casError = "HTTP " + posted.status();
            boolean refreshedForm = body.contains("pwdFromId");
            if (shouldRetryWithCaptcha(attempt, maxPasswordAttempts, refreshedForm, precheckFailed, casError)) {
                if (options.captchaTrace()) {
                    System.err.println("[nwafu-captcha] password POST rejected (" + casError
                            + "); retrying with forced " + (captchaSwitch == 1 ? "image" : "slider") + " solve");
                }
                currentHtml = body;
                forceCaptcha = true;
                continue;
            }
            String hint = freezeHint(body);
            if (hint.isEmpty() && casError.startsWith("HTTP ")) {
                String page = visibleText(body);
                if (!page.isEmpty()) hint = " " + abbreviate(page, 300);
            }
            throw fail("CAS password login failed (HTTP " + posted.status() + ", attempt " + attempt + "/"
                    + maxPasswordAttempts + "): " + casError + hint);
        }
        if (!passwordAccepted) {
            throw fail("CAS password login failed after " + maxPasswordAttempts + " attempts");
        }
        String reauthUrl = resolve(options.authBase() + "/authserver/login", location);

        // 4. MFA page: switch to OTP (10) when the default is WeChat (8).
        HttpResult mfa = browser.getFollow(Role.AUTH, reauthUrl, Map.of(), MAX_REDIRECTS);
        requirePageOk(mfa, "CAS MFA page");
        Map<String, Object> params = extractJsonAfter(mfa.text(), "var reAuthParams = ");
        if (params == null) throw fail("reAuthParams not found on CAS MFA page");
        String sleep = Json.string(params, "isSleepAccount");
        if (!sleep.isEmpty() && !"0".equals(sleep)) throw fail("unexpected isSleepAccount=" + sleep + " on CAS MFA page");
        String service = Json.string(params, "service");
        if (service.isEmpty()) throw fail("CAS reAuthParams has no service");
        String isMultifactor = Json.string(params, "isMultifactor");
        if (isMultifactor.isEmpty()) isMultifactor = "true";
        String reAuthType = Json.string(params, "reAuthType");
        if (!"10".equals(reAuthType)) {
            Map<String, String> switchForm = new LinkedHashMap<>();
            switchForm.put("isMultifactor", isMultifactor);
            switchForm.put("reAuthType", "10");
            switchForm.put("service", service);
            HttpResult sw = browser.postForm(Role.AUTH, options.authBase() + "/authserver/reAuthCheck/changeReAuthType.do",
                    switchForm, ajaxHeaders(mfa.url()));
            Map<String, Object> swJson = tryParseObject(sw.text());
            String code = swJson == null ? "" : Json.string(swJson, "code");
            if (sw.status() != 200 || !"1".equals(code)) {
                throw fail("CAS changeReAuthType to OTP failed (HTTP " + sw.status() + ")");
            }
        }

        // 5. TOTP submission. Codes are single-use per 30 s step: wait for a safe
        // window, never reuse the last accepted counter, and on rejection wait
        // for a fresh window before trying another code.
        long now = options.clockSeconds().getAsLong();
        long remaining = TOTP_STEP_SECONDS - Math.floorMod(now, TOTP_STEP_SECONDS);
        if (remaining < options.minWindowRemainingSeconds()) {
            sleep(remaining + 1);
            now = options.clockSeconds().getAsLong();
        }
        int offset = options.totpOffset();
        boolean otpAccepted = false;
        String lastOtpText = "";
        for (int attempt = 1; attempt <= options.maxOtpAttempts(); attempt++) {
            long counter = Math.floorDiv(now, TOTP_STEP_SECONDS) + offset;
            long shared = LAST_ACCEPTED_TOTP_BY_ACCOUNT.getOrDefault(credentials.username(), Long.MIN_VALUE);
            long lastUsed = Math.max(lastAcceptedOtpCounter, shared);
            for (int waitRound = 0; waitRound < 2 && counter <= lastUsed; waitRound++) {
                sleep(TOTP_STEP_SECONDS - Math.floorMod(now, TOTP_STEP_SECONDS) + 1);
                now = options.clockSeconds().getAsLong();
                counter = Math.floorDiv(now, TOTP_STEP_SECONDS) + offset;
            }
            if (counter < 0) counter = 0;
            String otp = totpCode(credentials.totpSecret(), now, offset);
            Map<String, String> otpForm = new LinkedHashMap<>();
            otpForm.put("service", service);
            otpForm.put("reAuthType", "10");
            otpForm.put("isMultifactor", isMultifactor);
            otpForm.put("password", "");
            otpForm.put("dynamicCode", "");
            otpForm.put("uuid", "");
            otpForm.put("answer1", "");
            otpForm.put("answer2", "");
            otpForm.put("otpCode", otp);
            otpForm.put("skipTmpReAuth", "false");
            HttpResult otpResp = browser.postForm(Role.AUTH, options.authBase() + "/authserver/reAuthCheck/reAuthSubmit.do",
                    otpForm, ajaxHeaders(mfa.url()));
            lastOtpText = otpResp.text();
            if (otpResp.status() == 200 && lastOtpText.contains("reAuth_success")) {
                lastAcceptedOtpCounter = counter;
                LAST_ACCEPTED_TOTP_BY_ACCOUNT.merge(credentials.username(), counter, Math::max);
                otpAccepted = true;
                break;
            }
            if (attempt < options.maxOtpAttempts()) {
                sleep(TOTP_STEP_SECONDS - Math.floorMod(now, TOTP_STEP_SECONDS) + 1);
                now = options.clockSeconds().getAsLong();
            }
        }
        if (!otpAccepted) {
            Map<String, Object> otpJson = tryParseObject(lastOtpText);
            String msg = otpJson == null ? abbreviate(lastOtpText, 160) : Json.string(otpJson, "msg", "code");
            throw fail("NWAFU TOTP code was rejected" + (msg.isEmpty() ? "" : ": " + msg));
        }

        // 6. CAS service ticket -> WPS SSO callback page.
        HttpResult ticketResp = browser.get(Role.AUTH,
                options.authBase() + "/authserver/login?service=" + formEncode(service), Map.of(), 0);
        String ticketLoc = ticketResp.headers().firstValue("Location").orElse("");
        if (ticketResp.status() != 302 || !ticketLoc.contains("/permit/ssoafterlogin.html")) {
            throw fail("CAS did not issue a service ticket (HTTP " + ticketResp.status() + ")");
        }
        String callback = resolve(options.authBase() + "/authserver/login", ticketLoc);
        browser.getFollow(Role.WPS, callback, Map.of(), MAX_REDIRECTS);
        Map<String, String> callbackQuery = parseQuery(URI.create(callback).getRawQuery());

        // 7. Exchange the ticket with WPS verify_active. The CSRF token is
        // generated client-side (as common.getCsrftoken() does) and stored in
        // the .wps.cn cookie jar.
        String csrf = randomChars(32);
        browser.wpsCookies.merge(List.of("csrf=" + csrf + "; Path=/"));
        Map<String, String> verifyForm = new LinkedHashMap<>(callbackQuery);
        verifyForm.put("csrfmiddlewaretoken", csrf);
        HttpResult verify = browser.postForm(Role.WPS, options.accountBase() + "/api/v4/oauth/plus/verify_active",
                verifyForm, Map.of("Referer", callback, "Origin", options.accountBase(),
                        "X-CSRFToken", csrf, "X-Requested-With", "XMLHttpRequest"));
        Map<String, Object> verifyJson = parseJsonObject(verify, "verify_active");
        String ssid = Json.string(verifyJson, "ssid");
        if (verify.status() != 200 || !"ok".equals(Json.string(verifyJson, "result")) || ssid.isEmpty()) {
            String msg = Json.string(verifyJson, "msg");
            throw fail("WPS verify_active failed (HTTP " + verify.status() + ")"
                    + (msg.isEmpty() ? "" : ": " + msg));
        }

        // 8. Resolve the single/default WPS account returned for this SSO login.
        String chooseReferer = options.accountBase() + "/v1/chooseaccount?ssid=" + formEncode(ssid);
        HttpResult usersResp = browser.get(Role.WPS, appendQuery(options.accountBase() + "/api/v3/login/users",
                orderedMap("ssid", ssid, "filter_rule", "normal", "check_rule", "second_phone")),
                Map.of("Referer", chooseReferer), 0);
        Map<String, Object> usersJson = parseJsonObject(usersResp, "login/users");
        List<Object> users = Json.list(usersJson, "users");
        if (usersResp.status() != 200 || !"ok".equals(Json.string(usersJson, "result")) || users.isEmpty()) {
            String msg = Json.string(usersJson, "msg");
            throw fail("WPS login/users failed (HTTP " + usersResp.status() + ")"
                    + (msg.isEmpty() ? "" : ": " + msg));
        }
        Map<String, Object> chosen = null;
        for (Object o : users) {
            Map<String, Object> u = Json.map(o);
            if (u != null && Json.bool(u, "default_select")) {
                chosen = u;
                break;
            }
        }
        if (chosen == null) chosen = Json.map(users.get(0));
        if (chosen == null) throw fail("WPS login/users returned no account objects");
        long chosenUserId = Json.longValue(chosen, "userid", "user_id");
        if (chosenUserId == 0) throw fail("WPS login/users response has no userid");
        String displayName = Json.string(chosen, "nickname", "name");

        // 9. Final session issuance. slv:"none" is accepted by WPS; no device
        // ECDSA signature is needed for this flow.
        Map<String, Object> loginBody = new LinkedHashMap<>();
        loginBody.put("user_ids", List.of(chosenUserId));
        loginBody.put("ssid", ssid);
        loginBody.put("from", callbackQuery.getOrDefault("from", ""));
        loginBody.put("page", callbackQuery.getOrDefault("logintype", "applogin"));
        loginBody.put("append_only", false);
        loginBody.put("slv", "none");
        HttpResult loggedIn = browser.postJson(Role.WPS, options.accountBase() + "/passport/secure/api/login",
                Json.stringify(loginBody), Map.of("Origin", options.accountBase(), "Referer", chooseReferer,
                        "X-CSRFToken", csrf, "X-Requested-With", "XMLHttpRequest"));
        Map<String, Object> loginJson = parseJsonObject(loggedIn, "passport login");
        if (loggedIn.status() != 200 || !"ok".equals(Json.string(loginJson, "result"))) {
            String msg = Json.string(loginJson, "msg");
            throw fail("WPS passport login failed (HTTP " + loggedIn.status() + ")"
                    + (msg.isEmpty() ? "" : ": " + msg));
        }

        // 10. Verify the newly issued .wps.cn session.
        HttpResult islogin = browser.get(Role.WPS, options.accountBase() + "/api/v3/islogin", Map.of(), 0);
        Map<String, Object> isloginJson = parseJsonObject(islogin, "islogin");
        if (islogin.status() != 200 || !"ok".equals(Json.string(isloginJson, "result"))) {
            throw fail("WPS islogin verification failed after login (HTTP " + islogin.status() + ")");
        }
        Map<String, String> wpsMap = browser.wpsCookies.asMap();
        if (!wpsMap.containsKey("wps_sid") || !wpsMap.containsKey("kso_sid")) {
            throw fail("WPS login did not issue required wps_sid/kso_sid cookies");
        }
        long userId = Json.longValue(isloginJson, "userid", "user_id");
        long companyId = Json.longValue(isloginJson, "companyid", "company_id");
        return new NwafuSession(browser.wpsCookies.header(), displayName,
                userId == 0 ? chosenUserId : userId, companyId);
    }

    // ------------------------------------------------------------ session

    private final class Browser {
        final CookieJar authCookies = CookieJar.parse("");
        final CookieJar wpsCookies = CookieJar.parse("");

        HttpResult get(Role role, String url, Map<String, String> headers, int follow) {
            if (follow > 0) return getFollow(role, url, headers, follow);
            return exchange("GET", role, url, null, null, headers);
        }

        HttpResult getFollow(Role role, String url, Map<String, String> headers, int maxHops) {
            String current = url;
            for (int hop = 0; hop <= maxHops; hop++) {
                HttpResult r = exchange("GET", role, current, null, null, headers);
                if (r.status() >= 300 && r.status() < 400) {
                    String loc = r.headers().firstValue("Location").orElse("");
                    if (loc.isEmpty()) throw fail("NWAFU redirect without Location from " + sanitizeUrl(current));
                    current = resolve(current, loc);
                    continue;
                }
                return new HttpResult(r.status(), r.headers(), r.body(), current);
            }
            throw fail("NWAFU login exceeded redirect limit");
        }

        HttpResult postForm(Role role, String url, Map<String, String> form, Map<String, String> headers) {
            return exchange("POST", role, url, formEncodePairs(form).getBytes(StandardCharsets.UTF_8),
                    "application/x-www-form-urlencoded", headers);
        }

        HttpResult postJson(Role role, String url, String json, Map<String, String> headers) {
            return exchange("POST", role, url, json.getBytes(StandardCharsets.UTF_8), "application/json", headers);
        }

        private HttpResult exchange(String method, Role role, String url, byte[] body, String contentType,
                                    Map<String, String> headers) {
            HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(url))
                    .timeout(options.requestTimeout())
                    .header("User-Agent", options.userAgent())
                    .header("Accept-Language", "zh-CN,zh;q=0.9");
            CookieJar jar = role == Role.AUTH ? authCookies : wpsCookies;
            String cookie = jar.header();
            if (!cookie.isEmpty()) rb.header("Cookie", cookie);
            for (Map.Entry<String, String> e : headers.entrySet()) {
                if (e.getValue() != null) rb.header(e.getKey(), e.getValue());
            }
            if (contentType != null) rb.header("Content-Type", contentType);
            if ("GET".equals(method)) rb.GET();
            else rb.POST(HttpRequest.BodyPublishers.ofByteArray(body == null ? new byte[0] : body));
            HttpResponse<byte[]> response;
            try {
                response = http.send(rb.build(), HttpResponse.BodyHandlers.ofByteArray());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw fail("Interrupted during NWAFU login HTTP request");
            } catch (IOException e) {
                throw new NwafuLoginException("NWAFU login HTTP request failed: " + e.getMessage(), e);
            }
            jar.merge(response.headers().allValues("Set-Cookie"));
            return new HttpResult(response.statusCode(), response.headers(), response.body(), url);
        }
    }

    // ------------------------------------------------------------ crypto

    /**
     * Replicate CAS {@code encrypt.js encryptPassword}: AES-128-CBC with PKCS#7
     * padding, key = trimmed 16-char pwdEncryptSalt (UTF-8), random 16-char IV,
     * plaintext = randomString(64) + clear password, output standard Base64.
     */
    public static String encryptCasPassword(String password, String salt) {
        if (password == null) throw new IllegalArgumentException("password is required");
        try {
            byte[] key = (salt == null ? "" : salt.trim()).getBytes(StandardCharsets.UTF_8);
            if (key.length != 16) throw new NwafuLoginException("CAS pwdEncryptSalt must be 16 bytes");
            byte[] iv = randomChars(16).getBytes(StandardCharsets.US_ASCII);
            String plain = randomChars(64) + password;
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return Base64.getEncoder().encodeToString(cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8)));
        } catch (NwafuLoginException e) {
            throw e;
        } catch (Exception e) {
            throw new NwafuLoginException("CAS password encryption failed", e);
        }
    }

    /**
     * Decrypt helper for diagnostics/tests. The wire format is ciphertext only
     * (the random IV is not transmitted), so the helper uses the first ciphertext
     * block as CBC's IV for the remaining blocks: the returned plaintext is the
     * last 48 random prefix characters + password (the first 16-char block is
     * unverifiable without the IV, and the CAS suffix check does not need it).
     */
    public static String decryptCasPasswordForTest(String encryptedBase64, String salt) {
        try {
            byte[] raw = Base64.getDecoder().decode(encryptedBase64);
            if (raw.length < 32 || raw.length % 16 != 0) throw new IllegalArgumentException("invalid ciphertext length");
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(salt.trim().getBytes(StandardCharsets.UTF_8), "AES"),
                    new IvParameterSpec(raw, 0, 16));
            return new String(cipher.doFinal(raw, 16, raw.length - 16), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new NwafuLoginException("CAS password decryption failed", e);
        }
    }

    /** RFC 6238 TOTP (HMAC-SHA1, 30 s step, 6 digits) for {@code epochSeconds + offset windows}. */
    public static String totpCode(String base32Secret, long epochSeconds, int offset) {
        if (base32Secret == null || base32Secret.isBlank()) throw new NwafuLoginException("TOTP secret is empty");
        byte[] key = base32Decode(base32Secret);
        long counter = Math.floorDiv(epochSeconds, TOTP_STEP_SECONDS) + offset;
        if (counter < 0) counter = 0;
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] msg = new byte[8];
            long c = counter;
            for (int i = 7; i >= 0; i--) {
                msg[i] = (byte) (c & 0xff);
                c >>>= 8;
            }
            byte[] digest = mac.doFinal(msg);
            int at = digest[digest.length - 1] & 0x0f;
            int binary = ((digest[at] & 0x7f) << 24) | ((digest[at + 1] & 0xff) << 16)
                    | ((digest[at + 2] & 0xff) << 8) | (digest[at + 3] & 0xff);
            return String.format(Locale.ROOT, "%06d", binary % 1_000_000);
        } catch (Exception e) {
            throw new NwafuLoginException("TOTP computation failed", e);
        }
    }

    public static String totpCode(String base32Secret, long epochSeconds) {
        return totpCode(base32Secret, epochSeconds, 0);
    }

    private static byte[] base32Decode(String secret) {
        String cleaned = secret.trim().toUpperCase(Locale.ROOT).replace(" ", "").replace("-", "")
                .replace("=", "").replace("\t", "").replace("\r", "").replace("\n", "");
        if (cleaned.isEmpty()) throw new NwafuLoginException("TOTP secret is empty");
        final String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        long value = 0;
        int bits = 0;
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < cleaned.length(); i++) {
            int digit = alphabet.indexOf(cleaned.charAt(i));
            if (digit < 0) throw new NwafuLoginException("Invalid base32 character in TOTP secret");
            value = (value << 5) | digit;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.write((int) ((value >> bits) & 0xff));
            }
        }
        byte[] key = out.toByteArray();
        if (key.length == 0) throw new NwafuLoginException("Invalid base32 TOTP secret");
        return key;
    }

    private static String randomChars(int count) {
        StringBuilder sb = new StringBuilder(count);
        for (int i = 0; i < count; i++) sb.append(AES_CHARS.charAt(RANDOM.nextInt(AES_CHARS.length())));
        return sb.toString();
    }

    // ----------------------------------------------------- captcha solving

    /**
     * Fetch one fresh 80x30 image captcha on the shared CAS session and solve
     * it through the out-of-process native YOLO helper
     * ({@link NwafuImageCaptcha}). Must only be called when the page's
     * {@code captchaSwitch} is 1.
     */
    private String solveImageCaptcha(Browser browser, String referer) {
        return NwafuImageCaptcha.solve(options, () -> fetchImageCaptcha(browser, referer));
    }

    /** GET {@code getCaptcha.htl} with the current CAS cookies; the caller validates the JPEG bytes. */
    private byte[] fetchImageCaptcha(Browser browser, String referer) {
        HttpResult r = browser.get(Role.AUTH, options.authBase() + "/authserver/getCaptcha.htl",
                orderedMap("Referer", referer, "X-Requested-With", "XMLHttpRequest", "Accept", "image/*"), 0);
        if (r.status() != 200) {
            String snippet = abbreviate(visibleText(r.text()), 120);
            throw fail("NWAFU CAS getCaptcha failed (HTTP " + r.status() + ")"
                    + (snippet.isEmpty() ? "" : ": " + snippet));
        }
        return r.body();
    }

    /**
     * Best-effort {@code checkNeedCaptcha.htl} probe. Returns {@code true}/
     * {@code false} on a valid JSON response and {@code null} when the probe
     * failed transiently; callers must treat {@code null} as "not known to
     * need a captcha" and let the password POST decide (bounded forced retry).
     */
    private Boolean checkNeedCaptcha(Browser browser, String username, String referer) {
        String url = options.authBase() + "/authserver/checkNeedCaptcha.htl?username="
                + formEncode(username.trim()) + "&_=" + System.currentTimeMillis();
        Map<String, String> headers = orderedMap("Referer", referer,
                "X-Requested-With", "XMLHttpRequest",
                "Accept", "application/json, text/javascript, */*; q=0.01");
        try {
            HttpResult r = browser.get(Role.AUTH, url, headers, 0);
            if (r.status() / 100 != 2) {
                throw new NwafuLoginException("NWAFU checkNeedCaptcha failed (HTTP " + r.status() + ")");
            }
            Map<String, Object> json = tryParseObject(r.text());
            if (json == null) {
                throw new NwafuLoginException("decode NWAFU checkNeedCaptcha response (HTTP " + r.status() + ")");
            }
            return Json.bool(json, "isNeed", "isNeeded");
        } catch (RuntimeException e) {
            if (options.captchaTrace()) {
                System.err.println("[nwafu-captcha] checkNeedCaptcha unavailable; deferring to login response: "
                        + e.getMessage());
            }
            return null;
        }
    }

    /**
     * Whether a rejected password POST should be retried after a forced slider
     * solve on the refreshed form.
     *
     * <p>A captcha-worded error always retries; when {@code checkNeedCaptcha}
     * itself failed, ambiguous non-credential errors also retry. A clear
     * wrong-username/password error never retries, so the account's
     * bad-credential budget is not consumed by captcha automation.
     */
    private static boolean shouldRetryWithCaptcha(int attempt, int maxAttempts, boolean refreshedForm,
                                                  boolean precheckFailed, String error) {
        if (!refreshedForm || attempt >= maxAttempts) return false;
        String text = error == null ? "" : error;
        String lower = text.toLowerCase(Locale.ROOT);
        boolean captchaProblem = text.contains("验证码") || text.contains("动态码")
                || text.contains("滑块") || lower.contains("captcha");
        boolean wrongCredentials = text.contains("用户名或者密码有误")
                || text.contains("用户名或密码有误")
                || text.contains("用户名或密码错误")
                || text.contains("用户名或密码不正确")
                || text.contains("用户名不存在")
                || text.contains("账号或密码错误")
                || text.contains("账号或密码有误")
                || text.contains("密码不正确")
                || text.contains("密码有误")
                || text.contains("密码错误");
        return captchaProblem || (precheckFailed && !wrongCredentials);
    }

    /** Extract the human-readable CAS error from {@code <span id="showErrorTip">…</span>}. */
    private static String extractCasError(String html) {
        if (html == null || html.isEmpty()) return "";
        Matcher m = ERROR_TIP.matcher(html);
        if (m.find()) return visibleText(m.group(1));
        // Tolerate older/alternate markup such as <div class="showErrorTip">…</div>.
        Matcher any = ERROR_TIP_ANY.matcher(html);
        return any.find() ? visibleText(any.group(2)) : "";
    }

    /** Fetch fresh slider challenges until one is verified or the attempt budget is exhausted. */
    private void solveSliderCaptcha(Browser browser, String referer) {
        int attempts = Math.max(1, options.sliderMaxAttempts());
        NwafuLoginException lastError = null;
        for (int attempt = 1; attempt <= attempts; attempt++) {
            try {
                verifySliderOnce(browser, referer);
                return;
            } catch (NwafuLoginException e) {
                if (Thread.currentThread().isInterrupted()) throw e;
                lastError = new NwafuLoginException("NWAFU CAS slider captcha attempt "
                        + attempt + "/" + attempts + ": " + e.getMessage(), e);
                if (options.captchaTrace()) System.err.println("[nwafu-captcha] " + lastError.getMessage());
            }
        }
        throw lastError != null ? lastError : fail("NWAFU CAS slider captcha failed");
    }

    /**
     * One complete slider round on the shared CAS session:
     * {@code toSliderCaptcha} → {@code openSliderCaptcha} → solve → wait
     * {@code sum(c)} ms → {@code verifySliderCaptcha}. Uses the same cookies
     * and XHR headers as the browser page.
     */
    private void verifySliderOnce(Browser browser, String referer) {
        String xhrAccept = "application/json, text/javascript, */*; q=0.01";
        String toSlider = options.authBase() + "/authserver/common/toSliderCaptcha.htl";
        HttpResult init = browser.get(Role.AUTH, toSlider,
                orderedMap("Referer", referer, "X-Requested-With", "XMLHttpRequest", "Accept", xhrAccept), 0);
        if (init.status() / 100 != 2 || !init.text().contains("sliderDiv")) {
            throw fail("NWAFU CAS slider page was unavailable (HTTP " + init.status() + ")");
        }

        HttpResult open = browser.get(Role.AUTH, options.authBase() + "/authserver/common/openSliderCaptcha.htl",
                orderedMap("Referer", toSlider, "X-Requested-With", "XMLHttpRequest", "Accept", xhrAccept), 0);
        if (open.status() / 100 != 2) {
            throw fail("NWAFU CAS openSliderCaptcha failed (HTTP " + open.status() + ")");
        }
        NwafuSliderCaptcha.Challenge challenge;
        try {
            challenge = NwafuSliderCaptcha.Challenge.fromJson(open.text());
        } catch (NwafuLoginException e) {
            throw fail("decode NWAFU CAS slider challenge: " + e.getMessage());
        }
        NwafuSliderCaptcha.Solution solution;
        try {
            solution = NwafuSliderCaptcha.solve(challenge);
        } catch (NwafuLoginException e) {
            throw fail("solve NWAFU CAS slider captcha: " + e.getMessage());
        }
        if (options.captchaTrace()) {
            NwafuSliderCaptcha.Target t = solution.target();
            System.err.printf(Locale.ROOT,
                    "[nwafu-captcha] hole x=%d y=%d score=%.1f big=%dx%d piece=%dx%d moveLength=%.3f waitMs=%d%n",
                    t.x(), t.y(), t.score(), t.bigWidth(), t.bigHeight(), t.pieceWidth(), t.pieceHeight(),
                    t.moveLength(), solution.waitMillis());
        }
        // The server expects the drag to have taken about sum(tracks[].c) ms.
        sleepMillis(solution.waitMillis());

        Map<String, String> form = new LinkedHashMap<>();
        form.put("sign", solution.sign());
        HttpResult verify = browser.postForm(Role.AUTH,
                options.authBase() + "/authserver/common/verifySliderCaptcha.htl", form,
                orderedMap("Referer", toSlider, "Origin", options.authBase(),
                        "X-Requested-With", "XMLHttpRequest", "Accept", xhrAccept));
        Map<String, Object> json = tryParseObject(verify.text());
        if (json == null) {
            throw fail("decode NWAFU CAS slider verification (HTTP " + verify.status() + "): non-JSON body");
        }
        long errorCode = Json.longValue(json, "errorCode");
        String errorMsg = Json.string(json, "errorMsg");
        boolean accepted = errorCode == 1 || "success".equals(errorMsg);
        if (options.captchaTrace()) {
            System.err.println("[nwafu-captcha] verify errorCode=" + errorCode + " errorMsg="
                    + (errorMsg.isEmpty() ? "?" : errorMsg));
        }
        if (!accepted) {
            throw fail("NWAFU CAS slider captcha was rejected (errorCode=" + errorCode + ", errorMsg="
                    + (errorMsg.isEmpty() ? "?" : errorMsg) + ")");
        }
    }

    private void sleepMillis(long millis) {
        if (millis <= 0) return;
        try {
            options.millisSleeper().sleepMillis(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw fail("Interrupted while waiting for the NWAFU slider captcha delay");
        }
    }

    // ------------------------------------------------------------- helpers

    private void sleep(long seconds) {
        if (seconds <= 0) return;
        try {
            options.sleeper().sleepSeconds(seconds);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw fail("Interrupted while waiting for a fresh NWAFU TOTP window");
        }
    }

    private static Map<String, String> ajaxHeaders(String referer) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Referer", referer);
        h.put("Origin", referer.contains("/authserver/") ? referer.substring(0, referer.indexOf("/authserver/")) : "");
        h.put("X-Requested-With", "XMLHttpRequest");
        return h;
    }

    private static Map<String, String> orderedMap(String... kv) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) m.put(kv[i], kv[i + 1]);
        return m;
    }

    private static String appendQuery(String url, Map<String, String> query) {
        if (query.isEmpty()) return url;
        StringBuilder sb = new StringBuilder(url).append(url.contains("?") ? '&' : '?');
        boolean first = true;
        for (Map.Entry<String, String> e : query.entrySet()) {
            if (!first) sb.append('&');
            first = false;
            sb.append(formEncode(e.getKey())).append('=').append(formEncode(e.getValue()));
        }
        return sb.toString();
    }

    private static String formEncode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String formEncodePairs(Map<String, String> form) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : form.entrySet()) {
            if (sb.length() > 0) sb.append('&');
            sb.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8)).append('=')
                    .append(URLEncoder.encode(e.getValue() == null ? "" : e.getValue(), StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> out = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return out;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            String k = eq < 0 ? pair : pair.substring(0, eq);
            String v = eq < 0 ? "" : pair.substring(eq + 1);
            out.put(URLDecoder.decode(k, StandardCharsets.UTF_8), URLDecoder.decode(v, StandardCharsets.UTF_8));
        }
        return out;
    }

    private static String resolve(String base, String location) {
        try {
            return URI.create(base).resolve(location).toString();
        } catch (RuntimeException e) {
            throw new NwafuLoginException("Invalid NWAFU redirect URL", e);
        }
    }

    private static String sanitizeUrl(String url) {
        try {
            URI u = URI.create(url);
            return (u.getHost() == null ? "" : u.getHost()) + (u.getPath() == null ? "" : u.getPath());
        } catch (RuntimeException e) {
            return "<url>";
        }
    }

    private static void requirePageOk(HttpResult r, String what) {
        if (r.status() < 200 || r.status() >= 300) {
            throw fail(what + " returned HTTP " + r.status() + freezeHint(r.text()));
        }
    }

    private static Map<String, Object> parseJsonObject(HttpResult r, String what) {
        Map<String, Object> obj = tryParseObject(r.text());
        if (obj == null) throw fail(what + " returned non-JSON (HTTP " + r.status() + ")");
        return obj;
    }

    private static Map<String, Object> tryParseObject(String text) {
        try {
            return Json.parseObject(text);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static Map<String, Object> extractJsonAfter(String html, String marker) {
        int at = html.indexOf(marker);
        if (at < 0) return null;
        int brace = html.indexOf('{', at + marker.length());
        if (brace < 0) return null;
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (int i = brace; i < html.length(); i++) {
            char c = html.charAt(i);
            if (inString) {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') inString = false;
                continue;
            }
            if (c == '"') inString = true;
            else if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) return tryParseObject(html.substring(brace, i + 1));
            }
        }
        return null;
    }

    private static Map<String, String> findInput(String html, String attr, String wanted) {
        Matcher tags = INPUT_TAG.matcher(html);
        while (tags.find()) {
            String tag = tags.group();
            Map<String, String> attrs = new LinkedHashMap<>();
            Matcher m = ATTRIBUTE.matcher(tag);
            while (m.find()) {
                String value = m.group(2) != null ? m.group(2) : m.group(3);
                attrs.put(m.group(1).toLowerCase(Locale.ROOT), htmlUnescape(value == null ? "" : value));
            }
            if (wanted.equals(attrs.get(attr.toLowerCase(Locale.ROOT)))) return attrs;
        }
        return null;
    }

    private static String htmlUnescape(String s) {
        return s.replace("&quot;", "\"").replace("&#39;", "'").replace("&#x27;", "'")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    private static String visibleText(String html) {
        return html.replaceAll("(?is)<script\\b[^>]*>.*?</script>", " ")
                .replaceAll("(?is)<style\\b[^>]*>.*?</style>", " ")
                .replaceAll("(?s)<[^>]+>", " ")
                .replace("&nbsp;", " ")
                .replaceAll("\\s+", " ")
                .trim();
    }

    private static String freezeHint(String html) {
        Matcher m = Pattern.compile("账号已冻结[^，。]{0,160}").matcher(visibleText(html));
        return m.find() ? " (" + m.group() + ")" : "";
    }

    private static String abbreviate(String text, int max) {
        String t = text == null ? "" : text.replaceAll("\\s+", " ").trim();
        return t.length() <= max ? t : t.substring(0, max) + "...";
    }

    private static NwafuLoginException fail(String message) {
        return new NwafuLoginException(message);
    }
}
