package examples;

import com.cloudsync.wps.Wps365Client;
import com.cloudsync.wps.Wps365Config;
import com.cloudsync.wps.auth.NwafuCredentials;
import com.cloudsync.wps.model.WpsLoginInfo;

import java.nio.file.Path;

/**
 * Pure-HTTP NWAFU campus login with automatic WPS session management.
 *
 * <pre>
 * $env:CAMPUS_USERNAME = '...'
 * $env:CAMPUS_PASSWORD = '...'
 * $env:TOTP_SECRET     = '...'
 * java -cp "build/classes;build/example-classes" examples.NwafuLoginExample
 * </pre>
 *
 * A session file (outside the repository) lets later runs reuse the issued
 * cookies without another campus login. Avoid repeated live logins while CAS
 * reports the account frozen; omit the login command until it is unfrozen.
 *
 * <p>If CAS presents its legacy image captcha ({@code captchaSwitch=1}), the
 * client invokes the bundled native ONNX Runtime YOLO helper (no Python
 * required; default discovered at {@code ../captcha-yolo/bin} or
 * {@code sdk/captcha-yolo/bin}). Override it with {@code NWAFU_CAPTCHA_YOLO_CMD}
 * / {@code Wps365Config.Builder.nwafuCaptchaYoloCmd(...)}, choose acceleration
 * with {@code NWAFU_CAPTCHA_YOLO_PROVIDER=auto|cpu|dml|cuda}, or turn automatic
 * image solving off with {@code NWAFU_CAPTCHA_IMAGE=off}. The current slider
 * flow ({@code captchaSwitch=2}) stays in-process and needs no helper.
 */
public final class NwafuLoginExample {
    public static void main(String[] args) {
        NwafuCredentials credentials = NwafuCredentials.fromEnvironment();
        if (credentials == null) {
            System.out.println("Set CAMPUS_USERNAME, CAMPUS_PASSWORD and TOTP_SECRET first.");
            return;
        }
        Wps365Config config = Wps365Config.builder()
                .nwafuCredentials(credentials)
                .sessionFile(Path.of(System.getProperty("java.io.tmpdir"), "cloudsync-wps-java-nwafu-session.json"))
                .build();
        Wps365Client client = new Wps365Client(config);
        WpsLoginInfo me = client.authenticate(); // logs in via NWAFU if no usable session file exists
        System.out.println("Signed in: userId=" + me.userId() + ", companyId=" + me.companyId()
                + ", companyAccount=" + me.companyAccount());
        System.out.println("Spaces: " + client.listSpaces().size());
        System.out.println("Automatic re-login enabled: " + client.nwafuAutoLoginEnabled());
    }
}
