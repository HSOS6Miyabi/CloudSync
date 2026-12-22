package examples;

import com.cloudsync.wps.Wps365Client;
import com.cloudsync.wps.Wps365Config;
import com.cloudsync.wps.model.WpsLoginInfo;

import java.nio.file.Path;

/**
 * WPS native email/password login through the repository's Node/Playwright
 * Geetest helper. Credentials are read only from WPS_EMAIL / WPS_PASSWORD.
 *
 * <pre>
 * $env:WPS_EMAIL = '...'
 * $env:WPS_PASSWORD = '...'
 * node ..\..\tools\wps-email-login\wps-email-login.mjs --help # helper contract
 * java -cp "build/classes;build/example-classes" examples.WpsEmailLoginExample
 * </pre>
 *
 * Helper auto-discovery finds tools/wps-email-login from the current/class
 * location; set WPS365 config wps_email_helper / CLOUDSYNC_WPS_EMAIL_HELPER
 * when the SDK and helper live in different trees. The helper requires Node.js
 * 20+ and Chrome or Edge. Reuse a session file to avoid repeated browser logins.
 */
public final class WpsEmailLoginExample {
    public static void main(String[] args) {
        if (System.getenv("WPS_EMAIL") == null || System.getenv("WPS_PASSWORD") == null) {
            System.out.println("Set WPS_EMAIL and WPS_PASSWORD first (environment only; never commit them).");
            return;
        }
        Wps365Config config = Wps365Config.builder()
                .wpsEmail(System.getenv("WPS_EMAIL"))
                .wpsPassword(System.getenv("WPS_PASSWORD"))
                .sessionFile(Path.of(System.getProperty("java.io.tmpdir"), "cloudsync-wps-java-email-session.json"))
                // Optional explicit helper path; otherwise tools/wps-email-login is discovered.
                // .wpsEmailHelper(Path.of("..", "..", "tools", "wps-email-login", "wps-email-login.mjs"))
                .build();
        Wps365Client client = new Wps365Client(config);
        WpsLoginInfo me = client.authenticate(); // runs the helper only when no usable session exists
        System.out.println("Signed in: userId=" + me.userId() + ", companyId=" + me.companyId());
        System.out.println("Spaces: " + client.listSpaces().size());
        System.out.println("Automatic email re-login enabled: " + client.wpsEmailAutoLoginEnabled());
    }
}
