package examples;

import com.cloudsync.wps.Wps365Client;
import com.cloudsync.wps.Wps365Config;
import com.cloudsync.wps.model.WpsFile;
import com.cloudsync.wps.model.WpsHistory;
import com.cloudsync.wps.model.WpsLoginInfo;
import com.cloudsync.wps.model.WpsSpace;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Direct-call API walkthrough. This example WRITES to the first WPS space of
 * the configured account inside a uniquely named temporary folder and removes
 * it in a finally block. Use a test account/space.
 *
 * <pre>
 * WPS365_COOKIE_FILE=/path/to/cookie.txt java -cp "build/classes:build/example-classes" examples.DirectApiExample
 * </pre>
 */
public final class DirectApiExample {
    public static void main(String[] args) throws Exception {
        Wps365Client client = new Wps365Client(Wps365Config.fromEnvironment());
        WpsLoginInfo me = client.authenticate();
        System.out.println("Signed in as userId=" + me.userId() + ", companyId=" + me.companyId());
        List<WpsSpace> spaces = client.listSpaces();
        if (spaces.isEmpty()) {
            System.out.println("No WPS spaces on this account; nothing to do.");
            return;
        }
        long groupId = spaces.get(0).groupId();
        String folderName = "wps365-java-example-" + (System.currentTimeMillis() / 1000L);
        WpsFile folder = client.mkdir(groupId, 0, folderName);
        System.out.println("Created temporary folder " + folder.id() + " in group " + groupId);
        try {
            // Create, then update the same file (update uses the multipart ticket path).
            WpsFile v1 = client.uploadFile(groupId, folder.id(), "hello.txt", "hello from the Java SDK\n".getBytes(StandardCharsets.UTF_8));
            WpsFile v2 = client.uploadFile(groupId, folder.id(), "hello.txt", "version 2\n".getBytes(StandardCharsets.UTF_8));
            System.out.println("Uploaded file id=" + v2.id() + ", fver=" + v1.fver() + " -> " + v2.fver());

            byte[] downloaded = client.downloadFile(groupId, v2.id());
            System.out.println("Downloaded " + downloaded.length + " bytes: " + new String(downloaded, StandardCharsets.UTF_8).trim());

            // History: id 0 is the current version; older revisions have opaque positive ids.
            List<WpsHistory> history = client.listHistories(groupId, v2.id(), 0, 20);
            for (WpsHistory h : history) {
                System.out.println("  history id=" + h.historyId() + " fver=" + h.fver() + " size=" + h.size());
            }
            WpsHistory older = history.stream().filter(h -> h.historyId() > 0).findFirst().orElse(null);
            if (older != null) {
                byte[] old = client.downloadHistory(groupId, v2.id(), older.historyId());
                System.out.println("Historical fver " + older.fver() + " download verified: "
                        + new String(old, StandardCharsets.UTF_8).trim());
                WpsFile recovered = client.recoverHistory(groupId, v2.id(), older.historyId());
                System.out.println("Recovered old content as new fver=" + recovered.fver());
            }

            // Rename, move, list, copy and delete are available too:
            WpsFile sub = client.mkdir(groupId, folder.id(), "sub");
            client.rename(groupId, v2.id(), "renamed.txt");
            client.move(groupId, v2.id(), groupId, sub.id());
            System.out.println("Children after move: " + client.listFiles(groupId, sub.id()).stream().map(WpsFile::name).toList());
            client.copy(groupId, v2.id(), groupId, folder.id());
            for (WpsFile f : client.listFiles(groupId, folder.id())) {
                client.delete(groupId, f.id());
            }
        } finally {
            for (WpsFile f : client.listFiles(groupId, folder.id())) {
                client.delete(groupId, f.id());
            }
            client.delete(groupId, folder.id());
            System.out.println("Removed temporary folder " + folder.id());
        }
    }
}
