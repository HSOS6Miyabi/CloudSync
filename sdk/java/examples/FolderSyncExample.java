package examples;

import com.cloudsync.wps.Wps365Client;
import com.cloudsync.wps.Wps365Config;
import com.cloudsync.wps.sync.ConflictPolicy;
import com.cloudsync.wps.sync.SyncMode;
import com.cloudsync.wps.sync.SyncOptions;
import com.cloudsync.wps.sync.SyncReport;
import com.cloudsync.wps.sync.WpsFolderSync;

import java.nio.file.Path;

/**
 * Two-way folder sync with a local baseline state file and KEEP_BOTH conflict
 * policy. Usage:
 * {@code java -cp ... examples.FolderSyncExample <localDir> <groupId> [remoteFolderId=0]}
 *
 * <p>Run only against a test folder/account: sync can upload, download and
 * propagate deletions. The default state file lives at
 * {@code <localDir>/.wps365-sync-state.json}.
 */
public final class FolderSyncExample {
    public static void main(String[] args) {
        if (args.length < 2) {
            System.out.println("Usage: FolderSyncExample <localDir> <groupId> [remoteFolderId=0]");
            return;
        }
        Path local = Path.of(args[0]);
        long groupId = Long.parseLong(args[1]);
        long remoteFolderId = args.length >= 3 ? Long.parseLong(args[2]) : 0L;
        Wps365Client client = new Wps365Client(Wps365Config.fromEnvironment());
        WpsFolderSync sync = new WpsFolderSync(client, groupId, remoteFolderId, local);
        SyncOptions options = SyncOptions.builder()
                .mode(SyncMode.TWO_WAY)
                .conflictPolicy(ConflictPolicy.KEEP_BOTH)
                .propagateDeletes(true)
                .build();
        SyncReport report = sync.sync(options);
        System.out.println(report.summary());
        for (var action : report.actions()) {
            System.out.println("  " + action.action() + " " + action.path() + " - " + action.detail());
        }
    }
}
