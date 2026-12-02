# Recovering a repository after an interrupted write

Use this procedure when a CloudSync client stops during a backup, when a mounted workspace has local changes that have not reached the repository, or when storage still reports a writer after a process exits.

## Restart a workspace

Keep the original workspace folder and its state directory together. Restart with the same repository configuration, workspace label, and state directory. On Windows, reconnect the same desktop profile. Online-only files can still depend on the repository even when their names and sizes are visible in Explorer.

CloudSync records a verified snapshot before publishing it. On restart it checks the repository ID, snapshot ID, encrypted payload, and workspace label. When the object already exists, the client can finish recording it locally. For a mounted workspace, when the object is absent and another writer has advanced the parent, the client preserves the unpublished metadata locally and reconciles the queued edits against the newer snapshot. Keep the entire state directory during recovery, including SQLite journal files.

## Recover an abandoned writer

First determine whether another process is using the destination. Check the other computers that share the repository, including scheduled backups, mounted workspaces, official Restic clients, and retention jobs. A slow upload or a disconnected network session can still belong to a live writer. Resume normal work after that writer exits.

When every client has stopped and CloudSync still reports an abandoned lock, choose the command for the destination:

```console
# Restic repository
cloudsync restic --storage storage.json unlock --all-clients-stopped

# Direct file mirror
cloudsync storage-unlock --storage storage.json --all-clients-stopped
```

The repository command clears CloudSync's remote access records. It does not remove locks created by official Restic clients or delete snapshots. On local storage the operating system releases the writer's file lock when the process exits. For SFTP, FTP, FTPS and WebDAV, participating writers must see each other's new entries through the same authoritative directory listing. Stop older clients before upgrading a shared writable destination.

## Verify the recovered files

With the repository credentials available to CloudSync, list the snapshots and check the stored data:

```console
cloudsync restic --storage storage.json snapshots
cloudsync restic --storage storage.json check --read-data
```

Select the snapshot ID for the expected label. To verify a particular file, export it to a new path outside the workspace and compare its contents with the expected version. For example, a file named `notes.txt` in a CloudSync backup is stored at `workspace/notes.txt`:

```console
cloudsync restic --storage storage.json export --snapshot SNAPSHOT_ID --path workspace/notes.txt --output recovered-notes.txt
```

After the file checks pass, reconnect the other clients. To remove a Windows Files On-Demand workspace, use **Keep files locally and disconnect** while the repository is reachable. Confirm that the operation finishes and the files are readable before moving or deleting the workspace.
