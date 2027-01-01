# Microsoft OneDrive

Use `cloudsync onedrive` to synchronize ordinary files and folders in both directions with OneDrive Personal or OneDrive for Business (work or school). The command talks to the global Microsoft Graph service directly. It does not require the Microsoft OneDrive desktop client. Choose a local folder outside any other sync client's workspace.

## 快速开始

1. 在 Microsoft Entra 的应用注册中选择支持个人账户和组织账户的应用，启用公共客户端流，申请委托权限 `Files.ReadWrite` 和 `offline_access`。企业账户可能需要管理员同意。
2. 复制 [设备码登录示例](onedrive.example.json) 到本机的 `onedrive.json`，填入应用的 `client_id`。在 OneDrive 中创建 `CloudSync` 文件夹，也可以把 `root` 改成已有子目录的相对路径。省略 `root` 会选择整个云盘。
3. 准备本地文件夹 `documents` 和独立的空索引目录 `onedrive-state`。将配置文件保存在这两个目录之外。首次运行以下命令，按终端提示完成登录。

```sh
cloudsync onedrive --storage ./onedrive.json --root ./documents --state ./onedrive-state --sign-in --initialize --once
```

已有索引时去掉 `--initialize`，持续同步时去掉 `--once`。首次同步会上传本地文件，也会下载云端文件。默认保留冲突副本，删除操作不会自动传播。桌面端请使用下方带 `credentials` 的配置，并让 CloudSync 进程能读取对应的环境变量。

## Authorize access

CloudSync uses delegated OAuth credentials. [Register an app in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app) or use an existing app approved for your account. For one app covering both account types, select the audience that includes organizational and personal Microsoft accounts. Request delegated `Files.ReadWrite` and `offline_access`. Your organization may require administrator consent.

- **Interactive sign-in** requires an app registration with public client flows enabled. Omit the entire `credentials` object in the example below. Add `--sign-in` to the `onedrive` command on each launch and follow the [device code sign-in](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code) prompt. Enter only a code from a session you started. Credentials stay in memory. Skip the separate `storage-test` command when using this option.
- **Unattended access** uses the example as written. Configure the redirect URI for your OAuth client and use the [authorization code flow with PKCE](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow). Have your credential manager provide the refresh token as `CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN` in the CloudSync process environment. Keep tokens out of shell history, configuration files and logs.

## Choose a folder

Create a folder named `CloudSync` in OneDrive for this example. Save the following as `onedrive.json` outside the local sync folder. Replace the application ID. Each value under `credentials` names an environment variable.

```json
{
  "backend": "onedrive",
  "options": {
    "account_type": "auto",
    "tenant": "common",
    "client_id": "YOUR-APPLICATION-ID",
    "root": "CloudSync"
  },
  "credentials": {
    "refresh_token": "CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN"
  }
}
```

| Account | `account_type` | OAuth `tenant` |
| --- | --- | --- |
| Either, detected at connection time | `auto` (default) | `common` (default) |
| Personal Microsoft account | `personal` | `consumers` |
| Work or school account | `business` | `organizations` or your tenant GUID |

- `account_type` checks the drive returned by Graph. `tenant` selects the authority for token refresh. Match it to your app registration.
- `root` is an existing drive-relative folder such as `Projects/Reports`. Omit it only if you intend to sync the entire drive.
- By default CloudSync resolves the [signed-in user's OneDrive](https://learn.microsoft.com/en-us/graph/api/drive-get?view=graph-rest-1.0). Set `options.drive_id` to pin a particular drive. The shared storage interface requires an explicit drive ID. Use the native `onedrive` command for synchronization.
- For a short session, replace the credentials object with `{"access_token":"CLOUDSYNC_ONEDRIVE_ACCESS_TOKEN"}` and supply a Graph access token without a `Bearer` prefix. You can omit `client_id` in this case. An access token alone cannot renew itself.
- With a refresh token, supply the same `client_id` used for sign-in. Only confidential clients that require a secret should add `"client_secret": "CLOUDSYNC_ONEDRIVE_CLIENT_SECRET"` under `credentials`. CloudSync keeps refreshed credentials in memory for the current session. If a later launch cannot renew access, obtain a fresh grant and update the credential source.

## Windows desktop

Close the initial setup wizard if it is open. In your workspace connection details, select **Microsoft OneDrive (Personal and Business)** and import the OneDrive JSON configuration. Choose an existing ordinary local folder and a separate external index directory. Keep the JSON file outside both. The desktop process needs access to the credential environment variables. Testing a saved OneDrive connection is read-only. The first connection creates a new index. The desktop supports pause, resume, manual refresh and exclusion rules. Deletion propagation is off.

## Test and sync from the CLI

Check access and the resolved drive ID before starting. Add `--write` to test creating, reading back and removing a temporary probe file in the selected folder.

```sh
cloudsync storage-test --storage ./onedrive.json
```

Create a local folder `./documents` and a separate, empty, private directory `./onedrive-state`. The state contains file metadata and a Graph change cursor. Keep it outside the sync folder. The first pass can **upload and download existing files**. Try a small test folder first.

```sh
cloudsync onedrive --storage ./onedrive.json --root ./documents --state ./onedrive-state --initialize --once
```

For subsequent passes, keep the same state and omit `--initialize`. Omit `--once` to continue polling. The default interval is 60 seconds.

```sh
cloudsync onedrive --storage ./onedrive.json --root ./documents --state ./onedrive-state --interval 60
```

## What happens to changes

CloudSync uses the [Graph delta feed](https://learn.microsoft.com/en-us/graph/api/driveitem-delta?view=graph-rest-1.0) to enumerate the drive initially and retrieve later changes. Selecting a subfolder limits the files synchronized, but Graph can return metadata from elsewhere in the drive. CloudSync uses item IDs to track moves and eTags to check remote versions. Files larger than 10 MiB use [Graph upload sessions](https://learn.microsoft.com/en-us/graph/api/driveitem-createuploadsession?view=graph-rest-1.0).

Each pass reads local files to check their contents. Allow time for a full local scan and enough space for staging files and retained versions. Symbolic links are stored as `.strm` files, and their targets are not read; see [links and `.strm`](LINKS-AND-STRM-ZH.md). Avoid junctions that CloudSync did not create, online-only placeholders and names that differ only by case. These can stop synchronization.

This provider supports ordinary files and directories. A shortcut, package such as a OneNote notebook, or unsupported name in the selected tree stops the pass. Choose a narrower folder if needed. Files On-Demand is unavailable. Local shell settings and Office lock files are skipped. The normal CloudSync exclusion rules apply. The index keeps remote metadata for excluded items so later directory moves can be resolved.

If both sides edit the same file differently, the OneDrive version keeps the original name. CloudSync preserves the local edit alongside it as a conflict copy. A later pass uploads that copy. Compare the two before deciding which edits to keep.

Deletion propagation is opt-in. Add the flags for the directions you want to enable.

| Flag | Effect |
| --- | --- |
| `--delete-local` | A remote deletion can retire an unchanged local copy. |
| `--delete-remote` | A local deletion can send the unchanged OneDrive copy to the [OneDrive recycle bin](https://learn.microsoft.com/en-us/graph/api/driveitem-delete?view=graph-rest-1.0). |

Without the corresponding flag a missing copy is restored. If a deletion conflicts with an edit, the edit survives. Moves can propagate without deletion flags. Graph IDs identify remote moves. Local moves require a matching filesystem identity, an unchanged file and an available destination. Avoid concurrent changes during a large upload or folder removal. Checking a version before the final fragment and checking that a folder is empty before deletion are separate requests from the final operation.

Look under `.cloudsync-work/onedrive-previous-<id>/` in the local folder for copies retained during local replacement or retirement. Each archive preserves the original relative path. To recover a file, copy it to a separate location for inspection before returning it to the sync folder.

Keep the state directory and the local `.cloudsync-work` folder intact if a pass stops unexpectedly. Earlier transfers may already have completed. Resolve the reported issue and retry with the same paths and credentials for the same drive.

## Verification

Run `cargo test --locked --lib onedrive::` for the offline provider suite. The local HTTP fixtures simulate Graph, including paginated delta feeds, redirects, conditional requests and upload sessions. They do not require a Microsoft account.

For a live check, use a dedicated test folder on each account type. Start with one small file on each side and run a pass without deletion flags. Confirm both files appear on both sides. Rename the cloud folder containing one file, then sync again and check the local path. Edit the same file differently on each side before another pass and confirm that both versions survive. Test removal only with disposable files and explicit deletion flags.
