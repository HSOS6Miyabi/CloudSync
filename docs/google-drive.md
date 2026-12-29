# Google Drive 双向同步

`cloudsync google-drive` 通过 Google Drive API v3 在本地普通目录与一个云端文件夹之间同步文件，无需安装 Google Drive 桌面客户端。初次使用建议先选一个专用测试文件夹。**第一次同步就会双向传输文件**，只有 `storage-test` 是只读检查。

## 准备 OAuth 凭据

1. 在 Google Cloud 项目中启用 Google Drive API，配置 OAuth 同意屏幕和桌面应用客户端。通过[桌面应用 OAuth 流程](https://developers.google.com/identity/protocols/oauth2/native-app)在系统浏览器中授权。首次授权和令牌获取由外部 OAuth 客户端完成。
2. 若要完整同步任意已有目录及其子项，请申请 `https://www.googleapis.com/auth/drive`。这是受限权限，授权范围可能覆盖本次同步文件夹以外的内容。`drive.file` 只允许访问应用创建或获准访问的文件，无法保证已有目录的完整可见性。请参阅 [Google Drive 权限范围](https://developers.google.com/workspace/drive/api/guides/api-specific-auth)。
3. 短期测试可直接提供访问令牌。长期运行请申请离线访问，保留刷新令牌及对应的客户端 ID 和客户端密钥。运行 CloudSync 的进程必须能读取这些环境变量。

## 编写配置

将 `drive.json` 放在同步目录之外。`credentials` 中的值是**环境变量名**，请勿填写实际令牌或密钥。下面的配置可在访问令牌过期前自动刷新。

```json
{
  "backend": "google-drive",
  "options": { "root_id": "REPLACE_WITH_FOLDER_ID" },
  "credentials": {
    "client_id": "CLOUDSYNC_DRIVE_CLIENT_ID",
    "client_secret": "CLOUDSYNC_DRIVE_CLIENT_SECRET",
    "refresh_token": "CLOUDSYNC_DRIVE_REFRESH_TOKEN"
  }
}
```

- 必填的 `root_id` 是文件夹链接中 `/folders/` 后面的 ID，去掉查询参数。使用 `"root"` 会选择整个“我的云端硬盘”。
- 对于[共享云端硬盘](https://developers.google.com/workspace/drive/api/guides/enable-shareddrives)，在 `options` 中同时填写 `root_id`（选定文件夹 ID）和 `drive_id`（所属共享云端硬盘 ID）。账号仍需具备相应的读取、修改或移入回收站权限。
- 短期测试可将整个 `credentials` 对象替换为 `{"access_token":"CLOUDSYNC_DRIVE_ACCESS_TOKEN"}`。这时只提供令牌本身，省去 `Bearer ` 前缀。令牌过期后需更新环境变量并重启进程。两种凭据配置互斥。

## 测试和启动

在 Windows 桌面端，可关闭首次设置向导，打开工作区的连接详情，选择 **Google Drive**，导入同步目录外的 JSON 文件，测试访问权限后连接。桌面端默认不传播删除。请确保启动桌面端的进程已继承配置中引用的环境变量。仅在某个 PowerShell 会话中设置的变量，已经运行的桌面端无法读取。

通用存储接口也支持 Google Drive 的列表、文件读写、范围读取、建目录和单文件回收。通用接口要求填写明确的文件夹 ID，不能使用随账号变化的 `root` 别名。双向同步请使用下方的 `google-drive` 命令或桌面端 Google Drive 模式。

以下示例使用 PowerShell 7.1 或更新版本，通过隐藏输入读取敏感值。请在配置文件所在目录运行。

```powershell
$env:CLOUDSYNC_DRIVE_CLIENT_ID = Read-Host 'OAuth client ID'
$env:CLOUDSYNC_DRIVE_CLIENT_SECRET = Read-Host 'OAuth client secret' -MaskInput
$env:CLOUDSYNC_DRIVE_REFRESH_TOKEN = Read-Host 'OAuth refresh token' -MaskInput
cloudsync storage-test --storage .\drive.json
```

检查通过后，创建本地目录并运行一次同步。Google Drive 的连接检查不接受 `--write`，检查通过也不代表账号有写入权限。

```powershell
New-Item -ItemType Directory -Path .\documents -Force
cloudsync google-drive --storage .\drive.json --root .\documents --state .\drive-state --once
```

确认文件内容和路径符合预期后，去掉 `--once` 持续运行。周期检查默认间隔为 60 秒。

```powershell
cloudsync google-drive --storage .\drive.json --root .\documents --state .\drive-state --interval 60
```

每个工作区使用独立的 `--state` 目录并在重启后复用，避免丢失本地同步基线。更换账号、云端文件夹或本地根目录时请使用新状态目录，并先核对新工作区的双向合并范围。

## 同步行为与恢复

- **身份与增量变更**。CloudSync 使用 Drive 文件 ID 跟踪修改、改名和移动，并在本地索引中持久化 [Drive 变更列表](https://developers.google.com/workspace/drive/api/guides/manage-changes) 的 `startPageToken` 游标与远端树快照，稳态下直接应用 `changes.list` 增量变更。在首次绑定、游标过期/失效、目录结构变更或周期性核验时，自动安全回退到全量目录树扫描。失去访问权限、收到 404 或列表不完整都不能单独授权删除本地文件。
- **传输与断点续传**。本地文件使用 BLAKE3 记录内容，传输时核对 Drive 返回的文件大小和所有可用校验值（SHA-256、MD5），至少需要其中一种校验值，并在上传与下载时原生保留 `modifiedTime` 修改时间。小于等于 5 MiB 的文件采用单次 `multipart` 请求；大于 5 MiB 的大文件自动使用 Drive API v3 [分块可恢复上传（`uploadType=resumable`）](https://developers.google.com/workspace/drive/api/guides/manage-uploads)，以 8 MiB 分块传输，遇到瞬态中断或限流（`429` / `403 *RateLimitExceeded` / `503` 及 `Retry-After`）时按 `308 Resume Incomplete` 与 `Content-Range: bytes */total` 查询服务端已提交偏移续传，失败时主动发送 `DELETE` 清理未完成会话。
- **文件类型与名称**。跳过 Google 文档、表格、幻灯片等原生对象和快捷方式。目录内的重名、仅大小写不同的名称或本地无法安全表示的路径会阻止同步。请先在 Drive 中消除歧义。
- **并发与冲突**。一个同步范围只运行一个写入端。写入前会重新核对远端版本，但检查和写入之间仍可能发生并发修改。检测到双方各自修改且内容不同时，保留两份内容并报告冲突。先在同步目录外备份双方版本，合并或手动使两端内容一致后再运行同步。
- **远端存储配额**。个人“我的云端硬盘”通过 `GET /drive/v3/about?fields=storageQuota` 获取总配额与已用空间（按账号总用量 `usage` 计算可用空间，超额时可用空间归零）；无上限企业账号（无 `limit` 或 `limit` 为 `"0"`）仅如实报告已用空间而不虚构总量；共享云端硬盘（配置了 `drive_id`）不借用个人账号配额，如实报告无配额信息。

删除传播默认双向关闭，仅处理单个文件。两个开关分别控制删除的**目标端**。

| 开关 | 生效条件与结果 |
| --- | --- |
| `--delete-remote` | 本地文件已删除，云端原件的身份和版本仍匹配时，按 ID 将其[移入 Drive 回收站](https://developers.google.com/workspace/drive/api/guides/delete)。 |
| `--delete-local` | 确认云端原件已移入回收站且本地文件未变时，从原路径移走本地文件，在 `.cloudsync-work` 中保留旧文件。 |

如需恢复，请先停止同步，从 Drive 回收站或本地根目录下的 `.cloudsync-work` 中将文件备份到同步目录外，核对内容后再决定要恢复的路径和版本。请勿手动清空工作目录或状态目录。
