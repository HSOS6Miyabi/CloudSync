# WPS 媒体服务重试测试

这个独立构建的测试程序不连接 WPS，不读取账号，不监听端口。禁止放进用户安装目录、正式构建目录或安装包。

1. 在项目根目录执行下列命令。另行构建开发目标 `CloudSyncRecoveryUiTest`。

   ```powershell
   cmake -S tests/desktop-media-retry -B target/media-retry-test -A x64
   cmake --build target/media-retry-test --config Release
   ```

2. 在 `target/media-retry-test/` 下新建一个空目录，将 `CloudSyncRecoveryUiTest.exe`、其配套的 `Microsoft.WindowsAppRuntime.Bootstrap.dll` 和本目录的 `cloudsync-media-retry-fixture.marker` 复制进去。仅在这个新目录内把 `Release/CloudSyncMediaRetryFixture.exe` 的副本命名为 `cloudsync.exe`。切勿使用实际同步程序。
3. 在新的测试进程里设置 `CLOUDSYNC_UI_TEST_MEDIA_RETRY_ONLY=1` 和 `CLOUDSYNC_UI_TEST_TRACE`（新目录内的日志绝对路径），从该目录运行 `CloudSyncRecoveryUiTest.exe --smoke-sync-recovery-only`。检查退出码和跟踪日志。不要把其他测试分支的环境变量带入测试进程。

第一次媒体服务以 81 退出。只有经过十秒冷却期并且再收到同步成功事件，才能补启动。第二次以 82 退出后，即使再收到同步成功事件也不能启动第三次。核对实际启动次数与界面状态。临时同步进程即使失去父进程也会在 45 秒后退出。共享媒体索引的读取另用实际 Windows Cloud Files 测试根验证。
