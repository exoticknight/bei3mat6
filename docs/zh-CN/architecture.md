<!-- mode: explanation -->

# 架构与进程隔离

`bei3mat6` 将界面渲染、密钥托管与不可信文件解析拆分为独立的操作系统进程。该设计限制了解析器漏洞的影响范围，并避免明文秘密在 GUI 进程中长期堆积。

## 进程角色

单个打包可执行文件通过内部参数承担三个角色（`internal_role.go`）：

- **GUI 宿主（默认）**：渲染 MyGo 桌面界面，仅持有条目摘要与当前查看的条目，按需请求秘密字段，从不持有资料库根密钥。
- **持钥 worker（`--internal-key-worker`）**：解锁 `.b3vault` 文件，在 `libsodium` 保护内存（`internal/securemem`）中持有长期根密钥，执行所有加解密与原子提交，并通过匿名管道向 GUI 投影脱敏条目视图或单个秘密（`internal/vaultworker`）。
- **不可信解析进程（Windows 为 `--internal-lpac-parser`，macOS 为 App Sandbox XPC 服务）**：解析第三方导入文件（`.kdbx`、`.1pux`、JSON、CSV）、解码图片与二维码并返回规范化载荷（`internal/parserworker`），从不接触资料库密钥或库文件。

## 按需解密与会话生命周期

解锁资料库时，GUI 分页读取加密条目摘要以支持搜索，而不解密条目正文。打开某条资料时才读取其脱敏正文视图。秘密字段（密码、卡号、安全码、电话号码、TOTP 密钥及受保护自定义字段）保留在持钥 worker 中，仅在你主动显隐或复制时按需读取。

显隐的秘密在 15 秒后从 GUI 内存清除。动态口令在持钥 worker 内计算，TOTP 种子不进入普通阅读界面。

锁定资料库（手动锁定、空闲超时或系统锁屏/休眠）会终止持钥 worker 进程、清除 GUI 明文状态及仍属本会话的剪贴板内容，并在下次解锁时启动全新 worker 进程。

## 平台隔离边界

| 平台 | 打包形式 | 持钥 worker 通道 | 不可信解析沙箱 | 剪贴板与文件标记 |
|---|---|---|---|---|
| **Windows** | 单 EXE（`build/windows/bei3mat6.exe`） | 匿名管道（`internal/sessionhost`） | Windows LPAC（`internal/processhost`） | Win32 剪贴板归属检测 + MOTW（`motw_windows.go`） |
| **macOS** | 签名 `.app` 包（`build/macos/bei3mat6.app`） | 匿名管道（`internal/sessionhost`） | 双向身份校验的 App Sandbox XPC 服务（`internal/processhost`） | `NSPasteboard` 归属检测 + Quarantine 属性（`internal/quarantine`） |
| **Linux** | 仅 Go 编译 | 尚未接通 | 规划中（bubblewrap + seccomp 门禁） | 规划中 |

## 安全不变量

- 应用绝不使用外部程序打开资料库附件；图片附件经沙箱解码后在应用内预览。
- 写入剪贴板的秘密在设定时长（默认 30 秒）后自动清除，且仅在剪贴板仍属于本应用时执行。
- 明文导出（JSON、CSV、原始文本、单个附件）需要显式风险确认、整库导出需二次验证主密码，且拒绝覆盖已有本地文件。
