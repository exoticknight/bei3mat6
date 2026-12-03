<!-- mode: how-to -->

# 测试与多平台 CI

`bei3mat6` 在 Windows、macOS 与 Linux 三平台并行开发并通过 GitHub 同步。测试划分为三层，确保共享逻辑只写一份并在所有平台运行，同时保持操作系统边界相互独立。

## 三层测试模型

1. **共享核心契约测试（`internal/*_test.go`）**：验证加密、Vault v1 格式、崩溃恢复、导入导出编解码（KDBX、1PUX、Bitwarden、Proton Pass、CSV、JSON）、URL 匹配、TOTP、密码生成、审计规则与安全内存。在三个平台全量运行。
2. **共享跨平台 E2E 测试（`e2e_*_test.go`）**：通过 MyGo 无头 `ui.Tester` 与真实持钥 worker 驱动完整用户旅程：
   - `e2e_vault_lifecycle_test.go`：建库、解锁、锁库重建 worker、错误密码拦截、恢复码重置与主密码轮换。
   - `e2e_entry_workflows_test.go`：五类条目 CRUD、按需显隐/复制、自定义字段、标签、URL 规则、关联、归档/回收站/清空、历史回滚与加密草稿。
   - `e2e_attachments_totp_test.go`：加密附件添加/预览/导出/移除，动态口令实时计算与二维码编解码。
   - `e2e_transfer_backup_test.go`：完整加密备份、只读恢复新库以及 KDBX/1PUX/Bitwarden/Proton/CSV/JSON/原文导出往返。
   - `e2e_security_tools_test.go`：安全健康检查与密码/短语/用户名生成器。
3. **薄平台原生测试（`platform_<os>_test.go` 与 `--check-runtime`）**：仅覆盖操作系统专属边界（Windows LPAC、Win32 剪贴板、MOTW；macOS `.app` 签名、XPC 沙箱、`NSPasteboard`、Quarantine、系统锁屏；Linux 沙箱门禁）。

## 本地运行测试与报告

在本机运行全部 Go 测试：

```sh
CGO_ENABLED=1 go test ./... -count=1
```

使用纯 Python 标准库运行测试并在 `build/report/index.html` 生成单文件离线 HTML 报告：

```sh
python3 scripts/ci-report.py
```

常用参数：

- `--ext`：一并运行浏览器扩展测试（`node --test browser-extension/*.test.cjs`）。
- `--native`：在 macOS 上若存在 `build/macos/bei3mat6.app`，一并运行 `--check-runtime` 打包运行时校验。
- `--output <path>`：将 HTML 报告输出到指定路径。

## 持续集成

`.github/workflows/ci.yml` 并行运行 `shared`（`CGO_ENABLED=0` + 文档质检 + 交叉编译 + 扩展测试）、`windows`、`macos` 与 `linux` 作业。各作业上传 `go test -json` 原始结果，最终 `report` 作业运行 `python3 scripts/ci-report.py --merge`，在 `$GITHUB_STEP_SUMMARY` 输出「平台 × 套件」Markdown 矩阵并上传合并离线 HTML 报告。
