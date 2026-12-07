<!-- mode: how-to -->

# bei3mat6

[English](README.md) | 简体中文 | [日本語](README.ja.md)

`bei3mat6` 是使用 Go 与 MyGo UI 工具包编写的本地优先跨平台桌面密码管理器。它将登录密码、动态口令、安全文本、银行卡、电话号码及加密附件保存在单个经过认证的 v1 `.b3vault` 文件中。

> 评估开发版本时请仅使用合成数据，不要输入真实秘密。

## 规格文档

- [架构与进程隔离](docs/zh-CN/architecture.md)
- [Vault v1 容器格式](docs/zh-CN/vault-format.md)
- [导入与导出格式](docs/zh-CN/transfer-formats.md)
- [Steel Vault 界面规格](docs/zh-CN/ui-spec.md)
- [测试与多平台 CI](docs/zh-CN/testing-and-platforms.md)

## 构建与运行

三平台统一使用 `make` 工作流（`make dev`、`make run`、`make build`、`make test`、`make report`、`make docs`）。其中 `make dev` 会重新构建并以 `--synthetic` 模式启动，在创建新库时自动填充合成样例资料。

### macOS

安装 `go.mod` 指定的 Go 版本、Apple Command Line Tools（自带 `make`）、`pkg-config` 及原生 `libsodium`。

```sh
make test
make build
```

运行 `make run` 启动 `build/macos/bei3mat6.app`，或运行 `make dev` 以 `--synthetic` 模式启动。

### Windows

安装 Go、MSYS2 UCRT64 GCC、`mingw-w64-ucrt-x86_64-libsodium` 与 GNU `make`（例如 `winget install -e --id ezwinports.make`）。

```powershell
make build
make run
```

`make build` 会调用 `build.ps1` 在 `build/windows/bei3mat6.exe` 生成单个可执行文件，内含 GUI、持钥 worker（`--internal-key-worker`）与 LPAC 解析进程（`--internal-lpac-parser`）。运行 `make dev` 可用 `--synthetic` 模式启动。

### Linux

Linux 可正常编译并运行共享 Go 测试。操作系统级进程隔离尚未接通，直接启动 GUI 会安全拒绝运行，直到 Linux 运行时门禁实现。

## 校验文档与测试

运行文档质检脚本：

```sh
python3 scripts/check-docs.py
```

运行测试并在 `build/report/index.html` 生成可离线查看的本地 HTML 报告：

```sh
python3 scripts/ci-report.py
```

传入 `--ext` 可一并运行浏览器扩展测试（`browser-extension/*.test.cjs`）；在 macOS 上传入 `--native` 可运行打包运行时自检。
