# Synthetic interoperability fixtures

Copied from github.com/tobischo/gokeepasslib/v3 v3.7.1 tests/ (MIT; upstream license retained in third_party/gokeepasslib/LICENSE.md).
Password: abcdefg12345678. These are upstream public test databases, not user vaults.
Cases: KDBX 3.1 AES-KDF; KDBX 4 AES-KDF; KDBX 4 ChaCha20/Argon2d; KDBX 4.1.
Application-generated Argon2id, protected fields, five record kinds and resource-limit fixtures are generated within tests.

## 固定 KeePassXC 来源样本

`keepassxc-2.8.0-complete.kdbx` 由官方 KeePassXC 2.8.0 Apple Silicon CLI 的 `import` 命令写出。格式为 KDBX 3.1，使用该版本 CLI 默认 AES-KDF 参数。合成 XML 根据脚本生成于临时目录。所有账号使用保留域名，密码和附件内容仅供回归。

- 样本文件密码为 `Synthetic-KeePassXC-fixture-2026`。
- 样本 SHA-256 为 `0bc5bf21d343e32bf5c4d8a836ce153e99727eea986243fbd6c930d20ba1fbba`。
- 覆盖嵌套分组、中文和多行值、标点与空字段、普通和受保护自定义字段、多标签和收藏、TOTP、当前及历史附件、历史密码和回收站。
- 日常运行 `go test ./internal/transfercodec`，Mac 和 Windows 的签名或桌面集成另验确认、取消与重开，常规 CI 直接读取固定文件。

样本契约变化时按需下载并校验 [官方 2.8.0 发布文件](https://github.com/keepassxreboot/keepassxc/releases/tag/2.8.0)，在仓库根运行以下命令。KDBX 每次生成使用新的加密随机数，请同时更新上面的 SHA-256，并复跑场景 `IMP.keepassxc.fixture`。

```bash
python3 scripts/generate-keepassxc-fixture.py /绝对路径/keepassxc-cli
python3 scripts/report-tools/report.py --platform macos --case IMP.keepassxc.fixture
```

独立解密 MyGo 本次导出的文件时，可临时设置 `B3_KEEPASSXC_CLI` 并运行场景 `EXP.kdbx.readback`。
