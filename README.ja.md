<!-- mode: how-to -->

# bei3mat6

[English](README.md) | [简体中文](README.zh-CN.md) | 日本語

`bei3mat6` は Go と MyGo UI ツールキットで構築された、ローカル優先のクロスプラットフォーム・デスクトップパスワードマネージャーです。ログイン情報、TOTP 認証コード、セキュアメモ、カード、電話番号、暗号化添付ファイルを単一の認証済み v1 `.b3vault` ファイルに保存します。

> 開発ビルドの評価には合成データのみを使用してください。実際の秘密情報は入力しないでください。

## 仕様ドキュメント

- [アーキテクチャとプロセス分離](docs/ja/architecture.md)
- [Vault フォーマット v1](docs/ja/vault-format.md)
- [インポート・エクスポート形式](docs/ja/transfer-formats.md)
- [Steel Vault UI 仕様](docs/ja/ui-spec.md)
- [テストとマルチプラットフォーム CI](docs/ja/testing-and-platforms.md)

## ビルドと実行

すべてのプラットフォームで共通の `make` ワークフロー（`make dev`、`make run`、`make build`、`make test`、`make report`、`make docs`）を使用します。`make dev` は再ビルドして `--synthetic` 付きで起動し、新規ボルト作成時に合成サンプルを投入します。

### macOS

`go.mod` 指定の Go、Apple Command Line Tools（`make` を含む）、`pkg-config`、ネイティブ `libsodium` をインストールします。

```sh
make test
make build
```

`make run` で `build/macos/bei3mat6.app` を起動し、`make dev` で `--synthetic` 付きで起動します。

### Windows

Go、MSYS2 UCRT64 GCC、`mingw-w64-ucrt-x86_64-libsodium`、および GNU `make`（例: `winget install -e --id ezwinports.make`）をインストールします。

```powershell
make build
make run
```

`make build` は `build.ps1` を実行し、GUI、キーワーカー（`--internal-key-worker`）、LPAC パーサー（`--internal-lpac-parser`）を含む単一実行ファイルを `build/windows/bei3mat6.exe` に生成します。`--synthetic` 付きで起動するには `make dev` を実行します。

### Linux

Linux では共有 Go テストのビルドと実行が可能です。OS レベルのプロセス分離は未実装のため、Linux ランタイムゲートが実装されるまで GUI 起動は安全に終了します。

## ドキュメントとテストの検証

ドキュメントリンターを実行します。

```sh
python3 scripts/check-docs.py
```

テストを実行し、`build/report/index.html` にオフライン閲覧可能な HTML レポートを生成します。

```sh
python3 scripts/ci-report.py
```

`--ext` を指定するとブラウザ拡張テスト（`browser-extension/*.test.cjs`）を含め、macOS で `--native` を指定するとパッケージ済みランタイム検証を含めます。
