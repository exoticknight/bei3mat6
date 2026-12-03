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

### macOS

`go.mod` 指定の Go、Apple Command Line Tools、`pkg-config`、ネイティブ `libsodium` をインストールします。

```sh
CGO_ENABLED=1 go test ./... -count=1
./build-macos.sh
```

`build/macos/bei3mat6.app` を起動します。新規ボルト作成時に合成サンプルを投入するには `./build/macos/bei3mat6.app/Contents/MacOS/bei3mat6 --synthetic` を実行します。

### Windows

Go、MSYS2 UCRT64 GCC、`mingw-w64-ucrt-x86_64-libsodium` をインストールします。

```powershell
.\build.ps1
.\build\windows\bei3mat6.exe
```

`build.ps1` は GUI、キーワーカー（`--internal-key-worker`）、LPAC パーサー（`--internal-lpac-parser`）を含む単一実行ファイルを生成します。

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
