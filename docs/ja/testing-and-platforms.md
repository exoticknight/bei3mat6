<!-- mode: how-to -->

# テストとマルチプラットフォーム CI

`bei3mat6` は Windows、macOS、Linux の 3 プラットフォームで並行開発し、GitHub 経由で同期します。共有ロジックを全プラットフォームで一度だけ記述し、OS 固有コードを分離するため、テストを 3 層に分割します。

## 3 層テストモデル

1. **共有コア契約テスト（`internal/*_test.go`）**：暗号処理、Vault v1 フォーマット、クラッシュリカバリー、転送コーデック（KDBX、1PUX、Bitwarden、Proton Pass、CSV、JSON）、URL マッチング、TOTP、パスワード生成、監査ルール、セキュアメモリを検証します。全 3 プラットフォームで実行します。
2. **共有クロスプラットフォーム E2E テスト（`e2e_*_test.go`）**：MyGo ヘッドレス `ui.Tester` と実キーワーカーを通じてエンドツーエンドのユーザー操作を検証します。
   - `e2e_vault_lifecycle_test.go`：作成、アンロック、ロック／ワーカー再起動、誤パスワード拒否、リカバリーコード再設定、マスターパスワード変更。
   - `e2e_entry_workflows_test.go`：5 種エントリの CRUD、オンデマンド表示／コピー、カスタムフィールド、タグ、URL ルール、関連リンク、アーカイブ／ゴミ箱／空にする、履歴復元、暗号化下書き。
   - `e2e_attachments_totp_test.go`：暗号化添付の追加／プレビュー／エクスポート／削除、リアルタイム TOTP と QR エンコード／デコード。
   - `e2e_transfer_backup_test.go`：完全暗号化バックアップ、読み取り専用復元、KDBX／1PUX／Bitwarden／Proton／CSV／JSON／テキスト往復。
   - `e2e_security_tools_test.go`：セキュリティ健全性監査とパスワード／パスフレーズ／ユーザー名ジェネレーター。
3. **薄いプラットフォーム固有テスト（`platform_<os>_test.go` と `--check-runtime`）**：OS 固有境界のみを検証します（Windows の LPAC・Win32 クリップボード・MOTW、macOS の `.app` 署名・XPC サンドボックス・`NSPasteboard`・Quarantine・画面ロック、Linux サンドボックスゲート）。

## ローカルでのテストとレポート実行

ローカルマシンですべての Go テストを実行します。

```sh
CGO_ENABLED=1 go test ./... -count=1
```

Python 標準ライブラリのみでテストを実行し、`build/report/index.html` にオフライン単一 HTML レポートを生成します。

```sh
python3 scripts/ci-report.py
```

主なオプション：

- `--ext`：ブラウザ拡張テスト（`node --test browser-extension/*.test.cjs`）も実行します。
- `--native`：macOS で `build/macos/bei3mat6.app` が存在する場合、パッケージ済み `--check-runtime` 検証を実行します。
- `--output <path>`：HTML レポートの出力先を指定します。

## 継続的インテグレーション

`.github/workflows/ci.yml` は `shared`（`CGO_ENABLED=0` + ドキュメント検証 + クロスコンパイル + 拡張テスト）、`windows`、`macos`、`linux` の各レーンを並列実行します。各レーンが `go test -json` 出力をアップロードし、最終 `report` ジョブが `python3 scripts/ci-report.py --merge` を実行して `$GITHUB_STEP_SUMMARY` へ「プラットフォーム × スイート」Markdown マトリクスを出力し、統合オフライン HTML アーティファクトを保存します。
