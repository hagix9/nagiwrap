# Nagiwrap 0.1.1 リリースノート（正式公開版・署名なし）

Nagiwrap 0.1.1 の正式公開版です。Nagiwrap 0.1.0 の SSI 権限警告を修正したバグフィックスリリースです。新機能の追加や設計の全面変更は行っていません。「導入しても Nagios、外しても Nagios」の原則、既存 Nagios の監視・通知・履歴・設定・プラグイン運用、Apache / PHP を公開経路から外す構成を維持します。

## 変更点（0.1.0 → 0.1.1）

- **SSI permissions error(13) の解消（EL8〜EL10）**: view の unit で `/usr/share/nagios/html/ssi` を `InaccessiblePaths` にしていたため、Nagios CGI の SSI 探索が EACCES を受け、`status.cgi` / `extinfo.cgi` などに `A stat call returned a permissions error(13)` が表示されていました。`__view-ns-init` が専用 mount namespace 内で SSI ディレクトリを空の読み取り専用 tmpfs（`ro,nosuid,nodev,noexec`、mode 0555、root:root）に置き換える方式へ変更し、SSI ファイルは CGI から ENOENT として見え、ホスト側 SSI は参照・実行できません。view の起動時にホストの SSI ディレクトリが存在しない場合は、HTML 親ディレクトリ `/usr/share/nagios/html` を読み取り専用 tmpfs で覆い、既存のトップレベル項目だけを読み取り専用 bind mount して `ssi` を除きます。これにより、起動後にホストへ SSI を作成・変更しても、既存の view（web/view の再起動なし）から参照・実行できません。
- **fail closed の維持（EL8〜EL10）**: SSI 親ディレクトリが root 所有の書込み不可ディレクトリでない場合、SSI パスがシンボリックリンクまたは通常ディレクトリでない場合、HTML 親の覆いで未対応の項目がある場合、tmpfs / bind mount または検証（mountinfo、owner/mode、空であること、SSI 不在）に失敗した場合は、view の起動を失敗させます。InaccessiblePaths 等の既存の隔離設定、PID namespace、専用 procfs、seccomp、権限分離は維持しています。
- **EL7 の方式維持**: CentOS 7 では従来の検証済みコピー方式（RPM 署名・digest 確認済みの CGI / HTML のみをコピーし、SSI はコピー対象から除外）をそのまま維持します。ホストの SSI ディレクトリは view の root に含まれません。
- **回帰テスト追加**: EL8〜10 の unit が SSI を InaccessiblePaths から外すこと、view start が SSI tmpfs を検証すること、EL7 のコピー方式と SSI 除外を確認するテストを追加しました。v0.1.0 適用済み環境からの `nagiwrap apply` による unit の refresh 更新テストも追加しています。
- **バージョン・スナップショット**: 製品バージョンを 0.1.1 に更新し、同梱の脆弱性・対処スナップショットの自己点検バージョンを 0.1.1 に合わせました。スナップショットの基準日（2026-12-06）、15 CVE / 128 レコード、依存クレート（`Cargo.lock` の依存構成）は 0.1.0 から変更していません。

## 互換性・セキュリティ

- 対象 OS（x86_64）: CentOS 7、Rocky Linux 8 / 9 / 10。RHEL 7 / 8 / 9 / 10 は実機未確認であり、Rocky Linux の結果を RHEL の検証済みとは扱いません。CentOS 7 は EOL です。
- 既存の認証・認可・CSRF 防御、13 種の読み取り専用 CGI、`cmd.cgi` の安全な Rust 代替、Apache / PHP 公開経路の遮断、SELinux を変更しない方針、既存の署名済み脆弱性 DB の検証機構は変更していません。
- 本リリースは**署名なし**です。本番署名鍵、公開鍵（`KEYS/`）、`SHA256SUMS.minisig`、`*.minisig`、合成試験用の鍵・署名、`TEST-KEY-WARNING.txt` は含みません。`SHA256SUMS` は暗号学的署名ではなく、ファイルの整合性確認に使用します。署名済みと誤認しないでください。
- 既知の制約・残存リスク（`CVE-2026-48553` / `CVE-2026-48554` の `partially_mitigated`、EL7 の D3-B 残存リスク、OS / パッケージ側の未修正脆弱性、SSSD / LDAP / winbind 等の未確認事項）は 0.1.0 から変更ありません。詳細は [docs/SECURITY.md](docs/SECURITY.md) を参照してください。
- SSI 不在時の HTML shadow の制約（EL8〜10）: ホスト側 HTML 親ディレクトリ直下の項目の追加・置換は view の再起動まで反映されない場合があります。対応は既存の正式運用手順に従ってください。ホスト側の既存 SSI ディレクトリ・ファイルは変更・削除しないでください。SSI 隔離は維持されます。

## 配布物

- `nagiwrap-0.1.1-linux-x86_64.tar.gz`: 正式配布アーカイブ（署名なし）。実行バイナリ `nagiwrap`、ライセンス、帰属表示、第三者ライセンス本文、SBOM、脆弱性スナップショット説明、検証手順、再現ビルド手順、`SHA256SUMS` を含みます。
- `nagiwrap-0.1.1-source.tar.gz`: 正式ソースアーカイブ（製品ソース、テストコード、必要なツール、assets、vendored dependencies、ライセンス、SBOM、利用者向け文書）。
- `SHA256SUMS`: 上記アーカイブの SHA-256 一覧。各アーカイブの SHA-256 は配布物内の `SOURCE-INFO.txt` と `BUILD-FROM-SOURCE.txt` にも記録されます。

## 検証

- v0.1.1 の隔離 VM 受入（最終バイナリ、CentOS Linux 7.9 / Rocky Linux 8.10 / 9.9 / 10.3）: 合計 2,091 PASS / 0 FAIL。

| OS | PASS | FAIL |
|---|---:|---:|
| CentOS 7.9 | 454 | 0 |
| Rocky Linux 8.10 | 545 | 0 |
| Rocky Linux 9.9 | 546 | 0 |
| Rocky Linux 10.3 | 546 | 0 |
| 合計 | 2,091 | 0 |

  Rocky Linux 8.10 の既存 NOTE 1 件（v0.1.0 の EL8 SSI 警告が再現せず）は保持しています。EL7（CentOS 7.9）は既存の検証済みコピー方式を維持しており、v0.1.0 の SSI 警告は再現しませんでした（NOTE）。
- EL8〜10（Rocky Linux 8.10 / 9.9 / 10.3）の隔離 VM で、v0.1.0 からの更新、v0.1.1 の新規 apply、再起動、rollback、再 apply、uninstall、認証・13 CGI・外部コマンド、監視・ローカル通知、SSI の各状態と否定試験を確認しました。さらに SSI 不在で view を起動した後にホストへ SSI を作成・変更しても、web/view を再起動せずに既存 view から参照・実行されないこと（view namespace の HTML 親 tmpfs と SSI 不在、HTML の既存項目の可視性を含む）を確認しました。EL7（CentOS 7.9）でも既存の検証済みコピー方式のまま、v0.1.0 からの更新、v0.1.1 の新規 apply、再起動、rollback、再 apply、uninstall、認証・13 CGI・監視・通知、SSI 各状態、SELinux Enforcing（AVC 0）を再受入しました。
- 配布物の検証手順は配布物内の `VERIFYING.txt` と [README.md](README.md) を参照してください。

## 公開状態

本バージョンは正式公開版です。製品の追加開発や未確認機能の実装を本リリースに含めていません。既知の制約・残存リスクを明示し、安全性や全脆弱性解消を保証しません。
