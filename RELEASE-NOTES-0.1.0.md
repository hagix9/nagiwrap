# Nagiwrap 0.1.0 リリースノート（正式公開版・署名なし）

Nagiwrap 0.1.0 の正式公開版です。既存の Nagios Core（EPEL）を維持する x86_64 Linux 向けの最小限のセキュリティラッパーであり、Apache / PHP を公開経路から外して Rust 製の代替機構で運用を継続します。

## 概要

- バージョン: 0.1.0
- 対象 OS（x86_64）: CentOS 7、Rocky Linux 8 / 9 / 10。RHEL 7 / 8 / 9 / 10 は実機未確認であり、Rocky Linux の結果を RHEL の検証済みとは扱いません。CentOS 7 は EOL です。
- 導入・切り替え・復帰・解除: `nagiwrap plan` → `nagiwrap apply`、`nagiwrap status` / `nagiwrap guide`、`nagiwrap rollback`、`nagiwrap uninstall`。管理者の明示操作でのみ実行し、自動切り替え・自動 rollback は行いません。Apache / PHP は公開経路から外すだけでアンインストールせず、RPM 更新も取り消しません。
- 正式配布アーカイブは Linux x86_64 の静的 musl バイナリ（target `x86_64-unknown-linux-musl`）、SBOM、サードパーティライセンス本文、帰属表示、脆弱性スナップショット説明、検証手順、再現ビルド手順を含みます。
- 正式ソースアーカイブは、製品ソース、テストコード、必要なビルド・配布ツール、assets、完全な `vendor/` とオフライン用 `.cargo/config.toml`、利用者向け文書、ライセンスおよび SBOM を含みます。
- GitHub リポジトリは軽量化のため `vendor/` を含めず、通常ビルドでは `Cargo.lock` に固定された依存クレートを Cargo が crates.io またはローカルキャッシュから取得します。GitHub クローンからの通常ビルドと、正式ソースアーカイブからのオフライン・再現ビルドの違いは [README.md](README.md) の「ビルド」を参照してください。

## 主な機能

- 読み取り専用の診断 `scan` / `scan --export` / `assess`、操作ガイド `guide`、状態確認 `status`、事前確認 `plan`。
- 明示操作による `apply` / `rollback` / `uninstall` と変更台帳。Apache を停止・mask し、Nagios を再起動せずに HTTPS 公開経路へ切り替えます。
- Nagios の `passwd` を使うログイン、メモリ上のセッション、CSRF 対策、回数制限、別プロセスの `nagiwrap-auth` による認証分離。
- 読み取り専用 Nagios CGI（13 種）の隔離実行と、既存 `cmd.cgi` を実行しない安全な Rust 代替。
- 同梱の脆弱性・対処スナップショット（基準日 2026-12-06、15 CVE / 128 レコード、鮮度 90 日）によるオフライン確認。任意の署名済み DB の検証・取り込み・HTTPS 更新にも対応しますが、本番 DB 鍵・配信は未整備です。
- 日本語・英語の出力（`--lang ja|en`、ロケール自動選択）と JSON 出力。

## セキュリティと残存リスク

- 本リリースは**署名なし**です。本番署名鍵、公開鍵（`KEYS/`）、`SHA256SUMS.minisig`、`*.minisig`、合成試験用の鍵・署名、`TEST-KEY-WARNING.txt` は含みません。`SHA256SUMS` は暗号学的署名ではなく、ファイルの整合性確認に使用します。署名済みと誤認しないでください。
- 脆弱性 DB の署名検証・信頼管理機構は維持し、製品配布署名とは分離しています。本番の DB 鍵（ルート鍵・署名鍵）・配信は未整備・保留です。
- 同梱の脆弱性・対処スナップショットは基準日 2026-12-06 の限定された範囲の情報です。鮮度は 90 日で、対象範囲外・古い・未確認の情報を安全とは扱いません。新規 CVE は次回の更新まで検出されません。
- `CVE-2026-48553` / `CVE-2026-48554` は保護中でも `partially_mitigated`（一部対策確認済み）であり、rollback / uninstall で保護を解除すると `not_mitigated`（未対策）に戻ります。`CVE-2016-0726` はローカル検査 `NW-AUTH-*` と `apply` の事前条件で扱います。
- 全 CVE を解消した、脆弱性がない、OS 全体が安全である等の保証はしません。Apache / PHP を公開経路から外してもパッケージの脆弱性が解消したわけではなく、Nagios デーモンや OS の残存リスクは別途管理が必要です。
- EL7 固有の残存リスク: CGI の exec 制限は完全な exec 禁止ではありません（D3-B）。再 exec の後も権限・通信・書込み・プロセス生成の隔離を維持しますが、侵害された CGI による監視情報の閲覧認可の迂回を完全には防げません。EL8〜10 は PID namespace と専用 procfs でホストと他 instance のプロセスを隠しますが、同じ instance 内の参照は残ります。
- その他の既知の制約: JavaScript は CSP で停止し、UI の一部機能は制限されます。JSON / WML / WRL の CGI は未対応です。独自 SELinux ポリシーは未実装です。RHEL 実機、実際の電源断、外部からの global IPv6 の接続、SSSD / LDAP / winbind（ローカルアカウントのみ正式サポート）等は未確認です。コマンドライン引数に秘密情報を置かない運用を推奨します。
- 脆弱性スナップショットの対象範囲は限定的で、記録がないことは安全の証明ではありません。詳細は配布物の `VULN-SNAPSHOT-README.txt` と [docs/SECURITY.md](docs/SECURITY.md) を参照してください。

## 配布物

- `nagiwrap-0.1.0-linux-x86_64.tar.gz`: 正式配布アーカイブ（署名なし）。実行バイナリ `nagiwrap`、ライセンス、帰属表示、第三者ライセンス本文、SBOM、脆弱性スナップショット説明、検証手順、再現ビルド手順、`SHA256SUMS` を含みます。
- `nagiwrap-0.1.0-source.tar.gz`: 正式ソースアーカイブ。製品ソース、テストコード、必要なツール、assets、vendored dependencies、ライセンス、SBOM、利用者向け文書を含みます。
- `SHA256SUMS`: 上記アーカイブの SHA-256 一覧。ソースアーカイブの SHA-256 は配布物内の `SOURCE-INFO.txt` と `BUILD-FROM-SOURCE.txt` にも記録されます。

検証手順は配布物内の `VERIFYING.txt` と [README.md](README.md) を参照してください。正式配布物には `KEYS/`、`SHA256SUMS.minisig`、`*.minisig`、`*.pub`、`TEST-KEY-WARNING.txt` は含まれません。改変されたファイルは `SHA256SUMS` の照合で検出できますが、署名による真正性保証はありません。アーカイブの SHA-256 は、独立した認証済み経路で公表された値がある場合に照合してください。

## 公開状態

本バージョンは正式公開版です。製品の追加開発や未確認機能の実装を本リリースに含めていません。既知の制約・残存リスクを明示し、安全性や全脆弱性解消を保証しません。
