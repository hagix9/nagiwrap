# Nagiwrap

既存の Nagios Core（EPEL）を対象とする、最小限のセキュリティラッパーです。
**導入しても Nagios、外しても Nagios** を原点とし、既存の Nagios の監視・通知・履歴・設定・プラグインの運用を維持したまま、Apache / PHP を公開経路から外して Rust 製の代替機構で運用を継続します。

バージョン **0.1.1** の正式公開版です。本バージョンの正式配布物は**署名なし**で、`SHA256SUMS` による整合性検証のみを提供します。

> 導入しても Nagios、外しても Nagios。

## 製品概要

Nagiwrap は新しい監視製品や総合セキュリティ製品ではなく、既存の Nagios Core を安全に使い続けるためのラッパーです。Apache / PHP の脆弱性や既存 Nagios の Web 公開経路に関する問題が起きたとき、管理者が明示的に `apply` を実行することで、Apache / PHP をアンインストールせずに公開経路から外し、Nagiwrap の HTTPS 公開経路へ切り替えます。

主な機能:

- **診断・判定**: `scan`（読み取り専用診断）、`scan --export`、`assess`、`status`、`guide`。日本語・英語の出力に対応（`--lang ja|en`、ロケールによる自動選択）。
- **導入・復帰・解除**: `plan`（読み取り専用の事前確認）、`apply`、`rollback`、`uninstall`。すべて管理者の明示操作で行い、自動切り替え・自動 rollback は行いません。
- **HTTPS 公開経路と認証**: Rust 製 HTTPS サーバー、Nagios の `passwd` を使うログイン、メモリ上のセッション、CSRF 対策、回数制限、`nagiwrap-auth` による認証分離。
- **CGI 実行基盤**: 読み取り専用 Nagios CGI（13 種）を隔離された view プロセスで実行。EL8〜10 では専用 mount namespace 内で、SSI ディレクトリが存在するときは空の読み取り専用 tmpfs に置き換え、起動時に存在しないときは HTML 親ディレクトリを読み取り専用 tmpfs で覆って既存項目を読み取り専用 bind mount し `ssi` を除くことで、起動後にホストへ SSI が作成・変更されても CGI から参照・実行できないようにします（EL7 は検証済み HTML コピーから SSI を除外）。`cmd.cgi` は既存バイナリを実行せず、安全な Rust 代替（GET は確認画面、POST で確定）を提供します。
- **SSI 不在時の HTML shadow の制約（EL8〜10）**: ホストの SSI ディレクトリが存在しない状態で view を起動した場合、ホスト側 HTML 親ディレクトリ直下の項目の追加・置換は view の再起動まで反映されない場合があります。対応は既存の正式運用手順（`nagiwrap status` / `nagiwrap guide` の案内、必要に応じて root での `nagiwrap apply`）に従ってください。ホスト側の既存 SSI ディレクトリ・ファイルは変更・削除しないでください。SSI 隔離は維持されます。
- **同梱の脆弱性・対処スナップショット**: 基準日 2026-12-06、15 CVE / 128 レコード、鮮度 90 日。DB・鍵・ネットワーク・利用者登録なしでオフライン確認できます。
- **任意の署名済み脆弱性 DB**: `db status` / `db verify` / `db import` / `db update --url`。既存の署名・失効・DB 検証機構は維持していますが、本番の DB 鍵・配信は未整備・保留です。

## 対応環境

- **対象 OS（x86_64）**: CentOS 7、Rocky Linux 8 / 9 / 10。
  - 仮想マシンでの受入は v0.1.0 で CentOS 7.9、Rocky Linux 8.10 / 9.9 / 10.3 で実施しています。v0.1.1 でも 4 OS で受入を実施し、合計 2,091 PASS / 0 FAIL です。

    | OS | PASS | FAIL |
    |---|---:|---:|
    | CentOS 7.9 | 454 | 0 |
    | Rocky Linux 8.10 | 545 | 0 |
    | Rocky Linux 9.9 | 546 | 0 |
    | Rocky Linux 10.3 | 546 | 0 |
    | 合計 | 2,091 | 0 |

    Rocky Linux 8.10 の既存 NOTE 1 件（v0.1.0 の EL8 SSI 警告が再現せず）は保持しています。EL7（CentOS 7.9）は既存の検証済みコピー方式を維持しており、v0.1.0 の SSI 警告は再現しませんでした（NOTE）。
  - **RHEL 7 / 8 / 9 / 10 は実機未確認**です。Rocky Linux の結果を RHEL の検証済み結果とは扱いません。CentOS 7 は EOL であり、OS の更新は提供されません。
- **対象ホスト**: Nagios 専用ホスト。Apache を他の用途にも使っている場合や、専用ホストであることを確認できない場合、`apply` は変更前に拒否します。
- **SELinux / auditd**: Enforcing / Permissive / Disabled のいずれでも利用でき、auditd や追加 RPM を必須としません。必要な隔離は systemd と seccomp で成立させ、分離が成立しない環境では `apply` を拒否します。SELinux のモードや auditd の設定は変更しません。
- **正式配布バイナリ**: Linux x86_64 向け静的 musl バイナリ（target `x86_64-unknown-linux-musl`、Rust 1.98.1）。PT_INTERP / DT_NEEDED を持たず、動的 libc なしで動作します。

## インストールと基本的な使い方

1. GitHub Release から配布アーカイブ、ソースアーカイブ、`SHA256SUMS` を取得します。
2. 配布アーカイブの SHA-256 を確認し、展開後に `sha256sum -c SHA256SUMS`（macOS は `shasum -a 256 -c SHA256SUMS`）を実行します。手順の詳細は配布物内の `VERIFYING.txt` と下記「配布物の検証（署名なし）」を参照してください。
3. `nagiwrap plan` で導入条件と変更内容を確認します（読み取り専用）。
4. root で `nagiwrap apply` を実行します。成功すると Nagios を再起動せずに Apache が停止・mask され、Nagiwrap の HTTPS 公開経路へ切り替わります。
5. `nagiwrap status` または `nagiwrap guide` で状態を確認し、詳細な診断は `nagiwrap scan` を実行します。
6. Apache 公開経路へ戻すときは root で `nagiwrap rollback`、Nagiwrap を解除するときは root で `nagiwrap uninstall` を実行します。

```bash
nagiwrap guide                         # 今の状態と次の操作を案内（引数なしの nagiwrap も同じ）
nagiwrap scan                          # 読み取り専用の診断（--json、--lang ja|en）
nagiwrap scan --export diag.json       # 閉域網から持ち出す診断ファイルを新規作成
nagiwrap assess diag.json              # 別のマシンでローカルの DB を使って判定
nagiwrap plan                          # 導入条件と変更内容を確認（読み取り専用）
nagiwrap apply                         # root: 導入・更新（Apache を公開しない）
nagiwrap status                        # 現在の状態と利用状態を確認
nagiwrap rollback                      # root: 導入前の Apache 公開経路へ戻す
nagiwrap uninstall                     # root: Nagiwrap を解除する
nagiwrap tls reload                    # Web 証明書を検証・切替（Web が反映を報告したときだけ成功）
nagiwrap db verify bundle.json         # 署名済み DB バンドルを検証（書き込みなし）
nagiwrap db import bundle.json         # 検証に合格した DB だけを原子的に取り込む
nagiwrap db status                     # ローカル DB の状態（読み取り専用）
nagiwrap db update --url https://...   # 署名済み DB を HTTPS で取得して取り込む
```

> 正式配布物は署名なしです。本番署名鍵、`KEYS/`、`SHA256SUMS.minisig`、`*.minisig`、合成試験用の鍵・署名、`TEST-KEY-WARNING.txt` は含みません。`SHA256SUMS` は暗号学的署名ではなく、偶発的な破損やファイル不整合を検出するための整合性確認です。署名済みと誤認しないでください。

Apache / PHP は公開経路から外すだけでアンインストールせず、yum / dnf による RPM 更新も妨げません。Nagiwrap は自動で切り替えや rollback を行いません。`rollback` / `uninstall` は導入前に動いていた Apache の応答を確認できた場合だけ完了を記録し、Nagiwrap が変更した資産だけを戻します。RPM の更新は取り消しません。

より詳しい手順は [運用・インストールマニュアル](docs/OPERATIONS.md)、セキュリティ上の注意と残存リスクは [セキュリティと既知の制約](docs/SECURITY.md)、変更点は [リリースノート](RELEASE-NOTES-0.1.1.md) を参照してください。

## 配布物の検証（署名なし）

正式配布物は署名なしです。`SHA256SUMS` は暗号学的署名ではないため、真正性を単独で保証するものではありません。

1. 配布ディレクトリで `sha256sum -c SHA256SUMS`（macOS は `shasum -a 256 -c SHA256SUMS`）を実行し、すべてのファイルが `OK` になることを確認します。
2. 配布アーカイブの SHA-256 は、プロジェクトが独立した認証済み経路で公表した値と照合してから展開し、展開後にもう一度 1 を実行します。公表値がない場合、`SHA256SUMS` は偶発的な破損やファイル不整合を検出できますが、真正性は保証しません。
3. 「署名なし」と表示された配布物に `KEYS/`、`SHA256SUMS.minisig`、`*.minisig`、`*.pub`、`TEST-KEY-WARNING.txt` が含まれる場合は不正として扱い、公式配布元から再取得してください。
4. ソースアーカイブの SHA-256 は、配布物内の `SOURCE-INFO.txt` と `BUILD-FROM-SOURCE.txt` に記録されています。これらも署名されていないため、必要なら独立した認証済み経路の値と照合してください。
5. 唯一の実行ファイルが `./nagiwrap` であること、`SBOM.cdx.json`、`THIRD_PARTY_LICENSES/`、`ATTRIBUTION`、`VULN-SNAPSHOT-README.txt` を確認してください。

## ビルド

正式配布 target は `x86_64-unknown-linux-musl` です。GitHub リポジトリのクローンと正式ソースアーカイブでは依存クレートの扱いが異なります。target が未導入の場合は `rustup target add x86_64-unknown-linux-musl` で追加し、musl 向けの C コンパイラ・ar を用意してください。

### GitHub リポジトリのクローンから通常ビルドする場合

GitHub リポジトリは軽量化のため `vendor/` を含めていません。また `.cargo/config.toml` は vendor 参照を行いません。Cargo が `Cargo.lock` に固定された依存クレートを crates.io から取得するか、ローカルの Cargo キャッシュを利用します（初回はネットワーク接続または取得済みキャッシュが必要です）。

```bash
cargo build --release --locked --target x86_64-unknown-linux-musl
```

通常ビルドは開発・通常利用向けにサポートされますが、依存クレートの展開元パスが正式ソースアーカイブの `vendor/` と異なるため、生成バイナリのバイト列は正式配布バイナリと一致しない場合があります。依存バージョンは `Cargo.lock` で固定されます。正式配布バイナリの再現には正式ソースアーカイブを使用してください。

### 正式ソースアーカイブからオフライン・再現ビルドする場合

正式ソースアーカイブには完全な `vendor/` とオフライン用の `.cargo/config.toml` が含まれます。ネットワーク接続なしで、`Cargo.lock` に固定された依存関係を使ってビルドできます。

```bash
cargo build --release --locked --offline --target x86_64-unknown-linux-musl
```

正式配布物に同梱される `BUILD-FROM-SOURCE.txt` に、使用した Rust / C ツールチェーン、`SOURCE_DATE_EPOCH`、パス置換、期待されるバイナリのサイズと SHA-256 を示しています。開発用の glibc target は正式配布 target 外です。CentOS 7 でソースからビルドする場合も musl target を使用してください。

## ライセンスと文書

- Nagiwrap 自身: **MIT OR Apache-2.0**（[LICENSE-MIT](LICENSE-MIT)、[LICENSE-APACHE](LICENSE-APACHE)）
- 第三者クレートの一覧: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)、ライセンス本文: [THIRD_PARTY_LICENSES/](THIRD_PARTY_LICENSES/)
- 帰属表示・CVE 情報源の注意: [ATTRIBUTION](ATTRIBUTION)
- SBOM: [SBOM.cdx.json](SBOM.cdx.json)（説明: [SBOM-README.txt](SBOM-README.txt)）
- 同梱スナップショットの説明: [assets/VULN-SNAPSHOT-README.txt](assets/VULN-SNAPSHOT-README.txt)
- 運用マニュアル: [docs/OPERATIONS.md](docs/OPERATIONS.md)
- セキュリティと既知の制約: [docs/SECURITY.md](docs/SECURITY.md)
- 正式リリースノート: [RELEASE-NOTES-0.1.1.md](RELEASE-NOTES-0.1.1.md)
