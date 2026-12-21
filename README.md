# Nagiwrap

既存の Nagios Core（EPEL）を対象とする、最小限のセキュリティラッパーです。
**導入しても Nagios、外しても Nagios** を原点とし、既存の Nagios の監視・通知・履歴・設定・プラグインの運用を維持したまま、Apache / PHP を公開経路から外して Rust 製の代替機構で運用を継続します。

バージョン **0.2.0** の正式公開版です。本バージョンでは、Apache を他のアプリのために稼働させたまま、Nagios の旧 Apache 公開経路だけを限定的に無効化し、Nagiwrap の独立した HTTPS ポートで共存できる **Apache 共存モード**を追加しました。本バージョンの正式配布物は**署名なし**で、`SHA256SUMS` による整合性検証のみを提供します。

> 導入しても Nagios、外しても Nagios。

## 製品概要

Nagiwrap は新しい監視製品や総合セキュリティ製品ではなく、既存の Nagios Core を安全に使い続けるためのラッパーです。Apache / PHP の脆弱性や既存 Nagios の Web 公開経路に関する問題が起きたとき、管理者が明示的に `apply` を実行することで、Apache / PHP をアンインストールせずに Nagios の公開経路から外し、Nagiwrap の HTTPS 公開経路へ切り替えます。これは Apache / PHP パッケージ自体の脆弱性を修正するものではありません。Apache を他のアプリにも使っている場合は、明示的に共存モードを選べますが、共存中は Apache / PHP が他アプリのために稼働し続けるため、サーバー全体の Apache / PHP の脆弱性は「未対策」のままです。

主な機能:

- **診断・判定**: `scan`（読み取り専用診断）、`scan --export`、`assess`、`status`、`guide`。日本語・英語の出力に対応（`--lang ja|en`、ロケールによる自動選択）。
- **導入・復帰・解除**: `plan`（読み取り専用の事前確認）、`apply`、`rollback`、`uninstall`。すべて管理者の明示操作で行い、自動切り替え・自動 rollback は行いません。既定は従来の専用モードです。
- **Apache 共存モード（v0.2.0）**: `--mode coexist --https-port PORT [--http-redirect-port PORT]` を明示した場合だけ有効になります。Apache を停止・mask せず、標準の `/etc/httpd/conf.d/nagios.conf` 1 ファイルだけを台帳記録付きのプレースホルダへ原子的に置換し、`httpd -t` の後に graceful reload します。他の VirtualHost、DocumentRoot、PHP / PHP-FPM、Apache の TLS 証明書・設定は変更せず、他アプリの HTTP / HTTPS static、PHP、Alias の継続利用を維持します。旧 `/nagios/` 経路は HTTP / HTTPS の両方で拒否します。指定ポートを外部に公開する場合は、利用者側で firewalld 等の必要なポートを許可してください（Nagiwrap は firewalld や SELinux ポリシーを変更しません）。
- **v0.1.1 からの移行**: v0.1.1 の専用モード（台帳 schema 6）はそのまま読めます。共存モードへ移行するには、先に `nagiwrap rollback` で Apache を復元し、必要なら他アプリの Apache 設定を有効化してから `nagiwrap apply --mode coexist --https-port PORT [--http-redirect-port PORT]` を実行します（適用中のモード変更は拒否されます）。移行後の台帳は schema 7 で、既存の TLS ストア・証明書・管理アカウント・その他の管理資産を継承します。`uninstall` は TLS ストアを削除するため移行には使いません。
- **HTTPS 公開経路と認証**: Rust 製 HTTPS サーバー、Nagios の `passwd` を使うログイン、メモリ上のセッション、CSRF 対策、回数制限、`nagiwrap-auth` による認証分離。
- **CGI 実行基盤**: 読み取り専用 Nagios CGI（13 種）を隔離された view プロセスで実行。EL8〜10 では専用 mount namespace 内で SSI ディレクトリを空の読み取り専用 tmpfs に置き換え、起動時に存在しない場合は HTML 親ディレクトリを読み取り専用 tmpfs で覆って既存項目を読み取り専用 bind mount し `ssi` を除くことで、起動後にホストへ SSI が作成・変更されても CGI から参照・実行できないようにします（EL7 は検証済み HTML コピーから SSI を除外）。`cmd.cgi` は既存バイナリを実行せず、安全な Rust 代替（GET は確認画面、POST で確定）を提供します。
- **SSI 不在時の HTML shadow の制約（EL8〜10）**: ホストの SSI ディレクトリが存在しない状態で view を起動した場合、ホスト側 HTML 親ディレクトリ直下の項目の追加・置換は view の再起動まで反映されない場合があります。対応は既存の正式運用手順（`nagiwrap status` / `nagiwrap guide` の案内、必要に応じて root での `nagiwrap apply`）に従ってください。ホスト側の既存 SSI ディレクトリ・ファイルは変更・削除しないでください。SSI 隔離は維持されます。
- **同梱の脆弱性・対処スナップショット**: 基準日 2026-12-06、15 CVE / 128 レコード、鮮度 90 日。DB・鍵・ネットワーク・利用者登録なしでオフライン確認できます。依存クレート（`Cargo.lock` の third-party 構成）は 0.1.1 から変更していません。
- **任意の署名済み脆弱性 DB**: `db status` / `db verify` / `db import` / `db update --url`。既存の署名・失効・DB 検証機構は維持していますが、本番の DB 鍵・配信は未整備・保留です。

### Apache 共存モードの制約

- 任意の Apache 設定に対応するものではありません。対応範囲は、信頼できる設定、80 / 443 の Apache、標準 `/etc/httpd/conf.d/nagios.conf`（署名済み RPM の標準内容と一致すること）、`.htaccess` 上書きなし等に限定します。未知の directive、条件・マクロ、追加の Listen、Nagios への別経路、複数 instance、reload できない Apache など、未対応・曖昧な構成は理由を付けて安全側に拒否します。
- Nagiwrap は Apache / PHP サーバー全体を保護する製品ではありません。専用モードは Apache / PHP を Nagios の公開経路から外すことによる対策で、パッケージ自体の脆弱性を修正するものではありません。共存中は Apache と PHP / PHP-FPM が他アプリのために稼働し続けるため、`status` / `scan` はサーバー全体の Apache / PHP の脆弱性を「未対策」として表示し、保護済みとは表示しません（`assess` は保護状態を含まないため、パッケージが `affected` の Apache / PHP 関連 CVE の対策軸を「判定不能」として表示します）。Nagios 側の旧公開経路遮断・認証・CGI 隔離と分けて表示します。詳細は [docs/SECURITY.md](docs/SECURITY.md) を参照してください。
- Apache 以外の Web サーバーとの共存や、他アプリのコードが自発的に Nagios ファイルを公開する行為は今回の対象外です。root による意図的なプレースホルダ削除・変更は防げないため、`status` / `scan` で検出して通知します。
- RPM 再インストールと `.rpmnew` の扱いは、実装上の設計と実機確認済みの範囲を区別します。設計上は `%config(noreplace)` によりプレースホルダを維持し、新しい標準設定を `.rpmnew` に置き、Nagiwrap は `.rpmnew` を書き換えません。`status` / `scan` はプレースホルダの消失・変更、別経路の復活、`.rpmnew` を検出して通知します。実機で確認済みなのは、4 OS での同一バージョン RPM 再インストール、その試験条件内でのプレースホルダ維持、合成 `.rpmnew` の検出、検証済み `.rpmnew` を使う rollback です。本受入環境の正規リポジトリには更新候補が無く、**実バージョンが上がる RPM 更新は NOT VERIFIED** です。再インストールの成功をバージョン上昇更新の成功として扱いません。
- 連続アクセス試験の測定範囲（対象 OS、操作、5 経路、条件）を超える完全無停止は保証しません。

## 対応環境

- **対象 OS（x86_64）**: CentOS 7、Rocky Linux 8 / 9 / 10。RHEL 7 / 8 / 9 / 10 は実機未確認であり、Rocky Linux の結果を RHEL の検証済みとは扱いません。CentOS 7 は上流サポートが終了（EOL）しており、OS の更新は提供されません。
- **検証状況**:
  - v0.2.0 共存機能の事前受入（事前受入バイナリ）: Linux x86_64 全回帰 721 PASS / 0 FAIL / 28 ignored / 41 result blocks、v0.1.1 からの実機移行は CentOS 7.9 / Rocky Linux 8.10 / 9.9 / 10.3 の 4 OS で PASS、連続アクセスは 4 OS・5 経路・合計 24,183 リクエストで body 一致・失敗 0、4 OS の同一バージョン RPM 再インストール PASS（試験条件内での placeholder 維持を含む）、SELinux Enforcing・AVC 0。合成 `.rpmnew` の検出と、検証済み `.rpmnew` を使う rollback も確認済み。実バージョンが上がる RPM 更新は NOT VERIFIED。
  - v0.2.0 正式候補: Linux x86_64 全回帰 721 PASS / 0 FAIL / 28 ignored / 41 result blocks（事前受入と同一件数）。CentOS 7.9 および Rocky Linux 10.3 の隔離 VM で正式バイナリによる代表的な動作確認 PASS（CentOS 7.9: 専用モードの apply / rollback / uninstall と v0.1.1 からの共存モード移行、Rocky Linux 10.3: v0.1.1 からの共存モード移行と rollback / reapply / uninstall、TLS 検証・状態台帳・元設定復元を含む）。Rocky Linux 8.10 / 9.9 は、事前受入済みコードとの製品差分がバージョン・スナップショット自己点検値・利用者向け文書のみで実行ロジックに変更がないため、事前受入の 4 OS 受入結果を再利用しています。
  - v0.1.1 の隔離 VM 受入（既存証跡）: CentOS 7.9 454 / Rocky Linux 8.10 545 / Rocky Linux 9.9 546 / Rocky Linux 10.3 546 の合計 2,091 PASS / 0 FAIL。Rocky Linux 8.10 の既存 NOTE 1 件（v0.1.0 の EL8 SSI 警告が再現せず）は保持しています。
- **対象ホスト**: Nagios 専用ホスト（専用モード）または Apache を他のアプリにも使うホスト（明示的な共存モード）。専用モードで他用途の Apache を検出した場合や、専用ホストであることを確認できない場合は `apply` を変更前に拒否します。
- **SELinux / auditd**: Enforcing / Permissive / Disabled のいずれでも利用でき、auditd や追加 RPM を必須としません。必要な隔離は systemd と seccomp で成立させ、分離が成立しない環境では `apply` を拒否します。SELinux のモードや auditd の設定は変更しません。
- **正式配布バイナリ**: Linux x86_64 向け静的 musl バイナリ（target `x86_64-unknown-linux-musl`、Rust 1.98.1）。PT_INTERP / DT_NEEDED を持たず、動的 libc なしで動作します。

## インストールと基本的な使い方

1. GitHub Release から配布アーカイブ、ソースアーカイブ、`SHA256SUMS` を取得します。
2. 配布アーカイブの SHA-256 を確認し、展開後に `sha256sum -c SHA256SUMS`（macOS は `shasum -a 256 -c SHA256SUMS`）を実行します。手順の詳細は配布物内の `VERIFYING.txt` と下記「配布物の検証（署名なし）」を参照してください。
3. `nagiwrap plan` で導入条件と変更内容を確認します（読み取り専用）。
4. root で `nagiwrap apply` を実行します。成功すると Nagios を再起動せずに Apache が停止・mask され、Nagiwrap の HTTPS 公開経路へ切り替わります。
5. `nagiwrap status` または `nagiwrap guide` で状態を確認し、詳細な診断は `nagiwrap scan` を実行します。
6. Apache 公開経路へ戻すときは root で `nagiwrap rollback`、Nagiwrap を解除するときは root で `nagiwrap uninstall` を実行します。

### Apache 共存モードを使う場合

Apache を他のアプリにも使っている場合は、専用モードではなく共存モードを明示します。

```bash
nagiwrap plan --mode coexist --https-port 8443 [--http-redirect-port 8080]
sudo nagiwrap apply --mode coexist --https-port 8443 [--http-redirect-port 8080]
```

- HTTPS ポートは 80 / 443 以外を指定します。HTTP リダイレクトは `--http-redirect-port` を明示した場合だけ有効になります。指定ポートを外部に公開する場合は、利用者側で firewalld 等の必要なポートを許可してください。
- 変更する Apache 設定は標準 `/etc/httpd/conf.d/nagios.conf` の 1 ファイルだけです。Apache は停止・mask せず、`httpd -t` と graceful reload だけを行います。MainPID と 80 / 443 の既存待受が保たれること、旧 `/nagios/` と CGI 経路が拒否されることを確認してから完了を記録します。
- 復元は `sudo nagiwrap rollback`、解除は `sudo nagiwrap uninstall` を実行します。どちらも台帳に記録されたモードで動作し、共存モードでは Apache を停止せずに `nagios.conf` を復元して graceful reload します。
- v0.1.1 専用モード（schema 6）から移行する場合は、先に `sudo nagiwrap rollback` で Apache を復元し、必要なら他アプリの Apache 設定を有効化してから `sudo nagiwrap apply --mode coexist --https-port 8443` を実行します。適用中のモード変更は拒否され、移行後の台帳は schema 7 になります。

```bash
nagiwrap guide                         # 今の状態と次の操作を案内（引数なしの nagiwrap も同じ）
nagiwrap scan                          # 読み取り専用の診断（--json、--lang ja|en）
nagiwrap scan --export diag.json       # 閉域網から持ち出す診断ファイルを新規作成
nagiwrap assess diag.json              # 別のマシンでローカルの DB を使って判定
nagiwrap plan                          # 導入条件と変更内容を確認（読み取り専用）
nagiwrap apply                         # root: 導入・更新（専用モード）
nagiwrap apply --mode coexist --https-port 8443   # root: 共存モード（必要なら --http-redirect-port 8080）
nagiwrap status                        # 現在の状態と利用状態を確認
nagiwrap rollback                      # root: 導入前の公開経路へ戻す
nagiwrap uninstall                     # root: Nagiwrap を解除する
nagiwrap tls reload                    # Web 証明書を検証・切替（Web が反映を報告したときだけ成功）
nagiwrap db verify bundle.json         # 署名済み DB バンドルを検証（書き込みなし）
nagiwrap db import bundle.json         # 検証に合格した DB だけを原子的に取り込む
nagiwrap db status                     # ローカル DB の状態（読み取り専用）
nagiwrap db update --url https://...   # 署名済み DB を HTTPS で取得して取り込む
```

> 正式配布物は署名なしです。本番署名鍵、`KEYS/`、`SHA256SUMS.minisig`、`*.minisig`、合成試験用の鍵・署名、`TEST-KEY-WARNING.txt` は含みません。`SHA256SUMS` は暗号学的署名ではなく、偶発的な破損やファイル不整合を検出するための整合性確認です。署名済みと誤認しないでください。

Apache / PHP は Nagios の公開経路から外すだけでアンインストールせず、yum / dnf によるパッケージ管理を置き換えません。Nagiwrap は自動で切り替えや rollback を行いません。`rollback` / `uninstall` は導入前に動いていた Apache の応答を確認できた場合だけ完了を記録し、Nagiwrap が変更した資産だけを戻します。RPM の更新は取り消しません。

より詳しい手順は [運用・インストールマニュアル](docs/OPERATIONS.md)、セキュリティ上の注意と残存リスクは [セキュリティと既知の制約](docs/SECURITY.md)、変更点は [リリースノート](RELEASE-NOTES-0.2.0.md) を参照してください。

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
- 正式リリースノート: [RELEASE-NOTES-0.2.0.md](RELEASE-NOTES-0.2.0.md)
- 過去のリリースノート: [0.1.1](RELEASE-NOTES-0.1.1.md)、[0.1.0](RELEASE-NOTES-0.1.0.md)
