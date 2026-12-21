# Nagiwrap 0.2.0 リリースノート（正式公開版・署名なし）

Nagiwrap 0.2.0 の正式公開版です。Apache を他のアプリのために稼働させたまま、Nagios の旧 Apache 公開経路だけを限定的に無効化し、Nagiwrap 自身の独立した HTTPS 待受ポートで共存できる **Apache 共存モード**を追加しました。「導入しても Nagios、外しても Nagios」の原則、既存 Nagios の監視・通知・履歴・設定・プラグイン運用、Apache / PHP の RPM 管理は維持します。

## 新機能（0.1.1 → 0.2.0）

- **Apache 共存モード**: `nagiwrap plan --mode coexist --https-port PORT [--http-redirect-port PORT]` で確認し、`nagiwrap apply --mode coexist --https-port PORT [--http-redirect-port PORT]` で導入します。Apache を停止・mask・再起動せず、標準の `/etc/httpd/conf.d/nagios.conf` 1 ファイルだけを台帳記録付きのプレースホルダへ原子的に置換し、`httpd -t` の後に graceful reload します。MainPID、80 / 443 の他アプリ待受、設定バックアップの検証を確認してから完了を記録します。
- **Nagiwrap の独立した HTTPS 待受ポート**: 共存モードでは 80 / 443 以外の HTTPS ポート（必要に応じて HTTP リダイレクトポート）を指定して、Nagiwrap 自身の HTTPS 公開経路を独立して待ち受けます。
- **Apache 上の他 Web アプリケーションの継続利用**: 他の VirtualHost、DocumentRoot、PHP / PHP-FPM、Apache の TLS 証明書・設定は変更しません。共存中も他アプリの HTTP / HTTPS static、PHP、Alias 経路を継続利用できます。
- **Nagios の旧 Apache 公開経路の限定的な無効化**: 標準 `/etc/httpd/conf.d/nagios.conf` をプレースホルダへ置き換えることで、旧 `/nagios/` と CGI 経路を HTTP / HTTPS の両方で拒否します（403 / 404）。信頼できない設定、未知の directive、条件・マクロ、追加の Listen、`.htaccess` 上書き、Nagios への別経路、複数 instance、reload できない Apache など、未対応・曖昧な構成は変更前に理由を付けて安全側に拒否します。
- **共存モードの rollback / uninstall**: 台帳に記録したモードで動作します。共存モードの rollback / uninstall は Apache を停止せず、プレースホルダを元の `nagios.conf` に復元して graceful reload します。RPM の更新は取り消しません。
- **v0.1.1 からの安全な移行**: v0.1.1 の専用モード（台帳 schema 6）をそのまま読み取れます。移行手順は、v0.1.1 専用モードの rollback で Apache を復元 → 必要なら他アプリ用の Apache 設定を有効化 → `nagiwrap apply --mode coexist --https-port PORT` を実行、です。適用中のモード変更は拒否され、移行後の台帳は schema 7 になり、既存の TLS ストア・証明書・4 管理アカウント（UID / GID）を継承します。`uninstall` は TLS ストアを削除するため移行手順には使いません。
- **RPM 再インストールと `.rpmnew` の扱い（検証範囲）**: 実装上の設計では、共存中の RPM 更新で `/etc/httpd/conf.d/nagios.conf` は `%config(noreplace)` によりプレースホルダが維持され、新しい標準設定は `.rpmnew` に置かれます。Nagiwrap は `.rpmnew` を書き換えません。記録した元設定が現在の署名済み RPM の標準 digest と一致しない場合の rollback は、検証できる `.rpmnew` が現在の signed digest と一致するときだけ復元し、得られなければ古い設定を公開せず拒否します。`status` / `scan` はプレースホルダの消失・変更、別経路の復活、`.rpmnew` を検出して通知します。実機で確認済みなのは、4 OS での同一バージョン RPM 再インストール、その試験条件内でのプレースホルダ維持、合成 `.rpmnew` の検出、検証済み `.rpmnew` を使う rollback です。実バージョンが上がる RPM 更新は NOT VERIFIED であり、上記の設計を実バージョン上昇更新で確認したものではありません。
- **製品バージョンとスナップショット自己点検値**: 製品バージョンを 0.2.0 に更新し、同梱の脆弱性・対処スナップショットの自己点検バージョンを 0.2.0、`Cargo.lock` のハッシュを 0.2.0 の lockfile に合わせました。スナップショットの基準日（2026-12-06）、15 CVE / 128 レコード、第三者依存クレートの構成は 0.1.1 から変更していません。

## 維持する機能

- 従来の Nagios 専用モード（既定。Apache を停止・mask し、Nagiwrap が 443 / 80 を担当）。
- 既存の認証・認可・セッション・CSRF 防御、TLS 証明書の世代管理と `nagiwrap tls reload`。
- 読み取り専用 Nagios CGI（13 種）の隔離実行、SSI 隔離、`cmd.cgi` の安全な Rust 代替（GET は確認画面、POST で確定）、監視・通知処理。
- CentOS 7.9 および Rocky Linux 8 / 9 / 10（x86_64）対応。RHEL 実機は未確認、CentOS 7 は EOL。
- 同梱スナップショットによるオフラインの脆弱性・対処状況確認と、既存の署名済み脆弱性 DB の検証・失効・更新機構（本番 DB 鍵・配信は未整備・保留）。
- 固有の再現可能ビルド手順、SBOM、第三者ライセンス一覧・本文、無署名配布（`SHA256SUMS` による整合性確認のみ）。

## 制約・未検証事項

- **任意の Apache 設定には対応しません。** 対応範囲は信頼できる設定、80 / 443 の Apache、標準 `/etc/httpd/conf.d/nagios.conf`、`.htaccess` 上書きなし等に限定します。未対応・曖昧な構成は安全側に拒否します。
- **Apache / PHP サーバー全体を保護する製品ではありません。** 専用モードは Apache / PHP を Nagios の公開経路から外すことによる対策で、Apache / PHP パッケージ自体の脆弱性を修正するものではありません。共存中は Apache / PHP が他アプリのために稼働し続けるため、サーバー全体の Apache / PHP の脆弱性は `status` / `scan` で「未対策」として表示し、保護済みとは表示しません。`assess` は保護状態を診断ファイルに含めないため、パッケージが `affected` の Apache / PHP 関連 CVE の対策軸を「判定不能」として表示します（詳細は [docs/SECURITY.md](docs/SECURITY.md)）。
- **実バージョンが上がる RPM 更新は NOT VERIFIED** です。本受入環境の正規リポジトリには更新候補が無く、実バージョンが上がる RPM 更新は実施できていません。実機で確認済みなのは、4 OS での同一バージョン RPM 再インストール、その試験条件内でのプレースホルダ維持、合成 `.rpmnew` の検出、検証済み `.rpmnew` を使う rollback です。再インストールの成功を実バージョン上昇更新の成功として扱わず、設計意図を検証済みの結果として扱いません。
- **RHEL 7 / 8 / 9 / 10 の実機は NOT VERIFIED** です。Rocky Linux の結果を RHEL の検証済みとは扱いません。CentOS 7 は EOL です。
- **Apache 以外の Web サーバーとの共存は今回の対象外** です。他アプリのコードが自発的に Nagios ファイルを公開する行為や、root による意図的なプレースホルダ削除・変更は防げません。
- **完全無停止を保証するものではありません。** 下記の連続アクセス試験は対象 OS・操作・経路・測定条件の範囲での実測であり、その範囲を超える無停止を保証しません。`apply` / `rollback` / `uninstall` の失敗・中断時は Apache を自動で停止・再起動せず fail closed とし、明示的な rollback で復元します。
- その他の既知の制約（`CVE-2026-48553` / `CVE-2026-48554` の `partially_mitigated`、EL7 の D3-B 残存リスク、EL8〜10 の同一 instance 内 proc 参照、JavaScript CSP 制限、JSON / WML / WRL 未対応、SSI 不在時の HTML shadow 反映制約、独自 SELinux ポリシー未実装、OS / パッケージ側の未修正脆弱性、スナップショット範囲の限定）は [docs/SECURITY.md](docs/SECURITY.md) を参照してください。

## 検証

### 既存の共存機能受入（v0.2.0 Apache 共存機能、事前受入バイナリ）

- Linux x86_64 全回帰（Rocky Linux 9.9 KVM、非 root、Rust 1.98.1、offline locked）: 721 PASS / 0 FAIL / 28 ignored / 41 result blocks。v0.1.1 の 697 / 0 / 28 / 40 からの差分は新規 24 テストと result block 1 件で、既存テストの削除・弱化はありません。
- v0.1.1 からの実機移行（CentOS 7.9、Rocky Linux 8.10 / 9.9 / 10.3 の fresh VM）: 公式 v0.1.1 専用モード導入 → 直接モード変更拒否 → 公式 rollback → HTTP / HTTPS static・PHP・Alias アプリ追加 → 共存モード apply（台帳 schema 6 → 7）→ TLS ストア・証明書・アカウント継承 → rollback / reapply / RPM reinstall / uninstall → 元設定復元まで全 PASS。SELinux Enforcing、関連 AVC 0。
- 連続アクセス試験（4 OS、`apply` / `rollback` / `reapply` / `uninstall` の各操作中）: HTTP static、HTTPS static、HTTP PHP、HTTPS PHP、Alias の 5 経路、合計 24,183 リクエスト、body 一致、失敗・接続失敗・タイムアウト 0。HTTPS は明示 CA ファイルによる検証とホスト名検証を必須とし、検証省略は行っていません。
- 4 OS の同一バージョン RPM 再インストール: PASS（試験条件内で placeholder 維持、backup 維持、他アプリ 5 経路継続、旧経路拒否、CA 検証 TLS、AVC 0）。合成 `.rpmnew` の検出、検証済み `.rpmnew` を使う rollback も確認済み。実バージョンが上がる RPM 更新は NOT VERIFIED。

### 正式 v0.2.0 候補の確認

- 再現可能ビルド: 正式ソースアーカイブから独立した 2 回の fresh ビルド（A / B）を実施し、バイト一致を確認しました。正式バイナリは 7,046,048 bytes、SHA-256 `7023ba1abfd2f9add0d5c9832fd493be46ef3cd65fdbd06ae2278fb39d512dcd`（ELF64 x86_64、PT_INTERP なし、DT_NEEDED 0 の静的 musl）です。事前受入バイナリ（SHA-256 `8f77d6737e8391e12501403274b684d1c1d06c8a5eb4c2c21f20c406911736ba`）との差は、製品バージョン表示、スナップショット自己点検値・lockfile ハッシュ、利用者向け文書・配布メタデータに起因し、Apache 共存・保護ロジックの変更はありません。
- Linux x86_64 全回帰（正式ソースアーカイブ、Rocky Linux 9.9 KVM、非 root、Rust 1.98.1、offline locked）: 721 PASS / 0 FAIL / 28 ignored / 41 result blocks（事前受入と同一件数）。
- 正式バイナリによる限定的な実機確認: CentOS 7.9 および Rocky Linux 10.3 の隔離 VM で PASS（CentOS 7.9: 専用モードの apply / rollback / uninstall と v0.1.1 からの共存モード移行、Rocky Linux 10.3: v0.1.1 からの共存モード移行と rollback / reapply / uninstall、TLS 検証・状態台帳・元設定復元を含む）。Rocky Linux 8.10 / 9.9 は、製品の実行ロジックが事前受入済みコードと同一で、差分がバージョン・スナップショット自己点検値・文書のみであるため、事前受入の 4 OS 受入結果を再利用しています。
- 既存 v0.1.1 受入証跡（2,091 PASS / 0 FAIL）は保全し、SSI 隔離・認証・CGI などの既存機能の証跡として再利用しています。

## 配布物

- `nagiwrap-0.2.0-linux-x86_64.tar.gz`: 正式配布アーカイブ（署名なし）。実行バイナリ `nagiwrap`、ライセンス、帰属表示、第三者ライセンス本文、SBOM、脆弱性スナップショット説明、検証手順、再現ビルド手順、`SHA256SUMS` を含みます。
- `nagiwrap-0.2.0-source.tar.gz`: 正式ソースアーカイブ（製品ソース、テストコード、必要なツール、assets、vendored dependencies、ライセンス、SBOM、利用者向け文書）。
- `SHA256SUMS`: 上記アーカイブの SHA-256 一覧。各アーカイブの SHA-256 は配布物内の `SOURCE-INFO.txt` と `BUILD-FROM-SOURCE.txt` にも記録されます。

本リリースは**署名なし**です。本番署名鍵、公開鍵（`KEYS/`）、`SHA256SUMS.minisig`、`*.minisig`、合成試験用の鍵・署名、`TEST-KEY-WARNING.txt` は含みません。`SHA256SUMS` は暗号学的署名ではなく、ファイルの整合性確認に使用します。署名済みと誤認しないでください。

## 公開状態

本バージョンは正式公開版です。既知の制約・未検証事項を明示し、安全性や全脆弱性解消を保証するものではありません。導入前に配布元の公開 SHA-256 と `SHA256SUMS` を照合してください。
