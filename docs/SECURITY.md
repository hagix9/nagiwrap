# Nagiwrap セキュリティと既知の制約（v0.2.0）

本書は Nagiwrap 0.2.0 のセキュリティ上の位置づけ、対応環境、同梱スナップショットの範囲、既知の残存リスク、配布物の検証に関する注意をまとめたものです。安全性や全脆弱性の解消を保証するものではありません。

## 1. 製品の位置づけ

Nagiwrap は、既存の Nagios Core（EPEL）を安全に使い続けるための最小限のセキュリティラッパーです。新しい監視製品、総合セキュリティ製品、脆弱性情報の配信サービスではありません。

- 既存 Nagios の監視・通知・履歴・設定・プラグインの運用を維持します。
- 専用モードでは、Apache / PHP を Nagios の公開経路から外し、必要最小限の隔離を備えた Rust 製の代替機構で Web 公開経路を提供します。これは Nagios の公開経路を Apache / PHP から切り離すことによる対策であり、httpd / PHP パッケージ自体の脆弱性を修正するものではありません。Apache / PHP はアンインストールせず、RPM パッケージ管理（yum / dnf）を置き換えません。
- 共存モードでは、Apache を他のアプリのために稼働させたまま、標準 `/etc/httpd/conf.d/nagios.conf` 1 ファイルだけを台帳記録付きのプレースホルダへ置き換えて Nagios の旧 Apache 公開経路を限定的に無効化し、Nagiwrap 自身の独立した HTTPS ポートで公開します。Apache / PHP の設定・証明書・他アプリの公開経路は変更しません。Apache / PHP は他のアプリのために稼働し続けるため、サーバー全体の Apache / PHP の脆弱性が解消されたり、対策済みになったりするわけではありません。
- Apache / PHP を公開経路から外す対策は、Nagios や OS パッケージの脆弱性をすべて解消するものではありません。「脆弱性なし」と「攻撃経路の一部を遮断済み」を区別し、未確認・情報不足・古い情報を安全とは表示しません。
- 安全性を確認できない状態を「安全」と表示せず、fail closed 側に倒します。

## 2. 対応環境と検証範囲

- **対象 OS（x86_64）**: CentOS 7、Rocky Linux 8 / 9 / 10。v0.1.1 受入（既存証跡）は CentOS 7.9 454 / Rocky Linux 8.10 545 / Rocky Linux 9.9 546 / Rocky Linux 10.3 546 の合計 2,091 PASS / 0 FAIL です（Rocky Linux 8.10 の既存 NOTE 1 件を保持）。
- **v0.2.0 共存機能の事前受入（事前受入バイナリ）**: Linux x86_64 全回帰 721 PASS / 0 FAIL / 28 ignored / 41 result blocks。v0.1.1 からの実機移行は CentOS 7.9、Rocky Linux 8.10 / 9.9 / 10.3 の 4 OS で PASS（SELinux Enforcing、関連 AVC 0）。`apply` / `rollback` / `reapply` / `uninstall` 中の連続アクセスは 4 OS・5 経路・合計 24,183 リクエストで body 一致・失敗 0（HTTPS は明示 CA + ホスト名検証）。4 OS の同一バージョン RPM 再インストール、試験条件内でのプレースホルダ維持、合成 `.rpmnew` の検出、検証済み `.rpmnew` を使う rollback も PASS。実バージョンが上がる RPM 更新は NOT VERIFIED。
- **正式 v0.2.0 候補**: Linux x86_64 全回帰は 721 PASS / 0 FAIL / 28 ignored / 41 result blocks（事前受入と同一件数）。CentOS 7.9 および Rocky Linux 10.3 の隔離 VM で正式バイナリによる代表的な動作確認 PASS（CentOS 7.9: 専用モードの apply / rollback / uninstall と v0.1.1 からの共存モード移行、Rocky Linux 10.3: v0.1.1 からの共存モード移行と rollback / reapply / uninstall、TLS 検証・状態台帳・元設定復元を含む）。Rocky Linux 8.10 / 9.9 は製品の実行ロジックが事前受入済みコードと同一（差分はバージョン・スナップショット自己点検値・文書）であるため事前受入の 4 OS 受入結果を再利用しています。
- **RHEL 7 / 8 / 9 / 10**: 実機未確認です。Rocky Linux の結果を RHEL の検証済み結果とは扱いません。
- **CentOS 7**: 上流サポート終了（EOL）であり、OS の更新は提供されません。Nagiwrap は OS 更新を前提にせず既存 Nagios を守ることを目的にしますが、OS 全体の脆弱性を解消しません。
- **対象ホスト**: 専用モードは Nagios 専用ホストが対象です。Apache を他の用途にも使うホストや、専用ホストであることを確認できないホストでは専用モードの `apply` を変更前に拒否します。Apache を他のアプリにも使うホストでは、`--mode coexist --https-port PORT` を明示した共存モードを使用します（未対応・曖昧な Apache 設定は変更前に拒否します）。
- **SELinux / auditd**: Enforcing / Permissive / Disabled のいずれでも利用でき、auditd や追加 RPM は必須ではありません。SELinux のモードや auditd の設定は変更しません。独自 SELinux ポリシーによる追加防御は未実装です。
- **未確認事項**: RHEL 実機、実バージョンが上がる RPM 更新（正規リポジトリに更新候補なし。実機確認済みは 4 OS の同一バージョン RPM 再インストール、その試験条件内でのプレースホルダ維持、合成 `.rpmnew` の検出、検証済み `.rpmnew` を使う rollback）、実電源断、外部からの global IPv6 接続、SSSD / LDAP / winbind（ローカルアカウントのみ正式サポート）、一部の周辺環境・運用条件は未確認です。

## 3. 同梱の脆弱性・対処スナップショット

本バージョンには、基準日 **2026-12-06**、**15 CVE / 128 レコード**、鮮度 **90 日** のスナップショットをバイナリに埋め込み、`status` / `guide` / `scan` / `assess` から確認できます。オフラインで動作し、DB・鍵・URL・登録・ネットワークは不要です。

- 対象範囲は限定的なキュレーションであり、網羅的な CVE 一覧ではありません。
- 記録がないパッケージや対象範囲外は安全とは扱わず、未確認として表示します。
- 基準日より後に公表された脆弱性は、次回のスナップショット更新または明示的に取り込んだ署名済み DB まで検出されません。鮮度 90 日を過ぎた情報は「古い」として扱います。
- パッケージの状態（affected / fixed 等）と Nagiwrap の対策状態（対策確認済み / 一部対策確認済み / 未対策 / 判定不能 / 対策対象外）を分けて表示します。
- スナップショットの生データは `assets/vuln-snapshot.json`、詳細な範囲・情報源・帰属・限界は `assets/VULN-SNAPSHOT-README.txt` を参照してください。

### モード別の対策範囲と判定コマンドの表示

同梱スナップショットは、パッケージの状態（`current`）と Nagiwrap の対策状態（`mitigation`）を別の軸として表示します。Apache / PHP 関連 CVE では、次のとおりモードによる違いがあります。

- **専用モード（保護状態を確認できる保護中）**: Apache / PHP を Nagios の公開経路から外し、Nagiwrap の HTTPS と隔離した CGI 基盤へ切り替えることによる対策です。httpd / PHP パッケージ自体の脆弱性を修正するものではなく、パッケージ状態は `affected` のままです。`status`（対策状態の集計）と `scan`（CVE・パッケージ単位の詳細）では、パッケージが `affected` の Apache / PHP 関連 CVE の対策軸を、公開 HTTP 経路の範囲（`verified_scope`）で「対策確認済み（`mitigated`）」と表示します。これはパッケージが修正済みになったことを意味しません。httpd / PHP の RPM 更新は別途必要です。
- **Apache 共存モード（保護状態を確認できる保護中）**: Nagios の旧 Apache 公開経路を限定的に無効化しますが、Apache / PHP は他のアプリのために稼働し続けます。そのため、サーバー全体の Apache / PHP の CVE は、`status` / `scan` の対策軸でも「未対策（`not_mitigated`）」と表示し、保護済みとは表示しません（理由は `apache_remains_public_for_other_apps` / `php_remains_public_for_other_apps`）。Nagios 側の旧公開経路・JSON UI・`cmd.cgi` など、Nagios の公開経路に関する CVE は、旧経路の無効化と Nagiwrap の保護を確認できた範囲で「対策確認済み（`mitigated`）」または「一部対策確認済み（`partially_mitigated`）」になります。
- **`assess`**: `scan --export` の診断ファイルにはローカルの保護状態（台帳・モード・Apache の状態）を含めないため、`assess` は保護状態を判定できません。パッケージが `affected` などの Apache / PHP 関連 CVE は「判定不能（`unverified`、理由 `protection_state_unavailable`）」、パッケージが `fixed` / `not_affected` の場合は「対策対象外（`not_applicable`）」と表示されます。`assess` の結果だけで専用モード・共存モードの保護を確認したと扱わないでください。
- 保護状態を確認できない場合、`status` / `scan` の対策軸も「判定不能（`unverified`）」になります。

### 同梱スナップショットに含まれる CVE の概要

以下の表は基準日時点の要約です。パッケージの実際の状態、修正版、適用可否は環境と RPM バージョンにより異なります。Nagiwrap による対策は公開経路の遮断や代替実装による部分的な緩和を含み、パッケージ自体の脆弱性を修正するものではありません。対策状態は上記のとおりモードと確認できる保護状態によって異なります。

| CVE | 概要 | Nagiwrap 保護中の扱い・注意（専用モード／Apache 共存モード） |
|---|---|---|
| CVE-2016-0726 | EPEL Nagios の既定認証情報（`/etc/nagios/passwd`） | ローカル検査 `NW-AUTH-*` と `apply` の事前条件で扱う（両モード共通。一部対策確認済み）。管理者によるパスワード変更が必要 |
| CVE-2018-18245 | Nagios `summary.cgi` の XSS | 旧 Apache CGI 公開経路を遮断（両モードとも、保護状態を確認できる場合に対策確認済み）。Nagios RPM の更新を推奨 |
| CVE-2020-13977 | Nagios JSON / histogram UI の問題 | 旧 JSON / レガシー UI 経路を公開しない（両モードとも対策確認済み）。Nagios RPM の更新を推奨 |
| CVE-2026-48548 | Nagios `cmd.cgi` の CSRF（Cookie 欠落時） | 既存 `cmd.cgi` を実行せず Rust 代替を使用（両モードとも対策確認済み）。Nagios RPM は別途更新を推奨 |
| CVE-2026-48549 | Nagios `cmd.cgi` の CSRF トークン回避 | 既存 `cmd.cgi` を実行せず Rust 代替を使用（両モードとも対策確認済み）。Nagios RPM は別途更新を推奨 |
| CVE-2026-48550 | Nagios `cmd.cgi` の reflected XSS | 既存 `cmd.cgi` を実行せず Rust 代替を使用（両モードとも対策確認済み）。Nagios RPM は別途更新を推奨 |
| CVE-2026-48551 | Nagios `cmd.cgi` の CSRF 回避 | 既存 `cmd.cgi` を実行せず Rust 代替を使用（両モードとも対策確認済み）。Nagios RPM は別途更新を推奨 |
| CVE-2026-48552 | Nagios `jsonquery.js` の DOM XSS | JSON Query 系 UI を公開しない（両モードとも対策確認済み）。Nagios RPM の更新を推奨 |
| CVE-2026-48553 | Nagios デーモンのカスタムマクロ経由のコマンド実行 | **一部対策確認済み（`partially_mitigated`、両モード共通）**。Web 経路は遮断するがデーモン側の欠陥は残る。rollback / uninstall で未対策に戻る |
| CVE-2026-48554 | Nagios デーモンの通知マクロ経由のコマンド実行 | **一部対策確認済み（`partially_mitigated`、両モード共通）**。Web 経路は遮断するがデーモン側の欠陥は残る。rollback / uninstall で未対策に戻る |
| CVE-2024-38475 | Apache `mod_rewrite` の出力エスケープ | **専用:** Apache を停止・mask し公開経路から外す。公開 HTTP 経路の範囲で対策確認済み（`mitigated`、パッケージは `affected` のまま）。**共存:** 旧 Nagios Apache 経路だけを無効化し、Apache は他アプリのために稼働し続けるためサーバー全体は未対策（`not_mitigated`）。httpd RPM は別途更新を検討 |
| CVE-2024-24795 | Apache のレスポンス分割（CGI / FCGI 等） | **専用:** Apache を停止・mask し公開経路から外す。公開 HTTP 経路の範囲で対策確認済み（`mitigated`、パッケージは `affected` のまま）。**共存:** サーバー全体は未対策（`not_mitigated`）。httpd RPM は別途更新を検討 |
| CVE-2026-119618 | `mod_http2` の use-after-free / 遠隔コード実行 | **専用:** Apache を停止・mask し、Nagiwrap 自身は HTTP/2 を使用しない。公開 HTTP 経路の範囲で対策確認済み（`mitigated`、パッケージは `affected` のまま）。**共存:** Apache は他アプリのために HTTP/2 を含め稼働し続けるためサーバー全体は未対策（`not_mitigated`）。mod_http2 の更新を推奨 |
| CVE-2026-109618 | PHP のリクエスト解析不具合によるメモリ破壊（php2shell） | **専用:** Apache / PHP を Nagios の公開経路から外す。公開 HTTP 経路の範囲で対策確認済み（`mitigated`、パッケージは `affected` のまま）。**共存:** Apache / PHP は他アプリのために稼働し続けるためサーバー全体は未対策（`not_mitigated`）。PHP RPM の更新を推奨 |
| CVE-2026-109619 | PHP のエラー処理による UAF（php2shell） | **専用:** Apache / PHP を Nagios の公開経路から外す。公開 HTTP 経路の範囲で対策確認済み（`mitigated`、パッケージは `affected` のまま）。**共存:** Apache / PHP は他アプリのために稼働し続けるためサーバー全体は未対策（`not_mitigated`）。PHP RPM の更新を推奨 |

上表は要約であり、詳細な条件・参照 URL・修正版・対象外条件は `assets/vuln-snapshot.json` と `assets/VULN-SNAPSHOT-README.txt` を参照してください。CISA KEV は CC0 の参照フラグとして使用し、推奨や承認を意味しません。

## 4. セキュリティ上の注意

- **配布物は署名なし**: 本バージョンの正式配布物は `SHA256SUMS` による整合性検証のみで、暗号学的署名はありません。`KEYS/`、`SHA256SUMS.minisig`、`*.minisig`、`*.pub`、`TEST-KEY-WARNING.txt` が含まれる「署名なし」表示の配布物は不正として扱い、公式配布元から再取得してください。アーカイブの SHA-256 は独立した認証済み経路の値がある場合に照合してください。
- **脆弱性 DB の署名検証**: 既存の署名・失効・DB 検証機構は維持しています。本番の DB ルート公開鍵はバイナリに組み込まれておらず、本番の DB 鍵（ルート鍵・署名鍵）と配信は未整備・保留です。DB に依存する判定は未確認になります。
- **コマンドライン引数に秘密情報を置かない**: プロセスのコマンドライン引数は他のプロセスから参照され得ます。パスワードや秘密情報を引数に渡さないでください。
- **認証情報の管理**: Nagios の `passwd` と `htpasswd` の管理は既存の運用に従ってください。既定の認証情報が残っていないことを確認してください。
- **ログと診断ファイル**: `scan --export` はホスト名・IP アドレス・ユーザー名・設定原文を含みませんが、診断結果や `status` の出力を共有する際は環境に応じて取り扱ってください。公開の場に認証情報や設定原文を貼り付けないでください。
- **root 操作**: `apply` / `rollback` / `uninstall` は root で実行します。信頼できないバイナリや改変された配布物を実行しないでください。実行前に `SHA256SUMS` と配布元の公開値を確認してください。
- **Apache 共存モードの注意**: 変更する Apache 設定は標準 `/etc/httpd/conf.d/nagios.conf` だけです。指定ポート（HTTPS ポート、必要なら HTTP リダイレクトポート）を外部に公開する場合は、利用者側で firewalld 等の必要なポートを許可してください。Nagiwrap は firewalld や SELinux ポリシーを変更しません。Apache / PHP が他アプリのために稼働する限り、サーバー全体の Apache / PHP の脆弱性は `status` / `scan` で「未対策」のままであり、`assess` では保護状態を診断ファイルに含めないため、パッケージが `affected` の Apache / PHP 関連 CVE の対策軸は「判定不能」になります。専用モードも Apache / PHP を Nagios の公開経路から外す対策であり、パッケージ自体の脆弱性を修正するものではありません。Nagios 側の保護と混同しないでください（§3 参照）。
- **RPM 再インストールと `.rpmnew`（検証範囲）**: 実装上の設計では、共存中の RPM 更新で `%config(noreplace)` によりプレースホルダが維持され、新しい標準設定は `.rpmnew` に置かれます。Nagiwrap は `.rpmnew` を書き換えません。記録した元設定と現在の署名済み RPM の標準 digest が一致しない場合の rollback は、検証できる `.rpmnew` が現在の signed digest と一致するときだけ復元し、得られなければ古い設定を公開せず拒否します。実機で確認済みなのは、4 OS での同一バージョン RPM 再インストール、その試験条件内でのプレースホルダ維持、合成 `.rpmnew` の `status` / `scan` 検出、検証済み `.rpmnew` を使う rollback です。実バージョンが上がる RPM 更新は NOT VERIFIED であり、設計意図を実バージョン上昇更新で確認済みの結果として扱いません。

## 5. セキュリティ機構の概要

- **権限分離**: Web サーバー、認証（`nagiwrap-auth`）、CGI view、外部コマンド helper（`nagiwrap-cmd`）、TLS 切替を systemd の unit と専用アカウントで分離します。`passwd` を読むのは認証プロセスだけです。
- **CGI の隔離**: 読み取り専用 Nagios CGI（13 種）は view プロセスで実行し、seccomp、ファイル可視性の制限、権限、EL7 では systemd mount unit と検証済み写し・manifest 照合（SSI は写しから除外）、EL8〜10 では専用 PID namespace と procfs、および専用 mount namespace 内で、SSI ディレクトリが存在するときは空の読み取り専用 tmpfs に置き換え、起動時に存在しないときは HTML 親ディレクトリを読み取り専用 tmpfs で覆って既存項目を読み取り専用 bind mount し `ssi` を除く隔離により保護します（起動後にホストへ SSI が作成・変更されても view からは見えません）。SSI 親ディレクトリの所有者・権限異常、シンボリックリンク・非ディレクトリ、未対応の項目、mount 検証失敗時は view の起動を拒否します（fail closed）。ホスト側の既存 SSI ディレクトリ・ファイルは変更・削除しません。CGI は同時に 1 つだけ実行します。
- **外部コマンド**: 既存の `cmd.cgi` バイナリは実行せず、Rust 製の安全な代替を使用します。GET は確認画面のみ、POST で確定し、FIFO へ書き込むのは専用の cmd ヘルパーだけです。認可は Nagios 設定（`cgi.cfg` / `objects.cache`）を操作直前に再判定します。シャットダウン・再起動など一部の操作は未対応です。
- **HTTPS とセッション**: Rust 製 HTTPS サーバーは HTTP/1.1 のみを提供し、Host 検証、セッション、CSRF 対策、回数制限、TLS 証明書の世代管理と `nagiwrap tls reload` を備えます。Web プロセスは製品自身の seccomp によりソケット作成・外向き通信を制限します。
- **Apache 共存モード**: Apache を停止・mask・再起動せず、署名検証した `nagios` RPM の標準内容と一致する `/etc/httpd/conf.d/nagios.conf` だけを、root 0600 のバックアップを残してプレースホルダへ原子的に置換し、`httpd -t` の後に graceful reload します。MainPID・80 / 443 の既存待受・他アプリ応答・旧経路拒否（HTTP / HTTPS）を確認してから完了を記録します。他の VirtualHost、DocumentRoot、PHP / PHP-FPM、TLS 証明書・設定は変更しません。未対応・曖昧な構成、`.htaccess` 上書き、追加 Listen、Nagios への別経路、複数 instance、reload 不能時は変更前に拒否します。台帳は schema 6（専用）から schema 7（共存）へ移行し、既存の TLS ストア・証明書・管理アカウントを継承します。
- **設定の信頼性**: 認可に使う `cgi.cfg` や `passwd` などは、所有者・権限・リンク数・ACL・同一性を確認し、信頼できない場合は CGI 閲覧や外部コマンドを拒否して fail closed にします。Nagios の監視は継続し、Apache は mask したままにします。
- **オフライン動作**: 通常利用は同梱スナップショットで完結し、ネットワーク、鍵、登録、有料サービスは不要です。ネットワークへ接続するのは任意の `db update` だけで、取得は権限を落とした子プロセスが行います。

## 6. 既知の制約・残存リスク

- **EL7 の CGI exec 制限（D3-B）**: EL7 の CGI は完全な exec 禁止ではありません。再 exec の後も権限・通信・書込み・プロセス生成の隔離を維持しますが、侵害された CGI による監視情報の閲覧認可の迂回を完全には防げません。監視情報の完全な機密性を保証しません。
- **EL8〜10 の proc 参照**: EL8〜10 は専用 PID namespace と procfs でホストや他の instance のプロセスを隠しますが、同じ instance 内（namespace の PID 1、supervisor、実行中の CGI）の `/proc` は互いに参照できます。CGI は同時に 1 つです。
- **Apache 設定解析の対応範囲**: 共存モードの Apache 設定解析は、信頼できる設定・80 / 443 の Apache・標準 `nagios.conf`・`.htaccess` 上書きなし等の対応範囲に限定した保守的な検査であり、任意の Apache 設定を許容するものではありません。未知の directive、条件・マクロ、追加の Listen、Nagios への別経路、DocumentRoot / Alias / Proxy / Rewrite / symlink 等による露出、複数 instance は理由を付けて拒否します。
- **Apache / PHP サーバー全体の保護ではない**: 専用モードは Apache / PHP を Nagios の公開経路から外すことによる対策で、パッケージ自体の脆弱性を修正するものではありません。共存中は Apache と PHP / PHP-FPM が他アプリのために稼働し続けるため、サーバー全体の Apache / PHP の脆弱性は `status` / `scan` で「未対策（`not_mitigated`）」として表示され、保護済みとは表示されません。`assess` は保護状態を診断ファイルに含めないため、パッケージが `affected` の Apache / PHP 関連 CVE の対策軸を「判定不能（`unverified`）」と表示します。Nagios の旧公開経路遮断・認証・CGI 隔離とは別の軸です。Apache 以外の Web サーバーとの共存や、他アプリが自発的に Nagios ファイルを公開する行為は検出・防御の対象外です。
- **RPM 更新の検証範囲**: 実バージョンが上がる RPM 更新は、本受入環境の正規リポジトリに更新候補が無く NOT VERIFIED です。実機で確認済みなのは、4 OS での同一バージョン RPM 再インストール、その試験条件内でのプレースホルダ維持、合成 `.rpmnew` の検出、検証済み `.rpmnew` を使う rollback です。`%config(noreplace)` によるプレースホルダ維持や `.rpmnew` を使う rollback の記述は実装上の設計を含み、実バージョン上昇更新での動作を確認したものではありません。再インストール成功をバージョン上昇更新の成功として扱いません。
- **完全無停止の非保証**: 連続アクセス試験は 4 OS・5 経路・`apply` / `rollback` / `reapply` / `uninstall` の操作中・合計 24,183 リクエスト・失敗 0 という測定範囲での実測です。測定範囲を超える完全無停止を保証せず、失敗・中断時は fail closed で停止し明示的な rollback によります。
- **SSI 不在時の HTML shadow の反映制約（EL8〜10）**: ホストの SSI ディレクトリが存在しない状態で view を起動した場合、HTML 親ディレクトリ `/usr/share/nagios/html` は view の mount namespace 内で読み取り専用 tmpfs に覆われ、起動時点の既存トップレベル項目が読み取り専用 bind mount されます。そのため、ホスト側 HTML 親ディレクトリ直下の項目の追加・置換は view の再起動まで反映されない場合があります。対応は既存の正式運用手順（`nagiwrap status` / `nagiwrap guide` の案内、必要に応じて root での `nagiwrap apply`）に従ってください。ホスト側の既存 SSI ディレクトリ・ファイルは変更・削除しないでください。SSI 隔離は維持されます。
- **JavaScript / UI 制限**: JavaScript は CSP で停止しており、マップ・グラフ・フォームの一部機能は制限されます。JSON / WML / WRL の CGI は未対応です。
- **Apache / PHP の残存**: 専用モードで Apache / PHP を Nagios の公開経路から外しても、共存モードで Apache / PHP を他アプリのために稼働させ続けても、パッケージの脆弱性が修正されたわけではありません。OS / Nagios / httpd / PHP の RPM 更新は別途継続してください。CentOS 7 は EOL で更新が提供されません。
- **Nagios デーモン側の残存**: `CVE-2026-48553` / `CVE-2026-48554` は保護中でも一部対策確認済みにとどまり、rollback / uninstall で保護を解除すると未対策に戻ります。NRDP、外部コマンドファイル、非既定のシェル実行マクロ設定など、Web 経路以外の影響は別途評価が必要です。
- **独自 SELinux ポリシー未実装**: SELinux Enforcing 環境でも動作しますが、Nagiwrap 独自の追加 SELinux ポリシーは実装していません。
- **未確認環境**: RHEL 7 / 8 / 9 / 10 の実機、実際の電源断、外部からの global IPv6 接続、SSSD / LDAP / winbind、その他の周辺環境は未確認です。
- **スナップショットの限界**: 基準日 2026-12-06、15 CVE / 128 レコード、鮮度 90 日の限定的な情報であり、新規 CVE や対象外パッケージは検出されません。安全を保証するものではありません。
- **本番 DB 鍵・配信の未整備**: 本番の DB 鍵と配信は保留中で、署名済み DB に依存する判定は未確認になります。
- **配布物の署名なし**: 本リリースは署名なしで、`SHA256SUMS` は暗号学的な真正性保証を提供しません。

## 7. 問題を報告する際の注意

脆弱性や不具合を報告する際は、認証情報、秘密鍵、パスワード、個人情報、ホスト名・IP アドレス・内部パスなどの環境固有情報を含めないでください。公開の Issue などには、再現に必要な最小限の合成データと一般化した環境情報だけを記載してください。セキュリティ上重要な情報は、公開の場に書き込む前に安全な連絡経路を確認してください。
