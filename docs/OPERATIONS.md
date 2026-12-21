# Nagiwrap 運用・インストールマニュアル（v0.2.0）

本書は既存の Nagios Core（EPEL）が動作する x86_64 Linux ホストに Nagiwrap を導入し、運用・復帰・解除するための利用者向け手順です。セキュリティ上の注意と既知の制約は [SECURITY.md](SECURITY.md) を参照してください。

## 1. 前提と確認事項

- 対象 OS（x86_64）は CentOS 7、Rocky Linux 8 / 9 / 10 です。v0.1.1 の既存実機受入は CentOS 7.9、Rocky Linux 8.10 / 9.9 / 10.3 の 4 OS で合計 2,091 PASS / 0 FAIL です。v0.2.0 共存機能の事前受入では Linux x86_64 全回帰 721 PASS / 0 FAIL / 28 ignored、4 OS の v0.1.1 からの移行、連続アクセス 24,183 リクエスト（失敗 0）、4 OS の同一バージョン RPM 再インストール（試験条件内でのプレースホルダ維持を含む）を確認しています。合成 `.rpmnew` の検出と、検証済み `.rpmnew` を使う rollback も確認済みです。実バージョンが上がる RPM 更新は正規リポジトリに候補が無く NOT VERIFIED です。正式 v0.2.0 候補では Linux x86_64 全回帰が 721 PASS / 0 FAIL / 28 ignored / 41 result blocks（事前受入と同一件数）、CentOS 7.9 と Rocky Linux 10.3 の限定実機確認が PASS（CentOS 7.9: 専用モードの apply / rollback / uninstall と v0.1.1 からの共存モード移行、Rocky Linux 10.3: v0.1.1 からの共存モード移行と rollback / reapply / uninstall、TLS 検証・状態台帳・元設定復元を含む） です（Rocky Linux 8.10 / 9.9 は実行ロジック同一の事前受入結果を再利用）。RHEL 7 / 8 / 9 / 10 は実機未確認であり、Rocky Linux の結果を RHEL の検証済みとは扱いません。CentOS 7 は EOL です。
- 既定は Nagios 専用ホスト向けの専用モードです。Apache を他の用途にも使っている場合や、専用ホストであることを確認できない場合、専用モードの `nagiwrap apply` は変更前に拒否します。その場合は Apache 共存モード（`--mode coexist --https-port PORT [--http-redirect-port PORT]`）を明示してください。
- 既存の Nagios の監視・通知・履歴・設定・プラグインは維持されます。Nagiwrap は Apache / PHP を Nagios の公開経路から外しますが、Apache / PHP のアンインストールを要求せず、RPM パッケージ管理（yum / dnf）を置き換えません。専用モードはパッケージ自体の脆弱性を修正するものではなく、共存モードでは Apache / PHP が他アプリのために稼働し続けます。
- 導入前の状態を確認し、必要に応じて管理者の責任でバックアップを取得してください。操作は管理者の明示的な CLI 実行でのみ行われ、自動切り替え・自動 rollback はありません。
- 実行前に配布物の `SHA256SUMS` を確認してください（[README.md](../README.md) の「配布物の検証（署名なし）」）。正式配布物は署名なしです。

## 2. 導入前の確認と切り替え

1. **現状の診断（読み取り専用）**

   ```bash
   nagiwrap scan
   nagiwrap scan --export diag.json   # 閉域網へ持ち出す場合。ホスト名・IP・ユーザー名・設定原文を含まない
   nagiwrap assess diag.json          # 別マシンで判定する場合
   ```

2. **導入計画の確認（読み取り専用）**

   ```bash
   nagiwrap plan
   ```

   `plan` は導入条件、変更内容、拒否理由を表示します。前提を満たさない場合は `apply` が変更前に拒否します。Apache を他のアプリにも使う場合は `nagiwrap plan --mode coexist --https-port 8443 [--http-redirect-port 8080]` で共存モードの条件を確認します（HTTPS ポートは 80 / 443 以外。HTTP リダイレクトはポートを明示した場合のみ）。

3. **切り替え（root）**

   ```bash
   sudo nagiwrap apply
   ```

   成功すると Nagios は継続したまま（再起動されず）、Apache が停止・mask され、Nagiwrap の HTTPS 公開経路に切り替わります。`apply` は公開経路の応答だけでなく、隔離された view で CGI が実際に動作すること、認証・コマンド用ヘルパーが安定していることを確認してから完了を記録します。確認できない場合は保護を解除せず、Apache も再公開しません。

4. **Apache 共存モードで導入する場合（root）**

   ```bash
   sudo nagiwrap apply --mode coexist --https-port 8443 [--http-redirect-port 8080]
   ```

   Apache を停止・mask せず、標準 `/etc/httpd/conf.d/nagios.conf` 1 ファイルだけを台帳記録付きのプレースホルダへ原子的に置換し、`httpd -t` の後に graceful reload します。他の VirtualHost、DocumentRoot、PHP / PHP-FPM、TLS 証明書・設定は変更しません。MainPID・既存 80 / 443 待受・他アプリの継続利用・旧 `/nagios/` 経路の拒否（HTTP / HTTPS）を確認してから完了を記録します。指定ポートを外部に公開する場合は、利用者側で firewalld 等の必要なポートを許可してください（Nagiwrap は firewalld や SELinux ポリシーを変更しません）。未対応・曖昧な Apache 設定は変更前に理由を付けて拒否します。

5. **v0.1.1 の専用モードから共存モードへ移行する場合（root）**

   1. 既存の v0.1.1 専用モード（台帳 schema 6）を確認します。
   2. `sudo nagiwrap rollback` で Apache の公開経路を復元します。
   3. 必要なら他アプリ用の Apache 設定を有効化し、`httpd -t` で確認します。
   4. `nagiwrap plan --mode coexist --https-port 8443` を確認し、`sudo nagiwrap apply --mode coexist --https-port 8443 [--http-redirect-port 8080]` を実行します。

   適用中のモード変更は拒否されます。移行後の台帳は schema 7 になり、既存の TLS ストア・証明書・4 管理アカウント（UID / GID）を継承します。`uninstall` は TLS ストアを削除するため移行には使いません。

6. **状態確認**

   ```bash
   nagiwrap status
   nagiwrap guide
   ```

   引数なしの `nagiwrap` も `guide` と同じ案内を表示します。`status` は Apache / 公開 / 認証 / CGI / 外部コマンドの利用状態を分けて表示します。台帳は root だけが読めるため、正確な状態は `sudo nagiwrap status` で確認します。表示される理由と「次の操作」に従ってください。

## 3. 状態確認と日常運用

- `nagiwrap scan` は読み取り専用の診断です。`--json` で機械可読出力、`--lang ja|en` で出力言語を指定できます。言語指定がない場合は `LC_ALL` / `LC_MESSAGES` / `LANG` が `en` で始まるとき英語、それ以外は日本語です。
- 同梱の脆弱性・対処スナップショット（基準日 2026-12-06、15 CVE / 128 レコード、鮮度 90 日）はオフラインで利用されます。対象範囲は限定的で、記録がないことを安全とは扱いません。
- 通常の利用に脆弱性 DB の構築・管理、鍵の生成・管理、配信サービスへの登録、有料サービスは不要です。既存の署名済み DB は任意・保留で、本番の DB 鍵（ルート鍵・署名鍵）と配信は未整備です。
- Web のログインは Nagios の `passwd` のユーザー名とパスワードを使用します。利用者の追加・削除・パスワード変更は従来どおり `htpasswd` で行い、Nagiwrap の再起動は不要です。`passwd` が変わると、それまでのログインは終了し、再度ログインが必要になります。`passwd` を読むのは別プロセスの `nagiwrap-auth` だけで、Web は読みません。
- ログイン後、読み取り専用の Nagios CGI（13 種）が隔離された view で動作します。`cmd.cgi` は安全な Rust 代替で、GET は確認画面のみ、POST で確定します。FIFO へ書き込むのは専用の cmd ヘルパーだけです。既存の `cmd.cgi` バイナリは実行しません。シャットダウンや再起動など一部の操作は提供しません。
- CGI 画面が 503 のときは view 接続が切れている可能性があります。`nagiwrap status` / `nagiwrap guide` を確認し、必要な場合は root で `nagiwrap apply` を実行して復旧します。
- `nagiwrap tls reload` は Web の証明書を検証して新しい世代へ切り替え、動作中の Web が反映を報告したときだけ成功します。
- 脆弱性の表示はモードで異なります。専用モードは Apache / PHP を Nagios の公開経路から外すことによる対策で、パッケージ自体の脆弱性を修正するものではありません。保護状態を確認できる専用モードの保護中は、`status` / `scan` の対策軸で公開 HTTP 経路の範囲が「対策確認済み」と表示されますが、パッケージ状態は `affected` のままです。共存モードでは、Apache / PHP が他アプリのために稼働し続けるため、サーバー全体の Apache / PHP の脆弱性は `status` / `scan` で「未対策」として表示されます。`assess` は保護状態を診断ファイルに含めないため、パッケージが `affected` の Apache / PHP 関連 CVE の対策軸を「判定不能」として表示します。Nagios の旧公開経路遮断・認証・CGI 隔離と分けて確認してください。詳細は [SECURITY.md](SECURITY.md) を参照してください。

## 4. パッケージ更新と Nagiwrap の更新

- 専用モードでは、`yum update` / `dnf upgrade` による Nagios、Apache、PHP、systemd などの RPM 更新は継続できます。Nagiwrap は更新前後に操作を要求せず、Apache の mask も維持します。Apache の mask は RPM のファイルではないため、通常の更新で消えません。
- Nagios や関連パッケージの更新後、CGI の元ファイルや設定の権限が変わった場合は、`nagiwrap status` が「CGI更新が必要」や理由を示します。未確認の CGI は実行せず、Apache は mask したままにします。回復は root で `nagiwrap apply` を実行し、現在の RPM を署名と digest で確認したうえで写しや権限を整えます（その間 CGI 画面は一時的に 503 になります）。Nagios は再起動されず、Apache も公開されません。
- SSI ディレクトリが存在しない状態で起動した view では、ホスト側 HTML 親ディレクトリ直下の項目の追加・置換が view の再起動まで反映されない場合があります。この場合も既存の正式運用手順（`nagiwrap status` / `nagiwrap guide` の案内、必要に応じて root での `nagiwrap apply`）に従ってください。ホスト側の既存 SSI ディレクトリ・ファイルは変更・削除しないでください。SSI 隔離は維持されます。
- Nagiwrap 自身の更新は、新しいバイナリを配置して root で `nagiwrap apply` を実行します（refresh）。導入済みのバイナリと unit を置き換え、Apache の mask は外しません。更新中は短時間応答が止まることがあります。古いバイナリのプロセスが残る場合は完了を記録しません。中断した場合は `nagiwrap apply` の再実行で回復します。
- 更新できるのは構成が同じ版どうしです。構成の変わる版への更新は、何も変えずに拒否して現在の保護を維持します。更新手順として `uninstall` してから `apply` しないでください（その間 Apache が公開されます）。
- 共存中の RPM 再インストールと `.rpmnew` の扱いは、実装上の設計と実機確認済みの範囲を区別します。設計上は `%config(noreplace)` により `nagios.conf` のプレースホルダが維持され、新しい標準設定は `.rpmnew` に置かれます。Nagiwrap は `.rpmnew` を書き換えません。`status` / `scan` がプレースホルダの消失・変更、別経路の復活、`.rpmnew` を検出して通知します。実機で確認済みなのは、4 OS での同一バージョン RPM 再インストール、その試験条件内でのプレースホルダ維持、合成 `.rpmnew` の検出、検証済み `.rpmnew` を使う rollback です。実バージョンが上がる RPM 更新は受入環境の正規リポジトリに候補が無く NOT VERIFIED であり、再インストールの成功をバージョン上昇更新の成功として扱いません。
- 新しいバイナリの真正性は、root で実行する前に配布元の公開値と `SHA256SUMS` を照合してください。Nagiwrap は自分自身を検証しません。正式配布物は署名なしのため、`SHA256SUMS` は整合性確認であり暗号学的署名ではありません。
- 異常時の手動操作が必要な場合は、`nagiwrap status` が示す対象・手順・確認事項に従ってください。確認できない資産は自動で削除・変更せず、保全して拒否します。

## 5. rollback と uninstall

- **Apache 公開経路へ戻す（rollback。専用・共存の両モード）**

  ```bash
  sudo nagiwrap rollback
  ```

  導入前に動いていた Apache の待受と認証境界の応答を確認できた場合だけ完了を記録します。Nagiwrap が変更した資産だけを戻し、RPM の更新は取り消しません。共存モードでは Apache を停止せず、プレースホルダを元の `nagios.conf` に戻して graceful reload します。記録した元設定が現在の署名済み RPM の標準 digest と一致しない場合、検証できる `.rpmnew` が現在の signed digest と一致するときだけ復元し、得られなければ古い設定を公開せず拒否します。この `.rpmnew` を使う rollback は合成 `.rpmnew` の試験で確認済みであり、実バージョンが上がる RPM 更新での動作は NOT VERIFIED です。Apache 以外の用途があるホストで専用モードの場合は変更せず拒否します。

- **Nagiwrap を解除する（uninstall）**

  ```bash
  sudo nagiwrap uninstall
  ```

  `uninstall` は Nagiwrap の公開経路・unit・専用アカウント・設定などの資産を解除し、導入前の Apache 公開経路へ戻します。導入前の応答を確認できた場合だけ完了を記録します。共存モードでは Apache を停止せず、プレースホルダを元の `nagios.conf` に戻して graceful reload します（TLS ストアと管理アカウントは削除されます）。Nagiwrap が変更した資産だけを戻し、RPM の更新や他の用途の資産は変更しません。
- `rollback` / `uninstall` は失敗時に自動で Apache を公開しません。確認できない資産がある場合は保全し、理由と手順を表示して拒否します。表示に従ってから同じ操作を再実行してください。
- `rollback` の後に RPM が更新されている場合、`apply` は計画段階で拒否し、何も変更しません。

## 6. 任意の署名済み脆弱性 DB

通常運用では不要です。利用する場合のみ、次のコマンドを使用します。ネットワークへ接続するのは `db update` だけです。

```bash
nagiwrap db status
nagiwrap db verify bundle.json
nagiwrap db import bundle.json
nagiwrap db update --url https://... [--ca-file FILE]
```

- `db update` は HTTPS で取得し、`db import` と同じ署名・失効・巻き戻し・時刻の検証を行います。プロキシは `https_proxy` などの環境変数で指定できます。
- root で `db update` を実行しても、ネットワーク取得は権限を落とした子プロセスで行い、root 側は答えの大きさと形式を確認してから検証・保存します。取得子を動かせない場合は取得せず、DB を変更しません。
- 本バージョンには本番 DB ルート公開鍵が組み込まれていないため、DB は常に「検証できない」となり、DB に依存する判定は「未確認」になります。製品配布の署名有無と DB 署名検証・信頼管理は分離しています。本番の DB 鍵・配信・回復バンドルは未整備・保留です。

## 7. 出力言語と機械可読出力

- 日本語・英語に対応します。`--lang ja` / `--lang en` を指定できます。指定がない場合はロケール（`LC_ALL` / `LC_MESSAGES` / `LANG`）が `en` で始まれば英語、それ以外は日本語です。
- `scan`、`assess`、`db status` / `verify` / `import` / `update`、`plan`、`status`、`apply` / `rollback` / `uninstall` などは `--json` で機械可読出力を提供します。
- `scan --export` の診断ファイルはホスト名・IP アドレス・ユーザー名・設定原文を含みません。判定は別マシンで `nagiwrap assess` に渡して行います。
