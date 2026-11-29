# policy_check 設計（lookup / probe / verify 統合）

> 2026-11-27 作成・同日改訂（試験リスト仕様の確定、未決事項の回答反映、試験リスト修正版の反映、期待値列の見送り）。既存の `tools/policy_check`（FortiGate policy-lookup API による静的照合）に、実通信による疎通試験（probe）を統合する設計。
> 本ドキュメントは Code での実装引き継ぎ用。

## 1. 目的と位置づけ

| サブコマンド | 内容 | 状態 |
|---|---|---|
| `policy_check lookup` | FGの policy-lookup API で「設定上どのポリシーに当たるか」を照合（現行機能） | 実装済み（サブコマンド化のみ） |
| `policy_check probe` | 試験PCから実パケットで疎通確認 | **Phase 1 で新規実装** |
| `policy_check verify` | lookup と probe を同じリストで実行し突き合わせ（不一致検出） | Phase 3 |

- 統合方針: 別ツールにせず `policy_check` のサブコマンドとして統合する（ユーザー確認済み）。
- 試験PCの方式: **Windows + Hyper-V 管理OS用仮想NIC（Tag VLAN切替）**（ユーザー確認済み）。

## 2. 構成

```
ONU(複数可) ─ FG ─ L2SW ─(trunk)─ 試験PC(試験用NIC) ─ Hyper-V External vSwitch ─ vEthernet(試験用, VLAN切替)
                       └──(同一L2)── 試験PC(管理NIC: WiFi または別NIC) … FG API用
```

### 2.1 Phase 1（1台構成）
- 1台のWindows PCが「コントローラ」と「クライアント」を兼ねる。
- 試験用NIC: 外部vSwitchに専用で割り当てる。ホスト側の仮想NIC（以下「試験vNIC」）は **1つだけ** 作り、試験ごとにVLANとIPを切り替える。
- **FG APIの経路**: WiFi または別NICで、FGの管理IPと同一L2の経路を確保する（ユーザー確認済み）。試験vNICは使わない。
  - 注意: 試験vNICが管理NICと同じセグメントに入ると、同じサブネットを持つNICが2つになり、API通信が試験vNICから出る可能性がある。対策として、試験開始時にFG管理IPへのホストルート（/32、管理NIC経由）を追加し、終了時に削除する。

### 2.2 最終形（3台構成）
| 役割 | NIC | 役割の内容 |
|---|---|---|
| コントローラ | 管理(WiFi) ×1 | 試験計画を配布、送信側と受信側の順序制御、FGのセッションやログを取得、結果を集約 |
| クライアント兼サーバ1 | 管理(WiFi) ×1、試験用 ×1 | 試験vNICの切替、送信（probe）、受信（responder） |
| クライアント兼サーバ2 | 同上 | 同上 |

- 送信側と受信側が別ホストになるため、「同一PC内で通信が折り返してFGを経由しない」問題が構造的に解消する。
- 時刻同期（NTP）を前提とし、FGのログやセッションとの突き合わせは時刻と送信元IPで行う。

### 2.3 Phase 1 で先に作っておく抽象（3台構成への布石）
- **Controller / Agent の分離を Phase 1 から行う**。Phase 1 では `LocalAgent`（同じプロセス内で呼び出す）だけを実装し、将来は `RemoteAgent`（管理NIC経由のHTTPS+JSON）を差し込む。
- Agent インタフェース（案）:
  - `configure(segment) -> AddressResult` … VLAN切替、DHCPまたはstaticでのIP設定、取得結果（IP/GW/DNS）
  - `probe(spec) -> ProbeResult` … ping / https / tcp / dns（送信元IPに固定）
  - `reset()` … 試験vNICを初期状態に戻す（DHCPのrelease、VLAN解除）
  - （Phase 3）`listen(spec)` / `collect()` … 受信側のresponder
- 結果やログはAgent側では持たず、すべてController側に返す。

## 3. Phase 1 の試験フロー

```
0. 事前チェック   … 管理者権限 / Hyper-V・vSwitch・試験vNICの存在 / FG API(read-write) / FOSバージョン / admin-sport
                    / リストとFG設定の照合（IFの存在、IP、vlanid、SD-WANゾーン所属、role）
1. バックアップ   … FGコンフィグを取得しローカルに保存（backup_pre.conf）
2. ジャーナル記録 … 変更対象IFの元の allowaccess を journal.json に保存（変更前に必ず書く）
3. 管理アクセス許可 … 内部IF（dhcp/static行）: https と ping を追加
                     WAN/internet IF（宛先のみ行）: ping のみ追加（https は絶対に追加しない）
4. セグメントごとのループ（dhcp/static行）
   4-1 試験vNICの VLAN 切替（DHCPの場合は切替前に release）
   4-2 アドレス取得 … DHCP: renew → IP取得確認（APIPA=NG）/ GW確認 / DNS取得確認
                      static: 設定 → DADの完了(Preferred)を待つ
   4-3 DNSキャッシュ削除（Clear-DnsClientCache）
   4-4 名前解決     … 取得したDNS（またはクライアントDNS）で、dns行のFQDN（未指定時 example.org）を解決
   4-5 FG内部IF試験 … 全セグメント（dhcp/static行、自セグメントのGWを含む）のFGアドレス: ping / https（admin-sport）
                      ＝送信元 x FG内部IFのフルメッシュ（2026-11-28変更。対象外の行は含めない）
   4-6 WAN試験      … 宛先のみ行のFGアドレス: ping のみ
   4-8 判定の確認   … 各通信の action とポリシー番号を確認し、ログに表示する（2026-11-28追加）。
                      ① セッション（monitor/firewall/sessions、filter=srcaddr==<vNIC IP>）を試験中に約1秒間隔で参照。見つかれば allow
                      ② 無いものはトラフィックログで補う（deny はセッションにならないためログで確認）
                      ③ どちらにも無ければ不明（セッションが無いだけでは deny としない）
                      ログの allow はセッション終了時（ICMP約60秒、UDP約180秒）に出るため、残りは手順6の後に
                      最大 --log-wait 秒（既定200）待つ。
                      deny の確認に必要なため、試験中だけ全ポリシーの logtraffic all と fwpolicy-implicit-log enable に
                      変更し、ログの確認後に元へ戻して差分を確認する（変更前の値はジャーナルに記録。--no-log-change で無効）。
                      画面: allow+応答あり=O / allow+無応答=T(黄) / deny+無応答=D(赤) / 未確認の無応答=?
                      probe_result.csv の末尾に action, PolicyID, Policy名 を追加する。
   ※ 4-4〜4-7 はセグメント内で並列実行する（--workers、既定8）。画面は rich で上部に結果マトリクス（縦=送信元、横=宛先）、下部にログ
   4-7 インターネット試験 … internet行（dns / ping / https / tcp）
5. 後始末         … 試験vNICの reset、ホストルート削除、allowaccess をジャーナルの値に戻す
6. 復元確認       … 再度バックアップ（backup_post.conf）→ backup_pre と diff を取り、差分が無いことを確認
7. （オプション）フルリストア … `--full-restore` 指定時のみ backup_pre.conf を restore（FGが再起動する）
8. レポート出力
```

- 4〜5 は `try/finally` で囲み、Ctrl+Cや例外が起きても必ず後始末を行う。
- プロセス自体が落ちた場合に備え、`policy_check probe --recover <journal.json>` で手順5〜6だけを実行できるようにする。

### 3.1 FG コンフィグの復元方式（確定）
| 方式 | 内容 | 影響 |
|---|---|---|
| **差分ロールバック（既定）** | ジャーナルに記録した allowaccess の元の値を書き戻し、その後 pre/post の diff で一致を確認する | 再起動なし、セッションへの影響なし |
| フルリストア（`--full-restore`） | `backup_pre.conf` をFGへrestoreする | **FGが再起動する**（数分の断）。HA構成では全体に影響する |

- バックアップファイルは必ずローカルに保存する（ユーザーの要件）。
- diffでの比較では、`#conf_file_ver` などのヘッダ行や実行時に変わる値を除外するフィルタが必要（実機で確認）。

### 3.2 WAN/internet IF の扱い（確定）
- WAN/internet向けIFの allowaccess に https 等を追加するのは不適切と判断済み（管理画面がインターネットに公開されるため）。
- WAN/internet IFは「`クライアントアドレスモード` が 宛先のみ の行」で判定する。事前チェックでFG側（SD-WANゾーンへの所属、role=wan）とも照合し、食い違いがあれば警告する。
- これらのIFに対しては、allowaccess への追加・試験ともに **ping のみ**。
- 各セグメントからインターネット/WAN向けの通信確認は、internet行（宛先はインターネット上のホスト）で行う。SD-WANではポリシーやルートに物理IFではなくゾーン名が使われるため、internet行の `IF名` にはSD-WANゾーン名を書く。

### 3.3 FG 操作（REST API）
- 使用するAPI（FOSバージョンによってGET/POSTやパラメータが異なる可能性あり。実機で要確認）:
  - バックアップ: `monitor/system/config/backup`（scope=global）
  - リストア: `monitor/system/config/restore`（`--full-restore` 時のみ）
  - IF: `cmdb/system/interface`（`allowaccess`、`vlanid`、`ip`、`role`、`vdom` の取得と更新）
  - SD-WAN: `cmdb/system/sdwan`（ゾーンとメンバーの取得。リストの `WAN側IF` / internet行の `IF名` との照合用）
  - 管理ポート: `cmdb/system/global`（`admin-sport`。HTTPS試験の宛先ポートに使う）
- **API管理者には read-write 権限が必要**（現行の lookup は読み取り権限で動く。用途別にAPIキーを分けられるよう `.fginfo` のセクションで管理する）。
- HTTPS試験がNGになる要因（結果の詳細に注記する）: trusthost、local-in-policy、admin-sport ≠ 443、VIPとのポート衝突。

## 4. 試験PC（Windows / Hyper-V）側の実装方針

### 4.1 前提条件
- Windows Pro/Enterprise/Server、Hyper-V有効、管理者権限での実行。
- 試験用の物理NIC: 外部vSwitch専用（`-AllowManagementOS $true`）。ドライバの「Priority & VLAN」を有効にし、物理NIC側のVLAN IDは0のままにする。
- vSwitchと試験vNICの作成はツールでは行わず、事前準備手順としてREADMEに記載する（`probe` は存在チェックのみ）。

### 4.2 操作方法
- Hyper-V、NetTCPIP、DnsClient の操作は **PowerShellのsubprocess呼び出し**（`-NoProfile -Command ... | ConvertTo-Json`）で行う。
  - VLAN: `Set-VMNetworkAdapterVlan -ManagementOS -VMNetworkAdapterName <名前> -Access -VlanId <id>`
  - DHCP: `ipconfig /release` → VLAN切替 → `ipconfig /renew`（切替前にreleaseしないと、前のVLANのリースをINIT-REBOOTで要求してNAKを受け、取得が遅れる）
  - static: `New-NetIPAddress` / `Set-DnsClientServerAddress` を実行後、`AddressState=Preferred` になるまで待つ
  - DNSキャッシュ: セグメントごとに `Clear-DnsClientCache` を実行する（ユーザー要望）
- **送信元IPを固定する（管理NICへ通信が漏れるのを防ぐ）**:
  - ping: `common.ping` のWindows実装は `IcmpSendEcho`（送信元を指定できない）。**`IcmpSendEcho2Ex` で送信元を指定できるよう拡張する**（common側チャットとの連携事項）。
  - https: 標準ライブラリの `http.client.HTTPSConnection(..., source_address=(src, 0))` を使う。
  - tcp: `socket.create_connection((dst, port), source_address=(src, 0))`。
  - DNS: `dnspython` で `source=src`、DNSサーバを明示指定する（OSのリゾルバはWiFi側のDNSを使うおそれがあるため使わない）。
  - ping / https / tcp の宛先がFQDNの場合も、名前解決は同じく dnspython で、そのセグメントのDNSを使って行う（OSのリゾルバやキャッシュには依存しない）。
- 試験vNICの InterfaceMetric は大きい値にする。送信元を固定していないOS自身の通信は管理NICへ流れ、送信元を固定した通信だけが試験vNICから出る（Windowsのstrong host model）。

## 5. 入力ファイル（試験リスト、2026-11-27 確定）

現行の lookup 用リスト（`送信元IF,送信元セグメント,宛先`）は引き続きサポートする。
lookup は以下の probe 用試験リストもそのまま読める（2026-11-28追加。ヘッダで自動判定）。宛先とプロトコルは probe の試験内容に合わせて決める（詳細は README）。自セグメントのGW宛ては、ポリシーで deny でも FortiGate 自身のGW IP宛てだけは許可される（L3通信のための仕様）。このため lookup=deny・probe=OK となることがあり、仕様どおりの許容する差分とする（verify でも不一致にしない）。別セグメントのFGアドレス宛ては通常のポリシー判定で、ログのポリシー番号と lookup が一致することを確認した。将来の verify はこの扱いを前提にする。
lookup も probe と同じく、上部に結果マトリクス・下部にログの画面を表示する（2026-11-28追加。accept=O / deny=D）。probe 用の試験リストは以下の形式とする（実データ: `C:\opt\booyaa\tmp\試験リスト案.csv`）。文字コードは UTF-8（BOM有無）/ Shift_JIS。

```
IF名,WAN側IF,FGアドレス,VLAN,セグメント,クライアントアドレスモード,サービス,クライアントDNS,備考
lan_wired,,1,10,10.1.10.0/24,dhcp,,,
lan_static,,1,1530,10.3.30.0/23,static,,192.0.2.54,
wan_a,sdwan_zone,6,,198.51.100.4/30,宛先のみ,,,
vpn_dialup01,,,,10.1.104.0/22,対象外,,,
O_guest,,1,160,10.1.160.0/24,dhcp,,,
sdwan_zone,,192.0.2.53,,,internet,dns(probe.example.com),,
sdwan_zone,,www.example.net,,,internet,ping,,
sdwan_zone,,www.example.net,,,internet,https,,
sdwan_zone,,www.example.net,,,internet,https(8443/tcp),,
```

- 列は名前で読む（列の順番には依存しない）。
- **期待値の列は持たない**（ユーザー判断、2026-11-27）。フルメッシュで確認するとポリシーでブロックされる組み合わせも含まれ、セグメントと宛先ごとの期待値を人が事前に全て定義するのは現実的でないため。probe は実行結果（OK / TIMEOUT / NG）を記録するだけで、合否判定はしない。期待値は将来 `verify`（Phase 3）で lookup の結果（accept/deny）から自動で導く。

### 5.1 列の定義
| 列 | 内容 |
|---|---|
| `IF名` | FGのインタフェース名（lookup の `送信元IF` と同じ意味）。internet行ではSD-WANゾーン名 |
| `WAN側IF` | WAN系IFが所属するSD-WANゾーン名。事前チェックでFGと照合する |
| `FGアドレス` | FGのIFアドレス。internet行では試験の宛先（IPまたはFQDN）。記法は下記 |
| `VLAN` | 試験vNICのVLAN ID。**リストを正とし**、FGの `vlanid` と違えば警告する |
| `セグメント` | ネットワークアドレス/プレフィックス長 |
| `クライアントアドレスモード` | 行の区分。下記 |
| `サービス` | internet行の試験内容。下記 |
| `クライアントDNS` | static時のDNSサーバ |

### 5.2 `FGアドレス` の記法
- `.1` / `1` … 第3オクテットまでがセグメントと同じ場合、第4オクテットのみ
- `.63.254` / `63.254` … 第2オクテットまでが同じ場合、第3.第4オクテット
- 完全なIPアドレス
- 先頭のドットはあってもなくてもよい。省略した上位オクテットは `セグメント` のネットワークアドレスから補う。
- 事前チェックで、FGのAPIから取得したIFのIPと照合する。

### 5.3 `クライアントアドレスモード` の値
| 値 | 意味 |
|---|---|
| `dhcp` | DHCPで接続して試験する |
| `static` | クライアントIPを自動選択して試験する。選び方は policy_check と同じ（ネットワークアドレスの第3オクテットまでは同じで、第4オクテットは真ん中付近の値）。設定前にARPで未使用かを確認する |
| `<IP>/<プレフィックス長>`（例 `10.3.30.31/23`） | 指定したIPでstatic接続する |
| `宛先のみ` | 接続はせず、各セグメントからの試験宛先にする（WAN/internet IF。ping のみ） |
| `対象外` | 試験しない |
| `internet` | インターネット宛ての試験定義（各セグメントから実施する） |

- 大文字小文字は区別しない（`DHCP` / `dhcp`）。
- `O_` で始まるIF（移行のため一時的に残している旧IF）も通常のIFとして扱う（特別扱いしない）。

### 5.4 `サービス` の記法（internet行）
| 値 | 内容 |
|---|---|
| `dns(<FQDN>)` / `dns` | `FGアドレス` のDNSサーバへ直接、FQDNを問い合わせる。同じFQDNを、DHCPで取得したDNS（staticの場合は クライアントDNS）でも解決する（要件③）。**FQDN未指定（`dns` のみ、またはdns行が無い場合）は `example.org` を使う** |
| `ping` | 宛先へping |
| `https` / `https(<port>)` / `https(<port>/tcp)` | TCP接続、TLSハンドシェイク、HTTP応答の受信までをOKとする（ステータスコードは問わない）。証明書のissuerを記録する（SSLインスペクションの有無が分かる） |
| `tcp(<port>)` / `tcp(<port>/tcp)` | TCP接続のみ確認する。無応答のタイムアウトとRSTを区別して記録する |

- ポート指定は `(<port>)` と `(<port>/<proto>)` のどちらでもよい（Phase 1 の proto は tcp のみ）。
- `https` でもTCP接続の段階で無応答なら `TIMEOUT` として記録する（`https(8443/tcp)` 行は、無応答でタイムアウトすることを結果で確認する試験）。
- 結果の値: `OK` / `TIMEOUT`（無応答）/ `NG`（RST・ICMP unreachable・TLS失敗など、詳細列に理由を記録）。
- 名前解決に使うFQDNは、OSのバックグラウンド通信で使われないもの（Googleなどの有名どころは避ける）を推奨する（ユーザーの方針）。試験の通信とOS自身の通信がFGのログやセッション上で紛れないようにするため。

## 6. 出力

`./booyaa_log/policy_check/<FGホスト名>_<yyyymmdd_HHMMSS>/` に以下を出力する（カレントディレクトリ基準。lookup も同じ構成で、結果CSVと `lookup.log` / `lookup_console.log` を出力する。2026-11-28追加）。
- `backup_pre.conf` / `backup_post.conf` / `backup.diff`
- `journal.json`（変更前の値、実行状態）
- `precheck.csv`（リストとFG設定の照合結果）
- `probe_result.csv`（UTF-8 BOM）

```
IF名,VLAN,取得方式,取得IP,GW,DNS,試験,宛先,結果,詳細,時刻,action,PolicyID,Policy名
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,dhcp,,OK,lease取得,...
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,dns,probe.example.com@10.1.10.1,OK,203.0.113.10,...
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,ping,10.1.10.1,OK,1ms,...
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,https,10.1.10.1:443,OK,HTTP 200 / TLS1.3,...
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,ping,198.51.100.6,OK,3ms,...
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,https,www.example.net:8443,TIMEOUT,TCP接続無応答,...
```

## 7. コード配置

| 配置先 | 内容 |
|---|---|
| `net_config.ftnt.fgt.api` | `policy_check/fortios.py` の `FortiRestClient` / `FortiGateApi` を移設し、backup / restore / interface更新 / sdwan / system global を追加 |
| `common.ping` | Windows実装に送信元指定（`IcmpSendEcho2Ex`）を追加（common側チャットと連携） |
| `policy_check.cli` | サブコマンド化（`lookup` / `probe`）。現行の引数は `lookup` へ移す |
| `policy_check.lookup` | 現行の checker / targets |
| `policy_check.probe.controller` | フロー制御、ジャーナル、復元、レポート |
| `policy_check.probe.precheck` | リストとFG設定の照合 |
| `policy_check.probe.agent` | Agentのインタフェース、`LocalAgent` |
| `policy_check.probe.winhost` | PowerShell呼び出し（VLAN / DHCP / static / DNSキャッシュ / ホストルート / 状態取得） |
| `policy_check.probe.probes` | ping / https / tcp / dns（送信元IPに固定） |
| `policy_check.testlist` | 試験リストの読み込み（`FGアドレス` 記法の展開、static時のIP自動選択は `targets.select_source_ip` と共通化） |

## 8. フェーズ計画
- **Phase 1**: サブコマンド化、`net_config` へのAPIクライアント移設、probe（1台構成、本ドキュメント3章のフロー）。
- **Phase 2**: 任意宛先（lookup の宛先リスト）への probe、FGのセッションやトラフィックログ取得（試験ごとのPolicyID、SD-WANでどのWANから出たかを確認）。
- **Phase 3**: 3台構成（`RemoteAgent`、responder）、`verify`（lookupとprobeの突き合わせ）、擬似WAN。

## 9. 決定事項（2026-11-27）
1. FG APIの経路: WiFi または別NICで同一L2を確保する（試験vNICは使わない）。
2. 復元方式: 差分ロールバックを既定、フルリストアはオプション。
3. allowaccess: 内部IFには https と ping を、WAN/internet IFには ping のみを一時的に追加する。
4. インターネット側の宛先: リストに記載する。
5. VLAN ID: リストを正とし、FGの `vlanid` と違えば警告する。
6. FG IF宛て試験: リストには書かず、各セグメントから全セグメントのFGアドレスへ自動実施する（ping / https のフルメッシュ。WAN/internet IFは ping のみ）。
7. DNS: セグメントごとにDNSキャッシュを削除してから試験する。FQDNは有名どころを避ける。FQDN未指定時は `example.org`。
8. 期待値: 列は持たない。probe は実行結果（OK / TIMEOUT / NG）を記録するのみ。`https(8443/tcp)` 行は結果が TIMEOUT になることを確認する試験。期待値は将来 verify で lookup 結果から導く。
9. SD-WANゾーン名: リスト上の表記を `sdwan_zone` に統一（wan_a・wan_bの `WAN側IF`、internet行の `IF名`）。

## 10. 残課題
- なし（Phase 1 の仕様は確定。実装着手可）。
