# policy_check

FortiGate のポリシーを 2 つの方法で確認するツール。

| サブコマンド | 内容 |
|---|---|
| `policy_check lookup` | FortiGate の policy lookup API で「設定上どのポリシーに当たるか」を **送信元セグメント × 宛先のフルメッシュ** で照合する |
| `policy_check probe` | 試験PC（Windows + Hyper-V）の試験vNIC を VLAN 切替で各セグメントに接続し、**実パケット** で疎通を確認する |
| `policy_check setup` | probe を使う試験PCの準備。USB NIC のドライバー確認、vSwitch の有効化・物理 NIC へのバインド・解除（[setup](#setupvswitch試験vnic-の準備と解除)） |

設計の詳細は [docs/policy-check-design.md](docs/policy-check-design.md) を参照。
`verify`（lookup と probe の突き合わせ）は Phase 3 で実装予定。

FortiOS の REST API は `net_config.ftnt.fgt.api`（HTTP は `niquests`）を使う。
PyPI の FortiGate 用ライブラリには依存しない。

## 事前準備（共通）

1. FortiGate に REST API 管理者を作成し、API キーを発行する（実行PCのアドレスを trusthost に含める）。
   * `lookup` は読み取り権限で可。
   * `probe` は試験中に allowaccess を変更するため **read-write 権限** が必要。
2. booyaa ルートの `.fginfo.sample` を `.fginfo` にコピーし、値を書き換える。
   用途別にキーを分ける場合はセクションを分け、`--section` で選ぶ。

```ini
[fortigate]
host = 192.0.2.1
api_key = xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

[fortigate_rw]
host = 192.0.2.1
api_key = yyyyyyyyyyyyyyyyyyyyyyyyyyyyyy
# 以下は省略可
# port = 443
# vdom = root
# verify = false
```

`.fginfo` は `.gitignore` に入っているためコミットされない。

## 接続オプション（共通）

| オプション | 内容 |
|---|---|
| `--fginfo PATH` | 接続情報ファイル。既定は booyaa ルートの `.fginfo` |
| `--section NAME` | 接続情報ファイルのセクション。既定 `fortigate` |
| `-t, --target` / `-k, --api-key` | host / API キーを上書き（両方指定時は `.fginfo` 不要） |
| `--port` / `--vdom` / `--verify` | HTTPS ポート / 対象 VDOM / 証明書検証を有効化 |
| `--timeout` | API タイムアウト秒（既定 10） |
| `--debug-log PATH` | API 送受信を含む詳細ログをファイルへ出力 |
| `-v, --verbose` | 詳細ログを画面にも出す |

---

## lookup

リストは次の 2 形式のどちらも使える（ヘッダで自動判定する）。

| 形式 | 照合する組み合わせ |
|---|---|
| probe と同じ[試験リスト](#試験リストcsv) | 宛先とプロトコルをリストから決める（[下記](#probe-と同じ試験リストを使う場合)） |
| lookup 形式（`送信元IF,送信元セグメント,宛先`） | 送信元 × 宛先 × `-P` のプロトコルのフルメッシュ |

```powershell
policy_check lookup -f 試験リスト.csv
policy_check lookup -f list.csv
policy_check lookup -f list.csv -P icmp,tcp/443,udp/53
policy_check lookup -f list.csv --debug-log debug.log
```

サブコマンドを省略した旧形式（`policy_check -f list.csv`）も `lookup` として動く。

| オプション | 内容 |
|---|---|
| `-f, --file` | リストファイル（CSV）。必須 |
| `-P, --protocol` | `icmp` / `tcp/<port>` / `udp/<port>` / `sctp/<port>`。既定 `icmp`。**lookup 形式のみ**（試験リストでは指定するとエラー） |
| `-d, --directory` | 結果とログの出力先（既定 `./booyaa_log/policy_check`） |
| `--workers` | 同時リクエスト数（既定 4） |
| `--no-tui` | 結果マトリクスの画面を使わず、ログだけを出力する |

### 実行画面

probe と同じく、**上部が結果のマトリクス、下部がログ**の画面になる。照合が終わった後、`q` か Ctrl+C で画面を閉じると通常の画面に戻り、
最終結果のマトリクスとログの末尾が残る。端末でない場合（リダイレクト等）は自動的に `--no-tui` と同じになる。

記号: `O`=accept / `D`=deny（赤） / `X`=照合エラー / `?`=action 不明 / `.`=待ち。空欄は照合しない組み合わせ。

* 試験リストの場合: 列の並びは probe と同じ（`IP` 列は無い。`DN` はクライアント DNS を指定した行があるときだけ）。
  番号列の 2 文字は **左が icmp、右が tcp/admin-sport**。
* lookup 形式の場合: 列は宛先（`D1`, `D2`, …。対応は凡例に表示）。1 つのセルに `-P` で指定したプロトコルの順に 1 文字ずつ並ぶ。
  宛先が多く端末の幅を超える場合は、右側の列が切れる（結果は CSV を参照）。

### probe と同じ試験リストを使う場合

**送信元**は `dhcp` / `static` の行。

* `static` 行は、probe で使う IP（指定、または自動選択）をそのまま使う。
* `dhcp` 行は、実際に割り当てられる IP が分からないため、セグメント内から自動選択する。
  probe が取得する IP とは異なるので、**セグメントより狭いアドレス範囲を指定したポリシー**があると、実通信と結果が変わることがある。

**宛先とプロトコル**は、probe の試験内容に合わせて次のように決める。

| 宛先 | プロトコル |
|---|---|
| `クライアントDNS`（指定した行だけ） | `udp/53` |
| 全セグメント行の FG アドレス（自セグメントを含む） | `icmp` と `tcp/<admin-sport>`（取得できなければ 443） |
| `宛先のみ` 行の FG アドレス | `icmp` のみ |
| `internet` 行 | `ping`→`icmp` / `https(p)`・`tcp(p)`→`tcp/p` / `dns`→`udp/53` |

* `対象外` の行は、送信元にも宛先にも使わない（VPN を照合したい場合は lookup 形式を使う）。
* FQDN の宛先はそのまま API に渡し、**FortiGate 側で名前解決する**（出力の `宛先IP` 列は FQDN になる）。
  probe は各セグメントの DNS で名前解決するので、解決結果の IP が異なることがある。
* `dhcp` 行の DNS サーバは分からないため、そのセグメントの DNS 宛ては照合しない。
* 出力の形式（8 列）は lookup 形式と同じ。

> **自セグメントの GW 宛ては、lookup と probe で結果が違ってよい（FortiGate の仕様）。**
> 同じセグメントをファイアウォールポリシーで deny にしていても、そのセグメントの GW となる FortiGate 自身の
> IP アドレス宛てだけは通信が許可される（許可されないと L3 通信ができないため）。
> lookup はポリシーの判定（例: `deny`）を、probe は実際の通信（`OK` / local-in の allow）を示す。
> どちらも正しく、仕様どおりの差分として扱う。ping や https に応答するかは `allowaccess` などの設定による
> （probe は試験中だけ `https` と `ping` を追加する）。
>
> 別セグメントの FG アドレス宛ては、実際の通信もファイアウォールポリシーで判定され、ログのポリシー番号と
> lookup の結果が一致することを実機で確認した。

### リストファイル（lookup 形式）

UTF-8（BOM 有無どちらでも）または Shift_JIS。

```
送信元IF,送信元セグメント,宛先
vlan10,192.168.0.0/22,10.1.10.1
vlan15,10.0.4.1/32,10.1.30.1
```

* 送信元 IP は自動選択：セグメントのネットワークアドレスと**同じ第3オクテット**の範囲で
  **中間付近**のホスト（例: `192.168.0.0/22` → `192.168.0.128`、`192.168.1.64/26` → `192.168.1.96`）。
  リスト中のいずれかの宛先と重複する場合は上下に 1 つずつずらす。
* `/32` の場合はそのアドレスをそのまま使う。
* 全送信元 × 全宛先（× 全プロトコル）を照合する。

### 出力

probe と同じく、`./booyaa_log/policy_check/<FGホスト名>_<yyyymmdd_HHMMSS>/` に実行ごとのフォルダを作って出力する。

| ファイル | 内容 |
|---|---|
| `<FortiGateのhost>_policy_check_yyyymmdd_HHMMSS.csv` | 照合結果（UTF-8 BOM） |
| `<同じ名前>_matrix.csv` | 結果マトリクス（下記） |
| `lookup_console.log` | 実行ログ（画面に出る内容と同じ。最後の行が `完了。`）。**終了後の確認はこれを見る** |
| `lookup.log` | 詳細ログ（API の送受信を含む） |

* FortiGate に接続できない場合も、フォルダ（名前は host）を作ってログを残す。引数やリストファイルの不備の場合は作らない。
* `--debug-log PATH` を指定すると、詳細ログを指定の場所にも出力する。

結果 CSV の形式:

```
送信元IF,送信元IP,宛先IF,宛先IP,action,PolicyID,Policy名,プロトコル
vlan10,192.168.0.128,vlan11,10.2.0.1,accept,10,LAN-to-LAN,icmp
vlan10,192.168.0.128,wan1,192.0.2.53,deny,0,Implicit Deny,icmp
vlan15,10.0.4.1,vlan12,10.1.60.1,ERROR(error_unknown_source_route),,,icmp
```

* **宛先IF**: policy lookup API は宛先 IF を返さないため、FortiGate のルート検索
  （`/api/v2/monitor/router/lookup`）の結果のインターフェース。
* **action / Policy名**: 当たったポリシーの設定値。どのポリシーにも当たらない場合は
  `deny` / `0` / `Implicit Deny`。
* **プロトコル**: 照合に使ったプロトコル（`-P` の値）。
* 照合できなかった組み合わせは action が `ERROR(...)` になる。

| action | 意味 |
|---|---|
| `ERROR(srcintf_not_found)` | 送信元IF が FortiGate 上に存在しない（API は呼ばない） |
| `ERROR(error_unknown_source_route)` | 送信元IP への経路がない（送信元IF のリンクダウン、ダイヤルアップVPNでクライアント未接続 等） |
| `ERROR(error_unresolved_dns)` | FortiGate が宛先の FQDN を名前解決できない |
| `ERROR(HTTP 400)` など | FortiGate がリクエストを拒否 |

#### 結果マトリクス（`..._matrix.csv`）

同じ場所に、行が送信元、列が「宛先とプロトコル」の表も出力する（UTF-8 BOM。probe と同じ形式）。
値は `action(PolicyID)`、照合できなかったものは `ERROR(...)`、照合していない組み合わせは空欄。

```
,,宛先IF,wan_a,lan_wired,lan_wired
,,宛先IP(FQDN),www.example.net,10.1.10.1,10.1.10.1
送信元IF,送信元IP,プロトコル,tcp/443,icmp,tcp/443
lan_static,10.3.30.128,,accept(10),accept(20),deny(0)
```

* 見出しは 3 行（宛先 IF / 宛先の IP アドレスまたは FQDN / プロトコル）。名前解決（`udp/53 (dns)`）の列を先頭にまとめる。
* `宛先IF` は、lookup はルート検索の結果。

### 終了コード

| コード | 意味 |
|---|---|
| 0 | 全件照合できた |
| 1 | 一部の組み合わせが `ERROR(...)` |
| 2 | 引数・`.fginfo`・リストファイルの不備 |
| 3 | FortiGate への接続・認証エラー |

---

## probe

試験リストの各セグメント（`dhcp` / `static` 行）に試験vNIC を接続し、次の試験を実パケットで行う。
すべての試験は **試験vNIC のアドレスを送信元に固定** する（管理NIC へ通信が漏れないようにするため）。

| 試験 | 内容 |
|---|---|
| アドレス取得 | DHCP: release → VLAN 切替 → renew（APIPA は NG）/ static: 設定して DAD 完了を待つ（重複時は自動選択なら次の候補） |
| 名前解決 | 取得した DNS（static はクライアントDNS）で dns 行の FQDN（無ければ `example.org`）を解決 |
| FG の内部 IF(フルメッシュ) | **全セグメント**(`dhcp` / `static` 行。自セグメントの GW を含む)の FG アドレスへ ping と https（`admin-sport`） |
| FG の WAN IF | `宛先のみ` 行の FG アドレスへ **ping のみ** |
| インターネット | `internet` 行（dns / ping / https / tcp） |

`対象外` の行と、事前チェックで NG になった行は、送信元にも宛先にも含めない。
別セグメントの FG アドレス宛ての通信はファイアウォールポリシーの影響を受けるため、ブロックされる組み合わせは `TIMEOUT` などになる。

1 つのセグメント内の試験は並列に実行する（`--workers`、既定 8）。ブロックされる組み合わせが多いほど時間がかかる
（目安: 無応答の ping は約 6 秒、https は約 5 秒）。

試験中は FortiGate の allowaccess を一時的に変更する（内部IF: `https` `ping` を追加、
WAN/internet IF: `ping` のみ追加。**WAN に https は追加しない**）。
試験後は元の値に戻し、試験前後のコンフィグを比較して差分が無いことを確認する。

### 試験PC の準備（初回のみ）

* Windows Pro / Enterprise / Server で Hyper-V を有効にする。**管理者として起動した PowerShell** から実行する。
* 試験用の物理NIC を L2SW の trunk ポートに接続する。ドライバの「Priority & VLAN」を有効にし、物理NIC側の VLAN ID は 0 のままにする。
* FortiGate の API へは **管理NIC（WiFi または別NIC）** で到達できるようにする（試験vNIC は使わない）。
* 外部 vSwitch と試験vNIC を作る。**`policy_check setup` で作れる**（[下記](#setupvswitch試験vnic-の準備と解除)）。probe 自体は、存在チェックのみ行う。
* 作る前に、試験用 NIC の現在の IP 設定を控えておく（[通常の NIC に戻す](#試験pc-を通常の-nic-に戻す)ときに使う）。
  `policy_check setup` の画面にも、物理NICの現在の設定が表示される。
* **USB 接続の NIC は、VLAN タグが付かず（または外れて）通信できないことがある。**
  VLAN ID を設定してもタグ無しで送信され、スイッチで別の VLAN に入った事例がある（Windows 標準のドライバーを使用）。
  原因がドライバーかアダプタ自体かは機種によるが、まずメーカー提供の最新ドライバーに更新して試す。
  確認方法: 試験用 NIC を VLAN 付きで接続して通信し、L2SW の MAC アドレステーブルで、PC の MAC がそのVLANに載るかを見る（元の VLAN のままならタグが付いていない）。

```powershell
Get-NetIPConfiguration -InterfaceAlias "<試験用NIC名>"
```

手動で作る場合は次のとおり（`policy_check setup` と同じ結果になる）。

```powershell
# 試験用NIC(例: "<試験用NIC名>")の外部vSwitch。test_pc_setting と共用する名前(booyaa-sw)にする
New-VMSwitch -Name booyaa-sw -NetAdapterName "<試験用NIC名>" -AllowManagementOS $false
# 試験vNIC(管理OS用の仮想NIC)を追加する
Add-VMNetworkAdapter -ManagementOS -Name probe -SwitchName booyaa-sw
# 確認(Name が --vnic に指定する名前。既定 probe)
Get-VMNetworkAdapter -ManagementOS
```

vSwitch は **test_pc_setting と共用** する(既定 `booyaa-sw`)。test_pc_setting のタグVLANの仮想NIC
(`vEthernet (booyaa-v<VLAN ID>)`)と、probe の試験vNIC(`vEthernet (probe)`)が同じ vSwitch に同居できる。
試験vNIC の名前を変えた場合は `--vnic <その名前>`、vSwitch の名前を変えた場合は `--switch <その名前>` を指定する。

**旧版(vSwitch 名が `probe`)から移行する場合**: `policy_check setup --switch probe --action unbind` で旧 vSwitch を削除してから、
`policy_check setup --action bind` で作り直す。

### setup（vSwitch・試験vNIC の準備と解除）

vSwitch と物理 NIC のバインド・解除は、操作を誤ると接続できなくなりやすいので、対話形式で行える。
FortiGate には接続しない。**管理者として起動した PowerShell** から実行する。

```powershell
policy_check setup                      # メニューから選ぶ
policy_check setup --action status      # 状態の表示だけ
policy_check setup --vnic <試験vNIC名>  # 既定は probe(probe の --vnic と同じ値)
policy_check setup --switch <vSwitch名> # 既定は booyaa-sw(test_pc_setting と共用)
```

起動すると、最初に次を表示する。

1. **USB NIC のドライバーの注意**: USB NIC のアダプタ名・モデル名・メーカー・ドライバー提供元・バージョン・日付・USB ID。
   提供元が `Microsoft`（Windows 標準）の場合は、メーカー提供の最新版への更新を促す。
   物理 NIC 側に VLAN ID が設定されている場合や、`Priority & VLAN` が無効な場合も表示する。
2. **Hyper-V と vSwitch の状態**: 管理サービス(vmms)、vSwitch の有無・種類・バインド先の物理 NIC、試験vNIC の有無、
   物理 NIC の一覧（状態・IPv4・バインド済みの vSwitch）。

続けて、次の操作を選ぶ。変更する内容は一覧で表示し、確認（`y`）してから実行する。

| 操作 | 内容 |
|---|---|
| 状態を再確認する | 上の 2 を再表示する |
| 無効なものを有効にする | vmms が停止していれば開始 / 試験vNIC `vEthernet (<名前>)` や物理 NIC が無効なら有効化 / `vms_pp`（Hyper-V 拡張仮想スイッチ）が無効なら有効化 / 試験vNIC が無ければ作成。**Hyper-V の機能そのものが無い場合**は、有効化のコマンドを案内する（再起動が必要なため、ツールでは行わない） |
| 物理 NIC を選んで vSwitch にバインドする | 一覧から物理 NIC を選び、vSwitch を作成（既存なら付け替え）して試験vNIC を作る。test_pc_setting が作った vSwitch があれば、試験vNIC を追加するだけ。無線(Wi-Fi/Bluetooth)と、ほかの vSwitch にバインド済みの NIC は選べない。デフォルトゲートウェイを持つ NIC（管理用の可能性）は、一覧で注意を表示する。物理 NIC 側の VLAN ID が設定されていれば未設定に戻し、`Priority & VLAN` が無効なら有効にする |
| バインドを解除し、物理 NIC を DHCP で使える状態に戻す | 試験vNIC を削除する。vSwitch にほかの仮想NIC（test_pc_setting の VLAN）が無ければ、vSwitch も削除し、TCP/IP を有効に、`vms_pp` を無効にして、固定 IP・デフォルトゲートウェイ・DNS を消して DHCP にする。物理 NIC 側の VLAN ID が設定されていれば未設定に戻す。DHCP は設定するだけで、アドレスの取得は待たない（試験後は LAN ケーブルを外していることが多いため） |

メニューを使わずに 1 つの操作だけ行うこともできる。

```powershell
policy_check setup --action bind --nic "<試験用NIC名>"
policy_check setup --action unbind -y
```

注意:

* バインド・解除の間は、数秒〜数十秒ネットワークが切れる。管理用の NIC（FortiGate の API に使うもの）を選ばない。
* `probe` が異常終了していた場合は、先に `probe --recover` を実行する（vSwitch を削除すると、試験vNIC の復元ができなくなる）。
* Hyper-V の応答が遅い PC では、状態の確認や vSwitch の作成・削除に数十秒かかることがある（`policy_check` は進行状況を表示する）。
* `Remove-VMSwitch` などを直接実行する手順は、[試験PC を通常の NIC に戻す](#試験pc-を通常の-nic-に戻す)にもある。

### 使い方

```powershell
# まず事前チェックだけ(FG・試験PCとも変更しない)
policy_check probe -f 試験リスト.csv --section fortigate_rw --precheck-only

# 試験(変更内容を表示して確認を求める)
policy_check probe -f 試験リスト.csv --section fortigate_rw

# 異常終了した場合の後始末(試験vNIC・ホストルート・allowaccess を戻して差分確認)
policy_check probe --recover .\booyaa_log\policy_check\<FG>_<日時>\journal.json --section fortigate_rw
```

| オプション | 内容 |
|---|---|
| `-f, --file` | 試験リスト（CSV） |
| `--recover JOURNAL` | 後始末と復元確認だけを行う |
| `--precheck-only` | 事前チェック（`precheck.csv`）だけを行う |
| `--vnic NAME` | 試験vNIC 名（既定 `probe`） |
| `-d, --directory` | 出力先（既定 `./booyaa_log/policy_check`） |
| `--full-restore` | 試験後に `backup_pre.conf` をフルリストアする（**FortiGate が再起動する**。実行前に確認あり） |
| `-y, --yes` | 変更内容の確認を省略する |
| `--workers` | 1 セグメント内で同時に実行する試験数（既定 8） |
| `--no-tui` | 結果マトリクスの画面を使わず、ログだけを出力する |
| `--dhcp-timeout` / `--probe-timeout` / `--ping-count` | DHCP 取得待ち（既定 60 秒）/ 1 試験のタイムアウト（既定 5 秒）/ ping 試行回数（既定 3） |

Windows は TCP の RST を受けても SYN を再送するため、接続拒否の判定までに約 2 秒かかる。
tcp / https 試験のタイムアウトは 3 秒未満にならないようにしている。

### 実行画面

変更内容の確認に `y` と答えると、全画面表示に切り替わる。**上部が結果のマトリクス、下部が実行ログ** になる。
行が送信元、列が宛先。**番号の列は同じ番号の行の IF（FG の内部 IF）** を表す。

```
試験中 [2/3] lan_wireless   OK=12 TIMEOUT=1 DENY=2 NG=0 UNKNOWN=1 SKIP=0
送信元 \ 宛先   IP DN | 1  2  3  | W1 | I1 I2
 1 lan_wired     O  O  | OO DD OO | O  | O  T
 2 lan_wireless  O  O  | OO OO ?: | :  | :  :
 3 lan_static    .  .  | .. .. .. | .  | .  .
```

| 列 | 内容 |
|---|---|
| `IP` | アドレス取得（DHCP / static） |
| `DN` | そのセグメントの DNS での名前解決（複数件は悪い方の結果を表示） |
| `1`, `2`, … | 番号の IF の FG アドレス宛て。**2 文字の左が ping、右が https**（下線は自セグメントの GW） |
| `W1`, … | WAN IF の FG アドレス宛て（ping のみ） |
| `I1`, … | `internet` 行の試験（対応は画面の凡例に表示） |

記号は、実通信の結果と FortiGate のログの action を組み合わせて決める。

| 記号 | 実通信 | FG の action |
|---|---|---|
| `O` 緑 | 応答あり | allow（または未確認） |
| `T` 黄 | 無応答 | allow（許可されているが相手が応答しない） |
| `D` 赤 | 無応答 / NG | deny |
| `?` | 無応答 | まだ分からない（ログ待ち、またはログが無い） |
| `X` | NG（RST、TLS 失敗など） | allow（または未確認） |
| `!` | 応答あり | deny（通常は起きない。内容を確認する） |

`-`=未実施 / `:`=実行中 / `.`=待ち

* 端末の高さが足りない場合は、実行中の行の周辺だけを表示する（タイトルに表示範囲を出す）。
  19 セグメントは 120×30 の画面に収まる。横幅も 120 文字程度を推奨。
* 終了すると通常の画面に戻り、最終結果のマトリクスとログの末尾を出力する。詳細は `probe_result.csv` と `probe.log` を参照。
* 出力をリダイレクトした場合（端末でない場合）は、自動的に `--no-tui` と同じ動作になる。

#### ログ欄の履歴（lookup も共通）

| キー | 動作 |
|---|---|
| `↑` / `↓` | 1 行ずつ移動 |
| `PgUp` / `PgDn` | 1 画面ずつ移動 |
| `Home` / `End` | 一番古い行 / 最新の行 |
| `q`（または Ctrl+C） | 終了後の画面を閉じる |

* 右端のバーの `#` が、表示している位置。過去を表示している間は、新しいログが増えても表示位置は変わらない
  （`End` で最新の表示に戻る）。画面で遡れるのは直近 10,000 行（全件は実行ログ）。
* **完了しても画面は閉じない。** ログの最後に件数・出力先と `完了。 'q' で画面を閉じます` を出して待つ。履歴を確認して、
  `q` か Ctrl+C で閉じる（`Enter` では閉じない）。probe は設定の復元と復元確認まで、lookup は結果の出力まで
  終わってから待つので、閉じるまでの間に結果ファイルを開いてもよい。
* 閉じた後の通常の画面には、最終結果のマトリクスと、**ログの最後の 15 行**を表示する。全行は実行ログ
  （probe は `probe_console.log`、lookup は `lookup_console.log`。どちらも実行フォルダ）で確認する。
* 試験中に Ctrl+C で中断した場合は、後始末の後、待たずに画面を閉じる。
* 完了を待たずに終了させたい場合（無人で実行する場合など）は `--no-tui` を指定する。

### 通信の action とポリシー番号の確認

各試験の通信が FortiGate でどう扱われたかを確認し、画面下部のログと `probe.log` に出力する。
末尾の `src=` は判定元。

```
  FG lan_wired    OK      https 10.1.20.1:443    policy=10 LAN-to-LAN action=allow src=session
  FG lan_wired    TIMEOUT ping  10.1.90.1        policy=0 Implicit Deny action=deny(deny) src=log
  FG lan_wired    OK      ping  10.1.10.1        policy=0 local-in (local-in) action=allow(accept) src=log
```

確認の順番:

1. **セッション**（`/api/v2/monitor/firewall/sessions`）: 試験の実行中に約 1 秒間隔で、試験vNIC のアドレスを指定して参照する。
   通信と同時に確認でき、ポリシーのログ設定に依存しない。見つかれば allow。
2. **トラフィックログ**: セッションで見つからないものを補う。拒否した通信はセッションにならない
   （`ses-denied-traffic` が disable の場合）ため、**deny とそのポリシー番号はログで確認する**。
3. どちらにも無い場合は不明（画面は `?`、CSV は空欄）。**セッションが無いことだけで deny とは判定しない**。

* セッション API の絞り込みは、条件ごとに `filter` を並べる（AND）: `?filter=srcaddr==<IP>&filter=dstaddr==<IP>&count=100`。
  項目名は `srcaddr` / `dstaddr` / `srcport` / `dstport` / `protocol` / `policyid` など
  （`/api/v2/monitor/firewall?action=schema` で確認できる。`src==` / `dst==` や、カンマでつないだ形式は 7.6.8 では HTTP 400）。
* 突き合わせのキーは、送信元 IP・プロトコル・宛先 IP・宛先ポートと、TCP/UDP は送信元ポート。
  ログは、試験開始（FortiGate の時計）より前のものを使わない。
* 無応答の TCP のセッションは `tcp-halfopen-timer`（確認した実機では 10 秒）で消える。
* **ログに出るタイミング**: deny はすぐ。allow はセッションの終了時（正常に閉じた TCP は数秒、ICMP は約 60 秒後、
  UDP/DNS は約 180 秒後）。セッションで確認できなかった分は、各セグメントの後と、
  **試験の最後（FG の設定を戻した後）に最大 `--log-wait` 秒（既定 200）待って** 照合する。
  待っている間に Ctrl+C を押すと打ち切る（ログ設定を変更した場合は、打ち切った後に元へ戻す）。
* 終了時に、確認できた件数を判定元（session / log）ごとに表示する。

#### ログ設定の一時変更

deny の判定にはログが必要なため、**試験中だけ次の設定を変更し、終了時に元へ戻す**。

| 対象 | 試験中の値 | CLI で相当する設定 |
|---|---|---|
| 有効な全ファイアウォールポリシーのうち `logtraffic` が `all` でないもの | `all` | `config firewall policy` → `set logtraffic all` |
| 暗黙の deny のログ（無効な場合） | `enable` | `config log setting` → `set fwpolicy-implicit-log enable` |

* 変更するのは必要な項目だけ。**変更内容は、試験前の確認に一覧で表示する**。
* 変更前の値は、変更する前に `journal.json` へ記録する。
* **元へ戻すのは、ログの確認が終わった後**（allow のログはセッションの終了時に出るため）。順番は
  「試験 → allowaccess などの復元 → ログの確認（最大 `--log-wait` 秒）→ ログ設定の復元 → 復元確認」。
  Ctrl+C やエラーで終わる場合も戻す。プロセスが落ちた場合は `--recover` で戻す。
* FortiGate がエラーを返して変更できない項目は、変更せずに試験を続ける（該当する通信は `?` になることがある）。
* 変更しない場合は `--no-log-change`（`--no-verdict` のときも変更しない）。
* 影響: 試験中はログの量が増える（memory ログは古いものから早く消える）。ポリシーを変更すると、
  FortiGate の設定によっては、通過中のセッションが再評価される。
* **次の設定は変更しない**。事前チェックで確認し、無効なら WARN を出す: ログの保存先（memory など）の `status`、
  `local-in-allow`、`local-in-deny-unicast`。無効な場合、FG 自身の IP 宛ての通信などは `?` になることがある。
* memory ログは古いものから消えるため、通信量が多い FortiGate では確認できない試験が出ることがある。

| オプション | 内容 |
|---|---|
| `--no-log-change` | FortiGate のログ設定を変更しない |
| `--log-wait 秒` | 試験後に残りのログを待つ最大秒数（既定 200。0 で待たない） |
| `--log-device` | `memory`（既定） / `disk` / `fortianalyzer`（memory 以外は実機未確認） |
| `--no-verdict` | action / ポリシーを確認しない |

### 試験中に FortiGate や他のサイトに接続できなくなる場合（管理 NIC が無線）

**原因**: Windows の「同時接続数を最小化する」機能（Windows 接続マネージャー）。試験 vNIC は有線（Ethernet）の
アダプタで、インターネットに接続できるセグメントにつながると、Windows は無線より優先する。
無線は「ソフト切断」になり、**新しい接続は、他のインタフェースに経路があれば、そちらへ向かう**
（試験 vNIC にもデフォルト GW があるので、FortiGate への API や他のサイトへの接続が試験セグメントに向かう）。
通信量が減ると、無線は切断される。

確認方法（イベントビューアー → アプリケーションとサービス ログ → Microsoft → Windows）:

| ログ | ID | 意味 |
|---|---|---|
| `Wcmsvc/Operational` | 1017 / 1018 | ソフト切断中（通信量がしきい値より上 / 下） |
| `WLAN-AutoConfig/Operational` | 8003 | 「自動接続を無効にするポリシー」により無線が切断された |

実機（Windows 11 26H2、ポリシー未設定）で、接続できなくなった時間帯にこれらが記録されていた。

**対処 1: ポリシーで同時接続を許可する**（`fMinimizeConnections = 0`）。管理者の PowerShell で実行し、PC を再起動する。
会社などで管理している PC では、この設定が決められていることがあるので、管理者の方針を確認する。
再起動の要否は Microsoft の資料に記載が無い。また、この設定だけでは改善しなかったという報告もあるので、
**次の試験で上のイベントが出ないことを確認する**。
実機では、設定して再起動した後の全件の試験（約 15 分）で、接続エラーと上のイベントは出なかった。

```powershell
if (-not (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy')) { New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy' -Force | Out-Null }
```

```powershell
New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy' -Name fMinimizeConnections -PropertyType DWord -Value 0 -Force
```

元に戻す（未設定にする）場合:

```powershell
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy' -Name fMinimizeConnections
```

グループポリシーの場合: コンピューターの構成 → 管理用テンプレート → ネットワーク → Windows 接続マネージャー →
「インターネットまたは Windows ドメインへの同時接続数を最小化する」。

**対処 2: 管理 NIC を有線にする。** この機能で Windows が切断を制御するのは無線などで、有線は切断しない。

**ツール側の対応**（上の対処の代わりにはならない）:

* FortiGate API の通信は、管理 NIC の送信元 IP に固定する。明示的に固定した接続は、ソフト切断中も
  そのインタフェースを使う。無線が完全に切断された場合は接続できない。
* 復元の前に、FortiGate が応答するまで最大 90 秒待つ。
* 事前チェックで、管理 NIC が無線でポリシーが `0` でなければ WARN を出す。
* ブラウザなど、ツール以外の通信には効かない。

参考: [Windows 接続マネージャー（Microsoft Learn）](https://learn.microsoft.com/en-us/windows-hardware/drivers/mobilebroadband/understanding-and-configuring-windows-connection-manager)

### 試験リスト（CSV）

列は名前で読む（順番に依存しない）。UTF-8（BOM 有無）/ Shift_JIS。

```
IF名,WAN側IF,FGアドレス,VLAN,セグメント,クライアントアドレスモード,サービス,クライアントDNS,備考
lan_wired,,1,10,10.1.10.0/24,dhcp,,,
lan_static,,1,1530,10.3.30.0/23,static,,192.0.2.54,
wan_a,sdwan_zone,6,,198.51.100.4/30,宛先のみ,,,
vpn_dialup01,,,,10.1.104.0/22,対象外,,,
sdwan_zone,,192.0.2.53,,,internet,dns(probe.example.com),,
sdwan_zone,,www.example.net,,,internet,ping,,
sdwan_zone,,www.example.net,,,internet,https,,
sdwan_zone,,www.example.net,,,internet,https(8443/tcp),,
```

| 列 | 内容 |
|---|---|
| `IF名` | FG のインタフェース名。internet 行では SD-WAN ゾーン名 |
| `WAN側IF` | WAN 系 IF が所属する SD-WAN ゾーン名（事前チェックで照合） |
| `FGアドレス` | FG の IF アドレス。`1` / `.1`（第4オクテット）、`63.254` / `.63.254`（第3.第4オクテット）、完全なIP。internet 行では試験の宛先（IP または FQDN） |
| `VLAN` | 試験vNIC の VLAN ID（リストを正とし、FG の vlanid と違えば警告） |
| `セグメント` | ネットワークアドレス/プレフィックス長 |
| `クライアントアドレスモード` | `dhcp` / `static`（IP 自動選択）/ `<IP>/<長さ>`（指定IP）/ `宛先のみ` / `対象外` / `internet`（大文字小文字は区別しない） |
| `サービス` | internet 行の試験。`dns(<FQDN>)` / `dns` / `ping` / `https` / `https(<port>)` / `https(<port>/tcp)` / `tcp(<port>)` |
| `クライアントDNS` | static 時の DNS サーバ（空なら FG アドレスを使う） |

名前解決に使う FQDN は、OS のバックグラウンド通信で使われないもの（有名どころを避ける）を推奨。

### 出力

`./booyaa_log/policy_check/<FGホスト名>_<yyyymmdd_HHMMSS>/` に出力する。

| ファイル | 内容 |
|---|---|
| `precheck.csv` | 事前チェック結果（試験PC・FG バージョン・admin-sport・リストと FG 設定の照合） |
| `backup_pre.conf` / `backup_post.conf` / `backup.diff` | 試験前後のコンフィグと差分（`ENC` の値やヘッダなど実行ごとに変わる部分は除外して比較） |
| `journal.json` | 変更前の値（allowaccess・試験vNIC の状態・ホストルート）と実行状態。`--recover` で使う |
| `probe_result.csv` | 試験結果（UTF-8 BOM、1 行ごとに書き込む） |
| `probe_matrix.csv` | 結果マトリクス（行が送信元、列が宛先とプロトコル。下記） |
| `probe_console.log` | 実行ログ（画面に出る内容と同じ。最後の行が `完了。`）。**終了後の確認はこれを見る** |
| `probe.log` | 詳細ログ（PowerShell・API の送受信を含む） |

```
IF名,VLAN,取得方式,取得IP,GW,DNS,試験,宛先,結果,詳細,時刻,action,PolicyID,Policy名
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,dhcp,,OK,lease取得,...
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,dns,probe.example.com@10.1.10.1,OK,203.0.113.10 (12ms),...
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,https,10.1.10.1:443,OK,HTTP 200 / TLSv1.3 / issuer=...,...
lan_wired,10,dhcp,10.1.10.53,10.1.10.1,10.1.10.1,https,www.example.net:8443,TIMEOUT,TCP接続無応答 [198.51.100.x],...
```

末尾の `action` / `PolicyID` / `Policy名` は FortiGate のログから確認できた分が入る（確認できなければ空欄）。
試験中は 1 行ずつ追記し、ログを確認できた時点でファイル全体を書き直す（試験中に Excel で開くと更新できない）。

結果は `OK` / `TIMEOUT`（無応答）/ `NG`（RST・ICMP unreachable・TLS 失敗など。詳細列に理由）/
`SKIP`（アドレスを取得できず未実施）。合否判定はしない（期待値は将来 `verify` で lookup 結果から導く）。

`probe_matrix.csv`（UTF-8 BOM）は、試験の最後（中断した場合も）に出力する。値は `結果 action(PolicyID)`。

```
,,宛先IF,,lan_wired,lan_wired,sdwan_zone
,,宛先IP(FQDN),192.0.2.53,10.1.10.1,10.1.10.1,www.example.net
送信元IF,送信元IP,プロトコル,udp/53 (dns probe.example.com),icmp,tcp/443 (https),tcp/8443 (https)
lan_wired,10.1.10.53,,OK allow(30),OK allow(0),OK allow(0),TIMEOUT deny(0)
```

* 見出しは 3 行（宛先 IF / 宛先の IP アドレスまたは FQDN / プロトコル）。`dns` の列は、宛先が DNS サーバで、
  問い合わせた名前はプロトコルの欄に出す。名前解決の列を先頭にまとめる。
* 送信元 IP は試験で実際に使ったアドレス。取得できなかったセグメントは空欄で、値は `SKIP`。
* `宛先IF` は、FG の IF アドレスはその IF 名、internet 行の宛先は試験リストの IF 名（SD-WAN ゾーン名）。
  DHCP で配られた DNS サーバなど、分からないものは空欄。
* action を確認できなかったものは結果だけになる。同じセルに複数の結果があれば ` / ` でつなぐ。

### 終了コード

| コード | 意味 |
|---|---|
| 0 | 試験完了・復元確認で差分なし |
| 1 | 試験は完了したが、復元差分あり／後始末の一部失敗（`--recover` を検討） |
| 2 | 引数・`.fginfo`・試験リストの不備 |
| 3 | FortiGate への接続・認証エラー |
| 4 | 事前チェックで致命的な NG（管理者権限なし・vNIC なし・API 不可など。何も変更していない） |
| 5 | 確認で中止（何も変更していない） |
| 130 | Ctrl+C で中断（後始末は実行済み） |

### 復元確認の差分(GUI サーバ証明書)

実機(FortiOS 7.6.8)では、allowaccess を元に戻しても `backup.diff` に
`Fortinet_GUI_Server`（`config vpn certificate local`）の証明書本体の差分が残り、終了コードが 1 になることを確認した。
IF に `https` を追加したことで FortiOS が GUI 用の自己署名証明書を **再発行した** と推定している。

* allowaccess を戻しても、証明書は試験前のものには戻らない。
* GUI の証明書を信頼登録（ピン留め）している端末やツールがある場合は、再登録が必要になることがある。
* `backup.diff` にこの証明書以外の差分がある場合は、内容を確認すること。

### 実機確認の状況（2026-11-28）

実機(FortiOS 7.6.8 + Hyper-V)で確認済み:

* Tag VLAN での試験vNIC の切替、DHCP、static、DNS キャッシュ削除、ping / https / dns の送信元固定
* FG API: コンフィグのバックアップ（GET は HTTP 405 になり、POST で取得）、allowaccess の変更と復元、
  SD-WAN / IF / `admin-sport` の取得
* FG の内部 IF 宛てのフルメッシュ試験（19 セグメント）
* トラフィックログ（memory）との突き合わせ: 上記の実行後に同じ処理をかけ、854 件すべてが一致した
  （`OK` はすべて allow、`TIMEOUT` はすべて deny）
* `lookup` に試験リストを指定した実行（セグメント 19、818 件を約 19 秒、エラーなし）。
  WAN IF 宛てとインターネット宛ては、それぞれインターネット向けの許可ポリシーに一致した
* probe の実行中の action 確認: 873 試験のうち、通信を行う 854 件すべてを確認できた（判定元は log=780 / session=74）。
  `OK` はすべて allow、`TIMEOUT` はすべて deny。セッションで確認できたのは通過する通信で、
  セッション明細の項目名（`saddr` / `daddr` / `sport` / `dport` / `policyid`）も確認した

ユニットテストのみで、**実機では未確認**:

* ログ設定の一時変更と復元（確認した実機は、全ポリシーが `logtraffic all`、暗黙の deny のログも有効で、変更する項目が無い）
* 管理 NIC の送信元固定と WARN が、無線のソフト切断を防ぐ効果（固定した状態で API に接続できることは確認した）
* ログ欄のスクロールのキー操作と、`q` で画面を閉じる操作
* **FG の IF 宛ての通信がセッションに出るか**（確認した実行では、FG の IF 宛ての通信はログで確認した）
* 実際の端末での全画面表示（Ctrl+C を含む）
* `--full-restore`（コンフィグのリストア）、`--recover`、static の IP 重複時の動作
* **`policy_check setup`**（2026-12-02 追加）: 状態の取得スクリプトと、vSwitch の作成・付け替え・削除、物理 NIC の初期化は、
  PowerShell の構文チェックと、管理者権限なしでの NIC 情報の取得だけを確認した。
  管理者権限での状態取得、バインド、解除は実機で未確認。まず `policy_check setup --action status`（変更なし）で確認すること。

### 試験PC を通常の NIC に戻す

試験が終わって試験用 NIC を普段の用途に戻すときは、**`policy_check setup` の「バインドを解除し、物理 NIC を DHCP で使える状態に戻す」**
（[setup](#setupvswitch試験vnic-の準備と解除)）で行える。手動で行う場合は、**管理者として起動した PowerShell** で次の手順を行う。
(以下の `<試験用NIC名>` は試験用の物理 NIC の名前に置き換える)

**0. 試験が異常終了していた場合は、先に `--recover` を実行する**(FortiGate の allowaccess を戻すため。
vSwitch を削除すると試験vNIC の復元は失敗するので、順番を守る)。

**1. vSwitch に使っている物理 NIC を確認する**

```powershell
Get-VMSwitch -Name booyaa-sw | Select-Object Name, SwitchType, NetAdapterInterfaceDescription
```

```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status
```

**2. vSwitch を削除する**(試験vNIC `vEthernet (probe)` も一緒に削除され、物理 NIC が通常の状態に戻る。
test_pc_setting の VLAN の仮想NICも消えるので注意。削除中は数秒間ネットワークが切れることがある)

```powershell
Remove-VMSwitch -Name booyaa-sw -Force
```

**3. 物理 NIC に TCP/IP が割り当て直されたことを確認する**
(`ms_tcpip` が `True`、`vms_pp`(Hyper-V 拡張仮想スイッチ)が `False` なら正常)

```powershell
Get-NetAdapterBinding -Name "<試験用NIC名>" -ComponentID ms_tcpip, ms_tcpip6, vms_pp
```

`ms_tcpip` が `False` の場合は有効にする。

```powershell
Enable-NetAdapterBinding -Name "<試験用NIC名>" -ComponentID ms_tcpip
```

**4. IP の設定を確認する**。vSwitch を作る前の設定(固定IPなど)が戻らないことがあるので、必ず確認する。

```powershell
Get-NetIPConfiguration -InterfaceAlias "<試験用NIC名>"
```

DHCP に戻す場合:

```powershell
Set-NetIPInterface -InterfaceAlias "<試験用NIC名>" -AddressFamily IPv4 -Dhcp Enabled
```

```powershell
Set-DnsClientServerAddress -InterfaceAlias "<試験用NIC名>" -ResetServerAddresses
```

```powershell
ipconfig /renew "<試験用NIC名>"
```

固定IP に戻す場合(値は準備のときに控えたもの):

```powershell
New-NetIPAddress -InterfaceAlias "<試験用NIC名>" -IPAddress 192.0.2.10 -PrefixLength 24 -DefaultGateway 192.0.2.1
```

```powershell
Set-DnsClientServerAddress -InterfaceAlias "<試験用NIC名>" -ServerAddresses 192.0.2.53
```

**5. その他**

* L2SW のポートを trunk に変更していた場合は、元の設定(access)に戻す。
* NIC ドライバの「Priority & VLAN」を変更した場合は、必要に応じて元に戻す。
* Hyper-V 自体は有効のままでよい。

## テスト

```powershell
cd C:\opt\booyaa
uv run pytest tools/policy_check
```
