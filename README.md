# policy_check

FortiGate の policy lookup API（`/api/v2/monitor/firewall/policy-lookup`）を使い、
リストファイルに書いた **送信元セグメント × 宛先 をフルメッシュで** 照合して、
どのポリシーに当たるか（accept / deny）を CSV に出力するツール。

HTTP クライアントは `niquests` を使用。PyPI の FortiGate 用ライブラリには依存せず、
`policy_check.fortios.FortiRestClient`（Bearer トークン + JSON の製品非依存部分）と
`FortiGateApi`（FortiOS 固有のエンドポイント）に分けて実装している。

## 事前準備

1. FortiGate に REST API 管理者を作成し、API キーを発行する
   （読み取り権限で可。実行PCのアドレスを trusthost に含めること）。
2. booyaa ルートの `.fginfo.sample` を `.fginfo` にコピーし、値を書き換える。

```ini
[fortigate]
host = 192.0.2.1
api_key = xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
# 以下は省略可
# port = 443
# vdom = root
# verify = false
```

`.fginfo` は `.gitignore` に入っているためコミットされない。

## 使い方

```powershell
# 既定: booyaa ルートの .fginfo を読み、icmp で照合
policy_check -f list.csv

# プロトコルを複数指定（カンマ区切り、または -P の繰り返し）
policy_check -f list.csv -P icmp,tcp/443,udp/53

# 別の接続情報ファイル / セクションを使う
policy_check -f list.csv --fginfo D:\work\.fginfo --section site-b

# .fginfo を使わず直接指定
policy_check -f list.csv -t 192.0.2.1 -k <api_key>

# トラブルシュート用の詳細ログ（API の送受信内容を記録）
policy_check -f list.csv --debug-log debug.log
```

| オプション | 内容 |
|---|---|
| `-f, --file` | リストファイル（CSV）。必須 |
| `-P, --protocol` | `icmp` / `tcp/<port>` / `udp/<port>` / `sctp/<port>`。既定 `icmp` |
| `--fginfo PATH` | 接続情報ファイル。既定は booyaa ルートの `.fginfo` |
| `--section NAME` | 接続情報ファイルのセクション。既定 `fortigate` |
| `-t, --target` / `-k, --api-key` | host / API キーを上書き（両方指定時は `.fginfo` 不要） |
| `--port` / `--vdom` / `--verify` | HTTPS ポート / 対象 VDOM / 証明書検証を有効化 |
| `-d, --directory` | 結果 CSV の出力先。既定はカレントディレクトリ |
| `--timeout` / `--workers` | API タイムアウト秒（既定 10）/ 同時リクエスト数（既定 4） |
| `--debug-log PATH` | 詳細ログをファイルへ出力 |
| `-v, --verbose` | 詳細ログを画面にも出す |

## リストファイル（CSV）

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

## 出力

実行ディレクトリ配下に `<FortiGateのhost>_policy_check_yyyymmdd_HHMMSS.csv`（UTF-8 BOM）を作成。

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
| `ERROR(error_unknown_source_route)` | 送信元IP への経路がない（送信元IF のリンクダウン等） |
| `ERROR(HTTP 400)` など | FortiGate がリクエストを拒否 |

## 終了コード

| コード | 意味 |
|---|---|
| 0 | 全件照合できた |
| 1 | 一部の組み合わせが `ERROR(...)` |
| 2 | 引数・`.fginfo`・リストファイルの不備 |
| 3 | FortiGate への接続・認証エラー |

## テスト

```powershell
cd C:\opt\booyaa
uv run pytest tools/policy_check
```
