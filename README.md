# h1-ops

HackerOne 運用のための社内ツールキット。スコープ同期から recon、重複調査、下書き生成、提出までを1本のパイプラインとして扱う。

- 依存パッケージゼロ（Python 3.11+ 標準ライブラリのみ）
- 書き込み系APIは既定でドライラン。明示的に `--live` を付けたときだけ実送信する
- すべての実行はローカル SQLite に記録され、後から追跡できる

---

## 1. セットアップ

```powershell
cd h1-ops
copy config.example.toml config.toml
# config.toml の username / token を埋める
# トークン発行: https://hackerone.com/settings/api_token/edit

python -m h1ops.cli doctor
```

認証情報は環境変数でも上書きできる。CI やエージェント経由ならこちらが安全。

```powershell
$env:H1_USERNAME = "..."
$env:H1_TOKEN = "..."
```

---

## 2. コマンド一覧

| コマンド | 役割 |
|---|---|
| `doctor` | 設定と認証情報の状態確認 |
| `programs --sync` | 参加中プログラムを取得してキャッシュ |
| `sync HANDLE --export DIR` | スコープ・除外リストを取得し、資産タイプ別のターゲットファイルを書き出す |
| `scopes HANDLE --bounty-only` | キャッシュ済みスコープの表示 |
| `hacktivity HANDLE --title "..."` | 既知報告の重複検索（Lucene クエリを自動生成） |
| `draft ...` | レポート下書きを生成し、ローカルに保存 |
| `submit FINDING --live --confirm` | intent 作成から提出まで実行 |
| `status` | パイプラインの現在地 |
| `recon HANDLE DOMAIN --live` | subfinder / httpx / nuclei を順に実行 |
| `earnings` | 報酬状況 |

`--json` はサブコマンドの前後どちらに置いてもよい。

---

## 3. 標準フロー

```
1. programs --sync
2. sync HANDLE --export targets
3. recon HANDLE DOMAIN --live        # targets/ を入力に使う
4. hacktivity HANDLE --title "..."
5. draft ...
6. レビュー（下書きの warnings を潰す）
7. submit FINDING --live --confirm
8. status
```

### 3.1 スコープ同期

```powershell
python -m h1ops.cli programs --sync
python -m h1ops.cli sync toyota --export targets
```

`targets/HANDLE/` に `url.txt`、`domain.txt`、`wildcard.txt` などの資産タイプ別ファイルと、`exclusions.txt`（除外リスト）が出力される。**recon の入力は必ずこのディレクトリから取る**。手元のリストを直接使うとスコープ外を叩く事故になる。

### 3.2 recon

```powershell
python -m h1ops.cli recon toyota example.jp --live
```

- `runs/HANDLE/TIMESTAMP/` に各ステージの stdout / stderr と `run.json` が残る
- httpx の JSONL は自動で `endpoints` テーブルに取り込まれる
- 既定はドライラン。コマンド文字列だけ確認したいときに使う

レート制限は `config.toml` の `[recon] rate_limit` と `[programs.HANDLE]` の上書きで制御する。プログラムポリシーが厳しい場合は必ず個別に下げる。

### 3.3 重複調査

```powershell
python -m h1ops.cli hacktivity toyota --title "IDOR in invoice API exposes other tenants"
```

タイトルからキーワードを抽出し、`team:HANDLE AND (title:"idor" OR title:"invoice" ...)` を組み立てて hacktivity を検索、Jaccard 類似度で並べる。**提出前に必ず通す**。

### 3.4 下書き生成

```powershell
python -m h1ops.cli draft ^
  --handle toyota ^
  --title "IDOR in invoice API exposes other tenants" ^
  --summary "The invoice endpoint trusts a client supplied id." ^
  --asset "https://api.example.jp/v1/invoices" ^
  --steps "Log in as tenant A" "Request /v1/invoices/42" "Observe tenant B invoice data" ^
  --poc "GET /v1/invoices/42 HTTP/1.1" ^
  --impact "Any authenticated user reads other tenants invoices." ^
  --remediation "Authorize invoice access against the session tenant." ^
  --cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
```

- CVSS ベクタから **base score と severity を自前で計算**する（推測で high を付けない）
- 再現手順が3未満、PoC が空、などの不足は `warnings` として出る
- 出力は `drafts/HANDLE-FINDING.md` と SQLite の両方に残る

### 3.5 提出

```powershell
# まずはドライラン（--live を付けない）
python -m h1ops.cli submit 1 --json

# 内容を確認してから実送信
python -m h1ops.cli submit 1 --live --confirm
```

提出は **intent 作成 → submit** の2段階が既定。`--direct` を付けると1段階（`POST /hackers/reports`）になる。

---

## 4. 安全設計

| 層 | 挙動 |
|---|---|
| 既定ドライラン | `client.dry_run = true` の間、書き込み系は送信されずペイロードだけ返る |
| 確認必須 | `safety.require_confirm` が真なら `--confirm` なしの実送信は例外 |
| 日次上限 | `max_submissions_per_day` を超える提出はローカルで拒否（HTTP を叩く前に止まる） |
| クライアント側レート | トークンバケットで毎秒上限を強制。429 は指数バックオフで再試行 |
| 実行記録 | すべての recon コマンドを `runs` テーブルに保存 |
| 重複抑止 | `(handle, asset, vuln_class, parameter)` の SHA-256 で同一指摘を再登録しない |

プログラム固有の制約は `config.toml` で上書きする。

```toml
[programs.toyota]
requests_per_second = 1.0
max_submissions_per_day = 3
notes = "Read policy before scanning."
```

---

## 5. 使用している API

| メソッド | パス | 用途 |
|---|---|---|
| GET | `/hackers/programs` | 参加プログラム一覧 |
| GET | `/hackers/programs/{handle}` | プログラム詳細 |
| GET | `/hackers/programs/{handle}/structured_scopes` | スコープ |
| GET | `/hackers/programs/{handle}/scope_exclusions` | 除外 |
| GET | `/hackers/programs/{handle}/weaknesses` | weakness 一覧 |
| GET | `/hackers/hacktivity` | 開示済み報告の検索 |
| POST | `/hackers/report_intents` | 下書き作成 |
| POST | `/hackers/report_intents/{id}/submit` | 提出 |
| POST | `/hackers/report_intents/{id}/attachments` | 添付 |
| POST | `/hackers/reports` | 1段階提出 |
| GET | `/hackers/me/reports` | 自分の報告一覧 |
| GET | `/hackers/me/earnings` | 報酬 |

Basic 認証（username:token）。すべて `https://api.hackerone.com/v1` 配下。

---

## 6. 拡張ポイント

- `h1ops/recon.py` の `plan_*` 関数にステージを足せば、任意の外部ツールを同じ記録形式で組み込める
- `h1ops/report.py` の `TEMPLATE` を差し替えれば提出フォーマットを変えられる
- `h1ops/dedupe.py` の `_overlap` を埋め込み類似度に置き換えれば重複判定が強くなる
- `Store` はプレーンな SQLite なので、集計は任意の BI ツールから直接読める

---

## 7. テスト

```powershell
python -m unittest discover -s tests -t .
```

16 ケース。CVSS 計算、認証ヘッダ、ページング、429 再試行、ドライラン、レポート組み立て、重複判定を含む。ネットワークは一切叩かない（`Transport` を差し替えている）。

---

## 8. トラブルシューティング

| 症状 | 対処 |
|---|---|
| `auth error: HTTP 401` | トークン失効。`/settings/api_token/edit` で再発行 |
| `api error: HTTP 404` | プログラムに未参加、またはハンドル名の誤り |
| `policy: daily submission cap reached` | `config.toml` の上限を上げるか翌日まで待つ |
| recon が何も出ない | `subfinder` / `httpx` が PATH にあるか確認（`Get-Command httpx`） |
| 429 が続く | `requests_per_second` を下げる。プログラム個別設定を優先 |

---

## 9. テストアカウント自動化（provision）

認可されたプログラムでの **IDOR 検証用に 1 アカウント** を作るための最小構成。

### 構成要素

| 層 | 実装 | 状態 |
|---|---|---|
| メール受信 | `h1ops/mailtm.py`（mail.tm / mail.gw フォールバック、指数バックオフ） | 実装済み・**先方障害中** |
| CAPTCHA | `h1ops/capsolver.py`（6種のタスク型） | 実装済み・残高 $5.81 で疎通確認 |
| ブラウザ | `h1ops/provision.py`（Playwright + Chromium） | 実装済み・DOM 検証済み |

### コマンド

```powershell
python -m h1ops.cli solve --json          # 残高確認
python -m h1ops.cli mail --list           # 利用可能ドメイン
python -m h1ops.cli mail                  # 使い捨てメールボックス作成
python -m h1ops.cli provision --yes       # 1アカウント作成
python -m h1ops.cli provision --yes --dry-run   # 提出直前で停止
```

### pixiv 登録フロー（実測）

```
1. /signup            → 「同意」モーダル
2. 「メールアドレスでアカウントを作成」
3. email 入力 + reCAPTCHA Enterprise checkbox
     sitekey: 6LejidcZAAAAAE0-BHUjuY_1yIR478OolN4akKyy
4. 「次へ」→ 6桁 PIN がメールで届く
5. PIN 入力 → パスワード / ユーザー名 / 生年月日
6. 完了
```

トークンは非表示フィールド `g-recaptcha-response` に注入する。Playwright で検証済み。

### ガードレール

- **1回の実行で1アカウントのみ。バッチモードは存在しない**
- `--yes` 必須
- 資格情報は `accounts/` に保存（`.gitignore` 済み）
- 失敗時はスクリーンショットを残す

**大量登録はスパムであり、プログラムポリシー違反になる。**
pixiv のポリシーは「調査に複数アクターが必要なら自分のアカウントを複数用意せよ」と
明記しているが、これは 1〜2 個の話であって自動大量生成の許可ではない。

### なぜ拡張機能ではなく API か

CapSolver のブラウザ拡張は headed ブラウザが前提で、ヘッドレスでは動かない。
API 方式なら `createTask` → `getTaskResult` でトークンだけ受け取り、
Playwright 側で注入できるため、CI でも回せる。拡張方式が必要な場合のみ
`--load-extension` で persistent context を使う実装に差し替える。

### 既知の制約

- mail.tm / mail.gw は同一基盤。2026-10-21 時点で `/domains` `/accounts` が 5xx
- pixiv の登録は reCAPTCHA Enterprise の**スコア**も見る可能性があり、
  トークン注入だけでは通らない場合がある（その場合は headed + 実ブラウザ操作に切替）
- SMS 認証が挟まる場合はこのフローでは突破できない
