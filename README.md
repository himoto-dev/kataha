# kataha

脆弱性リサーチのエンジン。**標的を持ち帰って読み、主張する前に測る**ための道具と記録。

- 依存パッケージゼロ（Python 3.11+ 標準ライブラリのみ）
- すべての主張は引用かログで裏づける。**三状態**（真／偽／未測定）を潰さない
- 標的インフラへは通信しない。実験室のループバック内で完結させる

> **このファイルは 2026-10-28 に書き直された。** 以前の内容は `h1ops`（HackerOne 運用ツール）の
> 説明で、リポジトリの実体と一致していなかった。`h1ops` のエントリポイントは今も `pyproject.toml` に
> 残っているが、**現在の主対象ではない**。

---

## 1. セットアップ

```powershell
pip install -e .
python -m kataha.cli.main --version
python -m pytest tests/unit -q          # 111 ファイル。commit 前に 100% を通す
```

実験室（SSH 越しのビルド・実行・ファイル転送）は `kataha/lab.py` を通す。

```python
from kataha.lab import run, put, get
out, err, status = run("uname -a", timeout=60)
```

---

## 2. コマンド

```powershell
python -m kataha.cli.main <command> ...
```

| コマンド | 役割 |
|---|---|
| `hunt` | プログラム・スコープの取得と立案 |
| `surface` | 攻撃面の列挙（サブドメイン、エンドポイント、JS 資産） |
| `probe` | 個別の仮説を不活性に測る |
| `enum` | 列挙のやり直しと突き合わせ |
| `cve` | CVE・アドバイザリの照合 |
| `firmdiff` | ファームウェア／出荷物の差分 |
| `pipeline` | 発見を stage に沿って進める（採択ゲート） |
| `store` | ローカルの記録の状態確認 |

---

## 3. 構成

```text
kataha/
  cli/         8 サブコマンド。薄く保ち、ロジックはサービスへ
  core/        cvss / findings / exclusions / policy / taxonomy / budget など 13 モジュール
  services/    約 50 モジュール。検出・測定・採点・記録の実体
  ports/       外部との境界
  adapters/    外部ツールの接続
  knowledge/   発見・パケット・提出文書・教訓・在庫（下記）
  lab.py       実験室への入口
tests/unit/    111 ファイル
```

---

## 4. 発見の流れ

```text
観測 -> 仮説 -> 測定 -> 修正検証 -> 採点 -> 描画 -> 提出
        discovered  hypothesised  measured  remediated  scored  rendered  submitted
```

`kataha/core/findings.py` の `Stage` がこの順序を持ち、**飛ばせない**。
`kataha/services/pipeline.py` の `gate()` が各段階で止める理由を返す。

```powershell
python -m kataha.cli.main pipeline --help
```

**採択基準**（これを通ったものだけを「発見」と呼ぶ）:

1. 攻撃者が入力を制御できる（別の信頼主体が起点）
2. 到達経路が実験室内で再現できる（コード読解だけでは不可）
3. 影響が機密性・完全性・可用性のいずれかに及ぶ
4. プログラムのポリシーで in-scope
5. `kataha/core/cvss.py` で採点できる

---

## 5. knowledge/ — 記録の置き場

| 場所 | 内容 |
|---|---|
| `findings/*.json` | 発見 17 件。主張・証拠・反証条件・未測定項目・ベクタ |
| `packets/*.md` | 宛先のフィールドに合わせた生成物 |
| `submissions/*.md` | **貼れる提出文書 18 件**。`INDEX.md` が順序と関係を説明 |
| `stock.md` | 未提出の在庫。**唯一のリスト** |
| `lessons.yaml` | 教訓 37 件。間違えた記録を含む |
| `advisories/` | 照合用のアドバイザリ |
| `NEXT.md` | 現在地と、次に何が解錠するか |

---

## 6. 方針文書

| ファイル | 何を決めるか |
|---|---|
| `POLICY.md` | 提出の可否。**いまは本人確認待ちで、全件ストック** |
| `RESCAN.md` | 5 つの探索型（恒真ガード／兄弟の欠落／同一性と権能／死んだ枝／連結）を**機械的な手順**として |
| `MSRC.md` | Azure で報酬に届く条件と、$0 になる除外クラス |
| `AZURE.md` | クラウド標的を通信なしで監査する方法と、その限界 |
| `MEASUREMENT.md` | ラウンドごとの測定記録。**訂正も残す** |
| `ARCHITECTURE.md` / `LAB.md` / `MODELS.md` / `NOTIFY.md` | 構成・実験室・モデル割当・通知 |

---

## 7. 規律

| 規則 | 理由 |
|---|---|
| **測定前に反証条件を書く** | 反証できない主張は測れない。信じるしかない |
| **「X の証拠が無い」と「X が無い証拠」を区別する** | 探索の不在を不在の証明にしない |
| **脆弱性ではないと結論するのは成功** | 陰性も数字とともに記録する |
| **標的インフラへ通信しない** | 実験室のループバックで完結させる |
| **他者のデータを読まない** | 同上 |
| **pytest を commit の前に通す** | 赤で push しない |

---

## 8. 拡張

- 検出器を足す → `kataha/services/` に 1 モジュール。`measure.py` の形に合わせる
- 採択基準を変える → `kataha/services/pipeline.py` の `gate()`
- 新しい宛先 → `pipeline.TARGETS` に `Target` を足す。**フォームを見ていないなら足さない**（推測で埋めない）
- 教訓を足す → `knowledge/lessons.yaml`。**間違えた内容を消さずに追記する**

---

## 9. 既知の限界

- **提出は本人確認待ちで止まっている**（`POLICY.md`）。在庫は増えるが、出ていない
- **`h1ops` は遺物**。`pyproject.toml` にエントリポイントが残っているだけで、現行の流れからは使わない
- **パスポート取得後、在庫を古い順に出す**。Intigriti は同時 1 件まで
- ルート直下の `*.py` は過去ラウンドの使い捨てスクリプト。**現行の道具は `kataha/` の下だけ**
