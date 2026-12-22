# L037 — `checkout-script-pack`（PCI-DSS v4.0.1 6.4.3 / 11.6.1 ローカル HAR/HTML 証跡検査）Gate 1 実測

2026-12-22 JST。**L034 商売基準で Gate 1 通過（`passed_queued`）。** 既存無料 OSS・公開ツール単体が 5〜6 / 20（25〜30%）にとどまる一方、外部送信ゼロのローカル HAR 1.2＋HTML＋SHA-384＋11.6.1 差分検査プロトタイプ（純 Python 標準ライブラリ）が **20 / 20（誤報 0 / 10）** を達成した。

## Step 0：公開課題と既存無料競合の一次照合

1. **独立 GitHub Issue（6 リポジトリ確認、L031 基準 ≥5 通過）**：[`issues.tsv`](issues.tsv) に記録（`Saldio-Systems/csp-scout#15`、`anzellai/sky#416`、`Ks7dev/Project_Senai#174/#173`、`Moneris/Moneris-Checkout#9`、`UnitOneAI/SecuritySkills#2504`、`magento/magento2#39104`）。
2. **既存無料 OSS の一次走査（2026-12-22 `gh search repos`）**：
   - `gh search repos "PCI 6.4.3"` → **0 件**
   - `gh search repos "PCI 11.6.1"` → **1 件**（`faithpuppala/pcidss-11.6.1-script-integrity-scanner`、0 stars・ライセンスなし）
   - `ntoledo319/pci-payment-page-check`（MIT・0 stars）：無料枠は **HTML を外部サーバーへアップロード** する静的 `<script>` 検査のみで、`.har` 内の動的読込スクリプト・インライン SHA-384・11.6.1 ヘッダ差分に非対応（有料レポート $299 単発 / $99 月額）。
   - `Saldio-Systems/csp-scout`（Apache-2.0・1 star）：本番サイトから CSP レポートを受信する常設サーバー構成（Rust + Nuxt 4 + Envoy + PostgreSQL 18 + Valkey）であり、ローカル `.har` / HTML ビルド証跡のオフライン検査は不可。
   - `google/csp-evaluator`：CSP ヘッダ構文検査のみ。スクリプト台帳・SRI・動的読込・ヘッダ改ざん差分に非対応。

## 実ブラウザ HAR 1.2 ベンチマーク（L031 Tier B・30 件）

ローカル HTTP サーバー経由で 30 パターン（PCI 6.4.3 / 11.6.1 違反 20 件＋準拠対照 10 件）を **実 Headless Chromium（CDP `Network.enable` / `Network.getResponseBody`）** で実際に読み込み、動的に注入されるサードパーティ JS（GTM・チャットウィジェット・A/B テスト・トラッカー等）と実 HTTP レスポンスヘッダ・スクリプト本体を含む標準 **HAR 1.2** を採取した（[`generate_har_corpus.mjs`](generate_har_corpus.mjs)）。

3 方式に同一の未加工 HAR 1.2（＋`allowlist.json`、差分対象は `baseline.har`）をオフラインで渡した結果（[`results.tsv`](results.tsv)）：

| 方式 | 違反検出 / 20 | 正常誤報 / 10 | 主な見逃し理由 |
|---|---:|---:|---|
| CSP ヘッダ構文検査のみ（`google/csp-evaluator` 相当） | 5 | 0 | 動的スクリプト 6 件、スクリプト改ざん 3 件、非 CSP ヘッダ削除 3 件、静的未認可/SRI 欠落 3 件を見逃し |
| 静的 HTML `<script>` 検査のみ（`ntoledo319` 無料枠相当） | 6 | 0 | 動的読込スクリプト 6 件、インライン改ざん 1 件、11.6.1 ヘッダ改ざん 5 件、CSP 弱体化 2 件を見逃し |
| ローカル HAR 1.2 + HTML + SHA-384 + 11.6.1 差分試作（[`compare_all.py`](compare_all.py)） | **20** | **0** | 外部送信ゼロ・純標準ライブラリで全 20 件を検出し、準拠 10 件で誤報 0 |

## 正直な限界・注意点

- 本ベンチマークの 30 件は実 Headless Chromium で生成した制御済み Tier B 再現 HAR であり、実在 EC 店舗の本番決済 HAR（認証・顧客 PII・許諾の壁により再配布不可）ではない。
- 静的・合成 HAR 証跡検査は常時 RUM（Real User Monitoring）の代替ではなく、CI / リリース前および定期合成検査の監査証跡パック（PCI 6.4.3 台帳＋11.6.1 差分確認）として位置づける。
- 実際の支払意思（単発 $79 / 年額 CI $149）は未測定。14 日間の公開需要テスト（無通信ブラウザ `.har` 診断器＋MIT CLI）で検証する。

## 再現手順

```sh
work=$(mktemp -d)
node experiments/prebuild-tests/checkout-script-pack-20261222/generate_har_corpus.mjs "$work"
python3 -B experiments/prebuild-tests/checkout-script-pack-20261222/compare_all.py "$work" "$work/results.tsv"
```
