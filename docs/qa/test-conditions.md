# テスト観点とトレーサビリティ

テスト分析（何をテストするか）とテスト設計（どうテストするか）の記録。シラバス第 4 章の技法ごとに、テスト条件、カバレッジアイテム、対応するテストを並べる。
テスト名には ID（`TC-…`）を含めているので、`grep -rn "TC-VAL-04" test/` でテストまで辿れる。

## 1. トレーサビリティマトリクス（テストベース → テスト観点 → テスト）

| テストベース | 要求・対策 | テスト観点 | テストファイル |
|---|---|---|---|
| SECURITY.md T1 | `/mcp` は有効なトークンが必要 | perimeter 401、TC-SEC-11、TC-SEC-14 | `security.test.ts`、`attacks.test.ts` |
| SECURITY.md T1 | ツールが許可アカウントを再確認する | hardening T1、TC-DT-02 | `hardening.test.ts`、`tool-errors.dt.test.ts` |
| SECURITY.md T1 | IP ごとのレート制限 60 回／分 | BVA 60 / 61（2 値） | `hardening.test.ts` |
| SECURITY.md T2 | 許可した GitHub アカウントだけ認可できる | TC-DT-01、TC-EP-01、TC-DT-03、e2e 拒否系 | `allowlist.dt`、`github-identity.dt`、`e2e.test.ts` |
| SECURITY.md T2（DEF-001 で追加） | 同意画面なしに認可しない／戻り先 URL を制限 | TC-SEC-01〜08、TC-RED-01/02 | `consent.test.ts`、`redirect.test.ts` |
| SECURITY.md T3 | state は使い捨て・10 分・種別固定 | TC-BVA-01、TC-SEC-13、flow 系、e2e 種別違い | `flow.bva`、`attacks`、`security`、`hardening`、`e2e` |
| SECURITY.md T3 | オープンリダイレクトなし | security「no open redirect」、TC-SEC-07、TC-SEC-18 | `security.test.ts`、`consent.test.ts`、`attacks.test.ts` |
| SECURITY.md T4 | リフレッシュは 1 回だけ・失敗しても失わない | TC-ST-01/02、TC-BVA-02、並行リフレッシュ | `vault.st.test.ts`、`token-vault.test.ts` |
| SECURITY.md T5 | 保存トークンは暗号化 | TC-SEC-10、TC-BVA-04、T5 | `crypto.bva`、`crypto`、`hardening` |
| SECURITY.md T6 | 上流 URL は固定、Host / Origin を検査 | TC-VAL-06、oura-client 固定 URL、hardening T6 | `validate.bva`、`oura-client`、`hardening` |
| SECURITY.md T7 | ログに秘密を残さない | TC-SEC-09、redact | `hardening.test.ts`、`redact.test.ts` |
| SECURITY.md T10 | 緊急停止 | perimeter kill switch | `security.test.ts` |
| README ツール表 | 5 ツールの出力形式 | e2e、TC-EP-03、shape | `e2e.test.ts`、`shape*.test.ts` |
| README（Oura のクセ） | 終了日の排他性、睡眠の種類 | TC-VAL-01〜05、e2e `end widened by one day` | `validate.bva`、`e2e` |
| MCP 仕様 | 公式クライアント SDK で接続できる | SDK テスト | `mcp-client.test.ts` |
| RFC 8707 | トークンの対象リソース | TC-SEC-15 | `attacks.test.ts` |

## 2. 同値分割法

カバレッジアイテム = パーティション。各パーティションを最低 1 回通過させる（イーチチョイス）。

| ID | 対象 | 有効パーティション | 無効パーティション | カバレッジ |
|---|---|---|---|---|
| TC-VAL-06 | 日付入力 | `YYYY-MM-DD` の文字列 | 文字列以外（undefined, null, 数値, オブジェクト, 配列, 真偽値）、空文字、前後空白、桁不足、区切り違い、時刻付き、全角数字、改行付き、クエリ注入風 | 16/16 |
| TC-VAL-05 | 暦の妥当性 | 実在する日付 | 存在しない日、月 00 / 13、日 00、年 0000〜0099 | 全パーティション |
| TC-RED-01 | 戻り先 URI | Claude の callback（2 種）、http ループバック（localhost / 127.0.0.1 / [::1]） | 末尾違い、クエリ付き、大文字ホスト、http の claude.ai、似たドメイン、他ホスト、https ループバック、ループバック風ドメイン、127.0.0.2、userinfo 付き、独自スキーム、javascript:、data:、URL でない、空、非文字列 | 有効 3 / 無効 19 |
| TC-RED-02 | 登録の `redirect_uris` | 全要素が有効な空でない配列 | 空配列、不正要素を含む、文字列、欠落、null | 全パーティション |
| TC-EP-01 | 許可 ID の設定値（DEF-002） | 1〜16 桁の 10 進数で安全な整数 | 指数表記、16 進、前後空白、小数、符号付き、先頭 0、0、負数、空、英字、安全整数を超える値 | 有効 3 / 無効 13 |
| TC-EP-02 | Oura のリフレッシュ応答 | 3 項目そろい（scope あり／なし） | access_token 欠落、refresh_token が数値、expires_in が文字列、空 | 全パーティション |
| TC-EP-03 | 日次ドキュメントの整形 | 内訳あり | 内訳欠落、入力 0 件 | 全パーティション |
| TC-SEC-02 | 登録 API（統合） | TC-RED-01 の有効側 | TC-RED-01 / 02 の無効側 | 有効 5 / 無効 12 |
| TC-SEC-08 | 同意フォーム | handle と approve / deny | 不明な action、action 欠落、handle 欠落、空 handle | 全パーティション |

## 3. 境界値分析

基本は 3 値 BVA（境界値と両隣）。カバレッジアイテム = 境界値とその隣接値。

| ID | 境界 | テストした値 | 期待 | カバレッジ |
|---|---|---|---|---|
| TC-VAL-01 | 範囲上限 31 日 | 30 / 31 / 32 日 | 可 / 可 / 不可 | 3/3 |
| TC-VAL-02 | 心拍の範囲上限 3 日 | 2 / 3 / 4 日 | 可 / 可 / 不可 | 3/3 |
| TC-VAL-03 | 終了 = 開始 | 開始+1 / 開始 / 開始−1 | 可 / 可（1 日） / 不可 | 3/3 |
| TC-VAL-04 | 未来日の許容（今日+1） | 今日 / 今日+1 / 今日+2、UTC の日の始まりと終わり | 可 / 可 / 不可 | 3/3 + 時刻端 2 |
| TC-VAL-05 | 月末・閏日 | 4/30・4/31、2/28・2/29（平年）、2/29・2/30（閏年）、12/31・12/32、1/1・1/0 | 実在のみ可 | 全境界 |
| TC-BVA-01 | フロー TTL 600000 ms | 経過 TTL−1 / TTL / TTL+1 | 有効 / 有効 / 期限切れ | 3/3 |
| TC-BVA-02 | リフレッシュ閾値 300000 ms | 残り SKEW+1 / SKEW / SKEW−1 | 再利用 / 更新 / 更新 | 3/3 |
| TC-BVA-03 | ページ上限 10 | 9 / 10 / 11 ページ（+ 0 件） | 全取得 / 全取得 / 10 で打ち切り・truncated | 3/3 |
| TC-BVA-04 | 暗号鍵長 32 バイト | 31 / 32 / 33 | 不可 / 可 / 不可 | 3/3 |
| TC-SEC-13 | state 長 43 文字 | 42 / 43 / 44（両コールバック） | bad request / 不明な state / bad request | 3/3 × 2 |
| hardening T1 | レート制限 60 回 | 60 / 61 回目（2 値） | 通過 / 429 | 2/2 |

## 4. デシジョンテーブルテスト

カバレッジアイテム = 実行可能な列（ルール）。すべて 100%。

### TC-DT-01 許可アカウント判定（`assertAllowed`）

| 条件 | R1 | R2 | R3 | R4 | R5 |
|---|---|---|---|---|---|
| C1 設定値が有効 | F | T | T | T | T |
| C2 ID が一致 | – | T | T | F | F |
| C3 ログイン名が一致（大小無視） | – | T | F | T | F |
| **動作** | 未設定で拒否 | 許可 | 拒否 | 拒否 | 拒否 |

### TC-DT-03 GitHub 本人確認（`verifyGitHubIdentity`）

| 条件 | R1 | R2 | R3 | R4 | R5 | R6 |
|---|---|---|---|---|---|---|
| トークン交換が成功 | F | T | T | T | T | T |
| トークンあり | – | F | T | T | T | T |
| プロフィール取得が成功 | – | – | F | T | T | T |
| プロフィールの形が正しい | – | – | – | F | T | T |
| 許可アカウント | – | – | – | – | F | T |
| **動作** | 拒否（1 回目で停止） | 拒否（1 回目で停止） | 拒否 | 拒否 | 拒否 | 本人確認成功 |

### TC-DT-02 ツールのエラー対応（`toolErrorMessage`）

| 条件（エラーの種類） | クライアントに返すメッセージ |
|---|---|
| ValidationError | `Invalid arguments: …`（自前のメッセージのみ） |
| IdentityError | `Forbidden.` |
| VaultError not_linked | 連携してください |
| VaultError refresh_failed / upstream | 再連携してください |
| OuraApiError 401 / 403 / 429 / その他 | それぞれ固有の文言 / `Oura API error.` |
| その他の例外・Error 以外の throw | `Internal error.` |

12 列すべてを実行。上流の本文や内部の詳細が出ないことも確認。

## 5. 状態遷移テスト

### TC-ST-01 / 02 トークン保管庫

状態: **NotLinked**（未連携）、**Fresh**（残り > 5 分）、**Due**（残り ≤ 5 分）、**Unreadable**（別の鍵で暗号化・改ざん。NotLinked と同じ振る舞い）。

| # | 遷移 | テスト |
|---|---|---|
| 1 | NotLinked — get → NotLinked（not_linked、上流呼び出しなし） | TC-ST-01 |
| 2 | NotLinked — store → Fresh | TC-ST-01 |
| 3 | Fresh — get → Fresh（更新なし） | TC-ST-01 |
| 4 | Fresh — 時間経過 → Due | TC-ST-01 |
| 5 | Due — get [更新成功] → Fresh（新しい組を保存） | TC-ST-01 |
| 6 | Due — get [更新失敗] → Due（古い組を保持し再試行可） | TC-ST-01 |
| 7 | Fresh / Due — clear → NotLinked | TC-ST-01 |
| 8 | Fresh — 鍵の入れ替え・改ざん → Unreadable | TC-ST-01 |
| 9 | Unreadable — store → Fresh | TC-ST-01 |
| 10 | Due — get がロック待ちの間に組が消える → not_linked（上流呼び出しなし） | TC-ST-02 |

有効遷移カバレッジ 100%。無効なイベント（NotLinked での get）も確認。

### OAuth フロー（同意ハンドルと state）

| 遷移 | テスト |
|---|---|
| /authorize → 同意待ち（ハンドル発行、GitHub へは行かない） | TC-SEC-03 |
| 同意待ち — 承認 → GitHub 待ち（state: mcp_authorize） | TC-SEC-06 |
| 同意待ち — 拒否 → クライアントへ access_denied | TC-SEC-07 |
| 使用済みハンドル — 承認 / 拒否 → 拒否（無効遷移） | TC-SEC-06、TC-SEC-07 |
| 別ブラウザ・他サイトからの承認 → 拒否（無効遷移） | TC-SEC-05 |
| GitHub 待ち — /callback → 認可コード発行 | e2e、SDK テスト |
| state の再利用・種別違い・期限切れ → 拒否（無効遷移） | security「single-use」、e2e「different flow kind」、hardening T3、TC-BVA-01 |
| Oura 連携: 第 1 段（GitHub）→ 第 2 段（Oura、PKCE）→ 連携済み | e2e `linkOura` |
| 連携解除: GitHub 再ログイン → 取り消し・削除 → 未連携 | e2e |

## 6. ホワイトボックス

| 計測 | ツール | 対象 | 結果 | 終了基準 |
|---|---|---|---|---|
| 行（ステートメントの代替）／ブランチ／関数 | `node --test --experimental-test-coverage` | 単体テストが読み込む全ソース | 98.5% / 97.9% / 94.1% | 95 / 95 / 90 |
| ステートメント／ブランチ／関数／行 | istanbul（`@vitest/coverage-istanbul`） | `index.ts`、`auth/handlers.ts`、`do/**`、`mcp/server.ts` | 97.3% / 92.7% / 100% / 98.2% | 95 / 85 / 100 / 95 |

注意: Node の計測は tsx のソースマップ経由のため、未カバー行の行番号はずれることがある。数値は CI の閾値判定に使い、行番号は目安とする。

## 7. エラー推測・フォールト攻撃

想定される攻撃の一覧（フォールト攻撃リスト）から設計した。

| ID | 攻撃 | 期待 | 観測 |
|---|---|---|---|
| TC-SEC-01 | 攻撃者が登録したクライアントで認可コードを奪う（DEF-001） | 登録の時点で拒否 | 400 invalid_redirect_uri |
| TC-SEC-04 | クライアント名に `<script>` | エスケープして表示 | エスケープ済み |
| TC-SEC-05 | 他サイトからの承認（CSRF） | 拒否 | Cookie なし・別 Cookie: 400、他 Origin: 403 |
| TC-SEC-09 | 通しの実行でログに秘密が出る | 出ない | 出ない（hardening T7） |
| TC-SEC-10 | 暗号文・IV・タグの改ざん、AAD 違い | 復号できない | 復号不可 |
| TC-SEC-11 | `/mcp` のパス変形（`//mcp`、`/MCP`、`/%6Dcp`、`/mcp/../mcp`、`/mcp;x` ほか） | トークンなしでツールに届かない | 正規化されるものは 401、それ以外は 404 |
| TC-SEC-12 | 想定外のメソッド（PUT / DELETE / PATCH） | 404 | 404、リダイレクトなし |
| TC-SEC-13 | state の長さ・文字種の改変 | 拒否 | 拒否、上流呼び出しなし |
| TC-SEC-14 | クエリ文字列でトークンを送る | 拒否 | 401 |
| TC-SEC-15 | 別リソース向けにコードを交換 | 拒否 | 400 |
| TC-SEC-16 | 別クライアントのリフレッシュトークン | 拒否 | 400 |
| TC-SEC-17 | ヘッダー強化の抜け | 全種類の応答に付与 | 付与 |
| TC-SEC-18 | クライアントの state に CRLF と Set-Cookie | ヘッダー注入なし | URL エンコードされて往復 |
