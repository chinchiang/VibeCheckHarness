# MVP-0a A1 受控驗收資料

後續 CLI 與本機網頁驗收共用 [cases.json](cases.json)。其中的路徑相對於本目錄，預期發現的位置相對於該案例的 `project`，行號從 1 起算。`expected` 列出應核對的狀態、發現及缺口。執行狀態依 §11.20 比對。

1. **工具結果**　用案例的 `kind` 與 `check` 分別比對 `ToolResult.kind` 與 `ToolResult.adapter`。RLS 與公開變數結果再核對位置與對象。套件存在性結果用 `ToolResult.package` 比對 `ecosystem`、`name` 與 `version`，檔案與行號供人工回查套件宣告。
2. **SARIF**　用已比對的工具結果追溯匯出紀錄。若有 `sarif_ref`，可用它回查單筆來源紀錄，再核對匯出結果的 `ruleId` 是否為 `vibecheck-tool/<adapter>/<rule_id>`，以及 `properties` 是否標為 `vc_origin: tool`。套件三元組在上一步比對。

欄位及匯出規則見[工具結果 §11.2](../../../docs/08-implementation-spec.md#112-工具結果正規化與合併)與 [SARIF §11.16](../../../docs/08-implementation-spec.md#1116-sarif-輸出與報告回饋)。

| 案例 | 輸入 | 預期 |
|---|---|---|
| `findings` | Next.js 型筆記專案、合成前端產物與完整快照 | `COMPLETED`。三項發現分別為缺 RLS、公開前綴的合成 canary，以及快照已涵蓋但不存在的合成套件 |
| `fixed` | 保留同一資料表、BaaS 查詢及套件宣告，啟用 RLS 並限制擁有者讀取。前端改用公開識別值的允許清單名稱，套件改為快照中的合成套件 | `COMPLETED`。零發現、零缺口 |
| `empty` | 獨立的最小頁面，無資料表及公開環境變數 | `COMPLETED`。零發現、零缺口，後續應產出有效的空 SARIF |
| `missing-data` | 沿用 `findings` 的專案、前端產物及相依弱點快照，套件快照設為 `null` | `COMPLETED_WITH_GAPS`。保留 RLS 與公開前綴兩項發現，`pkgcheck:exists` 記錄缺口 |

每個案例用 `project` 取得 `project_files` 的輸入清單，清單中的路徑相對於該專案目錄。`findings` 與 `missing-data` 引用同一份專案清單。`build` 指向前端來源與產物的對應紀錄，`package_snapshot` 與 `advisory_snapshot` 指向專案目錄外的快照。`null` 表示該來源刻意缺席。

`metadata/` 內的兩個快照都有版本、來源、產生時間（`generated_at`）及明列的 `coverage`。以系統時間掃描的測試（CLI 與網頁）使用把 `generated_at` 改成當下的副本，因為超過 30 天的快照會多一項缺口。套件快照以生態系、名稱、版本作為涵蓋範圍。涵蓋且未列在 `packages` 的例子是 `vch-fixture-unlisted`，範圍外的資料應視為未知。相依弱點快照包含一筆適用於未被案例安裝的版本的合成紀錄。

原始碼、SQL、鎖檔及套件版本皆用於靜態讀取。鎖檔是本機手工固定資料，前端 `prebuilt/client.js` 是合成的建置產物替身，每個案例的 `prebuilt/provenance.json` 記錄原始檔與產物的 SHA-256。測試字串皆為無效憑證，BaaS 程式碼只含回環位址。重跑資料契約測試只需 Python 與 pytest。

```bash
python -m pytest --noconftest -q tests/test_mvp0a_fixtures.py
```

這組測試驗證輸入完整性、來源雜湊及人工定義的預期。A2 至 A6 會以相同案例驗收實際盤點、套件檢查、SARIF、G0a 與兩個操作入口。
