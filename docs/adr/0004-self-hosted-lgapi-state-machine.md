---
status: accepted
---

# 編排層正式採納自建同步狀態機 `vibecheck.graph.lgapi`（結案 #158 項目 1）

`docs/08-implementation-spec.md` §7.1 與 §11.21 原本規劃安裝三個釘選版本的外部套件（`langgraph`、`langgraph-checkpoint-postgres`、`langgraph-checkpoint-sqlite`），並於 `docs/evidence/langgraph-spike-2026-12-11.md`（U-24）對外部 `langgraph` 套件完成了 30/30 相容性驗證。然而自 M1 至 M5 的實際建置過程中，產品程式碼始終以 `src/vibecheck/graph/lgapi.py` 的自建同步狀態機（`StateGraph`、`SqliteCheckpointer`、`PostgresCheckpointer`、`StrictJsonSerializer`、`EncryptedSerializer`、`interrupt`、`Command`、`Send`）驅動整個 run 生命週期，所有外部權威（`RunLedger`、`AuditWriter` 雜湊鏈、外部關卡紀錄、kill switch、檔案鎖／advisory lock）皆完全獨立於圖引擎之外。

2026-12-13 經使用者拍板（Issue `#158` 項目 1，方案 B）：**正式將自建同步狀態機 `vibecheck.graph.lgapi` 採納為本 repo 的正式編排層實作**，不在 `pyproject.toml` 引入 `langgraph*` 強制外部相依。主要考量如下：

1. **零額外供應鏈與授權風險**：免除引入 `langgraph` 與其傳遞相依套件所帶來的 hash-lock 維護、`licenses.yaml` 審查與上游破壞性改版風險，同時保持單機 Lite profile 輕量且可離線部署。
2. **完全掌控安全不變量**：`StrictJsonSerializer`（禁止 pickle）、`EncryptedSerializer`（AES-256-GCM）、`state_sha256` 與持久化 `run.json` 之 `content_hash` 逐位元一致（PR `#200`）、以及 `AuditWriter` 雜湊鏈皆由本 repo 程式碼直接強制並受單點突變測試守護。
3. **保留相容介面邊界**：`lgapi.py` 維持與 §11.21 規格一致的最小介面面（`StateGraph`、`interrupt`、`Command`、`Send`、`Checkpointer`），且 `tests/arch/test_imports.py` 繼續強制分層匯入方向。

## Consequences

- `docs/evidence/langgraph-spike-2026-12-11.md`（驗證外部 `langgraph` 套件）的結論**不再直接套用**於自建 `lgapi`；取而代之的是新增 `tests/test_lgapi_1121_compat.py`，直接在自建 `vibecheck.graph.lgapi` 上驗證 §11.21 的決定性案例（`LG-02`、`LG-03`、`LG-05`、`LG-06`、`LG-07`、`LG-09`、`LG-13`、`LG-15`）與關鍵合約（`LG-01`、`LG-04`、`LG-10`、`LG-11`、`LG-12`、`LG-14`），並納入每次 PR 的 12 項 CI 驗證。
- `docs/08-implementation-spec.md` §11.21 原文作為歷史原型關卡紀錄保留不動（避免破壞既有 `tests/test_langgraph_spike.py` 與 `tests/mutations/langgraph_spike.json` 契約）；本 ADR 作為現行架構決策的權威紀錄。
- 未來若因多執行緒分散式圖編排需求決定切回外部 `langgraph`，須另立新 ADR 並完成 `pyproject.toml` hash-lock 與 `licenses.yaml` 審查。

## 2026-12-15 更新：相容測試的涵蓋範圍（#214 第 2 項）

到 2026-12-14 為止，`tests/test_lgapi_1121_compat.py` 只在 `SqliteCheckpointer` 上執行，`PostgresCheckpointer` 只對假的連線物件測過，LG-05 沒有測試，「當機」是以 `stop_after_node` 模擬。現在：

- 與 checkpointer 有關的案例（LG-04、LG-05、LG-07、LG-09、LG-10、LG-11、LG-15）對兩種 checkpointer 參數化。PostgreSQL 那一半在環境變數 `VCH_TEST_POSTGRES_DSN` 指向資料庫時執行，否則略過；CI 的 `postgres` job 設 `VCH_REQUIRE_POSTGRES=1`，略過會變成失敗。
- LG-15 與 LG-07 以真的被 kill 的子行程執行（每個節點的 checkpoint 提交前、後各一次）。
- 第一個 checkpoint 之前被 kill 的 run **不能 resume**（結束碼 8）：沒有任何持久化的狀態，而 `run.json` 本身不是可以據以啟動 run 的授權依據（N-24）。
- 仍然沒有涵蓋：LG-08（不在決定性案例內）；LG-06 的兩個寫入者同時操作只驗了 advisory lock 的互斥，沒有並行的 `submit`；PostgreSQL 上的唯讀帳號（LG-03）。
