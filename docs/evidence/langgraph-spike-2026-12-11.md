# LangGraph 相容性 Spike 報告（BL-79 / U-24 / M1-X11）

- **日期**：2026-12-11
- **依據規格**：[docs/08-implementation-spec.md](../08-implementation-spec.md#1121-langgraph-相容性-spike原型關卡h) §11.21（LG-01–LG-15）、§7.1
- **結論（U-24）**：**保留 LangGraph**（三區部署採 `PostgresSaver`，單機 profile 採 `SqliteSaver`；8 個決定性案例在兩種 saver 上全數通過，未關閉任何安全護欄）。
- **性質說明**：本報告為拋棄式 spike 原型驗證結果，用於結案 `U-24` 與解鎖 `T-09`；`T-09` 的產品驗收（N-15、逐節點 kill 與 resume）仍須在正式產品程式上重跑，本報告不能代替它。

## 1. 實測套件版本與雜湊（LG-01）

於獨立虛擬環境（Python 3.13.16，以 `uv pip compile --generate-hashes` 產生 hash-pinned 鎖檔）安裝並實測：

| 套件 | 釘選版本 | SHA-256（wheel / sdist） |
|---|---|---|
| `langgraph` | `1.2.12` | `5fae9fa4ce771e90f10ff19ce0d5aaef4b41d7632c713d769e89cbce1241a4b9` / `95403af7b510de8d79164742f71daaf866c69ca804a8cb72bef2cc1fa1ab9813` |
| `langgraph-checkpoint-postgres` | `3.1.2` | `1cd404803ff895a2b79f3ac04ce92b775e6b999715f8333fce674c6d927bba95` / `6a7e38ef16985b54e356cba7bdaf447943aae33d5aaf290026c593bb6b4a6264` |
| `langgraph-checkpoint-sqlite` | `3.1.1` | `6fcb20db4c37ef7aad52f29b539eb98c38e2dad6fab7c2446a2a9db24f37a70e` / `8505c54c94a658080525d7e6780fdd4e0c078ff2566b30d399c02cc9f9af1c63` |
| `psycopg[binary]` | `3.3.10` | 隨鎖檔一併釘選 |
| PostgreSQL（容器） | `postgres:16-alpine` | Docker 29.1.3，本機回環 `127.0.0.1:55432` |
| SQLite | `3.53.1` | Python 3.13.16 內建 `sqlite3` |

## 2. 案例結果總表（LG-01–LG-15）

總計：**30 / 30 通過**（`PostgresSaver` 15/15、`SqliteSaver` 15/15；8/8 決定性案例全數通過）。

| 案例 | 決定性 | `PostgresSaver` | `SqliteSaver` | 實測摘要與差異 |
|---|---|---|---|---|
| LG-01 | 否 | 通過 | 通過 | 三個釘選版本可共同解析並以 hash lock 安裝；AST 驗證除 `lgapi.py` 外零直接 `import langgraph`；`interrupt`/`Command(resume)`/`Send` 正常運作。 |
| LG-02 | **是** | 通過 | 通過 | 外層 `g1_gate` 與子圖 `sub_gate` 的純 interrupt 節點在 resume 後均從節點開頭重入、推進一次、無額外副作用。 |
| LG-03 | **是** | 通過 | 通過 | 以唯讀 SQL 角色（Postgres `vch_ro` 僅 `SELECT`；SQLite `mode=ro`）透過公開介面 `get_state`/`get_tuple` 可讀取待決關卡，零寫入、無重複 `gate_opened`。 |
| LG-04 | 否 | 通過 | 通過 | Saver 在 `put()` 內自行 commit，metadata 列為分離交易；實測重啟時可偵測缺少的 metadata 列並由權威 checkpoint 與外部紀錄修復。 |
| LG-05 | **是** | 通過 | 通過 | 偽造或未簽章的 `gate_record_id`（N-15）被圖外 Gate 驗證拒絕並記為 `signature_invalid`，關卡後節點執行次數為 0。 |
| LG-06 | **是** | 通過 | 通過 | `PostgresSaver` 以 `pg_advisory_lock`、`SqliteSaver` 以目錄 `fcntl.flock` 序列化雙寫入者，checkpoint 歷史維持單一線性鏈；外部 `kill_switch` 中止不被長節點阻塞（<0.02 ms）。 |
| LG-07 | **是** | 通過 | 通過 | `durability="sync"` 實測平均延遲：Postgres **5.27 ms**（max 7.51 ms）、SQLite **1.39 ms**（max 1.66 ms）；於副作用寫入帳本後以真實 `SIGKILL` 終止子行程並重啟 resume，節點查帳本後不重做副作用（`exec_count=1`）。 |
| LG-08 | 否 | 通過 | 通過 | 預算觸頂改由條件邊轉往 `GB_budget_gate` 並寫入 checkpoint，核准後 resume 命中 LLM 快取不重複計費。 |
| LG-09 | **是** | 通過 | 通過 | Pydantic `RunStateModel` 往返後 JCS `state_sha256` 一致；自訂 `StrictJsonSerializer` 拒絕 `pickle` 等非 JSON 編碼並拋 `IntegrityError`，零程式碼執行。 |
| LG-10 | 否 | 通過 | 通過 | `EncryptedSerializer(AesGcmCipher, StrictJsonSerializer)` 在兩種 saver 上皆可用；驗證原始 SQLite 檔案與 Postgres `checkpoint_blobs` 均不含明文機密字串。 |
| LG-11 | 否 | 通過 | 通過 | 公開介面 `delete_thread(thread_id)` 可刪除指定 thread 的全部 checkpoint（不修改 LangGraph 資料表結構）；實作 `checkpoint_keep_last=1` 時可搭配 saver 既有的 `prune()` 公開方法或終止後清理策略。 |
| LG-12 | 否 | 通過 | 通過 | `Send` fan-out 分支內自行捕捉逾時／例外並回傳 `missing_votes`，其餘分支結果保留且 fan-in 僅執行一次。 |
| LG-13 | **是** | 通過 | 通過 | 從較早 `checkpoint_id` 重播時，圖外帳本拒絕重跑（`exec_count=1`）、稽核 `idempotency_key` 去重（`audit_count=1`），圖外權威紀錄未被覆寫。 |
| LG-14 | 否 | 通過 | 通過 | `schema_version=1` 的既有 checkpoint 經純函式遷移至 `v2` 後可正常 resume。 |
| LG-15 | **是** | 通過 | 通過 | 跨行程在節點邊界中斷並於新行程 resume，最終產物雜湊（`sha256:8845f6d994fb1cbe...`）與未中斷基準 run 完全一致，零重複副作用與零重複稽核事件。 |

## 3. U-24 決策與 T-09 實作約束

依 [docs/08-implementation-spec.md](../08-implementation-spec.md#1121-langgraph-相容性-spike原型關卡h) 決策規則第 1 條，8 個決定性案例在 `PostgresSaver`（與 `SqliteSaver`）上全數通過，**保留 LangGraph** 作為 M1 編排層，並於 `T-09` 開工時落實以下四項工程約束：

1. 狀態 `BaseModel` 必須定義於模組頂層（避免 `from __future__ import annotations` 在條件邊解析本地型別時發生 `NameError`）。
2. 全圖統一以 `durability="sync"` 執行（Postgres 平均 5.27 ms、SQLite 1.39 ms，延遲可接受）。
3. 統一使用自訂 `StrictJsonSerializer`（C 級 run 外包 `EncryptedSerializer`），完全禁用 `pickle` 反序列化。
4. `checkpoint` metadata 列視為可由 checkpoint 與外部稽核紀錄重建的衍生資料，啟動／resume 時自動修復孤兒或缺失列。
