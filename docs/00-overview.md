# 00 總覽：一頁看懂 VibeCheck Harness

> 這份總覽給第一次讀的人：這套工具包要做什麼、流程怎麼走、哪些步驟是程式、哪些是 LLM、哪些一定要人，以及依角色該先讀哪幾份文件。細節都在後面的文件裡，這裡只放連結，不重複規則。標記說明見 [README](../README.md#標記說明)。
>
> **狀態**：設計文件 v0.5（第十四輪審查與 2026-11-22 內部審查後，裁決規則版本 `05-v0.19`）。工具包**部分實作**：repo 內有資料模型、驗證程式與參考演算法（`tools/vchlib`）、MVP-0a 的確定性本機掃描（`vibecheck-mvp0a`，[mvp0a-local](mvp0a-local.md)），以及 runtime（`src/vibecheck`）的一部分——run 紀錄與 `vibecheck run init`、稽核寫入、錨定與驗證、G0a／G1 的關卡紀錄、確定性的白箱流程（`vibecheck run whitebox`：W0 盤點、W1 工具結果、W3 規則式裁決、W5 報告清單與 SARIF）、`vibecheck init`／`doctor`（單機部署）、營運指令（報告撤回、金鑰外洩影響清單、委任到期）、Z3 的 job 帳本與派送日誌、錨點副簽（同行程與子行程）、內容儲存（CAS）、政策檢查、Sandbox Runner、Model Gateway 的前置檢查與快取（預設是錄製回放；真實的 HTTP 傳輸層 `HttpModelTransport` 已有（#206），但沒有任何指令或 run 使用）、自測骨架、金鑰與正規化、由 schema 產生的模型，以及編排層的骨架（`run start`／`status`／`abort`／`resume`；編排層是自建的狀態機與 checkpointer `vibecheck.graph.lgapi`，依 [ADR 0004](adr/0004-self-hosted-lgapi-state-machine.md) 不引入 LangGraph 套件；圖目前只有三個節點，它寫的稽核檔有雜湊鏈，但這條路徑不產生錨點，還不是完整的 03 §13 稽核鏈）。M2–M5 另有一批可單獨呼叫的確定性函式（#159–#199）：W0.5／W2／W3／W4、B1–B6、G3–G5、Scope Proxy 的規則判定、LLM Relay、Snapshot、黑箱與 LLM 工具的 adapter、Calibration Lab、報告匯出。它們都沒有接進 `run whitebox`／`run start`，run 裡也沒有真實的模型呼叫；adapter 只產生指令與解析輸出、不執行工具，Snapshot 不做實際的快照。#206–#208 另外加了會實際連網或開埠的元件：`HttpModelTransport`、本機 HTTP 代理 `ScopeProxyHttpServer`、M2 白箱圖 `run_m2_graph`、GitHub Issues 發布用戶端、可執行的雙生範例 `examples/invoices-app` 與對應的自測函式。其中只有 G2–G5 的核准接上了指令（`gate approve --gate G1..G5`）；其餘仍要直接呼叫——`report publish` 不會真的發布，`selftest run` 的 ST-4／ST-5 仍是 `NOT_RUN`，Scope Proxy 的代理只有自測函式使用。Blackboard 與三區部署都還沒有；各項的狀態見 [09 待辦清單](09-backlog.md) 與 GitHub Issues。

## 1. 它是什麼、不是什麼

**定位**（第十二輪第二次外部審查）：**針對 AI 生成應用的安全測試控制框架**。`lite` 給單人開發者做白箱快速檢查（MVP-0 的預設入口；單機部署 profile 的規格在 [08 §11.20](08-implementation-spec.md#1120-lite-的單機部署-profile-與-vibecheck-inith)，`vibecheck init`／`doctor` 與確定性的白箱流程已有，含 LLM 的完整流程尚未實作，[07 §1.3](07-roadmap.md#13-lite-的使用者-pilot-與降階路徑-h)）；`team`／`full` 給企業與供應鏈評估，治理要求（職責分離、多人關卡、簽章與錨定）都在這兩個等級。Supabase、Firebase 等託管 DB 通常無法快照還原，這類目標的黑箱測試預期只有 S0／S1（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) #36）。

**VibeCheck Harness 是**一套防禦性的測試方法與系統架構，對象是 AI 生成（vibe-coded）的 Web／API 應用與含 LLM 功能的應用：
- **先白箱**：多個來自不同廠商的 LLM 各自獨立審查程式碼，再由不同家族的模型交叉驗證。
- **後黑箱**：一定先做威脅建模，並經人工簽核，才依威脅推導測試案例，再到**自己的 staging** 執行。
- 一個 **Harness**（程式碼寫成的流程控制器）加上一個 **指揮官**（LLM）負責規劃與派工。指揮官不能判定漏洞真偽、不能擴大範圍、不能跳過關卡（[03 §4](03-system-architecture.md#4-harness指揮官如何滿足需求)）。

**它不是**：
- exploit 開發工具，也不是攻擊 payload 庫。
- 正式環境或第三方系統的掃描器。
- 「跑完就保證安全」的工具。PASS 只代表在測試條件下沒有重現問題，完整的「做不到」清單見 [06 §3](06-security-legal-limitations.md#3-做不到不承諾的事)。

## 2. 端到端流程

```mermaid
flowchart LR
  subgraph W["白箱（不碰目標網路）"]
    G0a["G0a 委任設定驗章"] --> W0["W0 盤點＋secrets 遮罩"]
    W0 --> W05["W0.5 安全不變量草稿"] --> G1["G1 人工簽核"]
    G1 --> W1["W1 確定性掃描"] --> W2["W2 多家族獨立審查"]
    W2 --> W3["W3 交叉驗證與裁決"] --> G2["G2 人審爭議項"]
    G2 --> W4["W4 白箱測試"] --> W5["W5 白箱報告與種子威脅"]
  end
  subgraph B["黑箱（只測自己的 staging）"]
    G0b["G0b ROE 驗章"] --> B0["B0 範圍與所有權"]
    B0 --> B1["B1 系統建模"] --> B2["B2 威脅建模"] --> G3["G3 人工簽核"]
    G3 --> B3["B3 威脅到測試案例"] --> G4["G4 人工簽核"]
    G4 --> B4["B4 執行"] --> B5["B5 結果驗證"] --> B6["B6 報告"]
    B4 -. "S2 每個 job" .-> G5["G5 人工核准"]
  end
  W5 --> G0b
```

- 關卡的角色與結果見 [02 §1.3](02-methodology.md#13-人工關卡一覽)；每個階段的輸入、輸出與失敗路徑見 [02 §5](02-methodology.md#5-階段與關卡規格總表)。
- 狀態機與節點見 [03 §5](03-system-architecture.md#5-run-controllerlanggraph-狀態機)。

## 3. 自動與人工的分界

| 誰做 | 做什麼 | 例子 |
|---|---|---|
| **程式碼（確定性）** | 流程順序、權限、範圍、限速、安全等級計算、叢集與裁決規則、簽章驗證、報告的數字 | W0 盤點、secrets 遮罩、W1 掃描、Clusterer、Aggregator（規則 R0–R16）、Scope Proxy、Policy Engine |
| **LLM** | 提出假設與草稿；不能自己下最後結論 | 安全不變量草稿、程式審查（W2）、交叉驗證的投票（W3）、測試草稿、威脅建模、結果解讀（只在 oracle 不是確定性時） |
| **人** | 授權、確認需求、決定爭議、核准會碰到 staging 的東西 | G0a、G0b 的簽署；G1–G5 五種人工關卡；預算關卡 GB；對照表審查 |

三個重要的設計選擇：
- **LLM 永遠看不到未遮罩的程式碼**：secrets 掃描與遮罩是 G0a 之後的第一步，也是程式碼進入任何 LLM 的唯一路徑（[02 W0](02-methodology.md#w0-盤點與-secrets-遮罩確定性無-llm)）。
- **掃描器的結果不交給審查者**：避免審查者只是重述掃描結果。掃描結果只由確定性的規則使用；校準前只算「弱訊號」（[05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則)）。
- **確定性的測試失敗不需要 LLM 就能確認**：前提是 oracle 是確定性的，而且解讀事先登記過（黑箱在 G4 核准；白箱的 oracle 由程式從 G1 已簽核的結構產生、兩種對照都通過——LLM 自己寫的測試要先由人在 G3 逐項核准它的 oracle），可重播的 FAIL 就是可執行證明（[05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則)）。

## 4. 會拿到什麼

| 輸出 | 內容 | 規格 |
|---|---|---|
| 裁決清單 | 每個叢集一個狀態：`CONFIRMED_EXECUTABLE`、`CONFIRMED_CORROBORATED`、`LIKELY`、`UNCORROBORATED`、`DISPUTED`、`REJECTED`，以及 regression run 的 `FIXED`；附規則軌跡（`rule_trace`）與證據；校準前標 `provisional` | [05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則) |
| 追溯矩陣 | 發現項 → 叢集 → 威脅 → 需求 → 測試案例 → 結果，每一列都能往回追 | [02 B6](02-methodology.md#b6-報告)、[08 §11.16](08-implementation-spec.md#1116-sarif-輸出與報告回饋) |
| SARIF 2.1.0 | 給 IDE 與 CI 用；跨 run 以指紋比對 new／unchanged／updated／absent | [08 §11.16](08-implementation-spec.md#1116-sarif-輸出與報告回饋) |
| 報告的限制頁 | 未測試的項目、版本未驗證的目標、盲點、單人模式標示、對照通過率 | [02 B6](02-methodology.md#b6-報告) |

範例：三個完整的端到端範例見 [04 §6](04-threat-to-testcase.md#6-完整範例)（A：Web／API 的 IDOR；B：LLM 功能的 prompt injection 與工具濫用（confused deputy；v0.4 更正：不是第三方內容的間接注入）；B′：第三方文件的間接注入（v0.4 第五輪））；對應的 JSON 範例在 [schemas/examples/](schemas/examples/)。

## 5. 怎麼開始：保證等級與分段 MVP

**保證等級**（[02 §1.7](02-methodology.md#17-保證等級liteteamfull)）：

| 模式 | 適合 | 重點 |
|---|---|---|
| Lite | 一個人的專案 | 明確聲明一人兼多角色。單機部署（`single_host`）只做 MVP-0 白箱檢查，由 `vibecheck init` 建立根、人員與服務三把金鑰。採三區部署（`three_zone`）時，黑箱限 S0／S1。報告標示「未經職責分離，也未經獨立抽查」。部署條件見 [08 §11.20](08-implementation-spec.md#1120-lite-的單機部署-profile-與-vibecheck-inith) |
| Team | 有第二個人能審查 | 發起者、核准者、ROE 各角色由不同的人擔任 |
| Full | 對外交付或高風險 | Team 之上，G5 需兩人核准；才允許 adaptive relay |

三種模式的**安全底線相同**：授權與所有權證明、Scope Proxy、排除清單、kill switch、先遮罩再送 LLM、只測 staging。

**分段 MVP**（[07 §1.1](07-roadmap.md#11-分段-mvp)）：

| 階段 | 一句話 |
|---|---|
| MVP-0 | 白箱檢查，不對受測目標送出網路請求。先支援 Next.js＋Supabase，檢查資料表的 RLS、前端產物中的公開金鑰與幻覺套件。MVP-0a 預設使用本機資料離線執行。 |
| MVP-1 | 對本地的拋棄式應用跑完整黑箱流程 |
| MVP-2 | 對真實 staging 只跑 S0／S1 |
| MVP-3 以後 | S2＋G5、LLM 功能測試、校準、完整 CI |

## 6. 最重要的幾個限制

完整的 51 條見 [06 §3](06-security-legal-limitations.md#3-做不到不承諾的事)；最常被誤解的是：

1. **多家族只能降低偏誤，不能消除**；是否勝過「單一最佳模型多次取樣」必須自己量（#1）。
2. **PASS 不代表沒有漏洞**（#28）；LLM 功能的 0/n 只給違反率上界，n＝20 時約 13.9%（#32）。
3. **校準完成前，由投票決定的裁決都是暫定的**（#38；有可執行證明或由規則 R0／R1／R9／R10 決定的裁決不標 `provisional`）。
4. **staging 不等於正式環境**；只存在平台後台的設定看不到（#27、#29）。
5. **單人模式沒有職責分離**（#26）；簽章只證明誰核准，不證明有仔細審（#39）。
6. **受測程式碼與目標回應都可能對工具包的 LLM 注入**；只能隔離、降低並持續量測（#11、#33）。

## 7. 依角色的閱讀路徑

| 你是 | 先讀 | 再讀 |
|---|---|---|
| 想測自己應用的開發者（單人） | 本頁 → [02 §1.7](02-methodology.md#17-保證等級liteteamfull) → [07 §1.1](07-roadmap.md#11-分段-mvp) | [04 §6](04-threat-to-testcase.md#6-完整範例) 的三個範例（A、B、B′）、[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) |
| 資安審查者（關卡核准者） | [02 §1.3](02-methodology.md#13-人工關卡一覽) → [05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則) | [04](04-threat-to-testcase.md) 的 binding 表與安全等級、[06 §1](06-security-legal-limitations.md#1-工具包自身的安全) |
| 實作者 | [03](03-system-architecture.md) → [08](08-implementation-spec.md)（含 §11 元件規格） | [schemas/README](schemas/README.md)、[07](07-roadmap.md) 的出口準則、[09 待辦](09-backlog.md) |
| 法務或管理層 | [06 §2](06-security-legal-limitations.md#2-法遵與授權) → [06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) | [07 §3](07-roadmap.md#3-入口閘門法務與查證) 的入口閘門、[08 §10](08-implementation-spec.md#10-尚未決定需使用者決定) 待決事項 |
| 想知道根據什麼 | [01](01-research-survey.md) | [證據帳本](evidence/ledger.md)、[深度審查紀錄](evidence/review-2026-09-26.md)、[最新的審查紀錄（2026-12-02 Lite 規格複審）](evidence/review-2026-12-02.md)、[2026-11-22 內部審查](evidence/review-2026-11-22.md)、[第十四輪](evidence/review-2026-10-30-r14.md)、[第十三輪](evidence/review-2026-10-29-r13.md)、[第十二輪](evidence/review-2026-10-28-r12.md)、[第十一輪](evidence/review-2026-10-28-r11.md) |

術語見 [README 術語表](../README.md#術語表)。
