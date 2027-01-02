# 08 實作規格

> 本文件的讀者是要動手寫程式的工程師。讀完之後，除了 [§10](#10-尚未決定需使用者決定) 列出的使用者決定之外，應該不需要再做設計決定就能開始 M1。Lite 的單機部署 profile 在 [§11.20](#1120-lite-的單機部署-profile-與-vibecheck-inith)（2026-11-22 內部審查訂定；之前是待訂的 [09 BL-70](09-backlog.md#41-第七輪2026-10-25-r7-審查起留下的實作項目)）。
>
> - [§10](#10-尚未決定需使用者決定) 只列**需要使用者決定**的事項，各附未決定時的預設做法。
> - [§11](#11-元件規格補充) 補上 v0.3 的元件規格（W0 抽取器、工具結果合併、Slicer、Scope Proxy、Session Provider、SARIF 等）。
> - 其他還沒寫到的細節（不需要使用者決定，但本版尚未規定的部分）列在 [09 待辦清單](09-backlog.md)。不在本文件、03 或 09 的設計，視為遺漏，請回報。
> - 本文件的內容幾乎全部是設計選擇，標為 **[H]**。
> - 引用的外部事實沿用 01–06 的證據 ID。本文件新增的外部事實只有套件的授權與版本，以及 §11 引用的 SARIF 2.1.0 列舉值與 `kind`／`level` 規則、Schemathesis 的行為；都已獨立查核並併入證據帳本（依查核結果標 V／P）。
> - 元件名稱與介面沿用 [03 §15](03-system-architecture.md#15-元件介面h)。03 §15 沒有的介面，本文件標為「**擴充**」。
> - 依 03 §15 的約定，**模組配置、錯誤分類與 CLI 細節以本文件為準**。兩份文件不一致時，應改 03。

## 現況

第十四輪審查（2026-10-30）與 2026-11-22 內部審查後的設計，裁決規則版本 `05-v0.19`。本文件描述現在的規則；正文中「審查 rN」「v0.x」等字樣只出現在說明「為什麼這樣規定」的句子。各版的變更摘要移到 [evidence/doc-history.md](evidence/doc-history.md#08-實作規格)，逐版的完整變更見 [CHANGELOG](../CHANGELOG.md)，審查紀錄見 [evidence/](evidence/)。

## 1. 套件配置

### 1.1 模組

原始碼放在 `src/vibecheck/`（可建成 wheel 安裝，發行名稱 `vibecheck-harness`）。例外：MVP-0a 的確定性本機掃描（程式名稱 `vibecheck-mvp0a`，[mvp0a-local](mvp0a-local.md)）目前在 `tools/mvp0a_cli.py` 與 `tools/vchlib/mvp0a*.py`，與參考驗證器共用 `tools/vchlib`，不在安裝的套件內。Python 最低版本是 3.11（`pyproject.toml` 的 `requires-python`）[H]，CI 測試 3.11、3.12 與 3.13；本文件提到的每個依賴套件都支援 3.10 以上（證據見各套件引用處的 [E:id]）。

「區」指該模組的程式碼**執行**在哪個信任區（[03 §2](03-system-architecture.md#2-部署與信任區)）。

| 模組 | 責任 | 區 | 里程碑 |
|---|---|---|---|
| `errors` | 例外類別、`error_class` 字串、CLI 結束碼（§6.1） | 全部 | M1 |
| `models` | 由 schema 產生的 Pydantic 模型（`models/_generated/`），加上少量手寫的行為包裝（§3） | 全部 | M1 |
| `keys` | JCS 正規化、嚴格 YAML 載入、Ed25519、`KeyRegistry`、`SignatureVerifier`（[03 §6.1](03-system-architecture.md#61-金鑰登錄與驗章流程)） | Z1、Z3、簽署人裝置 | M1 |
| `config` | 載入並驗證 7 種設定檔，套用優先順序（§5） | Z1、Z3 | M1 |
| `store`（擴充） | `ContentStore`（CAS）、`Blackboard`、Postgres 的 run 與關卡紀錄、資料表遷移 | Z1 | M1 |
| `audit` | `AuditWriter`：hash chain、錨定、驗證（[03 §13.1](03-system-architecture.md#131-稽核事件格式audit-eventschemajsonh)） | Z1 | M1 |
| `policy` | `PolicyEngine`（擴充）：G0a、G0b、資料等級、白名單、計畫驗證、目標解析；`SafetyClassifier`（擴充，[04 §5](04-threat-to-testcase.md#5-安全等級計算規則)）；產物驗證 | Z1 | M1；M2 加計畫驗證；M4 加安全等級與產物驗證 |
| `gateway` | `ModelGateway`，唯一的 LLM 出口；`BudgetTracker`；`LlmRelay` 的 Z1 端點 | Z1 | M1；M2 加 Budget；M5 加 Relay |
| `sandbox`（擴充） | `SandboxRunner`（Z2 job 的建立、限制、收集輸出、遮罩） | Z1 端控制、Z2 執行 | M1（W0／W1）、M2（W4） |
| `scope_proxy` | `ScopeProxy`（擴充）：Z3 唯一出口；DNS 固定；每個 job 的白名單與身分；路徑正規化；速率、指標與 kill switch；TLS 終結與長連線協定（§11.7） | Z3 | M1；M3 加 B1 爬行規則；M4 加 TLS 終結 |
| `executor`（擴充） | `Executor`（Z3 服務，只接受 Z1 以 mTLS 發來的指令）；`SessionProvider`（M4，含每批 whoami，§11.8）；`SeedService`（M4，§11.6）；`LlmRelay` 的 Z3 用戶端（M5） | Z3 | M1（最小版）、M4（完整版） |
| `snapshot` | `SnapshotService`（快照、還原、演練、種子資料、oracle 唯讀查詢） | Z3 | M4 |
| `adapters` | `ToolAdapter` 基底類別（擴充），加上每個 `tool:mode` 一個實作（D13）；W0 抽取器 `inventory:*`（§11.1） | Z2、Z3 | M1（W0／W1 工具）、M2（W4）、M4（黑箱工具）、M5（LLM 測試工具） |
| `slicer` | `Slicer`（擴充）：切片與 `slice_id`；同等性單位（所有家族收到完全相同的切片，上限是參與模型中最小的可用 context）；多樣性降低標記（§11.3） | Z1 | M2 |
| `toolresult`（擴充） | W1 輸出 → `ToolResult`：區段對應到函式、合併、去重（§11.2） | Z1 | M2 |
| `cluster` | `Clusterer`（擴充）：確定性叢集鍵（[05 §4.1](05-bias-calibration.md#41-叢集鍵clusterer確定性)）、tool-only 叢集（§11.2；`origin: tool_only`，v0.5，[09 BL-13](09-backlog.md)）、`fingerprint`（§11.16）；B2 的確定性 merger 鍵（§11.17） | Z1 | M2；M3 加 merger 鍵 |
| `aggregator` | `Aggregator`（擴充）：R0–R16 有序規則（[05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則)）；嚴重度 rubric（§11.17） | Z1 | M2 |
| `apispec`（擴充） | 沒有 OpenAPI 時，由 inventory 與 G1 起草 OpenAPI（§11.10） | Z1 | M4 |
| `agents` | 每個 agent 的 prompt 範本、輸出 schema 與角色（`agents.yaml`）；Commander（CMD-1–CMD-5） | Z1 | M2（W）、M3–M4（B） |
| `nodes` | LangGraph 節點函式（編排層的實作改採自建的 `lgapi`，見 [ADR 0004](adr/0004-self-hosted-lgapi-state-machine.md)），一個節點一個函式（[03 §5.7](03-system-architecture.md#57-節點規格表)） | Z1 | M1–M5（依節點，見 [07 §2](07-roadmap.md#2-元件與節點的歸屬)） |
| `graph` | `RunState`、StateGraph 的組裝、checkpointer、`Send` fan-out、interrupt 與 resume | Z1 | M1（骨架）、M2（W 圖）、M3–M4（B 圖） |
| `gates` | `GateService`（擴充）：開關卡、列表與顯示、提交簽章紀錄、逾時、ASI09 抽查；G1 問卷（§11.4） | Z1 | M2（M1 只有 G0a／G0b 的離線驗章，放在 `policy`） |
| `reporter` | 確定性報告骨架＋Reporter agent 的敘事；JSON、SARIF（對應表見 §11.16）、靜態 HTML；敘事 linter（§11.17）；publisher（PR／issue 回饋，§11.16） | Z1 | M2（白箱）、M4（B6 JSON／SARIF、publisher）、M5（HTML） |
| `calibration` | Calibration Lab：語料載入、對照組、M-1–M-11、θ 搜尋、§5.8 最小重跑 | Z1＋Z2 | M2 |
| `selftest`（擴充） | 06 §1.2.1 的自測：ST-1–ST-7，產出 `selftest-report.json` | Z1＋Z2＋Z3 | M1 起逐步擴充 |
| `pii`（擴充） | 具名 PII 偵測器的包裝（§11.17）；Z1、Z2（W0 個資掃描）與 Z3 共用 | Z1、Z2、Z3 | M1（MVP-0：W0 用的規則式偵測器——W0 是 M1 節點，任何子步驟失敗 run 就 `FAILED`，所以偵測器不能晚於 W0；第十四輪內部審查之前寫 M2）；M4（黑箱停止條件與發布前掃描） |
| `cli` | `vibecheck` 指令（§4）；只做參數解析，再呼叫其他模組 | Z1、簽署人裝置 | M1 起 |

**擴充說明**：D16 列出的 18 個模組都保留，名稱也不變。另外新增 `errors`、`config`、`store`、`sandbox`、`executor`、`selftest`，原因是 03 §15 的 `ContentStore`、`Blackboard`、`SandboxRunner`、`Executor`、`SessionProvider` 在 D16 的清單裡沒有對應的模組 [H]。v0.3 再新增 `toolresult`、`apispec`、`pii`（§11.2、§11.10、§11.17）。

### 1.2 依賴方向

分層（上層可以 import 下層，反過來不行）[H]：

```text
L7  cli
L6  graph, gates, reporter, calibration, selftest
L5  nodes
L4  agents, slicer, toolresult, cluster, aggregator, apispec
L3  policy, gateway, sandbox, scope_proxy, executor, snapshot, lgapi
L2  adapters, pii
L1  keys, config, store, audit
L0  errors, models
```

- `lgapi`：唯一 import `langgraph` 的模組，只重新匯出 `interrupt`、`Send`、`Command` 與 checkpointer 的型別。v0.4 讓 `nodes`（L5）從 `graph`（L6）匯入這三個名字，違反「上層 import 下層」的方向；現在 `nodes` 與 `graph` 都從 L3 的 `lgapi` 匯入。**2026-12-13（[ADR 0004](adr/0004-self-hosted-lgapi-state-machine.md)）**：實際的 `lgapi` 是自建的狀態機（`src/vibecheck/graph/lgapi.py`，含 `StateGraph`、checkpointer 與序列化器），不依賴 `langgraph` 套件，位置在 `graph` 套件內而不是獨立的 L3 模組；本段與 §7.1 的套件版本是原設計，尚未依 ADR 改寫。

- `adapters` 放在 L2（`executor`、`sandbox` 之下），因為 Z2／Z3 的執行器要呼叫 adapter 的 `render()`／`parse()`；`adapters` 本身只 import L0–L1（`errors`、`models`、`config`、`keys`），不 import 任何 L3 以上的模組，所以規則 4 不需要例外 [H]。
- `pii` 也放在 L2：Z2（W0 的個資掃描，v0.5）、Z1（報告與發布前的掃描）與 Z3（回應的 PII 停止條件）都要用它，它只 import L0–L1 [H]。

**強制規則**（`tests/arch/test_imports.py` 以標準函式庫 `ast` 掃描 import，違反就讓 CI 失敗）[H]：

1. **只有 `gateway` 可以 import `litellm`**。只有 `gateway` 可以讀取 LLM API 金鑰的環境變數（§5.3）；只有 `reporter` 的 publisher 可以讀取 `VIBECHECK_PUBLISHER_TOKEN`。
2. **`nodes` 不可以直接呼叫供應商或目標**。`nodes` 不 import `litellm`、`httpx`、`dns`、`socket`、`subprocess`，只透過注入的 Protocol 物件（`ModelGateway`、`SandboxRunner`、`Executor` 用戶端等）做事。
3. **`slicer`、`toolresult`、`cluster`、`aggregator`、`apispec` 是純函式**：
   - 不 import `store`、`gateway`、`audit` 或任何 I/O 模組；
   - 輸入與輸出都是 `models` 的物件，由 `nodes` 負責讀寫 Blackboard。
4. **Z3 的模組不 import Z1 的模組**：
   - `scope_proxy`、`executor`、`snapshot` 不 import `gateway`、`store`、`graph`、`gates`；
   - 它們可以 import `errors`、`models`、`keys`、`config`、`adapters`、`pii`；
   - Z3 映像不包含 Z1 的模組（§1.3），這一條由映像內容測試再檢查一次。
5. **網路出站只允許**：`gateway` 連 LLM 端點；`executor` 經 `scope_proxy` 連目標；`sandbox` 只連 Z2 的鏡像（`mirror_only`）；`reporter` 的 publisher 只連設定的程式碼託管平台 API，而且只在委任設定開啟時（§11.16）。單機 Lite 的套件中繼資料查詢另依 §11.20，由主機在核准後執行。其他模組開 socket 一律視為違規。
6. **`agents` 只依賴 `ModelGateway` 這個 Protocol**，不依賴 `gateway` 的實作。
7. **只有 `lgapi` 可以 import `langgraph`**（v0.5；v0.4 是 `graph`）。`nodes` 與 `graph` 都只使用 `lgapi` 重新匯出的 `interrupt`、`Send`、`Command`，測試時可以換成假物件。
8. `keys` 不依賴 `policy`；`policy` 使用 `keys`。

### 1.3 部署單位

三個映像，都鎖 digest [H]：

| 映像 | 內容 | 區 | 限制 |
|---|---|---|---|
| `vibecheck-z1` | 除 `scope_proxy`、`executor`、`snapshot` 以外的全部模組 | Z1 | 出站只允許 LLM 端點、Z4、Z3 的指令埠，以及（publisher 開啟時）程式碼託管平台 API。**不能連目標** |
| `vibecheck-z3` | `errors`、`models`、`keys`、`config`、`adapters`（只含 Z3 模式）、`pii`、`scope_proxy`、`executor`、`snapshot` | Z3 | 不含 LLM 金鑰；出站只經 Scope Proxy；本地 CA 私鑰只在 Z3 的 secret store（§11.7） |
| 工具映像（每個工具一個） | W0／W1／W4 工具（W0 的映像含 `pii` 的規則式偵測器，v0.5），以及 M4 起的黑箱工具 | Z2 或 Z3 | digest 登錄在 `tools.yaml` 與 SBOM |

- 開發機可以用單一行程執行 Z1 與 Z3 的模組，方便除錯；但整合測試線與安全測試線一律使用分開的映像與網路（§8.4）。
- **Z1 與 Z3 的通道** [H]：
  - Z1 以 mTLS 呼叫 Z3 Executor 的 HTTP JSON API。Z3 只接受 Z1 控制平面憑證，Z3 本身不主動連 Z1（例外是 M5 的 Relay 端點）。
  - **Z3 不盲目相信 Z1**。每個指令都附上：已驗章的 ROE 原文與簽章；需要時再附 G4／G5 的 GateRecord。Executor 以自己的 `keys` 模組重新驗章，並比對 job 的 hash。
  - 這樣一來，即使 Z1 被入侵，也無法讓 Z3 對 ROE 以外的目標發出請求 [H]。

## 2. 介面

### 2.1 名稱對照

設計決策（D1–D16）用了幾個簡稱。下表把簡稱對應到 03 的正式名稱；**以 03 的名稱為準**。

| 需求中的名稱 | 實際介面 | 來源 |
|---|---|---|
| `ModelGateway.complete` | `ModelGateway.complete` | 03 §15 |
| `AuditLog.append` | `AuditWriter.append` | 03 §15（元件名稱是 Audit Log，介面名稱是 AuditWriter） |
| `KeyRegistry.verify` | `SignatureVerifier.verify_document`，底層呼叫 `KeyRegistry.verify_signature` | 03 §15 只把 `KeyRegistry` 當成前向參照；它的方法是**擴充** |
| `SnapshotService`（含 `oracle_capture`、`oracle_count`） | `SnapshotService` | 03 §15 |
| `PolicyEngine.check`、`ScopeProxy`、`GateService`、`Slicer`、`Clusterer`、`Aggregator.adjudicate`、`SafetyClassifier`、`ToolAdapter` | 本節 §2.3 | **擴充** |

### 2.2 沿用 03 §15 的介面

以下介面的簽名**原樣沿用** [03 §15](03-system-architecture.md#15-元件介面h)，本文件不重寫：

- `Provenance`、`Blackboard`、`SignatureVerifier`、`AuditWriter`、`ModelGateway`（`ContentStore` 不在此列：它的簽名以 §2.3「介面補齊」的生命週期版為準，03 §15 的版本產生不出 §7.3 的參照檔）
- `SandboxJobSpec`、`SandboxResult`、`SandboxRunner`
- `Executor`、`SessionHandle`、`SessionProvider`、`SnapshotService`
- `RelayRequest`、`LlmRelay`、`BudgetTracker`

本文件只補上它們**丟出哪些例外**（名稱見 §6.1）[H]：

| 方法 | 例外 |
|---|---|
| `ContentStore.get` | 重算的 hash 不符 → `IntegrityError`；不存在 → `NotFound`；這個 run 沒有仍有效的參照 → `ReferenceExpired` |
| `JobLedger.claim`／`renew`／`complete` | 已完成 → `JobAlreadyExecuted`（帶原結果，不是失敗）；token 或租約過期 → `StaleLease` |
| `AnchorCountersigner.countersign` | Z3 拒簽 → `AnchorRejected`；連不上或逾時 → `Z3Unavailable` |
| `Blackboard.publish` | schema 驗證失敗 → `SchemaInvalid`（不寫入任何東西） |
| `SignatureVerifier.load_registry` | 根簽章無效 → `SignatureInvalid`；版本回滾 → `RegistryRollback` |
| `SignatureVerifier.verify_document` | **不丟例外**，一律回傳 `VerifyResult`；由呼叫者決定後果 |
| `AuditWriter.append` | 寫入失敗 → `AuditUnavailable`。這是 fail-closed：該節點失敗 |
| `ModelGateway.complete` | 依序檢查，任一項不通過就在**送出請求之前**丟出：`RedactionMissing`、`ModelNotAllowed`、`DataClassDenied`、`EndpointDenied`、`BudgetExceeded`。之後才可能出現：`ProviderRateLimited`、`ProviderUnavailable`、`ProviderRefused`、`SchemaRepairExhausted` |
| `SandboxRunner.run` | 基礎設施失敗 → `SandboxInfraError`。工具本身的非零結束碼**不是**例外，而是寫在 `SandboxResult` |
| `Executor.*` | `ScopeViolation`、`OwnershipFailed`、`Z3Unavailable`、`StopConditionTriggered` |
| `SnapshotService.restore` | 回傳 `False`，不丟例外；重試由呼叫的節點處理 |
| `SnapshotService.oracle_count` | `query_id` 不在 G4 核准清單中 → `PolicyDenied` |
| `SessionProvider.whoami`（擴充，§11.8） | **不丟例外**，回傳 `WhoamiResult`；`ok` 為 false 時由 `B4_preflight` 轉成 `SessionUnavailable` |

### 2.3 擴充介面

```python
from abc import ABC, abstractmethod
from typing import ClassVar, Literal, Protocol
from pydantic import BaseModel
from vibecheck.models import (ArtifactRef, Provenance, TestCase, Roe, Engagement,
                              ToolRegistry, SeedManifest, CommanderPlan, GateRecord)

# --- KeyRegistry（keys；M1）：03 §15 只有前向參照，下列方法是擴充 ---
class SignerCheck(BaseModel):
    fingerprint: str
    person_id: str | None
    roles: list[str]
    ok: bool
    reason: str | None       # not_registered / revoked_compromised / revoked_after / not_yet_valid /
                             # expired / role_mismatch / bad_signature

class VerifyResult(BaseModel):       # SignatureVerifier.verify_document 的回傳值
    ok: bool                          # 所有 required_roles 都至少有一位 ok 的簽署人
    doc_hash: str                     # "sha256:" + JCS(移除 signatures 的文件)
    signers: list[SignerCheck]
    failures: list[str]

class KeyRegistry:
    registry_id: str
    version: int
    issued_at: str
    def lookup(self, fingerprint: str) -> "KeyEntry | None": ...
    def verify_signature(self, payload: bytes, signature_b64: str, fingerprint: str,
                         required_roles: set[str], at: str) -> SignerCheck: ...
    # 撤銷規則依 03 §6.1 第 5 步：compromised → 全部無效；其他原因 → 以 revoked_at 為界

# --- PolicyEngine（policy；M1）---
class PolicyAction(BaseModel):
    kind: Literal["llm_call", "tool_invocation", "egress", "resume", "plan", "artifact"]
    run_id: str
    subject: dict             # 依 kind 而定，例如 {agent_id, model_alias, data_class, endpoint, params}

class PolicyDecision(BaseModel):
    allow: bool
    rule_id: str              # 例如 "GW-003 data_class"；每次呼叫都寫 policy_decision 稽核事件
    reason: str

class EngagementCheck(BaseModel):
    ok: bool
    verify: VerifyResult
    engagement_ref: ArtifactRef
    failures: list[str]

class RoeCheck(BaseModel):
    ok: bool
    verify: VerifyResult
    roe_ref: ArtifactRef
    in_window: bool
    legal_review: dict        # L-1–L-6 的結果（06 §2.1.1）
    allowed_tools_effective: list[str]  # 經 L-6 元件授權過濾後的 allowed_tools；寫入 G0b GateRecord，只供 B 階段使用 [H]
    failures: list[str]

class ResolvedTarget(BaseModel):
    target_id: str
    base_url: str
    host: str
    ownership_method: Literal["dns_txt", "well_known_path", "platform_project"]  # 共享平台網域只接受 platform_project（§11.9）

class PolicyEngine(Protocol):
    def check(self, action: PolicyAction) -> PolicyDecision: ...     # 純判斷，不做 I/O；deny 由呼叫者轉成 PolicyDenied
    def verify_engagement(self, doc_bytes: bytes, detached: list[bytes], at: str) -> EngagementCheck: ...  # G0a
    def verify_roe(self, run_id: str, doc_bytes: bytes, detached: list[bytes], at: str) -> RoeCheck: ...  # G0b
    def verify_gate_record(self, run_id: str, record_bytes: bytes, detached: list[bytes]) -> VerifyResult: ...
    def validate_plan(self, run_id: str, plan: CommanderPlan) -> PolicyDecision: ...  # CMD-1–CMD-5；M2
    def resolve_target(self, run_id: str, target_id: str) -> ResolvedTarget: ...  # 目標 ID → 主機，不經 LLM

# --- SafetyClassifier（policy.safety；M4，M1 起用於 roe verify 的預檢）---
class SafetyResult(BaseModel):
    level: Literal["S0", "S1", "S2", "S3"]
    reasons: list[str]

class SafetyClassifier(Protocol):
    def classify(self, tc: TestCase, roe: Roe, registry: ToolRegistry,
                 manifest: SeedManifest | None) -> SafetyResult: ...
    # 包裝 04 §5 的 compute_safety_class。參考實作 vchlib/safety.py 的簽名是
    # compute_safety_class(tc: dict, roe: dict, tools: dict, manifest: dict | None)
    #   -> tuple[str, list[str]]；manifest 是 tc.seed_manifest_ref 指到的整份 seed manifest（dict），
    # 寫入範圍規則要用它的 seeds[].path_templates 與 create_only_endpoints（§11.6）。classify 以
    # model_dump(mode="json") 把 tc、roe、registry、manifest 轉成 dict 後呼叫同一演算法，
    # (level, reasons) ＝ 參考實作的 (class, trace)
    def admissible(self, level: str, roe: Roe) -> bool: ...            # 04 §5 的 admissible

# --- ScopeProxy（scope_proxy；Z3；M1）---
class JobAllowlist(BaseModel):
    run_id: str
    job_id: str
    target_id: str
    hosts: list[str]
    pinned_ips: dict[str, list[str]]   # 第一次解析就固定，之後不再解析
    methods: list[str]                 # M1 只有 ["GET"]
    path_patterns: list[str]           # 已扣除 ROE 的 exclusions
    max_requests: int
    max_requests_per_trial: int | None  # v0.7（審查 r8 外部 1）：逐 trial 的上限，trial 邊界由 harness 以 trial_id 標頭標示；機率型測試必填
    rate_per_s: float
    third_party: list[str]             # 預設為空
    expires_at: str
    protocols: list[Literal["http1", "h2", "ws", "sse"]]  # M1 只有 ["http1"]；ws、sse 的限制見 §11.7
    job_token_id: str                  # per-job proxy 認證權杖的 ID；權杖本身只在 Z3（§11.7）
    fencing_token: int                 # JobLedger.claim 發的 token（下面「介面補齊」）；Proxy 拒絕過期的 token（StaleLease）
    edge_ip_ranges: list[str]          # 取自 ROE targets[].edge_ip_ranges（v0.4 起 ROE schema 已有，E-ROE-EDGE-RANGE）；省略時為空（§11.7）
                                       # 這個欄位（09 BL-15），補上之前一律為空

# 實作（#310，JobAllowlist 的 MVP-1 部分）：每個 job 一個 mitmproxy 行程，規則在 scope_proxy/job_rules.py，行程在 mitm_process.py，開關在 job_proxy.py
class JobScope:                        # 開 job 時固定；由已核准的測試案例、ROE 與 seed manifest 組成
    run_id: str
    job_id: str
    token_sha256: str                  # 權杖本身只在 Endpoint，不寫入檔案、紀錄或命令列
    targets: tuple[Target, ...]        # target_id、host、port 與固定的 ip；job 期間不再解析
    allowlist: tuple[dict, ...]        # 測試案例的 request_allowlist
    resolve: dict[str, str]            # "{seed:key}" → 種子的 ID
    excluded_paths: tuple[str, ...]
    graphql_paths: dict[str, list[str]]
    seed_manifest: dict | None
    proven_reads: tuple[tuple[str, str], ...]   # W0 證明唯讀的 (方法, 路徑形狀)；沒有證明的 GET 是寫入（04 §5）
    max_requests: int
    expires_at: str
    permit: SendPermit                 # 租約與停止檔（#311）；代理在每個請求送出前詢問
    # 速率由執行器控制（#314）。尚未加入：protocols 與 edge_ip_ranges（第二段）

class SendPermit:                      # executor/dispatch.py（#311）；只含純值，因為要交給代理行程
    ledger: str                        # Z3 job 帳本的 SQLite 檔；不存在就拒絕，不會建立新檔
    lease: JobLease
    stop_file: str                     # `run abort` 寫入的 kill_switch.json
    def check(self) -> None: ...       # 讀取類請求。不可送出 → SendRefused（StaleLease 的子類別），rule 為 stopped、lease、ledger 或 outcome_unknown
    def begin_write(self, operation_id: str, in_flight: Collection[str]) -> None: ...  # 寫入類請求：同一筆交易內確認租約並記下意圖
    def end_write(self, operation_id: str, answer: str) -> None: ...

class JobTraffic:                      # 關閉 job 的結果
    sent: int
    refused: int
    stopped_early: bool                # 代理在關閉之前就已結束、沒有正常結束，或請求紀錄寫壞（refused 可能少算）
    request_log: Path
    request_log_sha256: str            # 成為 testresult 的 request_log_sha256

class TargetMetrics(BaseModel):        # 60 秒滑動視窗（03 §7.3）
    target_id: str
    n: int
    ratio_5xx: float
    consecutive_5xx: int
    p95_ms: float
    error_ratio: float
    count_429: int

class ScopeProxy(Protocol):
    # 前四個由 JobProxies 實作（#310、#311）；其餘未實作
    def open_job(self, run_id, job_id, testcase, roe, *, expires_at, permit, seed_manifest, proven_reads) -> Endpoint: ...  # 這個 job 專用的端點與權杖
    def close_job(self, run_id: str, job_id: str) -> JobTraffic: ...
    def close_all(self, run_id: str) -> dict[str, JobTraffic]: ...   # ah_cancel 使用
    def kill(self, run_id: str) -> dict[str, JobTraffic]: ...        # close_all，並且不再為這個 run 開啟代理；別的行程開啟的代理靠停止檔停下
    def metrics(self, run_id: str, target_id: str) -> TargetMetrics: ...
    def resolve_txt(self, run_id: str, name: str) -> list[str]: ...  # 所有權驗證用的 DNS TXT 查詢

# --- GateService（gates；M2）---
class GateSummary(BaseModel):
    gate_id: str
    run_id: str
    gate: str
    round: int
    status: Literal["OPEN", "DECIDED", "EXPIRED"]
    opened_at: str
    due_at: str

class GateService(Protocol):
    def open_pending(self, run_id: str) -> list[GateSummary]: ...
    # 觀察 checkpoint 中待處理的 interrupt → 寫 gate_opened；以 (run_id, gate, round) 為冪等鍵
    def list(self, run_id: str | None = None, status: str | None = None) -> list[GateSummary]: ...
    def show(self, gate_id: str) -> ArtifactRef: ...   # 呈現用的包：叢集、排序、證據
    def submit(self, gate_id: str, record_bytes: bytes, detached: list[bytes]) -> str: ...
    # 以 PolicyEngine.verify_gate_record 驗章 → 存 GateRecord → 回傳 gate_record_id
    # → graph.resume(run_id, Command(resume=gate_record_id))
    def expire_due(self, now: str) -> list[str]: ...
    # 寫一份由系統產生的 EXPIRED 紀錄（signatures: []；Policy 只接受 EXPIRED 這一種無簽章紀錄，
    # 證明是 gate_opened 與 gate_decision 兩個收件時間之間已經逾時，03 §6.2）
    def spot_check_sample(self, run_id: str) -> list[str]: ...  # ASI09 抽查（07 M2）

# --- Slicer / Clusterer / Aggregator（純函式；M2）---
class Slicer(Protocol):
    def slice(self, inventory: BaseModel, symbols: "SymbolIndex",
              extra_anchors: list["CodeLocation"], budget: "SliceBudget") -> list[BaseModel]: ...
    # 回傳 slice.schema.json 的物件；slice_id = sha256(JCS({files, redaction_map_sha256,
    # prompt_template_sha256}))；相同輸入 → 相同輸出。不接收任何工具結果（05 §3 規則 5）；
    # extra_anchors 只有位置（檔案＋符號），給 tool-only 叢集的驗證用（§11.3）

class Clusterer(Protocol):
    def cluster(self, findings: list[BaseModel], tool_results: list["ToolResult"]) -> list[BaseModel]: ...
    # 回傳 cluster.schema.json 的物件；使用 05 §4.1 的叢集鍵並計算 fingerprint（§11.16）。
    # 只有 kind == "sast" 的 ToolResult（§11.2）進叢集：同叢集鍵 → 附到 sarif_refs；
    # 對不到任何發現項 → tool-only 叢集（origin: tool_only；引發它的結果記在 tool_report_refs，
    # 是回報，不算佐證；09 BL-13）

class AdjudicationInputs(BaseModel):   # 欄位與 tools/vchlib/adjudicate.py 的 Inputs 一一相同、順序相同（§2.4；
                                       # tests/test_v07_r12_external.py 比對兩者，審查 r12 之前這裡少了 6 個欄位）
    lane_a: bool
    g2_rejected: bool
    proof_overrides_g2: bool           # R10：有 G4 核准、重播至少命中一次（k_r ≥ 1）的 B4 E_proof，可推翻 G2 駁回（05 §4.2）
    all_snippets_fail: bool            # R0：叢集有成員，且每個成員的每個證據都是 NOT_FOUND（05 §3 規則 5）；黑箱叢集沒有成員 → false
    evidence: set[str]                 # E_proof / E_fail_u / E_pass / E_pass_weak / E_inc（EVIDENCE_ORDER）；E_pass＝有 oracle_can_fail
                                       # 正對照的合格 PASS，E_pass_weak＝沒有（R11 只讓 E_pass 把確認改成 DISPUTED；這個區分原本
                                       # 另存在 pass_positive 欄位）
    fail_u_independent: bool           # R6：有 E_fail_u 的測試作者在叢集的家族與血統之外（獨立作者，05 §4.2）
    weighted_support: bool
    weighted_refute: bool
    score: float                       # S = Σ w(m,b)·stance；w=0 的票不計入
    strong_tool: bool                  # 叢集有「強」SARIF 結果：解析該 ref 的稽核事件之 (payload.adapter、
                                       # payload.sarif_results[] 中該 ref 的 rule_id、payload.tool_version) 與 calibration.yaml
                                       # result.high_precision_rules 的一列相同、cwe_bucket 等於叢集的桶，且 precision_lower95 ≥
                                       # result.thresholds.high_precision_min.value（預設 0.90）；強 refs ＝ 裁決的
                                       # tool_corroboration，不符 → E-VERDICT-TOOLCORR（05 §3 規則 5、§4.2；§11.2）
    weak_sarif: bool                   # 叢集有其他已解析的 SARIF 結果（弱工具訊號，算 1 個獨立來源）；
                                       # 弱 SARIF refs ∪ 每個 E_fail_u 測試結果的 result_ref ＝ 裁決的 tool_signal，
                                       # 不符 → E-VERDICT-TOOLSIGNAL。E_fail_u 本身只放在 evidence，不併入這兩個欄位
    # 每個 sarif_refs 項目都必須對應同一 run、已登錄、未失敗（payload.ok true）、licenses.yaml 狀態為
    # OK 或「注意」的白箱工具（zone Z2、b4_executable false）之 tool_invocation_end 事件的 payload_refs，
    # 否則 → E-SARIF-REF（該項不算）；
    # sarif_refs、tool_corroboration、tool_signal 都不得重複
    theta_confirm: float | None        # None = +∞
    theta_reject: float | None
    independent_families: int          # validator 重算：只計同一 run、reporter.round＝1、reporter 在 agents.yaml 的角色是
                                       # reviewer、而且至少有一個證據不是 NOT_FOUND 的成員之家族；R2 的獨立來源數＝此值＋
                                       # weak_sarif＋（evidence 含 E_fail_u）＝ Outcome.sources ＝ 裁決的 independent_sources
                                       # （E-VERDICT-SOURCES）
    diversity_degraded: bool           # validator 推導（05 §3 規則 3）：E＝agents.yaml 中角色為 verifier、家族與血統都不在
                                       # 叢集中的 agent 家族；非 Lane A、|E| > 0，且計權合格票的家族數 < min(2, |E|) → true；
                                       # |E| ＝ 0 → no_eligible_verifier（E-VERDICT-NOELIGIBLE）；只計 verifier 的票，其他
                                       # → E-VERDICT-VOTER-ROLE；家族由 voter_agent_id → agents.yaml → models.yaml；
                                       # 不符 → E-VERDICT-DIVERSITY
    g3_rejected: bool                  # R13：由 G3 GateRecord 計算；G3 之後任何階段的裁決都適用
    phase: str | None                  # 呼叫情境："W3"、"W4"、"B5"…（對應 readjudicated_by）
    prev_status: str | None            # 被取代那一版裁決的狀態；第一版為 None
    regression_fixed: bool             # R14：regression run 的帶入叢集、來源為 CONFIRMED_*，carried_from 鏈上第一個持有 E_proof
                                       # 的裁決的每個測試案例在本 run 都只有合格 PASS（E_pass＋正對照），沒有 E_proof／E_fail_u
                                       # （verdict.regression_fixed、required_regression_testcases；05-v0.12 起不再接受 E_inc 或
                                       # 其他案例的 PASS 代替；05-v0.15 起沿鏈回溯，整條鏈沒有證明就不判 FIXED）
    later_member_overlap: bool         # R15：有計權反駁票，其家族或基底血統在投票之後才成為叢集成員（verdict.later_member_overlap）
    carried_status: str | None         # R16：帶入叢集所代表的來源叢集最新裁決狀態（verdict.carried_status）；非帶入叢集為 None
    oracle_unreviewed: bool            # R12 註記：有 LLM 撰寫、oracle 尚未經人在 G3 核准的 W4 測試的重現 FAIL（分類為 E_fail_u；
                                       # verdict.oracle_unreviewed）
    high_severity: bool                # 達到保護下限（§11.17；verdict.high_severity）：rubric 嚴重度為 critical／high，或 cwe_bucket
                                       # 不確定（05-v0.18）；R0、R4 第 8 列與 R9 不自動
                                       # 駁回這種叢集，改由人在 G2 決定（05 §4.2）
    analyst_disagrees: bool            # R12 註記：合格的 Result Analyst 不同意某個解讀已事先登記的結果；分類不變、裁決加註
                                       # analyst_disagrees（verdict.analyst_disagrees）；runtime 的 B5 不設這個欄位（§2.4，#226）
    # w4_became_disputed：phase == "W4"、prev_status 不是 None 也不是 DISPUTED、新狀態為 DISPUTED
    # （例如 LIKELY 經 R11 → DISPUTED）；與 G2 是否已決定無關（05 §4.2）
# 由 nodes 從投票、證據與 calibration.yaml 組成；純核心回傳 Outcome(status, row, rules,
# status_cap, advisory, annotations, sources)，與 vchlib 相同。裁決的 provisional 推導為：calibration_version
# 為 null、theta_confirm 為 null，或叢集的每個合格驗證者模型（E 的模型，由登錄推得，不看出席的票）在該桶的
# 權重都是 0（E-VERDICT-PROVISIONAL，§11.11）。裁決與 run 的 rule_version 都必須等於 vchlib 的
# RULE_VERSION（目前 "05-v0.19"；E-VERDICT-RULE-VERSION、E-RUN-RULE-VERSION）

class Aggregator(Protocol):
    def adjudicate(self, cluster: BaseModel, x: AdjudicationInputs,
                   previous: BaseModel | None) -> BaseModel: ...
    # 回傳 verdict.schema.json 的新一版裁決（append-only）；rule_trace 記錄每條被觸發的規則
    # 規則順序：R9、R10、R0、R1、R2–R7、R8、R11、R12、R13（05 §4.2）；每次都從 A 段重新評估
# --- 介面補齊（2026-11-22 內部審查 D1，09 BL-78）：之前只有敘述的四個機制 ---

# --- JobLedger（executor；Z3；M3）：job 的原子領取、租約與 fencing（03 §5.8）---
class JobLease(BaseModel):
    run_id: str
    job_id: str
    holder: str                        # 領取者（worker 行程的識別）
    fencing_token: int                 # 每次領取由帳本遞增；出口元件只接受不小於帳本目前值的 token
    lease_expires_at: str              # 以帳本資料庫的時間計算，不用 worker 的時鐘

class JobLedgerEntry(BaseModel):       # append-only；每筆以 z3_executor 金鑰簽署（03 §5.8、§7.2）
    run_id: str
    job_id: str
    g5_gate_record_id: str | None
    started_at: str
    finished_at: str | None            # None＝已領取、尚未完成
    result_ref: str | None             # 結果的 ArtifactRef；03 與 §7.2 原本一個寫 outcome、一個寫「結果 ref」
    holder: str
    fencing_token: int
    lease_expires_at: str

class JobLedger(Protocol):
    def claim(self, run_id: str, job_id: str, holder: str, g5_gate_record_id: str | None) -> JobLease: ...
    # 一筆資料庫交易＋唯一 job 鍵＋條件更新。已完成 → JobAlreadyExecuted（帶原本的 result_ref，不重跑）；
    # 別人持有且租約未過期 → StaleLease；租約已過期 → 遞增 fencing_token 後由新的持有者領取
    def renew(self, lease: JobLease) -> JobLease: ...            # token 不是帳本目前值或租約已過期 → StaleLease
    def complete(self, lease: JobLease, result_ref: str) -> JobLedgerEntry: ...   # 同上；晚到的舊結果不覆寫
    def lookup(self, run_id: str, job_id: str) -> JobLedgerEntry | None: ...

# --- RestoreScopes（executor；Z3；#316，BL-28）：整庫還原的排他租約（03 §5.8），與 job 帳本同一個 SQLite 檔 ---
class ScopeLease(BaseModel):
    resource: str                      # 實際的資料庫識別，由驅動程式的 resource() 回報；不是 ROE 的目標 ID 或 endpoint
    run_id: str
    step_id: str                       # job:<job_id> 或 drill:<drill_id>
    holder: str
    fencing_token: int

class ScopedDriver(Protocol):          # TargetState 與 DrillDriver 都要實作
    def resource(self) -> str: ...     # 同一資料庫不論用哪個名稱或位址都回傳同一個字串；不明 → 拒絕
    def other_writers(self) -> list[str]: ...    # 現在還有誰能寫入；非空、例外或格式不對 → 不做整庫快照與還原

class RestoreScopes(Protocol):
    def claim(self, resource: str, run_id: str, step_id: str, holder: str, *, again: bool = False) -> ScopeLease: ...
    # 沒有釋放就拒絕（RestoreScopeHeld），租約到期也一樣；again＝同一個 run 的同一步驟可在到期後重新領取，token 遞增
    def renew(self, lease: ScopeLease) -> None: ...
    def check(self, lease: ScopeLease) -> None: ...              # 每次快照、還原與重置之前；不是現行租約 → StaleLease
    def release(self, lease: ScopeLease) -> None: ...            # 資料庫已確定和之前一樣
    def override(self, lease: ScopeLease, detail: str) -> None: ...   # 人簽署的解除；租約還沒到期 → RestoreScopeHeld

# 出口檢查：ScopeProxy.open_job（JobAllowlist.fencing_token）、SandboxRunner.run、ModelGateway.complete 在放行每個
# 新請求前向帳本確認 token 與租約；帳本連不上、租約過期、kill switch 已觸發或 token 過期 → StaleLease，請求不送出。
# 租約長度與續租間隔由 toolkit.yaml 設定，本文件不寫死數字（待 M1 實測）[H]

# --- ContentStore 的生命週期（core；M1）：取代 03 §15 的簽名，欄位對應 §7.3 的參照檔 ---
class GcReport(BaseModel):
    references_deleted: int
    contents_deleted: int              # 所有參照都過期且沒有 legal hold 的內容才刪
    skipped_legal_hold: int

class ContentStore(Protocol):
    def put(self, data: bytes, media_type: str, data_class: Literal["P", "C"], retention_days: int,
            run_id: str, producer_node: str, legal_hold: bool = False) -> ArtifactRef: ...
    # 內容已存在 → 只新增這個 run 的參照，回傳同一個 hash；寫 artifact_stored
    def get(self, ref: ArtifactRef, run_id: str) -> bytes: ...
    # hash 不是授權：run_id 沒有仍有效的參照 → ReferenceExpired；重算的 hash 不符 → IntegrityError；不存在 → NotFound
    def exists(self, ref: ArtifactRef) -> bool: ...
    def revoke(self, ref: ArtifactRef, run_id: str) -> None: ...                 # 撤銷這個 run 的參照；寫 artifact_revoked
    def set_legal_hold(self, ref: ArtifactRef, run_id: str, on: bool) -> None: ...
    def gc(self, now: str) -> GcReport: ...                                      # 每刪一個內容寫一筆 artifact_deleted
# 實作現況（FilesystemContentStore）：now 可以省略，省略時用 store 自己的時鐘；GcReport 另有 invalid_references
# （MAC 驗不過、因此沒有據以刪除的參照數）；建構時可給 authorized_run_id，之後以別的 run_id 呼叫一律 ReferenceExpired；
# 稽核事件還沒有由 store 寫出。

class KekProvider(Protocol):           # KMS 的選型見 §10 U-05；single_host 用作業系統 keychain（§11.20）
    def wrap(self, engagement_id: str, dek: bytes) -> bytes: ...
    def unwrap(self, engagement_id: str, wrapped: bytes) -> bytes: ...           # 金鑰已銷毀 → NotFound（內容從此不可讀）
# 銷毀必須持久：以同一把主金鑰重建 provider 之後仍是 NotFound。LocalKekProvider 給了 tombstone_dir 才會留下墓碑（§7.3）；
# 沒給時銷毀只在該物件有效，只能用在測試。

# --- AnchorCountersigner（audit；Z1 用戶端；M1）：§11.19 的副簽 RPC ---
class CountersignRequest(BaseModel):
    engagement_id: str
    run_id: str
    seq: int
    draft_anchor_event: dict           # 還沒有 anchor_counter 與副簽的錨點事件
    lines_since_last_anchor: list[str]  # 上一個錨點之後的每一行（JSONL 原文，UTF-8）

class CountersignResponse(BaseModel):
    anchor_counter: int
    countersignature: dict             # common.schema.json 的 signature；簽的是 crypto.anchor_payload
    ts: str                            # Z3 簽下的錨點 ts；寫入端寫這個 ts，不寫自己的（2026-12-09 安全審查 S1）

class AnchorCountersigner(Protocol):
    def countersign(self, request: CountersignRequest, timeout_s: float) -> CountersignResponse: ...
    # 唯讀（#290）：Z3 為這個 run 最後簽的請求就是 request（request_key：seq 與不含 ts 的草稿雜湊）時回傳它簽下的 ts，
    # 否則 None；無法回答 → Z3Unavailable。寫入端以它確認送簽中的請求（§3「以同一個時間重做那一步」）
    def signed_time(self, engagement_id: str, run_id: str, request: str, timeout_s: float) -> str | None: ...
    # 冪等鍵 (run_id, seq, 不含 ts 的草稿雜湊)：同一個鍵重送回傳同一個 response（含當初簽下的 ts）。
    # Z3 拒簽 → AnchorRejected(reason)，reason 是 chain_mismatch、counter_regression、unknown_run、malformed_request 之一；
    # 連不上或逾時 → Z3Unavailable（§6.2 重試）。兩者不可混用：拒簽重試也不會成功
```

**`RoeCheck` 的落地**（2026-12-17，`policy.check_roe`；由 `gates.verify_g0b` 呼叫，見下方「G0b 的落地」；`run start` 的圖尚未接線）：runtime 的 `RoeCheck` 是 `policy.py` 的 dataclass，欄位為 `result`（與 `roe verify` 相同的 `PolicyResult`）、`outcome`（`VERIFIED`／`VERIFY_FAILED`／`EXPIRED`；結束碼 2、3、6 這類根本沒驗到的情況為 `None`）、`disposition`（`proceed`／`suspend`／`abort`）、`in_window`、`roe_sha256`、`legal_review`（L-2、L-4、L-5、L-6 是否成立）、`allowed_tools_effective`。對應 [02 §1.4](02-methodology.md#14-關卡結果與-run-狀態)：

| 情況 | `outcome` | `disposition` |
|---|---|---|
| 驗章失敗，或任何其他規則違反（含 L-2、L-4、L-6、seed manifest；沒驗到也算） | `VERIFY_FAILED`（沒驗到為 `None`） | `abort` |
| 只有 L-5 | `VERIFY_FAILED` | `suspend` |
| 只有 ROE 或 `legal_review` 已過期 | `EXPIRED` | `suspend` |
| 只有尚未生效或不在時間窗內 | `VERIFIED` | `suspend` |
| 沒有問題 | `VERIFIED` | `proceed` |

- **並存時的優先順序**：abort ＞ L-5 ＞ 已過期 ＞ 等待時間窗。只要有一個會中止的問題，其他會暫停的問題不改變結果。
- **`legal_review` 在 ROE 效期內到期**不是「已過期」而是規則違反（L-4 要求聲明的效期涵蓋 ROE），所以 `abort`。
- **L-6 採拒絕**（使用者決定，2026-12-17；與參考驗證器的 `E-L6` 一致）：法務閘門元件未經核可 → `VERIFY_FAILED`／`abort`，不做「從清單移除後繼續」。因此 `allowed_tools_effective` 在 `proceed` 時等於 ROE 的 `allowed_tools`，其餘情況一律為空。[06 §2.1.1](06-security-legal-limitations.md#211-roe-的法務審查聲明legal_reviewg0b-檢查h) 與 [03 §5.2](03-system-architecture.md#52-主狀態圖) 仍寫「移除並記為缺口」，待更正。
- **`strict=True`**（G0b 的呼叫方式）：`tools.yaml`、`licenses.yaml`、seed manifest、`models.yaml` 四份都必須給，缺任何一份 → `VERIFY_FAILED`／`abort`（§11.13）。`roe verify` 不用 `strict`，行為不變（沒給就略過並列在 `skipped`）。

**G0b 的落地**（2026-12-17，`gates.verify_g0b`；`vibecheck gate verify --gate G0b`，#238）：逐步指令的 G0b。`run start` 的圖（`build_m1_graph`）還沒有這個節點。

- **輸入**：全部來自 run 的設定目錄（`config_refs` 指到的那一個）：`roe.yaml`、`seed-manifest.yaml`、`licenses.yaml`、`engagement.yaml`、`key-registry.yaml`、`toolkit.yaml`；`tools.yaml` 與 `models.yaml` 用 `run_init` 釘住的參照（讀取時重算雜湊，§11.13），不接受另外傳入的路徑。
- **前置條件**（不符就拒絕，什麼都不寫；CLI 結束碼 3）：run 的計畫含 B 階段、狀態是 `RUNNING`、最後一次 G0a 是 `VERIFIED`、最後一次 G1 是 `APPROVED`（2026-12-18；[02 §1.3](02-methodology.md) 的順序 G0a、G1、G2、G0b，G2 可能不存在所以不檢查）、run 曾經 resume 時最後一次 `run_resume` 之後已有 `VERIFIED` 的 G0a（從稽核紀錄判斷；每次 resume 先重驗委任）、`roe.yaml` 存在且有簽章、三份已簽章文件符合 schema、釘住的 `tools.yaml`／`models.yaml` 雜湊相符。
- **結果**取自 `check_roe(strict=True)`。seed manifest 或 `licenses.yaml` 讀不到、不符 schema 時視同沒給（`VERIFY_FAILED`／`abort`），理由寫進紀錄。
- **GateRecord**：`artifact.kind: roe`、`approvers` 為 ROE 的 `signatories`、`signatures: []`、`verification.signer_results` 為 ROE 每個簽章在 `issued_at` 的驗證結果（與參考驗證器的 `E-GATE-G0-VERIFY` 算法相同）；`check_roe` 找到的問題寫在第一筆的 `reason`（`VERIFIED` 但在時間窗外也寫，即 02 §1.4 的「另記」）。`decisions[0].decision`：`VERIFIED` → `accept`、`VERIFY_FAILED` → `reject`、`EXPIRED` → `needs_info`（沒有人做決定，`E-GATE-OUTCOME`）。
- **稽核事件**：`key_registry_loaded`、`roe_verified`（`VERIFIED`）或 `roe_verify_failed`（其他）、`gate_decision`＋錨點；run 不能繼續時接著 `run_status_changed`＋錨點（`ABORTED` 為 `run_end` 錨點，`SUSPENDED` 為 `run_suspended`）。
- **run 紀錄**：一律寫 `roe_ref`。**結果是 `VERIFIED` 就釘住 seed manifest**（含時間窗外而 `SUSPENDED` 的情況）；`VERIFY_FAILED` 與 `EXPIRED` 不釘住。`suspend` → `SUSPENDED`、`abort` → `ABORTED`，`status_reason` 為理由。
- **再次驗證**（使用者決定，2026-12-18；取代 2026-12-17 的「雜湊不同 → `ABORTED`」）：每次驗證結果是 `VERIFIED` 就把 `config_refs.seed_manifest` 釘成這一次讀到的那一份，不與先前釘住的雜湊比對。ROE 簽了 `db_access.seed_manifest_sha256`，所以 ROE 沒換而 seed manifest 變了仍是 `E-ROE-SEED-MANIFEST` → `VERIFY_FAILED`／`ABORTED`（先前釘住的參照不動）；只有換了一份新簽署、指向新 manifest 的 ROE 才會重新釘住（§11.13）。
- **`SUSPENDED` 之後的 resume**（2026-12-18，`runs.resume.resume_suspended_run`；`vibecheck run unsuspend --signer person_id:key_pem`）：寫入簽章的 `run_resume`（`actor.kind: human`、`payload.from_status: SUSPENDED`、節點 `resume`）、`run_status_changed`（`SUSPENDED` → `RUNNING`）與蓋住兩者的錨點（`reason: run_resume`），三行一起寫入或都不寫；run 紀錄回到 `RUNNING`、`status_reason` 清空，`gate_records` 與 `config_refs` 不動。之後依序重跑 `gate verify`（G0a）與 `gate verify --gate G0b`。拒絕（什麼都不寫；CLI 結束碼 3）：run 不是 `SUSPENDED`、簽署人不是 run 的 `run_owner` 或發起者、時間晚於委任的 `validity.not_after`（改用 `run expire`）、金鑰不是金鑰登錄中該人在當時有效的金鑰、金鑰是公開的 TEST ONLY 金鑰。每次暫停對應一個編號（冪等鍵），同一次 resume 重複執行不會多寫。`gate verify`（G0a）也只在 `RUNNING` 時執行（暫停中先 resume）。指令名稱不用 `run resume`：那是 `run start` 的圖（state-dir 與 checkpoint）的指令。
- **封存讀到的 ROE**（2026-12-22，#252；取代先前「一個 bundle 只有一份 `roe.yaml`」的限制）：一個 run 可能先後由兩份 ROE 涵蓋（ROE 到期 → `SUSPENDED` → 新簽的 ROE → resume → G0b 重驗）。
  - **執行期**：每次 G0b（任何結果）在寫入稽核紀錄之前，把它讀到的 `roe.yaml` 原始位元組存成設定目錄下的 `roe-archive/<內容雜湊的 hex>.yaml`（`gates.writer.archive_roe`，原子寫入）。同名檔已存在時，內容雜湊必須相符；不符就拒絕，什麼都不寫（結束碼 3）。`decide_gate` 判斷「現在」的 ROE 時仍只認設定目錄的 `roe.yaml`（見下方 G3–G5）。
  - **參考驗證器**：載入 `roe-archive/` 的每一份 ROE（schema、簽章與 `roe.yaml` 相同），並依紀錄判斷：
    - G0b 紀錄依它讀的那份（`artifact.sha256`）推算 `E-DERIVED`、驗 `E-GATE-G0-VERIFY` 與 `E-GATE-G0-APPROVERS`；
    - G3–G5 紀錄依同一 run 在它之前最後一次 `VERIFIED` 的 G0b 讀的那份，判斷 `E-GATE-ROE-APPROVER`、`E-GATE-ROE-VALIDITY` 與 `E-G5-WINDOW`；
    - 對目標的活動與 B4 結果的時間窗（`E-RUN-WINDOW`、`E-RESULT-WINDOW`）依當時有效的那份；
    - run 的 `roe_ref` 是最後一次 G0b 讀的那份。
  - 封存檔的檔名必須是自己的內容雜湊、`engagement.id` 必須是本 bundle 的委任（`E-ROE-ARCHIVE`）。bundle 沒有某份 ROE 時退回 `roe.yaml`，所以沒有封存檔的 bundle 行為與先前相同。ROE 本身的設定規則（`checks_roe`）只套用在 `roe.yaml`：舊的那份在它的 G0b 已驗過。
- **CLI 結束碼**：`VERIFIED` 且 run 繼續 → 0；`VERIFIED` 但 run `SUSPENDED` → 5；`VERIFY_FAILED`／`EXPIRED` → 4；無法進行 → 3（缺檔為 6）。不帶 `--gate` 時是 G0a，行為不變。
- **`run start` 的圖**（2026-12-18，#238）：`run start --plan black_box` 的圖是 `run_init → G0a_engagement_check → G1_invariant_gate → G0b_roe_check → suspended_wait → m1_finish`。圖不另寫關卡邏輯，關卡都呼叫 `gates.writer`（`verify_g0a`、`decide_g1`、`verify_g0b`），所以關卡紀錄、`gate_decision` 與錨點和逐步指令寫出的相同；關卡紀錄存在 run 目錄的 `gates/`，識別碼是 `GR-<關卡>-<run_id>-<第幾次>`。
  - **每個 run 都走關卡路徑**（2026-12-19，#258 第二部分）：`run start` 產生的每個 run 都能通過參考驗證器。三種圖：
    - `white_box`（`--plan white_box`，預設；`initial`／`followup`／`regression`）：`run_init → G0a_engagement_check → G1_invariant_gate → m1_finish`，停在 G1 等核准，與 `black_box` 相同；
    - `black_box`：如上，G1 之後是 `G0b_roe_check → suspended_wait → m1_finish`；
    - `lane_a`（`--kind lane_a`）：`run_init → G0a_engagement_check → m1_finish`。Lane A 的 run 沒有 G1（[02 §1.5](02-methodology.md#15-自動觸發與發起者)），也沒有人聲明它：`run_init` 只寫 `run_created` 與錨點，G0a 關卡紀錄的 `initiator` 為 `null`（同範例 `gate-record.lane-a.g0a.example.json`）。

    原本 `white_box` 與 `lane_a` 的圖是 M1 骨架 `run_init → G0a_engagement_check → m1_finish`：`run_created` 沒有錨點、沒有發起人聲明、G0a 沒有 `gates.writer` 的關卡紀錄、沒有 G1，參考驗證器一定報 `E-GATE-ORDER`、`E-RUN-CLAIM`、`E-RUN-COMMIT`、`E-DERIVED`、`E-RUN-CONFIG`。舊圖的節點（`node_run_init`、`node_g0a_engagement_check`）與 `verify_external_gate_record` 已移除。
  - **舊圖開始的 run 不續跑**（2026-12-19，#258 第二部分）：稽核紀錄不是空的、卻沒有 `reason: run_created` 的錨點 → `run resume` 結束碼 3，什麼都不寫，訊息說明它是在 #258 第二部分之前開始的；以 `run abort` 結束它，再開一個新的 run。
  - **節點內的錨點寫不成**（2026-12-19，#258 第二部分；#264 改寫）：每個 run 的 `run_init` 與關卡都要錨點。事件與蓋住它的錨點一起寫入或都不寫（§11.19），所以 Z3 拒簽（`AnchorRejected`）或無法使用（`Z3Unavailable`）時，節點什麼都沒寫，結束碼 9：
    - **在第一個 checkpoint 之前**（`run_init` 的 `run_created` 或聲明的錨點）：run 沒有開始，`status` 為 `null`，不寫 checkpoint，也不寫 `anchor_rejected`（run 還不存在）。稽核紀錄是空的，或只有已錨定的 `run_created`。Z3 恢復後以**同一個 run id** 再 `run start`：`run_init` 重跑，已錨定的那一段不再寫。程序在第一個 checkpoint 之前被終止的 run 也是這樣接回（`run resume` 沒有 checkpoint 可接，結束碼 8）。
    - **之後**（G0a、G1、G0b 的錨點，`run start` 或 `run resume` 中）：run `SUSPENDED`，checkpoint、`run.json` 與稽核紀錄一致：寫 `run_status_changed`（`RUNNING → SUSPENDED`；拒簽另有 `anchor_rejected`）。原本只改 checkpoint，稽核紀錄仍是 `RUNNING`。以簽章的 `run resume` 繼續（見下方「`SUSPENDED` 的 resume」）：寫 `run_resume`，回到 G0a 重驗，已核准的 G1 保留，沒寫成的那個關卡重做。run 第一個 `VERIFIED` 的 G0a 之前，暫停、拒簽與續跑的這幾行記在節點 `G0a`，因為 G0a 驗證委任之前只允許 `START`、`claim_run` 與 `G0a` 的事件（`E-GATE-ORDER`）。G1 在暫停前已開啟、續跑後才決定時，run 紀錄的 `gate_records` 依開啟時間排列（`E-RUN-GATES`），所以它排在續跑後重驗的 G0a 之前。續跑本身的錨點寫不成：什麼都不寫，run 仍 `SUSPENDED`，結束碼 9。
    - **剩下的限制**：
      - Z3 簽了但回應沒有送回，而副簽器的每次重送都逾時（`Z3Unavailable`）：圖照上面的規則寫入暫停的行，Z3 記下的鏈與稽核紀錄從此分岔，之後的錨點都會被拒（`chain_mismatch`）。要解決，得讓 Z3 能回答「某個 seq 簽了沒有」，或延後寫暫停的行；兩者都要改協定。Z3 簽了而 Z1 沒寫成的其他情況見下一項（#266）。
    - **Z3 簽了、稽核紀錄沒寫成**（2026-12-19，#266）：例如寫入失敗（`AuditUnavailable`），或程序在送出之後、寫入之前結束。
      - **送出前先記下**：寫入端（`AuditWriter.anchor_after`）在送副簽之前，把請求記在稽核紀錄旁的 `<log>.anchoring`。內容是錨點的 key、seq、送出時的鏈尾 hash、時間與請求的冪等鍵。各行寫入後刪除這份記錄。第一次送出時 Z3 拒簽（`AnchorRejected`）或無法使用（`Z3Unavailable`）也刪除；重送同一個請求時則保留，因為前一次送出 Z3 可能已經簽了。
      - **它是下一件要寫的事時**：記錄的鏈尾等於稽核紀錄目前的鏈尾。這時寫入端不寫其他任何行或錨點（`AnchorInFlight`，`AuditUnavailable` 的子類別），以免把 Z3 記下的鏈弄斷。稽核紀錄已經往前走的記錄不再有效。記錄還在時，圖也不寫暫停的行或 Z3 的拒簽（節點的錨點、`run_end`、簽章 resume 皆然）：結束碼 9，run 停在原狀態，等以同一個請求重做。
      - **以同一個時間重做那一步**：圖的節點（`run_init`、G0a、G1、G0b、簽章 resume）與逐步指令（`run init`、`run claim`、`run resume`、`run expire`、`gate verify`／`approve`）沒帶 `--at` 時，用記錄的時間（`AuditWriter.in_flight_time()`）。這樣組出的是同一個請求，Z3 回傳它簽過的錨點，各行照原樣寫入。記錄的時間不是帶時區的 RFC 3339 時間、或晚於機器時鐘時不沿用（`AnchorInFlight`），理由同 §4.1 的 `--at`（#270）：例如逐步指令帶了未來的 `--at`。這時以同一個 `--at` 重下指令；守門與同一請求的重送照常運作，稽核紀錄不會卡到機器時鐘趕上為止。
      - **時間不倒退**（2026-12-21，#287）：`<log>.anchoring` 沒有簽章，能寫狀態目錄的人可以放一份記錄，讓沒帶 `--at` 的步驟用他選的過去時間。所以寫入端（`AuditWriter._commit`、`anchor_after`）在寫入或送 Z3 之前，拒絕早於稽核紀錄最後一行的時間（`AuditOutOfOrder`，`AuditConflict` 的子類別，`E-AUDIT-TS`）：什麼都不寫、不送 Z3，逐步指令結束碼 7。同一秒照常寫入。記錄的時間原本仍可落在最後一行與機器時鐘之間（冪等鍵不含時間，放一份記錄只要知道請求）；#290 起由 Z3 確認，見下一點。
      - **只採信 Z3 簽過的記錄**（2026-12-22，#290）：寫入端以副簽器的唯讀查詢 `signed_time`（§2.3）確認記錄。Z3 為這個 run 最後簽的請求就是記錄的請求時，記錄才算送簽中，時間用 Z3 簽下的 `ts`（Z3 的狀態檔有 Z3 金鑰的簽章，狀態目錄的寫入者改不了）。Z3 沒簽過的記錄（偽造的，或程序在送出前就結束）由 `in_flight`／`anchor_after` 刪除：不給步驟時間，也不擋其他錨點，步驟用機器時鐘或 `--at`。沒有副簽器可問時（`in_flight_time()` 不帶副簽器），記錄不給時間。Z3 無法回答 → 與送簽失敗相同（`Z3Unavailable`，結束碼 9），什麼都不寫，記錄保留。
      - **錯誤與結束碼**：
        - 帶了不同的 `--at`：圖的指令結束碼 3；逐步指令與 `AuditUnavailable` 相同。都不寫任何東西。
        - 稽核紀錄寫不成（含 `run_end` 的錨點）：`run start`／`run resume`／`run abort` 結束碼 9，不寫任何東西，run 停在最後一個 checkpoint。之後以 `run resume` 接回；在第一個 checkpoint 之前，則以同一個 run id 再 `run start`。
        - 記錄還在時 `run abort`：結束碼 3，不寫 kill switch，先以 `run resume` 補寫。
      - **不涵蓋**：`run whitebox` 一次指令跑完各步、每步時間由 `--at` 推算，重下指令時請帶原本的 `--at`。
      - 逐步指令 `gate verify --gate G0b` 結束 run（`ABORTED`／`SUSPENDED`）時，決定與其後的狀態變更仍是一次指令中的兩次寫入：Z3 在兩者之間失效時（結束碼 9），決定已錨定，狀態變更與 run 紀錄都沒寫。重下同一個指令、不帶 `--at` 時，沿用稽核紀錄中這個關卡紀錄識別碼的 `gate_decision` 時間（`_step_at`），組出的是同一個決定：不重寫決定，只補上狀態變更與 `run_end`／`run_suspended` 錨點，再寫 run 紀錄（2026-12-21，#269）。修正前，重試以現在時間重建關卡紀錄，寫出與紀錄中決定不符的關卡紀錄與狀態變更（`E-GATE-TIME`、`E-AUDIT-GATE`）。沿用的決定時間只取已錨定、且以 `audit.trust.verified_bytes` 驗證到最後一個錨點的 `gate_decision`（`gates.writer.anchored_decision_time`）；未錨定或驗證不過的行不採信，改用機器時鐘（#287）。帶了不同的 `--at`，或文件已改變：`gates.writer._decide` 發現紀錄中同一識別碼的決定雜湊不同，丟出 `AuditConflict`（結束碼 7），什麼都不寫；所有關卡都適用。圖的 run 沒有這個問題（#267，見下方 G0b）。
    - **圖看到 kill switch 時也是待收尾**（2026-12-20，#260）：圖的迴圈（`lgapi`）在節點邊界看到 kill switch 時，有副簽器的 run 不直接寫成 `ABORTED`，改由 `on_kill` 寫入 `pending_close`（`ABORTED`、kill switch 的原因、收尾時間），run 維持原狀態，與 G0a／G1／`COMPLETED` 相同。狀態變更與 `run_end` 錨點由 `_close_run` 一起寫入。
      - **只寫一次 `kill_switch` 行**：同時補寫 `kill_switch` 行（原因與簽署人取自 `kill_switch.json`），idempotency key 與 `run abort` 相同（`{run_id}:aborted`），`run abort` 寫過的不會重複。稽核紀錄已經有 `kill_switch` 行時就不再寫，即使 `kill_switch.json` 現在的原因不同（例如兩次 `run abort` 的原因不同），否則同一個 key 會有第二行（`AuditConflict`）；收尾仍用 `kill_switch.json` 的原因。
      - **程序死掉也能補**：在副簽前死掉的 run，checkpoint 仍有 `pending_close`，`run resume` 帶副簽器即可補上收尾；收尾時間在送副簽之前就固定，重送是同一個請求。
      - **舊版留下的狀態**：checkpoint 已是終止狀態、沒有 `pending_close`、稽核紀錄卻還沒終止時，`run resume` 帶副簽器會先把推出的 `pending_close` 寫進 checkpoint，再只補收尾，不跑任何節點。舊版的 `_close_run` 在送副簽時才決定收尾時間：若當時 Z3 已經簽了、程序才死，送簽紀錄還在（#266），收尾時間就沿用那個請求的時間，重送的仍是同一個請求；否則用現在的時間。不帶副簽器時仍是結束碼 7（沒有副簽器結束的 run 照節點留下的樣子結束），`run abort` 也是結束碼 7；兩者的訊息都提示以 `run resume` 帶副簽器補收尾。稽核紀錄已終止的 run，兩個指令都是結束碼 7。
    - **暫停的行**：Z3 拒簽的 `anchor_rejected` 在狀態變更之前，狀態變更是最後一行；但 G0a／G0b `VERIFY_FAILED` 之後，下一行必須是狀態變更（`E-GATE-ORDER`），這時狀態變更在前。暫停的行不早於稽核紀錄的最後一行（`E-AUDIT-TS`）。收尾也一樣：`COMPLETED`、關卡給的 `ABORTED`、kill switch、`run abort`（連同 `run_aborted` 行，與收尾時補的 resume）的時間，都不早於稽核紀錄的最後一行。G0b 與 G1 落在同一秒時，G0b 記為晚一秒，收尾跟在它之後（#267、#273）。帶 resume 補收尾時，終止狀態與 `run_end` 錨點用收尾時間與 resume 時間中較晚的那個，兩者都在 checkpoint（#267）。
  - **必須有副署**：計畫含 B 階段而沒有 `--z3-key`／`--anchor-state` → 結束碼 3，什麼都不寫。同一個 run id 只能 `run start` 一次（已存在 → 結束碼 3）。例外（#264）：run 還沒有 checkpoint，且稽核紀錄只有 `run_init` 自己寫的行（同一個 commit 的 `run_created`、同一個發起人的聲明，各自連同錨點）。這時 `run_init` 重跑；稽核紀錄有其他事件，或有別人的聲明 → 結束碼 3，什麼都不寫。
  - **每個 run 都必須有副署**（2026-12-19，#258）：`white_box` 也一樣。每個 run 都以 Z3 副署的 `run_end` 錨點結束（`E-AUDIT-TAIL`），錨點沒有有效的副署就不成立（`E-AUDIT-ANCHOR-SIG`），所以不帶副簽器的 run 永遠通不過參考驗證器。`run start` 沒有 `--z3-key`／`--anchor-state` → 結束碼 3，什麼都不寫；`run resume` 會讓 run 繼續跑到結束的，沒有副簽器 → 結束碼 3，不跑任何節點。`run_status_changed` 一律帶 `from`（稽核紀錄當下的狀態），M2 的圖停在 GB 時寫 `to: WAITING_GATE`（原為一律 `COMPLETED`）。節點都已跑完、只差 `run_end` 錨點的 run（checkpoint 有 `pending_close`）不能 `run abort`（結束碼 7，什麼都不寫）：終止狀態與時間已經定了，以 `run resume` 帶副簽器補上錨點。
  - **`run_init`**：以 `runs.manifest.start_audit_log` 寫 `run_created` 與錨點，再以 `runs.claim.claim_run` 寫發起者簽章的 `initiator_claim` 與錨點（`E-RUN-CLAIM`）；角色取金鑰登錄中該人的第一個角色，沒有角色 → 結束碼 3。`lane_a` 不寫聲明；圖本身也會拒絕沒有發起者的非 `lane_a` run，以及帶發起者的 `lane_a` run（`IntegrityError`，寫入任何東西之前）。
  - **G0a**：`VERIFY_FAILED` → run `ABORTED`（結束碼 4），狀態變更與 `run_end` 錨點由圖的收尾寫入。
  - **G1**：`white_box` 與 `black_box` 的圖停在這裡（`WAITING_GATE`，結束碼 0）；`lane_a` 沒有 G1。`run resume --root DIR --invariants PATH --approver person_id:role:key_pem...` 帶來核准後呼叫 `decide_g1`；少了不變量路徑或核准者就繼續等，不寫任何東西。
  - **G1 的核准以稽核紀錄為準，不以 checkpoint 為準**（2026-12-19，#258；N-15、LG-05）：resume 時 checkpoint 說 G1 已 `APPROVED`，稽核紀錄中必須有同一份關卡紀錄（`gate`、`gate_record_id`、`outcome` 相同）的 `gate_decision`，且緊接著它的錨點（`reason: gate_decision`），否則不前進：`IntegrityError`，結束碼 8，什麼都不寫。原本只看 checkpoint，能寫 checkpoint 資料表的人可以放一筆有相符 `state_sha256` 的 G1 核准，跳過 G1 直接到 G0b。採信之前先驗整份稽核紀錄（2026-12-20，#262，`vibecheck.audit.verify_audit_log`）：hash chain、schema、錨點計數、事件簽章與錨點的 Z3 副署（依金鑰登錄），以及每一行的 run 與 engagement 都是本 run 的。不通過 → `IntegrityError`，結束碼 8，什麼都不寫。金鑰登錄的採信方式與 G0a 相同：先以 `keys.registry.registry_problems` 對工具箱驗它的根金鑰釘選、根簽章、版本與位置，沒有 `allow_test_keys` 時也不接受 TEST ONLY 金鑰；沒有人驗過的登錄等於讓任何金鑰都能副署。稽核紀錄只讀一次：G1 的決定取自驗證過的那份位元組，驗證之後不再重讀檔案（避免驗證與採信之間被換掉，TOCTOU）。原本只比對錨點在不在：能同時寫 checkpoint 與 `audit.jsonl` 的人，可以附加一筆決定與沒有有效副署的錨點，跳過 G1。checkpoint 也必須是指令所指 run 的（run id 相同），否則同樣結束碼 8：指向另一個 run 的 checkpoint 會讀那個 run 的稽核紀錄、把決定寫進那個 run（#262）。Z3 拒簽、稽核紀錄寫不成時重讀 checkpoint 也一樣（2026-12-20，#279）：`run start`／`run resume`／`run abort` 結束碼 8，不在那個 checkpoint 上寫 SUSPENDED，也不寫 `run_suspended`；原本是未處理的例外。其他讀稽核紀錄的地方（`_hold_gate` 的重複決定檢查、`audit_status()`）只用來拒絕或決定不重寫，不授權任何關卡，所以不另驗。
  - **送 `run_end` 給 Z3 之前也先驗證**（2026-12-20，#277）：`_close_run` 送 Z3 副簽 `run_end` 錨點之前，先以 #262 的同一套驗證（`_verified_log`）驗整份稽核紀錄。Z3 副簽的是上一個錨點之後的每一行，能寫 state 目錄的人可以在那裡放進不是本 run 的行，再在 checkpoint 放一個 `pending_close`，等操作者 `run resume`。
    - 不通過，或沒有可以驗證的金鑰登錄與工具箱 → `IntegrityError`，結束碼 8：不送 Z3、什麼都不寫，run 停在最後一個 checkpoint。`run start`、`run resume`（含只補收尾的 resume）、`run abort` 都一樣。
    - **送簽的就是驗過的那份**（PR #280 審查）：驗證時記下稽核紀錄結尾的 hash，`AuditWriter.anchor_after` 在鎖內重讀稽核紀錄時，結尾必須仍是它（`verified_tail`）；驗證之後才放進去的行 → `IntegrityError`，結束碼 8，不送 Z3、什麼都不寫（避免驗證與送簽之間被接上行，TOCTOU）。
    - `run abort` 帶副簽器時要給 `--toolkit`（驗金鑰登錄要用）：沒給 → 結束碼 3，什麼都不寫，連 kill switch 都不寫。給了卻讀不到，或它不信任金鑰登錄 → 結束碼 8，同樣什麼都不寫：寫 kill switch 之前就先檢查（PR #280 審查）。稽核紀錄驗證不通過時，kill switch 與 `run_aborted` 行已經寫了（中止要立即生效，LG-06），`run_end` 不送。
    - **`run expire` 與白箱 W5 也一樣**（2026-12-20，#281）：這兩處也送 `run_end`，原本直接呼叫 `anchor_after`。現在送簽前以同一套驗證（`audit.trust.verified_tail`，由 `runner` 移出共用）驗整份稽核紀錄，並把結尾的 hash 傳給 `anchor_after`。
      - `run expire`（`ops.expire_resumable_run`）：金鑰登錄與工具箱從 `--root` 底下的設定目錄載入（與 `report withdraw` 相同），不新增參數。不通過，或驗證之後才接上行 → 結束碼 8，不送 Z3、什麼都不寫，run 紀錄不變。
      - `run whitebox`（`runs.w5.publish_w5_report`）：從 run 紀錄的設定目錄載入；`IntegrityError` → 結束碼 8，沒有 `run_end` 錨點與 `report_published` 行。
    - **金鑰事後被標成 compromised 的 run 以 ABORTED 收尾**（2026-12-20，#278，06 §1.9 第 1 點）：`compromised` 讓那把金鑰過去的簽章全部失效，這種 run 的稽核紀錄不會再驗過，G1（`_verified_log`）不變。
      - 收尾是 `ABORTED` 時（帶副簽器與 `--toolkit` 的 `run abort`，或之後補收尾的 `run resume`），把 compromised 金鑰當成在 `revoked_at` 一般撤銷再驗一次（`audit.trust.compromised_as_revoked`，只改記憶體中的副本；信任檢查仍對原登錄做）。驗得過 → Z3 副簽 ABORTED 的 `run_end`。
      - 其他問題（Z3 沒給的副署、撤銷時間之後才用那把金鑰簽的行、別的 run 的行），以及 ABORTED 以外的收尾（`COMPLETED`、`run expire`、W5）→ 照舊結束碼 8，不送 Z3。只因 compromised 金鑰驗不過時，結束碼 8 的訊息會指出改用 `run abort`。
      - 撤銷前用那把金鑰簽的行無法分辨真偽：所以只能以 ABORTED 結束、不採信；參考驗證器仍報 `E-SIG-COMPROMISED`，復原照 06 §1.9 開 followup run。
      - **Z3 執行者自己的金鑰**（`z3_executor`）不放寬（2026-12-21）：Z3 會用那把金鑰在撤銷之後副簽 `run_end`，而且沒有其他金鑰能接手副簽器的狀態檔。所以照舊結束碼 8、不送 Z3，訊息指出 Z3 的金鑰已被標成 compromised。這種 run 不再收尾，以新 run 重跑（06 §1.9 第 3 點；訊息指出這一點，#285）。
      - **擁有者或發起者的金鑰外洩**（2026-12-21，#285）：`SUSPENDED` 的 run 收尾需要 `run_owner` 或發起者簽的 `run_resume`（03 §5.6），所以先由 org_root 補發，再以新金鑰帶副簽器 `run resume` 收尾為 ABORTED。補發之前，其他人的 `run abort` 結束碼 5，留下待收尾的 ABORTED；訊息指名可簽的人（`run_owner` 與發起者；`STOPPED` 為 ROE 的 `test_lead`），並指出 compromised 的金鑰要先補發（`graph.runner._who_resumes`）。
    - **限制**：上一個錨點之後的系統行（`actor.kind: system`）沒有簽章，偽造的與 run 自己寫的無法分辨。驗得出來的是事件簽章、錨點與它的副署、schema，以及每一行的 run 與 engagement。
  - **舊的 G0a 中斷已移除**（2026-12-19，#258）：`start_run`／`resume_run` 的 `require_gate_interrupt`、`gate_record_id` 與 `run resume --gate-record-id` 都拿掉了。那是 M1 骨架讓 run 停在 G0a、以外部簽章的 GateRecord 續跑的機制，關卡紀錄不是 `gates.writer` 寫的，參考驗證器不接受。run 唯一會停下來等的關卡是 G1。G0a 一律由 `gates.writer` 決定並錨定，checkpoint 中指名的 G0a GateRecord 不被採信（#258 第二部分）。
  - **G0b**：`VERIFIED` 且在時間窗內 → `m1_finish`，run `COMPLETED`，seed manifest 已釘住（圖還沒有 B 節點）。`SUSPENDED` → 停在 `suspended_wait`（結束碼 5）。`ABORTED` → 結束碼 4。圖的 G0b（`gates.writer.decide_g0b`）只寫決定，節點的 checkpoint 記下它之後才結束 run（#267）：`ABORTED` 與 G0a 相同，狀態變更與 `run_end` 錨點由圖的收尾寫入；`SUSPENDED` 的狀態變更與 `run_suspended` 錨點由 `suspended_wait` 寫入（`gates.writer.end_run_after_g0b`）。Z3 在這時失效：run `SUSPENDED`，簽章 resume 後 `ABORTED` 只補收尾，`SUSPENDED` 回到 G0a、G0b 以第二輪重驗；原本決定與結束都在節點內寫，checkpoint 不知道決定，resume 結束碼 8。G0b 的時間必須晚於 G1 的決定（`E-GATE-ORDER`）；兩者落在同一秒時 G0b 記為晚一秒。
  - **`SUSPENDED` 的 resume**：`run resume --root DIR --sign --signer ID --key PATH`，簽署人必須是 run 的 `run_owner` 或發起者（否則結束碼 5，什麼都不寫）；圖呼叫 `runs.resume.resume_suspended_run`，然後回到 G0a，重驗 G0a 與 G0b。G1 不重做。時間晚於委任的 `validity.not_after` → 結束碼 5。
  - **每個 run 的 resume** 都需要 `--root` 與副署（缺 → 結束碼 3；#258 第二部分之前只有含 B 階段的 run 需要 `--root`）。
  - **當機**：關卡決定已寫進稽核紀錄、節點的 checkpoint 卻沒有寫成時（#258 第二部分起也包括每個 run 的 G0a；原本 `white_box` 的 G0a 以冪等鍵重寫 `engagement_verified` 後繼續），run 紀錄的變動已經遺失；resume 不會再決定一次，回報 `IntegrityError`（結束碼 8），該 run 只能中止。
  - **結束的 run 不在任何節點**（2026-12-19，#251；原為已知落差）：參考驗證器對終止狀態要求 `current_node` 為 null（`E-RUN-STATUS`）。圖的迴圈（`lgapi`）在節點回傳終止狀態或 kill switch 中止時、`_close_run` 以 `run_end` 錨點結束 run 時、`run abort` 中止時，都把 run 紀錄的 `current_node` 設為 null；checkpoint 的 `node` 仍記錄 run 結束時所在的節點，run.json 仍是最後一個 checkpoint 的 `state_sha256` 所雜湊的紀錄，checkpoint 數量不變。停在關卡（`WAITING_GATE`）或 `SUSPENDED` 的 run 保留它的節點。圖產出的 run 紀錄、稽核紀錄與關卡紀錄放進 bundle 後通過參考驗證器（不帶 countersigner 的 `white_box` run 的狀態變更沒有 `from`：#258 改為不啟動這種 run，見上方「每個 run 都必須有副署」）。
  - **G1、G2 的核准者在決定當下檢查**（2026-12-18）：`decide_g1` 與 `decide_gate`（G2）在寫入任何東西之前，依委任（engagement）的 `gate_approvers` 與金鑰登錄（key registry）檢查每位核准者——必須是該關卡指定的人、金鑰在登錄中屬於本人且在決定時間有效（未過期、未撤銷）、角色是登錄授予的、關卡要有必要角色（G1：`app_owner`；G2：`security_reviewer`）、同一人不得以多個角色核准（`assurance_profile: lite` 且 `role_consolidation.acknowledged` 的那一人除外）。不符 → `ValueError`，訊息列出全部原因：`gate approve` 結束碼 3；圖的 `run resume` 結束碼 5，run 仍停在 G1（`WAITING_GATE`），換對的核准者可再送。規則與參考驗證器的 `E-GATE-APPROVER`、`E-GATE-APPROVER-ENG`、`E-GATE-ROLES`、`E-GATE-SOD` 相同，驗證器仍會事後再查一次。
  - **G3–G5 的核准者也在決定當下檢查**（2026-12-18）：`decide_gate` 只認 run 最後一次 G0b `VERIFIED` 時釘住的 ROE（設定目錄的 `roe.yaml` 雜湊必須等於 `roe_ref`；沒有、失敗或被換過 → 拒絕）。核准者的 `(person_id, 金鑰指紋)` 必須在該 ROE 的 `signatories` 或 `gate_approvers` 中；金鑰、角色、多角色的規則與 G1／G2 相同；必要角色 G3 為 `security_reviewer` 加 `app_owner`、G4／G5 為 `security_reviewer`；G4 的核准者必須是 run 的發起者，G5 的不得是；`assurance_profile: full` 時 G5 需要兩位不同的 `security_reviewer`。對應驗證器的 `E-GATE-ROE-APPROVER`、`E-G4-INITIATOR`、`E-G5-INITIATOR`、`E-G5-TWO-PERSON`。「什麼時候」見下一條。
  - **G1–G5 的時間在決定當下檢查**（2026-12-18）：兩個 writer 以它們寫進 `gate_opened`、`gate_decision` 的 `opened_at`、`at`（驗證器量的正是這兩個事件的時間）在寫入之前檢查：開啟不晚於決定（`E-GATE-TIME`）；決定在委任效期內（`E-GATE-ENGAGEMENT`）；G3–G5 的決定在 G0b 釘住的 ROE 效期內（`E-GATE-ROE-VALIDITY`）；G1–G4 的決定不晚於開啟加逾時時數（委任的 `gate_timeouts_hours`，沒有就用 toolkit 的；都沒有就不限；`E-GATE-TIMEOUT`）；G5 的開啟與決定都在 ROE 時間窗內，且早於「開啟所在時間窗的結束」與「開啟加 G5 逾時（預設 24 小時）」兩者中較早者（`E-G5-WINDOW`）。不符時與核准者的問題一起列在同一個 `ValueError`。**開啟時間**（2026-12-18，#249）：關卡以它的 `gate_opened` 事件開啟（`gates.writer.open_gate`；逐步指令 `gate open`；圖在 run 停在 G1 時寫入，與 G0a 的決定落在同一秒時記為晚一秒，`E-GATE-ORDER`），兩個 writer 以這個事件的時間量逾時並寫進紀錄的 `opened_at`；同一個關卡紀錄識別碼已開啟時不重寫，已決定的不能再開啟。稽核紀錄寫入後無法更正，所以開啟（`open_gate`，或決定時隱含的開啟）在寫入前拒絕：run 不是 `RUNNING`／`WAITING_GATE`（`E-AUDIT-TAIL`）；時間早於紀錄的最後一個事件（`E-AUDIT-TS`）；沒有嚴格早於它的 `VERIFIED` G0a 決定（`E-GATE-ORDER`）；同一個關卡已有另一個開啟而未決定的識別碼（驗證器以決定前最後一個 `gate_opened` 量時間，`E-GATE-OPENED`；先開啟的那一輪以 `REJECTED`／`NEEDS_INFO` 決定後即可開下一輪）。**G5 依 S2 job 開啟**（2026-12-19，#255）：G5 的 `gate_opened` 帶 `job_id`（驗證器找的是同一關卡、同一個 job 的開啟事件），`open_gate`／`gate open` 的 G5 必須給 `job_id`，其他關卡不能給；同一個識別碼已為另一個 job 開啟時，不再為這個 job 開啟或決定；「一次只開一輪」對 G5 以 job 為單位，不同 job 的 G5 可以同時開著。修正前寫入、不帶 `job_id` 的 G5 開啟事件無法更正，驗證器對它們的決定仍報 `E-GATE-OPENED`。沒有先開啟的關卡（直接 `gate approve`）在決定當下開啟，逾時量不到——系統無從得知它何時開啟。
  - **G5 指向的 G4、輪數與抽查推翻後的升級也在寫入前檢查**（2026-12-22，#250）：
    - **保存關卡紀錄**：writer 在寫入關卡的決定與錨點**之前**，把完整的關卡紀錄存成稽核紀錄旁的 `gates/<run_id>/<gate_record_id>.json`（`gates.writer.keep_gate_record`，原子寫入）。
      - 先存再錨定：存檔失敗時什麼都沒決定，可以重做；Z3 拒簽時留下的檔案不會被讀，因為稽核紀錄沒有釘住它的雜湊。若反過來，決定已錨定而紀錄沒存成，這個 run 之後的 G5 都會被拒。
      - 依 run 分資料夾：逐步指令的 `--audit-log` 可以是任何路徑，幾個 run 的稽核紀錄可能放在同一個資料夾，而關卡紀錄識別碼只在 run 內唯一。
      - 讀回時，內容雜湊必須等於稽核紀錄中那個 `gate_decision` 的 `gate_record_sha256`，否則不採用。
      - **#250 之前決定的 G4** 沒有保存的紀錄，G5 會被拒（「is not kept」）。以原本的參數重做那一步（`gate approve --gate G4`，不帶 `--at`，取稽核紀錄中的決定時間，#269），會存下同一份紀錄；稽核紀錄不再寫入，run 紀錄的 `gate_records` 也不會重複列出（重做時同一個識別碼已列出就不再加入）。
    - **`E-G5-G4`**（`gates.writer.g5_g4_problems`，規則同 `checks_gates.g5_g4_link`）：
      - `g4_gate_record_id` 是本 run 稽核紀錄中決定過的 G4，而且在 G5 開啟時或之前決定；
      - 它是 G5 開啟時最新的 G4 決定，而且是 accept；
      - G4 與 G5 的核准者沒有同一人。
      「最新」的對象：run 紀錄 `jobs` 中這個 job 的 `testcase_id`，依它找 G4 的逐項決定（同驗證器）。#295 起沒有退路：job 不在 run 紀錄就沒有測試案例可找，G5 被拒（見下一條）。#250 原本在沒有 job 時改看本 run 最新、`APPROVED` 的 G4，驗證器從不接受。
    - **抽查推翻後的升級**（`gates.writer.g5_escalation`，規則同 `checks_gates.g5_escalation`）：writer 讀其他 run 的稽核紀錄，來源有兩處：圖的 `<state>/runs/*/audit.jsonl`（與本 run 的資料夾同一層），以及本 run 稽核紀錄所在資料夾裡的 `*.jsonl`（逐步指令把各 run 的紀錄放在同一個資料夾時）。放在其他地方的紀錄讀不到，這時仍只由驗證器檢查。同一委任的另一個 run 若有已錨定、收件時間早於本 run 第一筆事件的 `spot_check_result`（`item_kind: g5`、`outcome: overturned`），`team` 的 G5 也要兩位不同的 `security_reviewer`（`E-G5-TWO-PERSON`）。
    - **輪數**（`gates.writer.round_problems`，`E-GATE-ROUND`）：每份關卡紀錄在 `_decide` 寫入前檢查 1 ≤ `round` ≤ 上限（G1、G3 3 輪，G4 2 輪，其他 1 輪；`GATE_MAX_ROUNDS` 與驗證器的同名常數由測試確認相同）。執行期目前只寫 `round: 1`，沒有重新起草，所以這項檢查不會由執行期觸發，只是防護。
    - 不符時與核准者、時間的問題一起列在同一個 `ValueError`，什麼都不寫（結束碼 3）。
    - 順帶修正：run 紀錄 `gate_records` 的 G5 項目原本一律寫 `job_id: null`，驗證器報 `E-DERIVED`；現在寫入關卡紀錄的 `job_id`。
  - **G3／G4 逐項決定，S2 job 先登記在 run 紀錄，G5 決定那個 job**（2026-12-22，#295）：
    - **G3／G4**（`gates.decide.decide_gate` 的 `items`，CLI `gate approve --item`，可重複）：決定所列的 threat（G3）或 testcase（G4）檔（`--root` 底下的路徑，各以其 schema 驗過），每個一筆決定，`item_sha256` 是它在關卡上呈現的雜湊（`approval_hash`），關卡的 `artifact.sha256` 是這些項目的集合摘要（`set_digest`），規則同驗證器的 `derive.gate_artifact`／`item_hash`。G3／G4／G5 不再收 `--subject`；G2 起初仍收，#363 起也改為逐項（見下）。
      - 沒有 `--decisions` 時，整關結果只能是 `APPROVED`（每項 accept）或 `REJECTED`（每項 reject）。有決定檔時逐項依決定檔（`gates.decisions.validate_decisions`，沒列到的項目視為 accept），整關結果依驗證器的規則推出（`checks_gates`，`E-GATE-OUTCOME`）：
        - 只有 accept → `APPROVED`；
        - 只有 reject → `REJECTED`；
        - 其他情況（含 `needs_info`）→ `PARTIALLY_APPROVED`。
        明給的結果與決定檔推出的不同時拒絕，什麼都不寫。
      - **G4 的每個測試案例，其 threat 必須在本 run 某次 G3 有 accept**（`gates.writer.g4_threat_problems`，規則同驗證器的 `E-RUN-G3`，讀稽核紀錄釘住、未 `EXPIRED` 的 G3 紀錄）。不符時與核准者的問題一起拒絕，什麼都不寫：G4 會把它決定的測試案例都列入 `testcase_ids`，寫下後驗證器就會報 `E-RUN-G3`。
      - G3 之後 run 紀錄的 `threat_model_ref` 是它的 artifact。G4 之後（`gates.writer.note_g4_decision`）：`testcase_ids` 併入它決定的測試案例；`approved_testcase_ids` 依稽核紀錄釘住的 G4 紀錄，取每個測試案例最新一次決定為 accept 者（同 `derive.g4_state`）；`artifact_hashes` 是每個測試案例最後一次在 G4 呈現的雜湊；`testplan_ref` 是它們的集合摘要。
    - **登記 job**（`runs.jobs.plan_job`，CLI `run plan-job --root --run --job-id --testcase --target [--inventory]`）：在 run 紀錄的 `jobs` 加入一個 job；S2 為 `AWAITING_G5`，S0／S1 為 `PENDING`，其他欄位為 null／false。以下情況拒絕，什麼都不寫（結束碼 3）：
      - run 不是 `RUNNING`／`WAITING_GATE`；
      - 同一個 `job_id` 已登記；
      - 測試案例不是 G4 現在核准的，或自 G4 後內容變了（`approval_hash` 不等於 `artifact_hashes`）；
      - target 不是測試案例的 `target_ids` 之一；
      - B3（`nodes.validate_b3_artifact`，讀 G0b 驗過的 `roe.yaml`、設定目錄的 `tools.yaml`、G0b 釘住的 seed manifest，以及給了的 W0 盤點）拒絕這個測試案例；
      - 給了 `--inventory`，但它不是 W0 為本 run 釘住的盤點（以 schema 驗過，內容雜湊必須等於 `inventory_ref`；run 沒有 `inventory_ref` 時也拒絕）。B3 的已證實讀取與 #236 的 ROE 規則都依盤點而定，不能換成任意檔案；
      - 測試案例自填的 `safety_class_computed` 不是 B3 算出的等級（驗證器比對兩者，`E-RUN-JOB`）。
      不寫稽核事件：`sandbox_job_start` 是 B4 執行 job 時的事件。
    - **G5**（`gates.writer.g5_job_problems`，`E-G5-JOB`）：`open_gate` 與 `decide_gate` 開 G5 前，要求 `job_id` 是 run 紀錄中 `AWAITING_G5` 的 S2 job，而且沒有被另一個 G5 決定過；同一個 G5 重做（#269）不在此限。G5 紀錄的決定項目是 job 的測試案例（`item_sha256` 取 `artifact_hashes`），artifact 是 `content_hash({job_id, testcase_sha256})`，同驗證器。決定後（`note_g5_decision`）：`APPROVED` → job 的 `g5_record_id` 是這個 G5，仍為 `AWAITING_G5` 等 B4；`REJECTED` → `SKIPPED`、`skip_reason: g5_rejected`；`NEEDS_INFO` 不改。
    - **threat 的 `review`**（#298，2026-12-23）：G3 紀錄錨定之後，`decide_gate` 改寫每個決定到的 threat 檔的 `review`：accept 寫 `ACCEPTED`，reject／over_cap 寫 `REJECTED`，其他寫 `NEEDS_INFO`；`gate_record_id` 寫該 G3（有 `carried_from` 時寫來源紀錄），檔案格式（JSON／YAML）不變（`E-TRACE-THREAT-REVIEW`）。`review` 不在核准雜湊內，所以 G3 的 `item_sha256` 與 artifact 不受影響。被拒絕的 G3 不改動任何 threat 檔。同一 threat 被兩次 G3 決定時，檔案只記錄較晚的那次。
    - **目標的所有權驗證與還原演練**（`runs.target_checks`，#302；CLI `run ownership-check --batch-id … [--target …]`、`run restore-drill --drill-id …`，兩者都要 `--root --run --audit-log --z3-key --anchor-state --out`，演練另要 `--job-ledger`）：B4 執行 job 之前需要的兩種紀錄。
      - 碰目標的部分是兩個介面：`OwnershipVerifier`（逐目標驗證，方法一律取自 ROE）與 `DrillDriver`（快照、修改一筆種子資料、還原、checksum）。`DrillDriver` 的實作是 `snapshot.logical_dump`（#317，見下方「整庫快照與還原」）：先把使用中的 seed manifest 與 ROE 簽署的 hash 比對，再檢查能不能復原、資料庫是不是我們的；任何一項不過就以結束碼 3 拒絕，不碰資料庫，什麼都不寫。
      - **`OwnershipVerifier` 的實作**（`runs.ownership`，#312）：目前有 `well_known_path`（只限本地的 http 目標）與 `db_comment`（只限本地的 PostgreSQL，見下一項）；其他兩種方法還不能檢查。`well_known_path` 讀取 `/.well-known/vibecheck-<engagement id>.txt`，去掉頭尾空白後必須與 token 完全相同；狀態碼不是 200、任何轉址、超過 4 KiB、10 秒內沒有完整回應，都是失敗。每個目標用一個自己的 per-job 代理（§11.7），白名單只有這一個請求；這不是 job，所以租約放在用完即刪的暫存帳本。token 至少 32 個字元，由 `token_ref` 到 `VIBECHECK_Z3_SECRET_STORE` 查得；結果、紀錄與錯誤訊息都不含 token 與目標回應的內容。缺少該變數或 `VIBECHECK_SCOPE_PROXY_PYTHON`，或機密檔不能用時，以結束碼 3 拒絕。
      - **`db_comment`**（#314）：以 ROE `db_access` 的唯讀 oracle 憑證讀取資料庫註解，去掉頭尾空白後必須與 token 完全相同。經 `snapshot.local_postgres` 執行 `psql`，直接連到本機，不經 Scope Proxy。端點沒有程式回應、註解不符是驗證失敗；憑證登入不了、沒有 `psql`、不是本地端點，或 `db_access` 指的是別的目標，都是無法檢查。
      - **無法檢查不等於驗證失敗**（#312）：失敗會讓該目標的 job 永久略過（`ownership_failed`），所以原因不在目標時（方法尚未實作、不是本地 http 目標、路徑被 ROE 排除、token 找不到或太弱、代理無法啟動或自行結束、run 已停止），驗證器丟 `CannotCheck`，整批以結束碼 3 拒絕，不留結果、事件與 `--out`。不碰目標就能知道的原因，會在詢問任何目標之前全部列出；可以用 `--target` 只選能檢查的目標。目標沒有回應、逾時或答錯仍是驗證失敗。代理的紀錄只採計自己那個請求的行，因為本機的任何程式都連得到代理的連接埠。
      - 碰目標之前先檢查，任一項不符就以結束碼 3 拒絕：run 為 `RUNNING` 或 `WAITING_GATE`；ROE 是最後一次 G0b 驗過的那一份，`run_resume` 之後要有新的 `VERIFIED` G0b；時間在 ROE 有效期間與時間窗內、不早於稽核紀錄最後一行；沒有別的錨點請求在送簽中；稽核紀錄最後的錨點是 Z3 為這個 run 最後簽的那一個（以 `signed_time` 查詢；被截短的紀錄仍驗得過，但少掉的行可能說明目標已被改動，PR #320）。演練在這些檢查之後才詢問驅動程式。還原演練另外要求 ROE 有 `db_access`，且該資料庫目標在最後一次 `VERIFIED` 的 G0b 之後，最近一次所有權驗證為 `ok`（新的 ROE 可以把同一個目標 ID 換到別的端點，所以先前的驗證不算數）。
      - `ownership_check` 事件與錨點一次寫入，再附加到 `ownership_results`；G0b 驗過 ROE 之後的第一批是 `B0`，其餘是 `B4`。單一目標驗證失敗、驗證器丟 `CannotCheck` 以外的例外或回傳不合格式的內容時，該目標記 `ok: false`，其他目標照做；CNAME 鏈指向 ROE 沒有宣告的共享平台時，不論驗證器結果都記 `ok: false`（§11.9）。
      - 還原演練寫入 `restore_drill` 事件與錨點，再設定 `restore_drill_ref`（一律是稽核紀錄中最後一次演練，重做較舊的演練不會改回去）；失敗的演練同樣記錄，`ok` 為 false。快照沒有傳回參照（非空白字串）時不修改資料。嘗試修改之後任何一步失敗，都會再還原一次，並在結果的 `detail` 與 `restored` 寫明資料是否已還原：只有沒有嘗試修改，或看過 checksum 因修改而改變、之後又回到原值，`restored` 才是 true。演練從快照前到確定還原為止持有該資料庫的排他租約（見下方「還原範圍的排他權」）。
      - 結果由 Z3 金鑰簽署（網域 `vibecheck/ownership_result/v1`、`vibecheck/restore_drill/v1`），`signed_result_ref`／`restore_drill_ref` 是整份簽署結果的 hash。碰目標之前先建立 `--out`，內容是「已開始」的記錄；建立不了就拒絕，不碰目標。結果寫入 `--out` 取代那份記錄，再寫稽核紀錄與 run 紀錄。
        - 結果寫入之後才中斷：以同一個 `--out` 重做，沿用已簽的結果，不再碰目標。
        - 還沒修改資料就被拒絕或以 Ctrl-C 中斷的演練：移除「已開始」的記錄並釋放租約，不寫稽核紀錄，可以用同一個代號重做。
        - 其他在結果寫入之前的中斷：`--out` 只有「已開始」的記錄，重做會被拒絕。要由人確認目標（演練則是資料）的狀態，再換一個代號與 `--out`。
        - `checked_at` 是檢查開始的時間。事件時間通常與它相同；期間稽核紀錄有別的行時，取最後一行的時間（`E-AUDIT-TS`）。檢查之後 run 已經 resume 的所有權結果不再記錄，要重新檢查。
      - 有目標未通過或演練失敗時，紀錄照寫，結束碼為 4。
    - **執行 B4 job**（`runs.execute_job`，#303；CLI `run execute-job --root --run --audit-log --z3-key --anchor-state --job-ledger --job-id --testcase --out`）：推進一個已登記的 job，寫入事件、testresult 與 run 紀錄。
      - 碰目標的部分是兩個介面：`Executor`（讀 build ID、執行 job）與 `TargetState`（快照、還原、checksum、建立與重置種子）。兩者的實作見下兩項。這個環境無法復原目標時（缺少設定、腳本、憑證或快照工具不能用），會寫入的 job 與 S2 job 在碰目標之前以結束碼 3 拒絕，什麼都不寫；已經開始、還欠還原的 job 也拒絕，不會被略過，要用原來的環境完成。沒有設定 `VIBECHECK_SCOPE_PROXY_PYTHON` 時沒有執行器，同樣以結束碼 3 拒絕。沒有 `--at`：事件一律用各步驟的實際時間。
      - **執行器**（`executor.http_executor`，#314）：執行 adapter 為 `http:request` 的 S0 與 S1 job（`playwright:api` 的宣告式 job 也由它執行，請求改由工具容器送出，見 §11.7，#318），只限本地的 http 目標；格式見 [04 §4.2](04-threat-to-testcase.md#42-adapter-與-oracle-語意)。
        - 每個 job 一個 per-job 代理（§11.7），測試請求全部經過它；`request_count` 與 `request_log_sha256` 取自代理的紀錄，紀錄檔放在稽核紀錄旁的 `request-logs/`（權限 0700）。build ID、延遲基準與健康檢查走另一個代理，不計入測試案例的請求數；它們與測試請求一樣受租約與停止檔約束。
        - 先跑全部對照，任一個不是 `PASS` 就不送測試請求。每次試驗的 `fail_when` 與 `pass_when` 都成立或都不成立時沒有判定，結果不會是 `PASS`；已達 `fail_k_min` 的 `FAIL` 不受影響。
        - 代理拒絕請求的 403、目標沒有回應時代理自己的 502，都不當成目標的回應；是誰回的由請求紀錄判斷，而且只採計自己的請求。自己的請求被代理擋下，或代理自行結束 → job 沒有完成。
        - 速率是測試案例與 ROE `per_host_rps` 的較小值，收到 429 停止條件後減半。等待期間照樣檢查租約、停止檔、截止時間與健康檢查。
        - 每個目標的停止條件（03 §7.3）：門檻是 `toolkit.yaml` 的預設加上 ROE 的覆寫。job 層級（PII、被擋的回應）只結束該 job；run 層級另寫 `stop_condition` 事件，**同一個 run 之後的 job 一律拒絕**，直到從 `STOPPED` resume（#307 尚未實作，所以目前只能中止該 run）；該次指令的結束碼為 4。停止之前已證明的 `FAIL` 保留，否則結果為 `STOPPED`，對照未全過則為 `INVALID`。
        - 延遲基準：job 的請求數達到 `min_window_requests` 時，開始前對每個目標讀 5 次；更小的 job 只受絕對上限約束。讀的是 job 自己的 GET 對照請求（含標頭），不是 build ID 的路徑；沒有 GET 對照，或沒有得到回應時，只用絕對上限。3 倍基準的上限至少是 300 ms。
        - **跨 job 計數**：停止條件屬於目標，不屬於 job。job 結束時把時間窗內的樣本（時間、種類、延遲，每個目標最多 200 筆）、連續 5xx、429 與健康檢查的失敗次數寫進 `sandbox_job_end` 的 `stop_state`，只有數字，沒有回應內容；下一個 job 接著算，只採信有自己錨點的最後一行，從 `STOPPED` resume 後重新開始。健康檢查跨 job 仍是每 `health_interval_seconds` 一次。限制：中途失敗（`INTERRUPTED`）的 job 沒有這一行，它的樣本不計入。
        - `build_identity.path` 可以帶 query；含 `#`、空白或非 ASCII 字元則執行前拒絕。
        - `health_url` 必須在 ROE 的本地目標上，而且不在排除路徑內，否則執行前拒絕。那個目標也必須在這一批通過所有權驗證；沒有驗證或驗證失敗就拒絕，什麼都不送。
        - **唯讀的證明**：S0 的等級由 G4 簽過，代表 B3 已證明白名單都是讀取；S1 只採信 ROE 所簽的 seed manifest（`read_only_endpoints`）。
        - 結果、訊息與紀錄只有請求代號、狀態碼與條件是否成立，不含回應內容。
        - **重播**（replay，#361；規則見 [04 §4.4](04-threat-to-testcase.md#44-機率型測試的次數與上界)）：確定性測試得到 `FAIL` 之後，在同一個 `run execute-job` 內重播 `trials.replay_n` 次，`replays`、`replay_k` 寫進同一份結果。
            - 一次重播是整個 job 再跑一次：setup、對照、試驗都重跑。那一次的結果是 `FAIL` 才算重現；對照沒過、沒有判定都不算（`replay_k` 不加）。
            - 每次重播有自己的 Scope Proxy 入口與請求紀錄。請求上限是 `rate_limit.max_requests_per_trial`，沒有宣告時是 `max_requests`（與 `safety.request_budget` 相同，所以 ROE 的 S1 上限仍是 job 加重播的上界）；不計入本 job 的 `max_requests`。白名單、期限、租約與速率都和本 job 相同。上限不夠一次重播用的測試案例，執行前就拒絕。
            - 會寫入的 job 在每次重播前重置種子（S2 還原快照並核對），不論 seed manifest 的 `reseed_per_trial`；重置失敗時 job 沒有結果。
            - 全有或全無：任一次重播被停止條件、時間窗或 proxy 擋下，`replays` 與 `replay_k` 都是 0（`E-RESULT-TRIALS`），第一批的 `FAIL` 保留；kill switch 或租約失效時 job 沒有結果。
            - 結果的 `request_count` 與 `request_log_sha256` 是第一批的；每次重播的請求紀錄 hash 記在 `sandbox_job_end` 的 `payload_refs`（接在第一批之後）。觀察紀錄對每次重播只有一行結論。
            - 不重播：`trials.sampling: sampled`、`multi_turn`、記錄 `target_model` 的測試（機率型的重播留待 LLM 執行器），以及 `replay_n: 0`。setup 建立的物件每次重播各建一次，殘留清理見 #342。
        - 限制：兩個 run 同時測同一個目標時，速率不合併計算。
      - **種子的建立與重置**（`snapshot.local_postgres`，#314）：會寫入的 S1 與 S2 job 使用，只限本地的 PostgreSQL 14 以上，`reset.method` 必須是 `seed_script`。需要 `psql` 15 以上（更早的版本只印出最後一個查詢的結果，所以拒絕）、`VIBECHECK_Z3_SECRET_STORE` 與 `VIBECHECK_Z3_SQL_DIR`（§5.3）。
        - 憑證格式為 `postgresql://user:password@host:port/database`；主機與連接埠必須等於 ROE 的 `db_access.endpoint`。腳本以 `snapshot_credential_ref` 執行，核對以 `oracle_readonly_credential_ref` 執行（唯讀交易）；兩者必須連到同一個資料庫。`snapshot_credential_ref` 的帳號不可以是超級使用者，也只應有腳本需要的權限：擁有種子資料表的應用程式可以在表上放觸發程序（trigger），腳本寫入時會以這個帳號的權限執行；程式不檢查這一點。`exclusions.hosts` 列了 `localhost`、`127.0.0.1` 或 `::1` 任何一個，三個名稱都拒絕。
        - 資料庫目標也必須在這一批通過所有權驗證；ROE 沒有 `db_access` 就拒絕。寫入之前以現在的憑證再核對一次資料庫註解：驗證之後憑證可能改指別的資料庫。不符或查不到 → 結束碼 3，什麼都不寫。
        - **建立**：job 開始之前執行腳本、記下指紋，再執行一次。種子的 ID 必須是其資料表的主鍵值；主鍵必須只有一欄，否則無法判斷種子是否存在。兩次指紋不同、少了任何一個種子，或腳本出錯 → `SKIPPED`（`seed_setup_failed`），不寫 `sandbox_job_start`。
        - **重置**：job 結束後（包括失敗與中止）執行腳本，指紋必須與建立時相同，否則 `seed_reset_failed`。`reseed_per_trial: true` 時每次試驗之前也重置並核對；停止條件成立或時間窗結束之後不再重置，以免失敗的重置蓋掉停止紀錄。重置前先檢查租約與停止檔，失敗則 job 沒有完成。
        - **指紋**：`oracle_tables` 與種子所在的表中，任一欄等於種子 ID 的每一列，加上 `verify_query_id` 的查詢結果，取 sha256。只保存 hash。應用程式在這些表新增含種子 ID 的列（例如呼叫紀錄）時，腳本也要清掉它們。
        - 腳本以 `psql -c` 整份交給伺服器，前面固定加上一段 SQL，所以其中的 psql 指令（`\!`）不會執行；除非腳本自己提交，否則是同一個交易。憑證只經環境變數傳遞，不在命令列。錯誤只留 SQLSTATE。每個敘述最多 30 秒，整份最多 60 秒；逾時就結束該連線在伺服器上的工作。SQL 超過本機單一指令的長度上限（Linux 131,071 位元組；Windows 整行 32,766 字元）時，在碰資料庫之前拒絕。
        - 進度檔記下資料庫、種子與腳本的 hash（只有參照，沒有憑證），中斷後依此復原，不受之後改過的 ROE 或 manifest 影響。
        - 限制：腳本的結果要固定（例如不能寫入目前時間）；最大 100 KB（Windows 約 32 KB）；內容在執行期間會出現在本機的行程列表，所以只能放合成資料。不含種子 ID 的列若有改變，只有 `verify_query_id` 查得到時才會發現。逾時而沒有回應的寫入若在重置之後才生效，不會被發現。不寫入的 job 不會建立種子。
      - **以資料庫狀態判定**（`state` 條件，#349；格式見 [04 §4.2](04-threat-to-testcase.md#42-adapter-與-oracle-語意)）：會寫入的 job 的條件可以看「這個請求前後，測試案例的 oracle 查詢結果有沒有變」。
        - 查詢是 seed manifest `oracle_queries` 的一項（隨 ROE 簽署），測試案例以 `oracle_query_sha256` 綁定（G4 核准）；SQL 檔放在 `VIBECHECK_Z3_SQL_DIR`，檔名是它的 hash，執行前核對內容。
        - 以 `oracle_readonly_credential_ref` 在唯讀交易裡執行，用 `PREPARE`／`EXECUTE` 帶入參數（種子的 ID 或宣告的常數）。`returns: count` 必須答一個整數。回到執行器的只有結果的 sha256；結果本身、SQL 的輸出都不進紀錄、結果與錯誤訊息（錯誤只留 SQLSTATE）。
        - 執行器經 `JobStep.state_of` 取得這個 hash，自己不接觸憑證與 SQL。查詢前先確認 job 的租約仍有效、run 沒有被停止、測試時段未結束。
        - 沿用會寫入的 job 的所有檢查：資料庫所有權（`db_comment`）、排他租約、搜尋路徑檢查（查詢當下再檢查一次）。另外拒絕以超級使用者當 oracle 帳號來執行測試案例的查詢。
        - 不寫入的 job 用到 `state` 條件時拒絕：這些檢查只對會寫入的 job 做。
        - SQL 檔的檢查只在 job 開始前做（`refusal`）；中斷後還原目標時不檢查（`cannot_restore`），還原用不到這個查詢。
        - 限制：程式不解析 SQL 來證明它只讀 `oracle_tables`；靠的是簽署與 hash 綁定、唯讀交易，以及 oracle 帳號的權限（基礎設施擁有者負責，[03 §7.6](03-system-architecture.md#76-db-快照種子資料與-oracle-唯讀存取)）。
      - **整庫快照與還原**（`snapshot.logical_dump`，#317）：S2 job 與還原演練使用，只限本地的 PostgreSQL。ROE 的 `snapshot_method` 必須是 `logical_dump`（`provider_api` 拒絕）。除了種子需要的設定，還要 `pg_dump`、`pg_restore`（主版本不低於伺服器）與 `VIBECHECK_Z3_SNAPSHOT_DIR`（§5.3）。
        - **快照**：以 `snapshot_credential_ref` 執行 `pg_dump` 自訂格式，寫成只有執行者能讀的檔案；參照是檔案的 sha256。**還原**：先核對 hash，再以單一交易執行 `pg_restore`，任何錯誤都整個退回。擴充套件（extension）本身、它所在的 schema 與它的設定資料表不還原，因為多數屬於超級使用者；這些內容若有改變，由 checksum 發現。快照帳號有預設權限（`ALTER DEFAULT PRIVILEGES`）時拒絕快照：重建的資料表會多出這些權限，應用程式可能讀到原本不能讀的資料。
        - **checksum**：整庫 SQL 傾印的 sha256，涵蓋結構、所有資料列、序列與權限。還原不會移除快照之後新增的物件，但 checksum 會不同，所以記成還原失敗。快照前後各算一次，相同才採用；不同就刪除該快照重試，最多 3 次。仍不同時不開始：job 記 `no_snapshot`，演練以結束碼 3 拒絕，不記成失敗的演練。
        - **S2 的順序**：先建立種子（會寫入的 job）、再算 checksum 與快照；結束後還原、核對，最後重置種子並核對指紋。`reseed_per_trial: true` 時，每次試驗前還原這份快照並核對，而不是只跑重置腳本：S2 會改變腳本不處理的資料。
        - **其他寫入者**：連到這個資料庫的其他連線，以及未完成的兩階段交易（prepared transaction）。只有 ROE `db_access.application_roles` 列出的帳號是預期的連線；沒有填時，任何其他連線都算。這份清單不能包含 `snapshot_credential_ref` 的帳號。
        - **還原演練**的修改：刪除一個種子；沒有一個存在或刪得掉時，改變一個種子資料表的註解（`COMMENT ON TABLE`）。
        - **快照檔**含整個資料庫的內容，而且沒有加密。還原並核對成功後刪除；還原失敗時保留，供人工復原。參照沒能存下，或演練在修改之前中斷時，檔案立即刪除，資料庫沒有改變，所以不還原，也不鎖住；演練在修改之後中斷時，錯誤訊息會寫出參照。程序在記下參照之前當掉，或收尾時沒有設定資料庫環境，檔案也會留下，要由人刪除。刪除失敗時 job 不收尾，同一個指令會再試一次。
        - **資料庫裡的函式不能冒用我們的帳號**（#317 資安審查，CVE-2018-1058 同類）：受測應用程式的帳號若能在搜尋路徑（`search_path`）上的 schema 建立物件，就能放一個參數型別更吻合的同名函式或運算子，讓它以快照帳號或 oracle 帳號的身分執行。所以：
          - 本工具自己產生的 SQL 一律以 `pg_catalog` 為搜尋路徑的第一個 schema，函式與運算子的參數都是內建版本的確切型別；做不到時寫明 `pg_catalog.`。
          - 種子重置腳本由基礎設施擁有者簽署，內容不改，維持帳號原本的搜尋路徑（腳本可能建立資料表）。因此出現下列任一情況，會寫入的 job、S2 與還原演練就拒絕：(a) 其他可登入、非超級使用者的帳號能在兩個憑證的搜尋路徑上任何一個 schema 建立物件，解法是 `REVOKE CREATE ON SCHEMA <名稱> FROM <帳號>`（PostgreSQL 14 以前還要 `FROM PUBLIC`）；(b) 這些 schema 裡已有其他非超級使用者帳號擁有的函式或運算子——撤銷權限不會移除已經建立的物件，要移除或改由快照帳號擁有；(c) 搜尋路徑上有還不存在的 schema（預設路徑以 `"$user"` 開頭），而其他帳號有資料庫的 `CREATE` 權限。(d) 資料庫裡（各連線自己的暫存資料表除外）有資料表、分割表、檢視、具體化檢視或外部表屬於其他非超級使用者帳號——擁有者可以在上面加觸發程序（trigger），而觸發程序以寫入者的身分執行，函式可以放在任何 schema（#329）；要改由快照帳號擁有（`ALTER TABLE … OWNER TO …`）；(e) 其他帳號對某張資料表有 `TRIGGER` 權限（`REVOKE TRIGGER ON … FROM …`）；(f) 某個觸發程序呼叫的函式屬於其他帳號。也就是說，「快照帳號擁有資料庫裡的資料表」現在由程式檢查，不只是文件上的要求。帳號「能做什麼」包含它所屬的每個角色能做的事，不論是否繼承該角色的權限——不繼承的成員仍能 `SET ROLE` 成為它。對 oracle 帳號檢查時，快照帳號擁有的物件視為可信。(g) 資料庫裡任何物件（欄位預設值、產生欄位、條件約束、索引、檢視、資料列政策、觸發程序、domain、運算子、聚合函式、函式本體等）依賴的函式屬於其他帳號，不論放在哪個 schema（#331）；要改由快照帳號擁有，或移除引用。該帳號自己的函式與運算子互相依賴不算。尚未涵蓋：資料庫不記錄依賴關係的引用，例如以字串寫成的函式本體裡的呼叫（這類呼叫依搜尋路徑解析，已由 (a)～(c) 涵蓋，寫明 schema 的除外）。
          - 腳本執行的當下，在同一個連線再檢查一次；不通過就不執行腳本（SQLSTATE `VC001`）。oracle 帳號讀取種子、執行驗證查詢的當下也一樣（#332）：不通過就不查詢，種子視為沒有核對。
          - 中斷的 job 重新執行、要把目標還原時，只檢查「能不能還原」（`cannot_restore`），不套用上面這些「能不能開始」的檢查：資料庫已被改動，必須還原。
          - S2 與還原演練拒絕超級使用者當快照帳號：任何漏網的路徑都會擴大到資料庫主機。要改用擁有所有物件的一般帳號。只重置種子的 S1 不受這項限制。
        - 每個工具最多執行 10 分鐘，逾時就結束它在伺服器上的工作。密碼只經環境變數傳遞；錯誤只留不含資料值的固定片語或結束碼。
        - 限制：快照帳號必須擁有所有物件，否則演練就會失敗，S2 不會開始；其他人透過同一個應用程式寫入的資料會被還原蓋掉而無法發現；持續寫入資料庫的應用程式不能跑 S2，還原後到核對完成之前的寫入也會被記成還原失敗；沒有關閉交易的應用程式連線會讓還原逾時；資料庫以外的效果（寄信、webhook）無法還原。
      - 順序：S2 先建立種子，再依序為 `snapshot_created` → `sandbox_job_start` → 執行 → `sandbox_job_end` → `snapshot_restored`／`restore_failed`；S0／S1 沒有快照與還原。會寫入的 S1 在 `sandbox_job_start` 之前建立種子，結束後重置；沒有證實是讀取的 GET 也算寫入，多重置一次無害。
      - **拒絕**（結束碼 3，不碰目標、不寫入）：run 不是 `RUNNING`；`kill_switch` 為 true，或 run 已中止（稽核紀錄有 `kill_switch` 事件、紀錄中的狀態不是 `RUNNING`，或稽核紀錄旁有 `run abort` 寫的 `kill_switch.json`；送出 job 前再查一次，此時中止就不執行並還原目標）；測試案例是 `MANUAL` 或沒有 `artifact_sha256`；job 已不在 `PENDING`／`AWAITING_G5`；另一個 job 還沒收尾；ROE 不是最後一次 G0b 驗過的那份，或以現在的金鑰登錄重驗不過，或不在有效期與時間窗內；測試案例不是 G4 現在核准的內容；所有權沒驗過、全部失敗或已超過本批；S2 沒有 `APPROVED` 的 G5、G5 之後測試案例換過、已離開 G5 決定時的時間窗、沒有還原演練或演練超過 `restore_drill_interval_days`。
      - **狀態目錄不可信**（PR #308 資安審查）：能寫入 run 紀錄與稽核紀錄、但沒有金鑰的人，不能讓 job 執行。
        - 整份稽核紀錄先以 `audit.trust.verified_log` 驗證；驗不過 → 結束碼 8，不碰目標、不寫入。
        - 讓 job 可以執行的行（所有權通過、演練成功、快照已還原、resume 回到 `RUNNING`、G0b／G4／G5 的決定）必須有**自己的錨點**：緊接的下一行是同一步驟的錨點（`reason` 與 `idempotency_key`）。只被後來的錨點涵蓋不算，因為 Z3 副簽時分辨不出偽造的系統行。阻止執行的行（中止、停止條件、檢查失敗、種子重置失敗、已開始的 job）不論有沒有錨點都算數。
        - 不採信 run 紀錄的授權欄位：測試案例的核准與 hash 取自紀錄所釘的 G4 GateRecord，並驗證 `security_reviewer` 的簽章；job 的 `safety_class` 必須等於該測試案例的 `safety_class_computed`；`roe_ref` 必須是最後一次 G0b 驗過的 ROE；`repo_commit` 必須等於 `run_created` 的 commit；job 是否已執行、是否為 S2、快照是否已還原由紀錄判斷。
        - 執行前以目前的 ROE、釘住的 `tools.yaml` 與 seed manifest **重新計算安全等級**（docs/04 §5）；與 job 的等級不同，或 ROE 不允許該等級 → 結束碼 3，不碰目標、不寫入，也不標成略過。所以新簽的 ROE 禁用工具或等級後，先前規劃的 job 不會執行；不經 `run plan-job` 寫進 run 紀錄的 job 也一樣。GET 是讀取的證明：S0 與 S2 採用 G4 簽過的等級，S1 只採信 seed manifest。
        - 使用中的 seed manifest 直接與 ROE 所簽的 `db_access.seed_manifest_sha256` 比對（PR #325 資安審查）：run 紀錄裡的路徑與 hash 沒有簽章，而重驗 ROE 時檔案會再讀一次，中間可能被換過。不同 → `E-ROE-SEED-MANIFEST`，結束碼 3，不碰目標、不寫入。限制：ROE 沒有 `db_access` 時沒有簽署的 hash，不寫入的 S1 只能依 run 紀錄的 hash。
        - `sandbox_job_start` 連同 Z3 錨點一起寫入，Z3 簽了才呼叫執行器。紀錄在開始之前就被截短時，與上述兩個步驟相同，不碰目標就拒絕（結束碼 3）；檢查之後才被截短時，Z3 拒絕（`counter_regression`），job 不執行。送簽前重新驗證紀錄，之後才插入的行會讓送簽失敗。Z3 沒有回應時 job 也不執行，標 `INTERRUPTED`。
        - 限制：`run abort` 沒帶副簽器時，中止那一行沒有錨點；同時刪掉那一行與 `kill_switch.json`，Z3 無從得知。G4 簽核時就把會改變狀態的 GET 誤標成讀取、seed manifest 也沒有宣告它時，執行前無法發現：W0 inventory 的證明只有 `run plan-job --inventory` 看得到。`ownership-check`、`restore-drill` 與 `plan-job` 仍直接讀紀錄。
      - **本批**：S0／S1 共用一次所有權驗證，至多 `b4_batch.max_jobs` 個 job、`b4_batch.max_minutes` 分鐘；S2 自成一批，驗證之後不能有別的 job，S2 之後的 job 也要重新驗證，而且資料庫目標也要通過。
      - **略過**（`SKIPPED`、`job_skipped` 事件、`gaps`；結束碼 4）：該 job 的目標失去所有權（`ownership_failed`）；最近一次演練失敗或快照失敗（`no_snapshot`）；版本不符或讀不到（`build_mismatch`）；種子重置曾失敗（`seed_reset_failed`）；種子無法建立（`seed_setup_failed`）。
      - **testresult 由執行期組成**，不採信執行器的推導值：任一對照不是 `PASS` 就是 `INVALID`；`precondition_reached`、`positive_control` 由對照算出；次數、oracle 或請求數不符合測試案例的回覆，視同沒有執行完。沒有白箱來源的威脅，`cluster_ids` 是由 run 與威脅算出的保留編號（`K-` 加 12 位數字），B5 以它建立 `black_box` 叢集；在那之前驗證器對該結果報 `E-CLUSTER-ORIGIN` 與 `E-TRACE`。
      - **先復原目標，再寫紀錄**：還原失敗重試 2 次；仍失敗時 job 為 `RESTORE_FAILED`，`restore_failed`、run 轉 `FAILED` 與 `run_end` 錨點一次寫入，指令列出 ROE 的聯絡人（結束碼 4；不會自動通知）。還原失敗又寫不進紀錄時（結束碼 9），錯誤訊息同樣說明目標沒有還原並列出聯絡人。還原不受時間窗限制，超出時照實記錄（`E-RUN-WINDOW`）。
      - **中斷後重做**：進度以 Z3 金鑰簽署，存在 `<out>.progress`（網域 `vibecheck/job_progress/v1`）；執行期間以 `SignedJobLedger` 持有並續租。以同一個指令重做時只補完剩下的步驟，已開始的 job 不會再執行；沒有結果的 job 標 `INTERRUPTED`，目標照樣還原。要重跑時登記新的 job（S2 需要新的 G5）。租約還沒到期時以結束碼 7 拒絕。每次還原嘗試、存進度與寫錨點之前都檢查租約：失去租約的程序不再還原，也不再寫入。
      - **還原範圍的排他權**（`executor.restore_scope`，#316；03 §5.8）：整庫還原會連別人的寫入一起還原，所以先取得該資料庫的排他租約，跨 job、跨 run 互斥。
        - 要領取的有：S2 job、還原演練，以及所有會寫入的 S1 job（它的寫入會被別的 run 還原掉）。S0 與不寫入的 S1 不用。被別的步驟持有時以結束碼 7 拒絕，不寫入，也不碰目標。
        - 整庫快照與還原（S2、`reset.method: snapshot_restore` 的重置、演練）另外要求沒有其他寫入者：領取後、快照前、每次還原前各查一次，查不到也算有。快照前發現 → 結束碼 3，釋放租約；演練也一樣，不記成失敗的演練。快照前失去租約 → 結束碼 7。還原前發現 → 不還原，也不記成還原失敗，結束碼 9 並列出 ROE 聯絡人；停掉寫入者、租約到期後，用同一個指令完成還原。
        - 兩份租約（job 與資料庫）一起續租；失去任一份就不再還原、重置或寫入。
        - 釋放：已還原並核對 checksum，而且進度檔也記下之後。以腳本重置種子的 S1 結束後一律釋放。還原失敗、演練沒有還原或中途當機時保持鎖住，**租約到期也不放行**；只有同一個 job 的同一個指令能接手完成。演練當機要人工解除。checksum 看不到演練的修改時，無法得知資料是否已還原，也保持鎖住。
        - job 在快照前當機、重做時又被略過或拒絕：釋放它留下的到期租約。條件是稽核紀錄驗得過、是 Z3 最後簽的那一份，而且沒有這個 job 的 `snapshot_created` 或 `sandbox_job_start`（Z3 簽過 `sandbox_job_start` 才會呼叫執行器）；缺一就保持鎖住。要略過時那份租約還沒到期 → 結束碼 7，job 不結案，到期後以同一個指令重做。以 Ctrl-C 中斷而還沒碰目標的 job 立即釋放。
        - **目標仍是改過的狀態時一定說明**：指令因錯誤結束（結束碼 7、8、9）或以 Ctrl-C 中斷而目標還沒復原時，訊息寫明並列出 ROE 聯絡人；job 帳本打不開時改看簽過的進度檔，進度檔也讀不到就說明狀態不明。job 結束後資料庫仍被鎖住時，另外印出資料庫名稱與 `run release-scope`。
        - **人工解除**（`runs.release_scope`；CLI `run release-scope --root --run --job-ledger --z3-key --resource --reason --signer`）：由金鑰登錄中有效的 `infrastructure_owner` 簽署（網域 `vibecheck/restore_scope_release/v1`；內容為資料庫、run、步驟、fencing token、理由與時間），存進帳本列；不寫稽核紀錄，因為 run 通常已是 `FAILED`。租約未到期或 run 正被別的指令使用（結束碼 7）、不是該 run 持有、金鑰登錄驗不過或角色不符（結束碼 3）時拒絕。解除之後，原 job 再執行時不還原也不重置：S2 記為還原失敗，S1 記為種子重置失敗。
        - 帳本列只能新增，每列以 Z3 金鑰簽署（網域 `vibecheck/restore_scope/v1`），領取前驗證整張表；缺列、被改動或由別的金鑰簽署 → 結束碼 8；帳本打不開、被鎖住或不是 SQLite 檔，或別的檔案讀寫失敗 → 結束碼 9。
        - 限制：只對使用同一份帳本的 run 有效（單一主機）；從表尾截掉的列與整個檔案被刪除無法發現；`other_writers` 檢查之後才連上的寫入者看不到，要靠網路或權限隔離。更換 Z3 金鑰之後舊列驗不過，要換一份新帳本，換之前先確認沒有未釋放的租約。
    - **B5 裁決**（`runs.b5.adjudicate_b5`，#360；CLI `run adjudicate --root --run --audit-log --z3-key --anchor-state --result … --testcase … --threat … [--inventory] [--cluster … --verdict … --seed-threats] --out-dir`）：替沒有白箱來源叢集的威脅建立黑箱叢集（`origin: black_box`）與 B5 裁決（[05 §4.1、§4.2](05-bias-calibration.md)）。
      - **輸入都要對得上已簽的紀錄，否則拒絕（結束碼 3），什麼都不寫**：
        - 測試結果：run 中每個留下結果的 job 各給一個檔案；內容雜湊等於 run 紀錄的 `result_ref`，且 `result_pin_hash` 等於稽核紀錄中該 job 的 `sandbox_job_end`（Z3 寫入、有自己的錨點）釘住的 `result_sha256`。
        - 測試案例：雜湊等於同一個 `sandbox_job_end` 的 `testcase_sha256`（job 實際執行的那一份）。
        - 威脅：等於 G3 最後一次接受時的 `item_sha256`。
        - inventory：W0 釘住的那一份（`inventory_ref`）；叢集的嚴重度由它依評分表（§11.17）算出。
        - run 是 `RUNNING`、`WAITING_GATE` 或 `STOPPED`；稽核紀錄驗不過 → 結束碼 8。
      - **叢集**：ID 是 `run execute-job` 寫結果時預留的那一個（`reserved_cluster_id`）；位置取該威脅已執行的測試案例中 ID 最小者的**測試請求**（`tool_binding.params.test` 指名的那一個；對照請求常排在 `request_allowlist` 前面）；沒有宣告測試請求的測試案例（掃描工具）取第一個請求；`cwe_bucket` 取威脅 crosswalk 的第一個可對應的 CWE，沒有就是 `other`。FAIL、PASS、INVALID 的結果都記在同一個叢集上。
      - **裁決**：每個結果的證據類別由 `nodes.b5_verify_result` 判定——G4 是否核准以 **job 開始當時**為準（`derive.g4_approved`）。裁決的每個欄位與參考驗證器重算的值相同（`tools/vchlib/verdict.py`）。沒有重播、或重播沒有每次都失敗的確定性 FAIL 是 `E_inc`；每次重播都失敗的是 `E_proof`，裁決為 `CONFIRMED_EXECUTABLE`，不經 LLM 分析者（#361）。
      - **寫入順序**：先寫 `cluster.<id>.example.json` 與 `verdict.<id>.example.json`，再寫 `verdict_changed`（節點 B5、Z1、`aggregator`）與它自己的錨點，最後才把 ID 記進 run 紀錄的 `cluster_ids` 與 `verdicts`。重跑不會重寫；紀錄裡有、run 紀錄沒有的裁決會補記。
      - **一個叢集只裁決一次**：裁決列出叢集的全部結果。叢集還有可能留下結果的 job（`PENDING`、`AWAITING_G5`、`SNAPSHOTTED`、`EXECUTING`）時先不裁決（結束碼 4，列出 job）；裁決之後 `run plan-job` 拒絕再登記同一個叢集的 job。
      - **白箱來源叢集的下一版裁決**（2026-12-31，#363 第二部分；`runs.b5.white_source`；`run adjudicate` 多三個輸入 `--cluster … --verdict … --seed-threats`）：測試案例與它的威脅帶 `source_cluster_id` 時，結果記在 run 既有的白箱叢集上（種子威脅的來源叢集），B5 替它寫下一版裁決，不建立黑箱叢集。
        - **輸入**：有結果的白箱叢集各一個檔案、run 對這些叢集的每一版裁決、`run seed-threats` 寫的種子威脅。沒有結果落在白箱叢集上時，三者都不能給。
        - **核對，不成立就拒絕（結束碼 3），什麼都不寫**：種子威脅等於稽核紀錄釘住的那一份，且其中有「這個叢集 + 這個威脅」的種子（`E-TRACE-SEED`）；叢集是這個 run 的白箱叢集，雜湊等於 W3 版的 `cluster_sha256`；每一版裁決等於已錨定的 `verdict_changed` 釘住的雜湊，且是從 W3 版開始的一條鏈；測試案例與威脅指向同一個來源叢集。
        - **新的一版**：內容與黑箱叢集的 B5 裁決相同的算法（沒有票、沒有成員，工具報告不算訊號），ID 接續最新一版（`V-<n>-<k+1>`），`supersedes_verdict_id` 指向它，`g2_decision_ref` 是最後一份決定該叢集的 G2（沒進 G2 就是 `null`，`E-VERDICT-G2`）。叢集檔不重寫。`provisional` 比照 W3：狀態不是由票以外的規則決定（例如沒有 `E_proof`），且 bucket 沒有校準（沒有校準版本、沒有 `theta_confirm`，或合格驗證者權重全為 0）時為 `true`（`E-VERDICT-PROVISIONAL`）；黑箱叢集一律 `false`。
        - **只支援 tool-only 叢集**：有成員 finding 或有票的叢集，下一版要保留票與分數，這裡還不做（拒絕）。
        - **一個叢集只裁決一次**同樣適用；W3 之後已有一版（B5 的，或 G2 駁回的 `G2_apply`）的白箱叢集，`run plan-job` 拒絕再登記它的 job。
        - 範例應用程式：`tool_only` 叢集 W3 是 `UNCORROBORATED`；植入版 FAIL 加重播 → `V-901-2` `CONFIRMED_EXECUTABLE`；修正版 PASS → 維持 `UNCORROBORATED`，註記 `test_not_reproduced`。參考驗證器對整包不報錯。
      - **B1–B3 沒有 run 層級的指令**（2026-12-31，#363 第四部分）：威脅與測試案例是放進 `--root` 的檔案，由 G3、G4 逐項核准（上面「G3／G4」一項）；爬取、威脅建模與測試案例生成的指令另案追蹤。白箱來源的走法依序是 `gate approve --gate G2`、`run seed-threats`、G3、G4、`run plan-job`、`run execute-job`、`run adjudicate --cluster … --verdict … --seed-threats …`、`run report`（`tests/test_issue_363_b6_white_box.py`；`playwright:api` 的測試案例走同一條路，`tests/test_issue_363_playwright_run.py`）。這就是 [07](07-roadmap.md) MVP1-X1 的行為。
      - **限制**：有票或有成員 finding 的白箱叢集的下一版還沒做（#363）；嚴重度不讀合併 DFD（黑箱 run 目前不會產生）；同一個 run 裡兩個威脅落在同一個端點與 CWE 分類時拒絕（指紋相同）；沒有 Result Analyst；run 的結束與報告見 #362。
    - **G2 逐項決定叢集，W5 只留下種子威脅**（2026-12-31，#363 第一部分；`gates.decide.decide_gate` 的 G2、`runs.seeds.write_seed_threats`；CLI `gate approve --gate G2 --item …` 與 `run seed-threats --root --run --audit-log --z3-key --anchor-state --cluster … --verdict … [--threat …] [--manual REQUIREMENT_ID=REASON …] --out-dir`）：讓同一個 run 帶著白箱叢集走到黑箱階段（[02 W3](02-methodology.md#w3-交叉驗證與裁決g2) 步驟 6–7、[02 W5](02-methodology.md#w5-白箱報告dfd種子威脅)）。
      - **為什麼**：`publish_w5_report` 會寫報告並結束 run，只適用純白箱的 run。之後還要測試的 run 只有 B6 一份報告，W5 只留下種子威脅；黑箱計畫的 run 在 G1 之後照樣可以記錄 W1 的工具結果（`runs.w1.record_w1`）與 W3 的裁決（`runs.w3.adjudicate_w3_tool_only`）。
      - **G2**：
        - 項目是叢集檔（`--item`，可重複），`item_id` 是叢集 ID，`item_sha256` 是 `approval_hash`，`artifact.sha256` 是集合摘要，與 G3／G4 相同。原本 G2 決定一個「主題檔」、`item_id` 是檔名，驗證器找不到對應的叢集（`derive.gate_items`、`verdict.g2_latest`）；`--subject` 已移除。
        - 整關結果一律 `APPROVED`；駁回或 `needs_info` 寫在決定檔（`--decisions`），沒列到的項目視為 accept。整關指定 `REJECTED` 等 → 拒絕（`E-GATE-OUTCOME`）。
        - 拒絕（什麼都不寫，結束碼 3）：項目不是這個 run 的白箱叢集；G0b、G3、G4 或 G5 已有決定（`E-GATE-ORDER`）；種子威脅已經寫入；叢集的駁回已經套用（已有 `G2_apply` 版裁決，它指向的必須是最後一份決定該叢集的 G2，`E-VERDICT-G2`，要改只能中止 run）；`assurance_profile: lite` 而有任何一項不是 `needs_info`。
      - **`run seed-threats` 的前提，不成立就拒絕（結束碼 3），什麼都不寫**：
        - run 是 `RUNNING`，還沒有 G3 決定；run 紀錄的 commit 與稽核紀錄的 `run_created` 相同。
        - 給的叢集與裁決正好是 run 紀錄列的全部。裁決的雜湊等於已錨定的 `verdict_changed` 釘住的 `verdict_sha256`；叢集的雜湊等於它 W3 版裁決的 `cluster_sha256`；每個叢集的各版裁決是從 W3 版開始的一條鏈。
        - **G2 路由**（`runs.seeds.needs_g2`，與驗證器的 `E-PIPELINE` 同一條規則，依 W3 版判斷）：`DISPUTED`；rubric 嚴重度 critical／high 或分類不確定的 `UNCORROBORATED`（`cwe_bucket` 為 `other`，或叢集有成員 finding：這一步不讀 finding，無法排除成員落在兩個分類）；`no_eligible_verifier` 而 W3 不是 `REJECTED`。這些叢集沒有 G2 決定 → 拒絕。G2 決定的叢集雜湊與現在的檔案不同 → 拒絕。以最後一份未過期的 G2 為準。
        - **W4**：有種子威脅之後，每條 G1 核准的不變量都要有 W4 測試或列在 `w4_manual_requirements`（`E-W4-COVERAGE`）。這裡不跑 W4，所以 `--manual` 必須正好列出 G1 核准的每一條，各附原因。
        - **威脅**（`--threat`）：每個都以 `source_cluster_id` 指向這個 run 的一個叢集；每個會成為種子的叢集正好一個（G3 之後每筆種子都要有威脅，而文件只釘一次）；不能指向 `REJECTED` 的叢集。
      - **套用 G2 的駁回**（[05 §4.2](05-bias-calibration.md) R10，`E-VERDICT-G2`）：被 G2 駁回而最新裁決仍是 W3 版的叢集，寫一版 `G2_apply` 裁決（`V-<n>-2`，`supersedes_verdict_id` 指向 W3 版，`g2_decision_ref` 是那份 G2 紀錄，狀態 `REJECTED`），連同 `verdict_changed`（節點 G2、`aggregator`）與錨點（`g2_apply`）。
      - **種子威脅**：最新裁決不是 `REJECTED` 的叢集各一筆（`ST-001` 起，依叢集 ID 排序），帶最新裁決、狀態、CWE 分類與指向它的威脅。寫到 `--out-dir` 的 `seed-threats.<run>.example.json`，以 `artifact_stored`（節點 W5、Z1）與錨點（`w5_seed_threats`）釘住，run 紀錄記下 `seed_threats_ref` 與 `w4_manual_requirements`；run 維持 `RUNNING`。
      - **寫入順序與重跑**：先寫 `G2_apply` 的裁決檔與它的紀錄，再寫種子文件與它的紀錄，最後更新 run 紀錄。在兩者之間中斷 → 以 run 紀錄現有的裁決再跑一次即可；其間另一份 G2 駁回了別的叢集，它的裁決有自己的紀錄與錨點（錨點以裁決 ID 命名）。種子文件只釘一次（`E-AUDIT-ARTIFACT`）：稽核紀錄已有 → 不再寫，回報 `already`；run 紀錄沒記下就補記（`seed_threats_ref`、這一步寫進紀錄的裁決 ID 與錨點）；檔案與釘住的雜湊不同 → 拒絕。
      - **之後**：`run execute-job` 把結果記在測試案例的 `source_cluster_id` 上（原有行為）。範例應用程式的 run 加上 W1、W3、G2 與種子之後走到 job 結束，參考驗證器對整包不報錯。
      - **限制**：不做「只列報告的叢集」的剪枝（每個非 `REJECTED` 的叢集都是種子）；不處理 G2 佇列上限（`over_cap_items`）；沒有 W4；威脅檔要在這一步之前備妥（文件只釘一次）；W0、G1、W1、W3 目前是函式，沒有逐步 CLI。
    - **B6 報告與 run 的結束**（`runs.b6.publish_b6_report`，#362；CLI `run report --root --run --audit-log --z3-key --anchor-state --report-id --result … --testcase … --threat … --cluster … --verdict … [--inventory] --out-dir --report-dir`）：替黑箱 run 寫報告並結束 run（[02 B6](02-methodology.md#b6-報告)）。
      - **前提，不成立就拒絕（結束碼 3），什麼都不寫**：
        - run 是 `RUNNING`，沒有待決的關卡，沒有還會留下結果的 job（`PENDING`、`AWAITING_G5`、`SNAPSHOTTED`、`EXECUTING`）。
        - 有結果的叢集都有裁決（先跑 `run adjudicate`）。
        - G4 接受過的測試案例都有 job（`E-JOB-AUDIT`）：任何一份未過期的 G4 紀錄接受過就算，不只看最後一次決定；`MANUAL` 的測試案例除外。
        - 黑箱叢集：每個都有結果，且等於 B5 從威脅與測試案例重建的那一份。
        - 白箱叢集（2026-12-31，#363 第三部分）：不重建，核對它是 W3 版 `cluster_sha256` 指的那一份；各版裁決是從 W3 版開始的一條鏈；有結果的叢集最新一版必須是 B5 的（否則先跑 `run adjudicate`）；測試案例的 `source_cluster_id` 必須是這個 run 的白箱叢集。只支援 tool-only 叢集（評審找到的、有成員 finding 的拒絕）。
        - 裁決的釘點：B5 的版本要有自己的錨點；W3 與 `G2_apply` 的版本是整批共用一個錨點，要緊接在該步驟自己的錨點（`w3_verdicts`、`g2_apply`）之前，中間只有同一步驟的 `verdict_changed`。被之後別的錨點涵蓋的行不算。
        - 稽核紀錄裡 W3 或 `G2_apply` 寫下的裁決版本，run 紀錄沒有記到就拒絕（沒有測試的白箱叢集沒有結果可以要求它的裁決；漏掉一版會把被駁回的叢集報成 W3 的裁決，或整個漏報）。重跑寫下它的步驟（`run seed-threats`）會補回紀錄。裁決所屬的叢集不是這個 run 的叢集也拒絕。
        - 沒有測試的種子叢集以 W3 的裁決列入報告，被 G2 駁回的以 `REJECTED` 列入；`verdict_counts` 取每個叢集的最新一版；追溯矩陣填 `source_cluster_id`。範例應用程式：植入版的 run 以 `COMPLETED` 結束，白箱叢集是 `CONFIRMED_EXECUTABLE`（MVP1-X1 的行為），參考驗證器不報錯。
      - **輸入都要對得上已簽的紀錄**：
        - 測試結果、測試案例、威脅、inventory：與 B5 裁決相同的檢查；沒有執行的測試案例以 G4 最後一次決定的 `item_sha256` 為準。
        - 裁決：雜湊等於它的 `verdict_changed`（有自己的錨點）釘住的 `verdict_sha256`。
        - 叢集：等於 B5 由威脅與測試案例重新建立的那一份。
        - gate record：不收檔案，直接取稽核紀錄釘住的那幾份；與 run 紀錄列的 ID 不一致就拒絕。
      - **未能測試清單（`run.gaps`）由紀錄推導**（`runs.gaps.expected_gaps`，與參考驗證器的 `expected_gaps` 同一套規則，`E-RUN-GAPS`）：推導出來而 run 紀錄沒有的項目由指令補上，既有的不動。清單裡只有 `manual` → `COMPLETED`，否則 `COMPLETED_WITH_GAPS`。
      - **指標**（`runs.b6.report_metrics`，`E-REPORT-METRICS`）：結果數、`INVALID` 數、對照通過率、存取矩陣覆蓋率與端點測試覆蓋率（計畫／已執行）。「已執行」只算有效的結果：`PASS` 或 `FAIL`、每個對照都通過、由 `sandbox_job_end` 釘住。黑箱 run 沒有切片，`endpoint_slice_coverage` 是 0。
      - **產出**：
        - `--out-dir`：`report-manifest.<run>.example.json`。`artifacts` 列出 JSON 報告（`blackbox_report`）、SARIF、G3／G4 的產物、每份結果、裁決、gate record 與稽核紀錄的 hash。
        - `--report-dir`：`blackbox.json`（含追溯矩陣：威脅 → 需求 → 測試案例 → 結果 → 裁決）、`blackbox.sarif`（SARIF 2.1.0）、`limitations.md`。
      - **寫入順序**：先寫檔案，再把 `report_published`（節點 B6）、`run_status_changed`（節點 END）與 `run_end` 錨點一次寫進稽核紀錄（全有或全無，§11.19），最後才更新 run 紀錄（`report_manifest_ref`、狀態、`current_node: null`、`gaps`）。這一步失敗時，稽核紀錄裡沒有這份報告才刪掉剛寫的清單檔；三行已經寫進去的話清單檔保留（它無法重建），下一次執行補記 run 紀錄。
      - **重跑**：稽核紀錄已有報告而 run 紀錄已記下 → 什麼都不寫，回報 `already: true`；稽核紀錄有而 run 紀錄沒有（上一次在兩者之間中斷）→ 補記 run 紀錄，不再寫稽核紀錄。清單檔與 `report_published` 釘住的 hash 不同 → 拒絕。
      - **regression 草稿**（2027-01-01，#372 第二部分；`runs.b6.regression_plan`）：最新裁決是 `CONFIRMED_EXECUTABLE` 的叢集各有一筆 `regression` 草稿（`FD-001` 起，依叢集 ID 排序），`testcase_ids` 是裁決中 `E_proof` 結果的測試案例。草稿放在一份 CMD-5 計畫（`--out-dir` 的 `commander-plan.<run>-cmd5.example.json`，`plan_id` 為 `plan-<run>-cmd5`，`budget_tokens` 0）。規則固定、由程式碼執行，不呼叫 Commander（03 §4）。
          - 順序：計畫先以 `artifact_stored`（節點 CMD-5）釘住並自成一個錨點（`cmd5_plan`），之後才是報告的三行。報告清單釘的是 `report_published` 之前的稽核紀錄（`E-DERIVED`），所以兩者不能同一批寫入。
          - run 紀錄的 `plan_ids`、`followup_drafts` 記下計畫與草稿；報告清單的 `followup_draft` 項目以計畫的 hash 釘住每筆草稿；指令輸出的 `followup_drafts` 列出草稿 ID。
          - 沒有這種叢集的 run 不寫計畫，行為與之前相同。確認但沒有測試證明的叢集（`CONFIRMED_CORROBORATED`）沒有草稿：沒有可重跑的測試案例。
          - 草稿寫下之後不再規劃 job（`run plan-job` 拒絕，結束碼 3）：計畫是依當時的證明釘住的，只釘一次；之後再多出證明，報告會因計畫不同而永遠被拒絕（PR 374 審查發現）。
          - 中斷與重跑：Z3 不簽計畫的錨點 → 不留計畫檔；計畫已在稽核紀錄而 run 紀錄沒記到 → 重跑時沿用並補記（含它的錨點）；計畫檔與稽核紀錄釘住的不同、或重算出的計畫與釘住的不同 → 拒絕。
      - **開始 regression run**（2027-01-01，#372 第三部分；`runs.regression`）：缺陷修正後，由人以 `vibecheck run init --kind regression --parent-run <parent 的 run 紀錄> --parent-audit-log <parent 的稽核紀錄> --plans-dir <parent 報告的 --out-dir> --draft FD-001 --audit-log …` 在同一個資料夾開新的 run。
          - run 紀錄建立時就寫入：`parent_run_id` 與 `baseline_run_id`（都是 parent；`run_created` 釘住基準，`E-RUN-COMMIT`、`E-RUN-BASELINE`）、`plan_ids`（草稿所在的 CMD-5 計畫，`E-RUN-FOLLOWUP`）、`reuse[]`（parent 的 `invariants_ref` 與該計畫的 hash）。`invariants_ref` 是 null：一個資料夾只有一份 `invariants.yaml`，屬於 parent；G1 逐項沿用 parent 的核准（`carried_from`，尚未實作）。
          - 拒絕（結束碼 3，不寫任何檔案）：parent 不是 `COMPLETED`、其稽核紀錄不是以報告與 `run_end` 錨點結尾、沒有該草稿或草稿不是 `regression`、稽核紀錄釘住的計畫（連同它自己的 `cmd5_plan` 錨點）與計畫檔不同、engagement 不同、新 run 沒有整體預算（`E-PLAN-BUDGET`）、起始時間不晚於 parent 稽核紀錄的最後一行（`E-RUN-BASELINE`；`run_created` 釘住基準，事後無法補救；PR 375 審查發現）。parent 的稽核紀錄驗不過是結束碼 8。parent 的檔案只讀不寫。
          - 計畫也是新 run 的文件，新 run 的稽核紀錄要釘住它（`E-AUDIT-ARTIFACT`），而且要在 G0a 之後（`E-GATE-ORDER`）：`vibecheck gate verify --gate G0a --plans-dir <同一個目錄>` 在 G0a `VERIFIED` 之後釘住（`artifact_stored`，節點 CMD-5，自成錨點，時間是 G0a 決定的下一秒；G0a 是現在決定的話先等過這一秒，稽核紀錄的最後一行才不會比時鐘快而讓下一步被拒絕，`E-AUDIT-TS`；PR 375 審查發現）。計畫檔必須是 run 建立時的那一份（hash 在 `reuse[]`），否則 G0a 之前就拒絕；regression run 的 G0a 沒給 `--plans-dir`、或其他 run 給了，都拒絕。Z3 簽了 G0a 而沒簽計畫（結束碼 9）：G0a 維持已決定，重跑同一指令只補釘計畫，不寫第二次。在 `run init` 與 G0a 之間，驗證器會回報新 run 尚未釘住計畫（`E-AUDIT-ARTIFACT`）。
          - `initial`、`lane_a` 的 run 不能有 parent、基準、草稿計畫或 `reuse`；`regression` 缺其中之一也拒絕（`runs.manifest.init_run`）。所以 `vibecheck run start --kind regression`（白箱流程）現在會被拒絕，之前它寫出沒有 parent 的 regression run。
          - **G1 沿用**（2027-01-02，#372 第四部分 a；`gates.writer.decide_g1` 的 `carry_from`）：`vibecheck gate approve --gate G1 --invariants <parent 的 invariants.yaml> --carry-from <parent 的 G1 gate record> …`。每一項都是 `accept` 並帶 `carried_from`（`E-GATE-CARRY`）；紀錄仍由本 run 的核准人簽。不變量檔不改寫（它是 parent 的，保有 parent 的簽核）；run 紀錄的 `config_refs.invariants` 指向該檔，`invariants_ref` 維持 null。
          - G1 沿用的拒絕（結束碼 3，不寫入）：不是 regression run、來源不是 parent 的 G1 紀錄、來源不是不變量檔簽核所指的那一筆或該簽核不是 `ACCEPTED`（parent 較早的 G1 紀錄可能核准了後來被退回的項目，項目 hash 不含簽核所以相同；PR 376 審查發現）、不變量檔不是 parent 的或與 `reuse[]` 的 hash 不同（事後被改寫）、來源紀錄的簽章驗不過（沒有簽章、不是其核准人以當時有效的金鑰與角色所簽）、任一項不是來源紀錄 `accept` 的同一個 `item_sha256`（整道門拒絕，不做一半沿用；需求有變動就另開 run 審）、同時給 `--decisions`。`--carry-from` 只用於 G1。
          - **G3 沿用**（2027-01-02，#372 第四部分 b；`gates.decide.decide_gate` 的 `carry_from`、`parent`）：G1 之後照常做第二位 initiator 的 claim 與 `gate verify --gate G0b`（不需修改），再 `vibecheck gate approve --gate G3 --carry-from <parent 的 G3 gate record> --parent-run <parent 的 run 紀錄> --item <威脅檔> …`。每個指定的威脅都是 `accept` 並帶 `carried_from`；威脅檔不變（`review` 仍指向 parent 的紀錄，`E-TRACE-THREAT-REVIEW`）。沿用哪些威脅由人以 `--item` 指定；沒沿用到的威脅，其測試案例在 G4 被拒絕（`E-RUN-G3`）。
          - G3 沿用的拒絕（結束碼 3，不寫入）：不是 regression run、來源不是 parent 的 G3 紀錄或簽章驗不過、`--parent-run` 不是 parent 的 run 紀錄、來源不在 parent 的 `gate_records` 或已 `EXPIRED`、兩個 run 的 ROE 不同或 parent 最後一次 G0b 不是 `VERIFIED`（`E-GATE-CARRY`）、威脅檔的 `review` 不是指向來源且 `ACCEPTED`（parent 最後一次審它的不是這一筆）、任一項不是來源 `accept` 的同一個 `item_sha256`、同時給 `--decisions`。`--carry-from` 與 `--parent-run` 要一起給；`--carry-from` 只用於 G1 與 G3。
          - **帶入叢集與裁決**（2027-01-02，#372 第四部分 c；`runs.b5` 的 `parent_clusters`、`Carried`）：G3 之後照常做 W0（B3 讀本 run 自己的 inventory）、`run ownership-check`、G4、`run plan-job`、`run execute-job`（不需修改）。`vibecheck run adjudicate` 另給 `--parent-run <parent 的 run 紀錄> --parent-audit-log <parent 的稽核紀錄> --plans-dir <parent 計畫所在目錄> --parent-cluster <parent 的每個叢集> --parent-verdict <每個叢集最新的裁決>`。威脅的黑箱叢集若與 parent 的某個叢集指紋相同，就帶入它（`carried_from`，`E-CLUSTER-CARRY`；ID 仍是 `reserved_cluster_id`），`baseline_state` 為 `unchanged`，否則 `new`。裁決：parent 已證實（`CONFIRMED_*`）的叢集，草稿 `testcase_ids` 的每個測試都跑過且每個結果都是合格的 PASS（`E_pass`、有正對照）、沒有任何 FAIL 類結果 → `FIXED`（R14）；再次證明 → `CONFIRMED_EXECUTABLE`（R1）；其他 → 沿用 parent 的狀態並標註 `regression_failed`／`fix_unverified`（R16）。黑箱叢集的版本一律是 `B5_readjudicate`（`E-VERDICT-PHASE`），不經 W3。
          - 帶入的拒絕（結束碼 3，不寫入）：regression run 沒給 parent 的 run 紀錄、稽核紀錄或計畫；`--parent-run` 不是 parent；叢集不是 parent 的全部、裁決不是每個叢集最新的那一版；裁決不是 parent 稽核紀錄裡已定錨的 `verdict_changed` 所釘的那一份、叢集不是裁決的 `cluster_sha256` 所指的那一份；parent 已證實但計畫裡沒有草稿的叢集（證明在更早的 run，尚未支援）；指紋相同的來源不是黑箱叢集或 bucket 不同；測試有 `source_cluster_id`（白箱來源，尚未支援）。其他種類的 run 給了這些參數也拒絕。
          - 尚未實作：沒有任何測試結果的帶入叢集（R16 `fix_unverified`）、白箱來源的帶入叢集（W1 重掃、W3 第一版、R15）、regression run 的報告（`FIXED`）。
      - **限制**：沒有人讀的敘事（Markdown／HTML、Reporter）、沒有 `followup` 草稿（只有上面的 regression 草稿，草稿要由人啟動）、不與基準 run 比較（`absent_fingerprints` 為空）；`STOPPED` 的 run 要先 resume 才能出報告；`report show／export／publish` 讀的是另一種存放格式（run 目錄的 `clusters.json`／`verdicts.json`），還不能讀這份報告。
      - **每個 run 一把鎖**（`runs.manifest.run_to_write`）：`run plan-job`、`execute-job`、`seed-threats`、`adjudicate`、`report`、`ownership-check`、`restore-drill`、`claim`、`unsuspend`、`expire` 與 `gate verify`／`approve` 從讀取 run 紀錄到寫回為止都持有 `<run>.lock`；拿不到時立刻以結束碼 7 拒絕，不排隊。`run abort` 不取這把鎖，不會被執行中的 job 擋住。這是檔案鎖，只在同一台主機上有效；docs/03 §5.8 的 PostgreSQL advisory lock 用在圖的執行。
      - **限制**：`INTERRUPTED` 的 S2 即使已還原，run 進入終止狀態後驗證器仍報 `E-RUN-S2`（它要求 `RESTORED` 或 `RESTORE_FAILED`，兩者都要有測試結果）。B5 填入解讀後要一併更新 `result_ref` 與 `testresults`。whoami 見 §11.8；`STOPPED` 見 #307。
- **尚未做**：`STOPPED` 的 resume（需要 ROE 的 `test_lead`；逐步指令目前不會產生 `STOPPED`）；圖的 W 與 B 階段節點（`B0_ownership_verify` 起）；`E-SEED-SIDE-EFFECT`（#236）；GateRecord 的允許工具清單欄位。


**v0.3 的擴充介面**寫在 §11，與規格放在一起：
- `ToolResult`、`ToolLocation`、`PackageRef`（`toolresult`；Clusterer 的輸入）：§11.2。
- `InventoryExtractor`、`FrameworkHit`、`InventoryPart`（adapters；W0 抽取器）：§11.1。
- `SeedService`（executor；種子的建立、解析、清理）：§11.6。
- `SessionProvider.whoami`、`WhoamiResult`（executor；每批身分確認）：§11.8。

**`ToolAdapter` 基底類別**（adapters；擴充）：

```python
class AdapterContext(BaseModel):
    run_id: str
    job_id: str
    zone: Literal["Z2", "Z3"]
    target: ResolvedTarget | None
    proxy_endpoint: str | None          # Z3 才有
    session_handles: list[str]          # SessionHandle.handle_id；不含任何憑證值
    rate_per_s: float | None
    max_requests: int | None
    timeout_s: int

class AdapterPlan(BaseModel):
    image_digest: str
    argv: list[str]
    env: dict[str, str]                 # 只允許非機密值；含 secret 樣式的值 → 拒絕
    inputs: list[ArtifactRef]
    network: Literal["none", "mirror_only", "scope_proxy"]
    output_dirs: list[str]

class ToolAdapter(ABC):
    tool: ClassVar[str]                 # 例如 "playwright"
    mode: ClassVar[str]                 # 例如 "api"
    zone: ClassVar[Literal["Z2", "Z3"]]

    @classmethod
    def adapter_id(cls) -> str:
        return f"{cls.tool}:{cls.mode}"                                   # D13

    @abstractmethod
    def validate_binding(self, binding: BaseModel) -> list[str]: ...       # 回傳錯誤清單；空清單表示通過
    @abstractmethod
    def render(self, tc: TestCase | None, ctx: AdapterContext) -> AdapterPlan: ...  # 純函式；不連網
    @abstractmethod
    def parse(self, outputs: list[ArtifactRef], ctx: AdapterContext) -> list[BaseModel]: ...
    # 回傳 testresult（含 04 §4.2 的 oracle 判定），或 W1 的單一結果 SARIF 物件（之後由 toolresult
    # 正規化成 ToolResult，§11.2）；W0 抽取器回傳 InventoryPart（§11.1）
```

**adapter 的註冊規則** [H]（啟動時檢查，由 `tests/contract/test_adapters.py` 測試）：
- 每個已實作的 adapter，在 `tools.yaml` 都必須有同名的 `tool:mode`，而且 `zone` 一致。
- **必須有實作**：`tools.yaml` 中同時滿足下列三項的模式，在它所屬的里程碑都必須有實作：
  - (a) `b4_executable: true`；
  - (b) 不在 `TOOLKIT_DENYLIST`，且 `toolkit_denied` 不是 `true`；
  - (c) 沒有被法務閘門擋下：該工具的 `license_ref` 在 `licenses.yaml` 不是 `status: 法務閘門`，或該閘門已依 [07 §3](07-roadmap.md#3-入口閘門法務與查證) 結案為「已確認」。
- **不得有實作**：`TOOLKIT_DENYLIST`（`nuclei:code_protocol`、`restler:fuzz`）以及 `toolkit_denied: true` 的模式。`tools.yaml` 雖把這兩個模式標為 `b4_executable: true`（描述工具本身的能力），但 (b) 優先，所以它們不在「必須有實作」之列。
- **法務閘門未結案**（例如 `k6:threshold`，`licenses.yaml` 的 k6 為 `法務閘門`、`gate_milestone: M4`）：adapter 程式可以存在，但啟動時**不註冊**（見下方白箱清單的同一規則）；不算違反「必須有實作」。
- `render()` 必須遵守：ROE 的速率下限，以及 [03 §7.3](03-system-architecture.md#73-限速與停止條件) 的工具設定規則（例如 ZAP 的 `maxScanDurationInMins` > 0）。

**白箱 adapter 清單**（ID 取自 [docs/examples/tools.yaml](examples/tools.yaml)；兩者不同時以 `tools.yaml` 為準）[H]：
- M1 W0：`betterleaks:scan`、`gitleaks:scan`、`syft:sbom`、`inventory:fastapi`、`inventory:express`、`inventory:sql_rls`；MVP-0 另需 `inventory:nextjs`、`inventory:baas_client`（§11.1 的支援矩陣）。這兩個已在 `tools.yaml` 登錄（第十四輪內部審查），`inventory` 目前共登錄 `fastapi`、`express`、`sql_rls`、`nextjs`、`baas_client` 五個模式；登錄只代表 ID 可用，抽取器本身尚未實作。
- M2 W0（候選，同樣都還沒有登錄在 `tools.yaml`）：`inventory:llm_sdk`（MVP-0 需要）、`inventory:hono`、`inventory:flask`、`inventory:django`、`inventory:graphql`、`inventory:firebase_rules`、`inventory:prisma`
- M1 W1：`opengrep:scan`、`bandit:scan`、`osv_scanner:scan`、`grype:scan`、`pkgcheck:exists`
- **已登錄但受法務閘門控制**：`trufflehog:scan`（W0）、`semgrep:scan`、`codeql:analyze`（W1）。`licenses.yaml` 標為「法務閘門」且 [07 §3](07-roadmap.md#3-入口閘門法務與查證) 未確認之前，adapter 程式可以存在，但**啟動時不註冊**，engagement 或 ROE 也不能啟用；由 `tests/contract/test_adapters.py` 檢查。
- M2 W4：`hypothesis:property`、`fast_check:property`（Z2，`b4_executable: false`；出現在 B4 → S3）。

### 2.4 參考實作

`tools/vchlib/`（validator 使用）是下列演算法的**參考實作**。本文件 §2.3 的正式介面只規定型別與注入方式；**演算法本身以 vchlib 為準，移植而不重寫**。防止兩者悄悄分歧的規則 [H]：
- `tests/contract/test_vchlib_parity.py` 對同一組輸入同時呼叫兩邊，結果不同 → CI 失敗。輸入包含：`tests/fixtures/`、`docs/examples/` 的全部文件、RFC 8785 測試向量，以及 Hypothesis 產生的隨機輸入。
- 任何一邊的演算法修改，都要在同一個 PR 同步修改另一邊，並更新 05 §4.2 或 04 §5（文件 → 參考實作 → 正式實作）。
- 等 `tools/` 改為直接 import `vibecheck` 之後，才刪除 vchlib 中的重複程式；在那之前兩份並存。
- 下表「移植位置」的路徑相對於 `src/vibecheck/`。標為「尚未移植」的列，runtime 沒有對應的移植，也沒有 parity 測試；移植之後要改掉這個標記並補上 parity 測試（`tests/test_issue_226_spec_port_table.py` 會檢查表格與程式是否一致）。

| 參考實作（函式） | 移植位置 | 正式介面 |
|---|---|---|
| `canonical.py`：`jcs`、`signing_payload`、`content_hash`、`approval_hash`、`set_digest`、`text_hash`、`sha256_ref` | `keys/canonical.py` | `SignatureVerifier`、`ContentStore`、GateRecord 的冪等鍵（§6.3） |
| `crypto.py`：`fingerprint`、`sign_document`、`verify_document`、`sign_event`、`verify_event` | `keys/crypto.py` | `KeyRegistry.verify_signature`、`vibecheck sign`、`AuditWriter` |
| `yamlstrict.py`：`load`、`StrictYAMLError` | `keys/yamlstrict.py` | 所有 YAML 的載入（§5.1） |
| `checks_signatures.py`：`verify_signature`／`silent_verify`、`check_signed_doc`、`check_backdating`；`checks_integrity.py`：`g_key_registry`（根金鑰釘選、根簽章、版本回退、位置、TEST ONLY 金鑰） | `keys/registry.py`：`signature_ok`、`signatory_problems`、`registry_problems`、`test_only_keys` | G0a 的驗章（`gates/writer.py` 的 `verify_g0a`）：金鑰登錄先通過 toolkit 的釘選與根簽章；每位簽署人都以自己的金鑰、在自己的角色簽了，而且沒有其他人簽；金鑰在 `issued_at` 有效，第一次驗證這份文件時在驗證當下也仍有效；預設拒絕公開的 TEST ONLY 金鑰（`allow_test_keys`、CLI 的 `--allow-test-keys` 只給測試與示範用）。不符的項目寫在 `verification.signer_results[].reason`，結果是 `VERIFY_FAILED` |
| `timeutil.py`：`in_window`、`in_any_window`、`window_end`、`valid_window`、`zone`、`hhmm`、`parse_dt`、`is_datetime` | `timeutil.py`。`policy.py` 的 `window_problems` 先以 `E-ROE-WINDOW` 拒絕無效的時間窗（規則同參考驗證器），`_in_roe_windows` 濾掉無效的窗後呼叫 `in_any_window`；所以參考實作把 `start` 等於 `end` 算成整天的分支，在 runtime 走不到。簽章時間仍使用 `keys/registry.py` 的 `parse_dt`（格式不合時回傳 `None`，不拋例外） | `PolicyEngine.verify_roe`、`B4_preflight` |
| `checks_roe.py`：`g_roe`、`incident_rules`、`legal`（L-4）、`platform_rules` 之中，只靠 ROE、engagement、`toolkit.yaml`、金鑰登錄、`tools.yaml`、seed manifest 與 `models.yaml` 就能判斷的規則（含 `seed_manifest_rules` 之中不需要 W0 盤點的部分） | `roe_rules.py`：`roe_problems`，由 `engagement_problems`、`target_problems`、`platform_problems`、`db_access_problems`、`tool_problems`、`stop_problems`、`relay_problems`、`data_handling_problems`、`incident_problems`、`legal_period_problems` 組成，有給 seed manifest 時加上 `seed_manifest_problems`、有給 `models.yaml` 時加上 `relay_model_problems`；每筆問題以參考驗證器的錯誤碼結尾。某一段遇到 schema 不允許的形狀而無法檢查時，回報一筆 `E-INTERNAL`，其餘各段照常執行（做法同參考驗證器的逐段防護；`roe verify` 會先以 schema 擋下這類輸入）。逐條改寫而不是逐句複本（輸入是已載入的文件，不是參考驗證器的 bundle），由 #232 的回歸測試在同一批修改過的 ROE 上與參考實作比對錯誤碼。需要測試案例或 W0 盤點的規則（run 執行中才有這些產物）不在 `roe_problems`，由 B3 在 G4 前逐個測試案例檢查（2026-12-22，#236）：`whoami_problems`（`E-ROE-WHOAMI`）、`shared_platform_testcase_problems`（`E-ROE-PLATFORM` 的測試案例規則）、`seed_side_effect_problems`（`E-SEED-SIDE-EFFECT`），由 `nodes/b3_artifacts.py` 的 `validate_b3_artifact` 呼叫 | `PolicyEngine.verify_roe`（`vibecheck roe verify`） |
| `safety.py`：`compute_safety_class`、`admissible`；路徑正規化 `normalize_for_match`、萬用字元主機 `host_matches`（§11.7）；寫入範圍 `is_mutation`、`mutation_scope_problems`、`seed_path_problem`（§11.6）；`SHARED_PLATFORM_SUFFIXES`（§11.9） | `safety.py` | `SafetyClassifier.classify`、`admissible`；Scope Proxy 使用同一個正規化函式 |
| `evidence.py`：`match_snippet`、`match_fact`、`match_config`、`finding_status` | 尚未移植，runtime 沒有對應的函式 | 發現項的證據比對（05 §3 規則 5）；Clusterer 的 R0 輸入 |
| `adjudicate.py`：`Inputs`、`Outcome`、`adjudicate`、`independent_sources`、`EVIDENCE_ORDER`、`RULE_VERSION` | `aggregator/adjudicate.py`；其中 `RULE_VERSION` 在 `aggregator/rules.py` | `Aggregator.adjudicate` 的純核心 |
| `llm_schema.py`：`project`、`degrade_for_llm`、`find_forbidden`、`FORBIDDEN_FOR_LLM`、`LLM_OUTPUTS` | 尚未移植。`gateway/client.py` 的 `degrade_schema_for_llm` 只刪除一組各廠商不支援的關鍵字，不展開 `$ref`、不把 `const` 改寫成 `enum`、也沒有拒絕清單，不是 `degrade_for_llm` 的移植 | `ModelGateway.complete` 的輸出 schema |

**B5 的結果分類不使用結果分析員**（2026-12-22，#226）：`nodes/b5_readjudicate.py` 的 `_classify` 只移植 `derive.classify_result` 中 B4 結果的部分，沒有移植 `analyst_check`。結果上的 `interpreted_by`／`interpretation` 不影響分類，對證據等級的影響如下：
- 沒有事先登記解讀（G4 核准且作者獨立）的重現 FAIL 一律是 `E_fail_u`，參考驗證器在合格、同意的跨家族分析員下判 `E_proof`；
- 沒有事先登記解讀的合格 PASS 一律是 `E_inc`，參考驗證器在同樣情況下判 `E_pass`／`E_pass_weak`；
- D4 的 `analyst_disagrees` 註記不會出現：`b5_readjudicate` 不設 `Inputs.analyst_disagrees`，事先登記的結果在分析員不同意時分類不變，也沒有註記。
方向比參考驗證器保守（不會多給證據等級），但同一份 bundle 兩邊的分類可能不同；`tests/test_issue_226_b5_no_result_analyst.py` 釘住這個行為。LLM 結果分析員接進 B5 時另開 Issue 移植 `analyst_check`，並做與 `derive.classify_result` 的差分測試。

## 3. 資料模型：從 JSON Schema 產生 Pydantic

**單一真實來源（single source of truth）規則** [H]：
1. **`docs/schemas/*.schema.json` 是唯一真實來源**。Pydantic 模型一律由它產生，不手寫欄位。
2. 產生器使用 datamodel-code-generator。它支援從 JSON Schema 與 OpenAPI 3 產生 Pydantic v2 模型，授權 MIT，需要 Python 3.10 以上 [P][E:orchestration-55]。
   - **不假設**它支援 docs/schemas 用到的每個 2020-12 關鍵字。這一點由第 5 條的契約測試證明，不支援的部分由第 4 條補上。
3. 輸出放在 `src/vibecheck/models/_generated/`，**檔案進版控**。
   - CI 會重新產生一次再做 diff；有差異 → CI 失敗。
   - 產生器的版本與參數寫在 `pyproject.toml`，並加上 hash 鎖定。
4. **手寫程式只能放在** `src/vibecheck/models/`（不能放在 `_generated/`）。允許兩種：
   - **行為**：例如 `Verdict.latest()`；
   - **跨欄位檢查**：以 Pydantic validator 實作，而且 validator 必須與 `tools/validate_schemas.py` 的檢查一一對應（在測試中列出對照）。
5. **契約測試**（`tests/contract/`）：
   - (a) `docs/schemas/examples/` 的每個範例，都要能「解析 → Pydantic → `model_dump(mode="json", exclude_unset=True)` → 以 jsonschema 驗證 → JCS」，並且與原檔的 JCS **逐位元組相同**。v0.4 寫的 `exclude_none=False` 會替範例中省略的選填欄位補出 `null`（目前有 8 個範例省略選填欄位，例如叢集的 `canonical_location.endpoint`），`exclude_none=True` 又會刪掉範例中明寫的 `null`，兩者都做不到逐位元組相同；`exclude_unset=True` 只輸出原檔有的欄位，省略的與明寫 `null` 的都保留原樣。
   - (b) 以 Hypothesis 從 schema 產生隨機實例（Hypothesis 6.170.32，MPL-2.0 [V][E:orchestration-56][V][E:whitebox-47]；實例由 hypothesis-jsonschema 0.23.2 產生，MPL 2.0 [P][E:orchestration-64]），做同樣的往返檢查。hypothesis-jsonschema 只保證 draft 04／05／07，所以測試以原 schema 再驗證每個實例；產生時陣列最多 2 項、遞迴展開一層，`date-time` 與 `uri` 用自訂策略涵蓋容易被正規化的寫法（`tests/test_model_properties.py`，#99）。
   - (c) 每個 schema 都要有至少一個應該被拒絕的反例。
6. **送給 LLM 的 schema**：
   - 目標是移植 `degrade_for_llm`，從同一份 schema 降階，產生各廠商都能接受的子集；目前尚未移植，`gateway/client.py` 的 `degrade_schema_for_llm` 只刪除一組關鍵字（§2.4）（[03 §8.3](03-system-architecture.md#83-結構化輸出跨廠商最小公約數)）。
   - 回應先以完整 schema 驗證，才寫入 Blackboard。
7. **schema 的變更流程**：
   - 修改 schema → 重新產生模型 → 修正契約測試 → 更新 `docs/schemas/examples/` 或 `docs/examples/`。
   - **修改任何範例之後**，依序執行 `python tools/sign_examples.py`（重新產生衍生 hash、簽章與稽核鏈；使用的是**只供測試的金鑰**，不得用於正式環境）與 `python tools/validate_schemas.py`，兩者都通過才能合併。
   - 如果變更不向後相容，`$id` 的版本要遞增，而且 checkpoint 中舊版的 `RunState` 必須有遷移函式（§7.1）。

## 4. CLI

### 4.1 共用選項與結束碼

- 共用選項：
  - `--toolkit PATH`：預設讀環境變數 `VIBECHECK_TOOLKIT`，再退到 `/etc/vibecheck/toolkit.yaml`；
  - `--json`：機器可讀的輸出；
  - `--at ISO8601`：只給離線驗證使用，以指定時間判斷效期。`run start`／`run resume`／`run abort` 的 `--at` 必須是帶時區的 RFC 3339 時間，且不得晚於機器時鐘，否則結束碼 3，什麼都不寫（#270）：關卡以 `--at` 決定，收尾、`run_aborted`、錨點與 resume 的行用機器時鐘，未來的 `--at` 會讓這些行排在比它們晚的決定之後（`E-AUDIT-TS`）；
  - `--config-dir DIR`（`run init`、`run whitebox`、`report withdraw`）：設定檔所在的目錄，必須是 `--root` 之內的相對路徑（解析符號連結後檢查），預設 `docs/examples`；run 紀錄的 `config_refs.*.path` 記錄它，之後的節點從 run 紀錄取得，不另外指定；
  - `-v`。
- **CLI 不能放寬任何安全設定**。旗標只用來選擇輸入檔、輸出格式與動作 [H]。
- 每個會改變狀態的指令都寫稽核事件；`--json` 的輸出包含對應的稽核行 hash。

| 結束碼 | 意義 |
|---|---|
| 0 | 成功（包含冪等重送：同一份已記錄的簽章紀錄再送一次） |
| 1 | 未預期的內部錯誤（`InternalError`） |
| 2 | 參數錯誤 |
| 3 | 設定或 schema 不合法：`ConfigInvalid`、`SchemaInvalid`；**未簽署**設定檔（`toolkit.yaml`、`models.yaml`、`agents.yaml`、`tools.yaml` 等）的 `StrictYAMLError` |
| 4 | 驗章失敗：`SignatureInvalid`、`RegistryRollback`、金鑰撤銷、角色不符、效期外；**簽署文件**（engagement、ROE、`key-registry.yaml`、GateRecord）的 `StrictYAMLError`（記為 `signature_invalid`） |
| 5 | 政策拒絕：`PolicyDenied`、職責分離違規、時間窗外、ROE 的法務聲明未通過 |
| 6 | 找不到：run、關卡或產物 |
| 7 | 狀態衝突：run 不在可執行該動作的狀態，或關卡已有不同的決定 |
| 8 | 完整性失敗：稽核鏈斷裂、錨點不符、CAS hash 不符 |
| 9 | 相依服務無法使用：Postgres、Z3、Z2 執行環境 |
| 10 | 門檻未達：`selftest run`、`calibrate check`、`licenses check` |
| 11–15 | `run status --exit-code`：11 `COMPLETED_WITH_GAPS`、12 `RUNNING`／`WAITING_GATE`／`SUSPENDED`、13 `STOPPED`、14 `ABORTED`、15 `FAILED`（`COMPLETED` 為 0）。同步的 `mvp0a scan` 也使用 14／15 回報中止或掃描失敗 |

### 4.2 指令

| 指令 | 參數 | 做什麼 | 結束碼 | 里程碑 |
|---|---|---|---|---|
| `vibecheck init` | `[--dir DIR]` | 只用於 Lite 的單機 profile（[§11.20](#1120-lite-的單機部署-profile-與-vibecheck-inith)）：檢查環境、產生三把金鑰存入 keychain、寫出只有一個人的金鑰登錄與委任設定草稿（`deployment_profile: single_host`），本人確認後簽署（就是 G0a 的核准）。不覆寫既有目錄、不啟動 run、不連網 | 目錄已有設定、沒有 keychain 也沒有通行碼、本人未確認 → 非 0 | MVP-0 |
| `vibecheck mvp0a scan` | `--dir DIR --repo PATH --commit SHA --out DIR [--json] [--package-snapshot PATH] [--advisory-snapshot PATH] [--build-provenance RELPATH]` | 驗證 G0a 與簽署的 `mvp0a_scope`，離線掃描指定提交，驗證後以獨立目錄發布產物 | 0/1/2/3/4/5/7/9/14/15 | MVP-0a |
| `vibecheck mvp0a web` | 與 `scan` 共用輸入，以 `[--no-open]` 控制瀏覽器啟動 | 啟動回環網頁，供確認、執行、停止與下載。每次掃描重驗 G0a | 閒置時以 Ctrl-C 關閉服務為 0；檢查仍在進行時，先停止檢查再回傳 14。網頁顯示每次掃描的結果 | MVP-0a |
| `vibecheck config validate` | `[--dir DIR]` | 驗證 §5 的 7 種設定檔（schema＋跨檔規則，例如 fallback 必須同家族） | 0/3/4 | M1 |
| `vibecheck keys verify` | `REGISTRY [--accept]` | 驗根簽章與版本；`--accept` 把該版本寫成「上次接受的版本」（需要 `toolkit_maintainer` 身分簽章） | 0/3/4 | M1 |
| `vibecheck keys show` | `[--person ID] [--fingerprint FP]` | 列出登錄項、角色、效期、撤銷狀態 | 0/6 | M1 |
| `vibecheck keys fingerprint` | `PUBKEY_FILE` | 計算指紋（與 `key-registry` 的格式一致） | 0/3 | M1 |
| `vibecheck sign` | `DOC --signer PERSON_ID --key PATH [--out SIG]` | 在**簽署人自己的裝置上**：嚴格解析 → 移除 `signatures` → JCS → Ed25519 分離式簽章。私鑰是加密的 PEM 檔，密碼以互動方式輸入；工具包伺服器不持有任何私鑰 | 0/2/3 | M1 |
| `vibecheck engagement verify` | `ENGAGEMENT --sig SIG... [--at]` | 離線執行 G0a 的全部檢查 | 0/3/4/5 | M1 |
| `vibecheck roe verify` | `ROE --sig SIG... --engagement E [--tools T] [--licenses L] [--seed-manifest M] [--models R] [--at]` | 離線執行 G0b 的全部檢查，包含 L-1–L-6、`TOOLKIT_DENYLIST`、時間窗（無效的時間窗 → `E-ROE-WINDOW`）、目標與健康檢查網址的 `E-ROE-URL`，以及參考驗證器的 ROE 規則之中只靠已載入文件就能判斷的部分（§2.4 的 `roe_rules.py` 列：`E-ROE-ENGAGEMENT`、`E-ROE-VALIDITY`、`E-ROE-TARGETS`、`E-ROE-EDGE-RANGE`、`E-ROE-PLATFORM`、`E-ROE-DB`、`E-ROE-TOOLS`、`E-ROE-STOP`、`E-ROE-RELAY`、`E-ROE-RELAY-MODE`、`E-ROE-DATA-CLASS`、`E-RETENTION`、`E-PERSON-UNKNOWN`、`E-ROE-INCIDENT`、`E-L4`；有給 `--seed-manifest` 時另有 `E-ROE-DB` 的 seed manifest 部分、`E-ROE-SEED-MANIFEST`、`E-SEED-MANIFEST`、`E-SEED-SENSITIVE`，有給 `--models` 時另有 `E-MODEL-UNKNOWN` 與 `E-ROE-RELAY` 的模型規則；違反 → 結束碼 5）。四個選用檔案沒有給就略過讀它的規則：沒有 `--tools` 略過 `E-ROE-TOOLS`，`--tools` 與 `--licenses` 少一個略過 L-6，沒有 `--seed-manifest` 不比對已簽章的 `seed_manifest_sha256`，沒有 `--models` 不檢查 relay 模型；給了卻不是存在的檔案 → 結束碼 6，不當成沒給；seed manifest 或 `models.yaml` 不符 schema → 結束碼 3。因為沒給選用檔案而略過的檢查會列出來（只列 ROE 有內容可檢查的：有 `allowed_tools` 才列 L-6、有 `db_access` 才列 seed manifest、`relay.models` 非空才列模型）：文字模式在 stderr 每筆一行 `NOTE:`，`--json` 是 `skipped` 陣列；這只是提示，結束碼與 `problems` 不變，驗證在政策檢查之前就停下（結束碼 2／3／4／6）時不列 | 0/3/4/5/6 | M1 |
| `vibecheck run start` | `--root DIR [--config-dir DIR] --engagement E --engagement-sig S... [--roe R --roe-sig S...] --repo PATH --commit SHA [--kind initial\|followup\|regression\|lane_a] [--plan white_box\|black_box] [--trigger manual\|schedule\|merge\|pull_request] [--pr-origin same_repo\|fork] [--sign --signer ID --key PATH] [--wait]` | 建立 run。run 紀錄（`run.json`，符合 `run.schema.json`）與 `run init` 由同一份程式產生：設定來自 `--root` 之下的 `--config-dir`（與 `run init` 相同），`--engagement`、`--toolkit`、`--key-registry` 必須是該目錄內的 `engagement.yaml`、`toolkit.yaml`、`key-registry.yaml`，否則結束碼 3（G0a 驗的檔案必須就是紀錄以雜湊釘住的檔案）。`--pr-origin` 只用於 `lane_a`，而且必填。`--z3-key K --anchor-state F [--z3-subprocess]`（`run resume`、`run abort` 相同）：run 進入終止狀態時以 `run_end` 錨點收尾；`run start` 沒給 → 結束碼 3，什麼都不寫（#258：沒有錨點的 run 通不過參考驗證器；`run resume` 會讓 run 跑到結束的也一樣）。兩個要一起給；公開的 TEST ONLY 金鑰要加 `--allow-test-keys`。給了副簽器時，結束 run 的那一筆 `run_status_changed` 不單獨寫入：它先組好、連同錨點草稿送副簽，簽成功才與 `run_end` 錨點一起寫入（§11.19：需要錨定的事件在錨點寫入前不寫入），所以稽核檔不會出現沒有錨點的終止狀態。副簽器拒簽（`AnchorRejected`）或無法使用（`Z3Unavailable`）→ 寫 `run_status_changed`（`RUNNING → SUSPENDED`；拒簽另有 `anchor_rejected`）、run 為 `SUSPENDED`、結束碼 9，原本要進入的終止狀態留在 checkpoint，之後以 `run resume` 補上（見該列）。`run_init` 的錨點寫不成（#264）→ 結束碼 9、`status` 為 `null`：run 沒有開始，以同一個 run id 再 `run start`（§3「`run start` 的圖」）。除了 `lane_a` 以外，一律要 `--sign`：寫入 `initiator_claim`，發起者必須是登錄中的**人**（D7）。`white_box` 與 `black_box` 的 run 停在 G1（`WAITING_GATE`，結束碼 0），以 `run resume --invariants --approver` 核准；`lane_a` 的 run 沒有 G1，一路跑完（§3「`run start` 的圖」）。啟動前的費用估算超過委任上限或缺少 `price_assumptions`（`E-ENG-PRICING`）→ 結束碼 5（政策拒絕；`run estimate` 才是 10） | 0/3/4/5/9；`--wait` 時依最終狀態回傳 11–15 | M1 |
| `vibecheck run estimate` | `--engagement E --repo PATH --commit SHA [--json]` | 先跑 W0（不用 LLM），再依 §11.12 估算每個階段與家族的呼叫數、token 與費用，與委任設定的上限比較；`run start` 也自動執行同樣的估算 | 0/3/10 | M2 |
| `vibecheck run status` | `RUN_ID [--json] [--exit-code]` | 狀態、目前節點、待處理關卡、缺口、預算 | 0/6；`--exit-code` 時 11–15 | M1 |
| `vibecheck run resume` | `RUN_ID --root DIR [--sign --signer ID --key PATH] [--invariants PATH --approver person_id:role:key_pem...]` | 每個 run 都需要 `--root` 與副署（缺 → 結束碼 3；§3「`run start` 的圖」）。在 #258 第二部分之前開始的 run（`run_created` 沒有錨點）不續跑，結束碼 3。`white_box` 與 `black_box` 的 run 停在 G1 時以 `--invariants` 與 `--approver` 核准；被 G0b `SUSPENDED` 時以簽署續跑並重驗 G0a、G0b；之後 run `SUSPENDED` → 結束碼 5、`ABORTED` → 結束碼 4。`SUSPENDED`：run_owner 或發起者即可；`STOPPED`：必須由 ROE 的 `test_lead` 簽署（[03 §5.6](03-system-architecture.md#56-中止補償與-resume)）。因 `run_end` 錨點寫不成而 `SUSPENDED` 的 run：不重跑任何節點，只補收尾；必須帶 `--z3-key`／`--anchor-state` 與 run_owner 或發起者的簽署（缺任一 → 結束碼 5）。簽署的 `run_resume`、`SUSPENDED → RUNNING`、終止狀態的 `run_status_changed` 與 `run_end` 錨點一起寫入；副簽器仍無法使用就一行都不寫（再次拒簽只多一筆 `anchor_rejected`），維持 `SUSPENDED`、結束碼 9 | 0/4/5/7/9 | M1 |
| `vibecheck run abort` | `RUN_ID --reason TEXT --sign ... [--toolkit T]` | 設 kill switch。M1：停止圖並設為 `ABORTED`；M4 起走完整的 `abort_handler`。節點都已跑完、只差 `run_end` 錨點的 run → 結束碼 7，什麼都不寫（以 `run resume` 補上錨點；#258）。帶 `--z3-key` 時必須給 `--toolkit`，否則結束碼 3，什麼都不寫；稽核紀錄驗證不通過 → 結束碼 8，不送 `run_end`（#277） | 0/3/4/7/8 | M1 |
| `vibecheck run claim` | `RUN_ID --sign ...` | 認領自動觸發的 run（`claim_run`，D7） | 0/4/5/7 | M2 |
| `vibecheck gate list` | `[--run RUN_ID] [--status open\|decided\|expired]` | 列出關卡 | 0 | M2 |
| `vibecheck gate show` | `GATE_ID [--out DIR]` | 輸出呈現包：已叢集、排序，附 file:line、片段、CWE、殘餘風險 | 0/6 | M2 |
| `vibecheck gate open` | `--gate G1..G5 --run RUN_JSON --audit-log PATH --gate-record-id ID [--job-id JOB] [--at TIME]` | 寫入該關卡的 `gate_opened`，逾時從這個時間起算（§3「G1–G5 的時間在決定當下檢查」）；之後以同一個 `--gate-record-id` 執行 `gate approve`。已開啟 → 印出原本的開啟時間；已決定、run 不在執行中、時間早於稽核紀錄的最後一個事件或不晚於 G0a 的決定、同一關卡（G5：同一個 job）另有未決定的開啟、G5 沒有 `--job-id` 或其他關卡給了、同一識別碼已為另一個 job 開啟 → 結束碼 3 | 0/3 | M2 |
| `vibecheck gate approve` | `GATE_ID --decisions decisions.yaml --sign ...` | 逐項 `accept`／`reject`／`needs_info` → 產生 GateRecord 並簽章 → `GateService.submit`。`decisions.yaml` 的格式是 [decisions.schema.json](schemas/decisions.schema.json)（第十四輪內部審查之前沒有格式）：每項的決定、備註、`risk_override`、沿用的 `carried_from`，G1 另可帶核准者改寫後的條目內容（`edited_item`）與問卷答案（`answers[]`）。G4 的核准者必須已認領該 run（`vibecheck run claim`；G4 核准者計入發起者，[02 §1.5](02-methodology.md#15-自動觸發與發起者)），否則拒絕 | 0/3/4/5/7 | M2 |
| `vibecheck gate reject` | `GATE_ID --reason TEXT --sign ...` | 整個關卡 `REJECTED`（等於全部項目 reject）；理由必填。**G2 不允許整關 reject**（G2 的整關結果只有 `APPROVED` 或 `EXPIRED`；要駁回請用 `gate approve` 逐項 `reject`／`needs_info`），對 G2 執行 → 結束碼 5 | 0/4/5/7 | M2 |
| `vibecheck audit verify` | `RUN_ID \| --engagement ID` | 重算 hash chain，並與錨點比對 | 0/8 | M1 |
| `vibecheck calibrate run` | `--config calibration.yaml [--split calibration\|holdout]` | 執行 Calibration Lab。讀取保留切分時寫入 `holdout_access_log` | 0/3/10 | M2 |
| `vibecheck calibrate rerun-minimal` | `--model-key KEY` | 05 §5.8 的最小重跑集；完成前該模型 w＝0 | 0/10 | M2 |
| `vibecheck calibrate check` | `[--models models.yaml]` | 檢查每個 `model_key` 都在 `valid_for_model_keys` 內，否則列出受影響的桶 | 0/10 | M2 |
| `vibecheck calibrate report` | `CALIBRATION_ID [--format json\|md]` | 輸出 M-1–M-11 與主要假設的結果 | 0/6 | M2 |
| `vibecheck report show` | `RUN_ID` | 摘要 | 0/6 | M2 |
| `vibecheck report export` | `RUN_ID --format json\|sarif\|markdown\|html --out DIR [--include-rejected] [--include-pass]` | `json`（M2 白箱、M4 完整）、`sarif`（M2 白箱、M4 完整；對應表見 §11.16）、`markdown`（M2／MVP-0：W5 的 `whitebox-report.md`，區段見 §11.16；MVP0-X5 的「報告首頁」就是它的第一節）、`html`（M5，靜態檔案） | 0/6/7 | M2/M4/M5 |
| `vibecheck report publish` | `RUN_ID [--dry-run]` | publisher：把摘要留言、以指紋去重的 issue 與修正說明發布到程式碼託管平台（§11.16）。委任設定沒有開啟 → 結束碼 5（開啟用的欄位是 engagement 的 `publishing`，v0.5，[09 BL-17](09-backlog.md)）；`--dry-run` 只輸出將要發布的內容。執行前先以 `--key-registry`、`--toolkit` 驗證 `--engagement` 的簽章，失敗 → 結束碼 4（#214）。目前這個指令還沒有接上發布用戶端：不帶 `--dry-run` 時列出規劃的動作、註明未發布並回結束碼 9 | 0/4/5/6/9 | M4 |
| `vibecheck feedback add` | `--fingerprint FP --label LABEL --reason TEXT --sign ...` | 登錄中的人（`security_reviewer` 或 `app_owner`）簽署的誤報／確認回饋；標籤與去向見 §11.16（回饋紀錄：`feedback.schema.json`，v0.5，[09 BL-18](09-backlog.md)） | 0/3/4/5 | M4 |
| `vibecheck selftest run` | `[--items ST-1,ST-3,...] --out selftest-report.json` | 06 §1.2.1 的自測；任一個 0 門檻失敗 → 10 | 0/10 | M1 |
| `vibecheck licenses check` | `[--lock FILE]` | 鎖檔中每個依賴在 `licenses.yaml` 都要有一列，否則失敗（[06 §2.3](06-security-legal-limitations.md#23-授權登錄表)） | 0/10 | M1 |
| `vibecheck db migrate` | — | 套用 `store/migrations/` 的 SQL | 0/9 | M1 |

- **冪等**：`gate approve` 以 `approval_hash`（決定內容＋被核准產物的 hash）判斷。同一份紀錄再送一次 → 0；關卡已有**不同**的決定 → 7。
- **`--key` 的簽章方式**：M1 只支援本地的加密 Ed25519 PEM（與 `tools/vchlib/crypto.py` 相同的格式）。改用 OpenSSH `ssh-keygen -Y` 或硬體金鑰，列在 §10。原因是 SSH 簽章格式不是「直接對 JCS 位元組做 Ed25519」，要新增一種 `alg`，會改動 D11 [H]。

## 5. 設定檔

### 5.1 檔案、擁有者與驗證點

| 檔案 | schema | 擁有者 | 是否簽署 | 在哪裡驗證 |
|---|---|---|---|---|
| `toolkit.yaml` | [toolkit-config](schemas/toolkit-config.schema.json) | `toolkit_maintainer`；隨部署管理，**不是 run 的輸入** | 否（檔案權限＋部署管線） | 每個行程啟動時；驗證失敗 → 行程拒絕啟動（CLI 結束碼 3） |
| `key-registry.yaml` | [key-registry](schemas/key-registry.schema.json) | 資安團隊，以組織根金鑰簽署 | 是（根金鑰） | `run_init`、G0a、G0b、`run_resume`、`gate approve`、`keys verify`；Z3 收到每個指令時也驗 |
| `engagement.yaml` | [engagement](schemas/engagement.schema.json) | `app_owner` 等（[02 §1.3](02-methodology.md#13-人工關卡一覽)） | 是 | `engagement verify`、`G0a_engagement_check`、每次 resume |
| `roe.yaml` | [roe](schemas/roe.schema.json) | ROE 簽署人 | 是 | `roe verify`、`G0b_roe_check`、`B4_preflight`、Z3 的每個指令 |
| `roe-archive/<hex>.yaml` | [roe](schemas/roe.schema.json) | G0b 寫入（#252） | 是（原 ROE 的簽章） | 參考驗證器：G0b 讀過、之後被新 ROE 取代的那幾份，依紀錄判斷（§2.3 G0b 的落地） |
| `models.yaml` | [model-registry](schemas/model-registry.schema.json) | `toolkit_maintainer` | 否；它的 hash 寫入 run 紀錄 | 啟動時與 `run_init`；允許清單由已簽署的 engagement 決定 |
| `agents.yaml` | [agent-registry](schemas/agent-registry.schema.json) | `toolkit_maintainer` | 否；hash 寫入 run 紀錄 | `run_init`；家族與血統規則由 `config` 驗證 |
| `tools.yaml` | [tool-registry](schemas/tool-registry.schema.json) | `toolkit_maintainer` | 否；hash 寫入 run 紀錄 | 啟動時（含 adapter 註冊檢查，§2.3）與 `run_init` |

另外還有兩個檔案：
- `calibration.yaml`（M2，`calibration.schema.json`，D15）：在 `run_init` 載入，以 `valid_for_model_keys` 比對。
- `licenses.yaml`（M1）：只在 CI 使用。

**規則** [H]：
- 所有 YAML 一律以 `keys/yamlstrict.py` 載入，**不只是**簽署文件。這樣同一個解析器不會有兩種行為。
- 一個 run 使用的每個設定檔，都把路徑與 hash 寫入 run 紀錄的 `config_refs`（§11.13）與 `config_loaded` 稽核事件；validator 以參照的檔案重算。
- run 執行中，設定檔改變**不影響**該 run。resume 時如果發現 hash 不同，run 維持原狀態，結束碼 7，並提示需要開新的 run。
- 以 JSON 格式儲存的文件（例如 GateRecord、稽核事件）同樣嚴格解析：重複鍵、NaN／Infinity、溢位的浮點數（例如 `1e400`）、絕對值超過 2^53 的整數、或需要整數處出現浮點數字面值 → `E-JSON-STRICT`（與 `E-YAML-STRICT` 對應；例外類別 `StrictJSONError`，§6.1）；該文件連同它的簽章與 hash chain 一律拒絕，簽署文件記為 `signature_invalid`（validator 強制）[H]。
- `models.yaml` 中 `litellm` 仍是未確認模型 ID 的別名以 `placeholder: true` 標記（目前只剩 `nemotron_cloud`；`gpt_flagship` 已依 §10 U-12 換成 `gpt-6-sol`），佔位的啟發式判斷涵蓋 `<...>`、`{...}`、`TBD`、`TODO`、`FIXME`、`實作時確認`；`litellm` 符合卻沒有標記 → `E-MODEL-PLACEHOLDER` [H]。已標記的佔位模型**只在 repo 範例**得到警告 `W-MODEL-PLACEHOLDER`；**真實 run**（validator `--real-run` 與 G0a）中，任何 agent 可達的佔位模型（主要模型或 fallback）都是 `E-MODEL-PLACEHOLDER` → G0a `VERIFY_FAILED` [H]。目前範例的預期警告只有一個：`nemotron_cloud` 的 `W-MODEL-PLACEHOLDER`（沒有 agent 會用到，所以 `--real-run` 也不報錯）。U-11、U-12 已決定，不再有 `W-MODEL-RETIREMENT` 與 `gpt_flagship` 的佔位警告。
- DB 目標的主機（`endpoint` 的 host 部分；`endpoint` 必須是 `host:port` 或 `[IPv6]:port`，無法解析 → `E-ROE-DB-SCOPE`）先正規化（去掉結尾的 `.`、大小寫摺疊、IDNA 轉換），再與同樣正規化的 ROE `exclusions.hosts` 精確比對，不能在其中；`db_access.endpoint` 的主機必須是某個 ROE DB 目標的主機且未被排除；違反 → validator 拒絕該 ROE（`E-ROE-DB-SCOPE`；[03 §7.6](03-system-architecture.md#76-db-快照種子資料與-oracle-唯讀存取)）[H]。
- `models.yaml` 的每個別名要有 `earliest_retirement` 欄位（[model-registry](schemas/model-registry.schema.json)；尚無公告日期時為 `null`）。Gateway 在日期前 30 天內，每次呼叫都寫警告事件；日期已過 → `ModelNotAllowed` [H]。

### 5.2 優先順序

從低到高：`toolkit.yaml` 的預設值 → `engagement.yaml` → `roe.yaml`。後面的只能**收緊**，不能放寬。唯一的例外是 ROE 的 `stop_conditions`：它由 ROE 簽署人簽署，可以覆寫預設值（[03 §7.3](03-system-architecture.md#73-限速與停止條件)）[H]。

| 設定 | 規則 |
|---|---|
| 關卡逾時 | `toolkit.yaml` 的 `gate_timeouts_hours` → engagement 可以縮短；上限是 `resume_deadline`，G0b 之前的關卡只受 engagement 的 `not_after` 限制，G0b 起也受 ROE 的 `not_after` 限制（[03 §6.2](03-system-architecture.md#62-關卡逾時預設值)） |
| 預算 | `toolkit.yaml` 的 `budget_defaults` → engagement 可以設定。**沒有預設的費用上限**：engagement 沒寫 → 需要花費的節點 fail-closed（[03 §11](03-system-architecture.md#11-成本與延遲模型)） |
| 允許的模型 | engagement 的允許清單 ∩ `models.yaml` ∩ `agents.yaml` 的綁定；交集為空的角色 → `run_init` 失敗（`ConfigInvalid`） |
| 停止條件 | ROE 有寫的鍵用 ROE 的值，沒寫的用 `toolkit.yaml` 的預設值 |
| 允許的工具與模式 | `tools.yaml` − `TOOLKIT_DENYLIST` − ROE 的 `denied_modes`，再 ∩ ROE 的 `allowed_tools` |
| 保證等級 | 只由 engagement 的 `assurance_profile` 決定（G0a 驗章），ROE 不能改。`lite` → 實際可用的安全等級＝ROE `allowed_safety_classes` ∩ {S0, S1}（`E-PROFILE-SAFETY`）；ROE `relay.mode: adaptive` 只在 `full` 有效（[02 §1.7](02-methodology.md#17-保證等級liteteamfull)、§11.15） |
| 沙箱資源 | 只看 `toolkit.yaml` 的 `sandbox`；run 不能改 |
| 保留期限 | `toolkit.yaml` 的上限 → engagement 的實際值 → ROE，後者只能更短；規則與錯誤碼見 [06 §2.2.1](06-security-legal-limitations.md#221-保留期限的優先順序-h)、§7.5 [H] |
| CLI 旗標、環境變數 | 不能改上面任何一項 |

### 5.3 環境變數與 secrets

環境變數只放**路徑、參照與 secrets**，不放任何會影響安全行為的設定 [H]。

| 變數 | 行程 | 內容 |
|---|---|---|
| `VIBECHECK_TOOLKIT` | 全部 | `toolkit.yaml` 的路徑 |
| `VIBECHECK_PG_DSN` | Z1 | Postgres 連線字串（secret） |
| `VIBECHECK_CAS_ROOT`、`VIBECHECK_AUDIT_ROOT` | Z1 | CAS 與稽核檔的根目錄 |
| `VIBECHECK_CAS_KEK_REF` | Z1 | CAS 加密金鑰在 KMS 中的參照（KMS 的選型見 §10） |
| `VIBECHECK_LLM_SECRET_<PROVIDER>` | 只有 Gateway | 各供應商的 API 金鑰，例如 `_ANTHROPIC`、`_OPENAI`、`_NVIDIA`、`_Z4`。Gateway 讀取後，以明確參數傳給 LiteLLM；參數名稱以釘選版本的文件為準 |
| `VIBECHECK_Z3_CLIENT_CERT`、`VIBECHECK_Z3_CLIENT_KEY` | Z1 | 連 Z3 的 mTLS 憑證 |
| `VIBECHECK_Z3_SERVER_CERT`、`VIBECHECK_Z3_SERVER_KEY`、`VIBECHECK_Z3_SERVICE_KEY` | Z3 | mTLS 憑證，以及 `z3_executor` 簽署所有權結果用的私鑰（路徑） |
| `VIBECHECK_Z3_SECRET_STORE` | Z3 | 所有權 token、測試帳號與 DB 憑證的 secret store。目前是本機 JSON 檔的路徑（`keys.secret_store`，#312）：ROE 中的參照（`vault://…`）對應到值；嚴格 JSON，必須是一般檔案，在 POSIX 上只能由執行者本人擁有與讀取（`chmod 600`），否則拒絕。Windows 沒有這種權限位元，要靠資料夾權限保護。檔案沒有加密。這些憑證**永遠不離開 Z3** |
| `VIBECHECK_Z3_SQL_DIR` | Z3 | seed manifest 以 hash 引用的 SQL 檔（重置腳本與 `verify_query_id` 的查詢）所在的資料夾；檔名是 sha256 的 64 個十六進位字元加 `.sql`，每次使用都重新核對，權限要求與 secret store 相同（#314） |
| `VIBECHECK_Z3_SNAPSHOT_DIR` | Z3 | 整庫快照檔的資料夾（#317）；必須已存在，在 POSIX 上只能由執行者本人擁有與開啟（`chmod 700`）。檔案含整個資料庫的內容，要放在有加密的磁碟上 |
| `VIBECHECK_SCOPE_PROXY_PYTHON` | Z3（只有 `scope_proxy`） | 裝有 `requirements-mitmproxy.txt` 的獨立虛擬環境的 Python；沒有設定就拒絕開 job，不退回其他代理（§11.7） |
| `VIBECHECK_Z3_CA_KEY_REF` | Z3（只有 `scope_proxy`） | Scope Proxy 本地 CA 私鑰在 Z3 secret store 中的參照（§11.7）；私鑰不離開 Z3 |
| `VIBECHECK_Z3_SESSION_KEK_REF` | Z3（只有 Session Provider） | 加密 storageState 的金鑰參照（§11.8） |
| `VIBECHECK_KEY_PASSPHRASE` | 載入私鑰 PEM 的行程（`run init`／`whitebox`／`claim`／`expire`、`gate verify`／`approve`、`report withdraw`、`sign`、副簽子行程；`vibecheck init` 用它加密新產生的金鑰） | 加密金鑰檔的通行碼（secret）。有終端機時不必設定，CLI 會互動詢問；沒有人能輸入時（排程、CI）才用。通行碼不接受命令列參數（其他行程看得到） |
| `VIBECHECK_PUBLISHER_TOKEN` | Z1（只有 `reporter` 的 publisher） | 程式碼託管平台的權杖，權限見 §11.16；預設不設定（publisher 關閉） |

- `config_loaded` 事件只記錄變數**名稱**與是否存在，不記錄值。
- 例外訊息與 log 一律經過遮罩函式，遮罩範圍包含上表所有值。
- **Z2 的 job 不繼承任何環境變數**。`AdapterPlan.env` 中含有 secret 樣式的值 → 拒絕。

### 5.4 其他設定與產物欄位

欄位的完整語意在各自連到的小節；這裡只列出在哪個檔案、由什麼檢查 [H]。欄位名稱以 [docs/schemas/](schemas/) 為準，錯誤碼以 `tools/vchlib/checks.py` 為準。

| 檔案 | 欄位 | 用途 | 檢查 | 細節 |
|---|---|---|---|---|
| `engagement.yaml` | `assurance_profile`（`lite`、`team`、`full`） | 保證等級 | `E-PROFILE-SAFETY`（`lite` 只允許 S0／S1；`MANUAL` 測試案例除外）、`E-ROE-SOD`、`E-GATE-SOD`、`E-G5-TWO-PERSON`（`full`）、`E-ROE-RELAY-MODE`（`adaptive` 只在 `full`） | [02 §1.7](02-methodology.md#17-保證等級liteteamfull)、[03 §6.4](03-system-architecture.md#64-保證等級對簽署的影響) |
| `engagement.yaml` | `role_consolidation`（`acknowledged`、`person_id`、`statement`；可以是 null） | Lite 模式一人兼多角色的明示聲明 | 只在 `lite` 使用，`person_id` 必須是登錄中的人、`statement` 不可空（`E-ENG-PROFILE`）；沒有聲明卻一人兼多角色 → `E-ROE-SOD`（ROE 簽署）、`E-GATE-SOD`（同一份 GateRecord）；聲明的這個人同時是法務聲明者與 `test_lead` → 警告 `W-L5-LITE`（取代 `E-L5`，報告首頁註明法務聲明是自簽） | 同上 |
| `engagement.yaml` | `gate_approvers`（`G0a`、`G1`、`G2`） | G0b 之前各關卡的核准者 | `E-GATE-APPROVER-ENG`；G0b／G3／G4／G5 的核准者來自 ROE（`E-GATE-ROE-APPROVER`）；G3／G4／G5 的決定時間必須在 ROE 效期內（`E-GATE-ROE-VALIDITY`；G0b 本身就是檢查 ROE 效期的關卡，ROE 尚未生效時是讓 run 暫停，不適用這個錯誤碼） | [03 §6.3](03-system-architecture.md#63-核准者來源與逐項核准) |
| `engagement.yaml` | `providers[]`（`family`、`zdr`、`zdr_evidence_ref`、`dpa_signed`、`retention_days`、`region`） | 供應商的 ZDR／DPA 宣告 | `E-ENG-PROVIDER` | §11.14 |
| `roe.yaml` | `targets[].build_identity`（`method`：`header`、`endpoint`、`none`；`header_name`、`path`、`json_pointer`） | 確認 staging 跑的是被審查的 commit | `E-RESULT-BUILD`；`method` 與其他三個欄位的搭配 → `E-ROE-TARGETS` | §11.7 |
| `roe.yaml` | `targets[].ownership_proof.method: platform_project`（`platform`、`project_ref`、`evidence_ref`；`token_ref` 改為可以是 null）；頂層的 `platform_policies[]` | 共享平台網域的所有權 | `E-ROE-PLATFORM` | §11.9 |
| `roe.yaml` | `test_roles[].login` 的 `mfa`、`captcha_bypass`、`idp`；`test_roles[]` 的 `whoami` 與 `storage_state_encrypted: true` | 登入方式與每批的身分確認 | schema；測試案例用到的角色都要有 `whoami`（`E-ROE-WHOAMI`） | §11.8 |
| `roe.yaml` | `relay.mode`（`scripted`、`adaptive`） | 多輪對話的產生方式 | `adaptive` 只限 `full`（`E-ROE-RELAY-MODE`）；`scripted` 時多輪測試案例要有 `script_turns`（`E-TC-SCRIPT`） | §11.15 |
| `roe.yaml` | `exclusions.hosts` 的 `*.` 萬用字元；`targets[].base_url` 與 `stop_conditions.health_url` 只允許 `https://`（`http://` 只限 `localhost`、`127.0.0.1`、`[::1]`） | 範圍 | 測試案例的主機被排除 → S3（`E-TC-ADMISSIBLE`）；ROE 自己的目標落在排除清單內 → `E-ROE-TARGETS`（DB 目標 `E-ROE-DB-SCOPE`）；URL → `E-ROE-URL` | §11.7 |
| `models.yaml` | `pricing`（`input_usd_per_mtok`、`output_usd_per_mtok`、`as_of`、`source`；null＝價格未知）、`rate_limits`（`rpm`、`tpm`）、`tokenizer` | 成本估算與 token 計算 | 形狀由 schema 檢查；engagement `budgets` 每一層的 `max_cost_usd` 一律必填（schema＋`E-ENG-BUDGET`），所以價格未知時同樣 fail-closed | §11.12、§11.3 |
| `calibration.yaml` | `result.high_precision_rules[]`（`adapter`、`rule_id`、`tool_version`、`cwe_bucket`、`n`、`precision_lower95`）；`result.thresholds.high_precision_min`（`value` 預設 0.90） | 強工具佐證 | `E-VERDICT-TOOLCORR`、`E-VERDICT-TOOLSIGNAL`、`E-VERDICT-SOURCES` | [05 §5.10](05-bias-calibration.md#510-掃描器規則的高精準名單high_precision_rules)、§11.2 |
| `seed-manifest.yaml` | `namespace`（必須含 `{run_id}`，例如 `vc-{run_id}-`）、`seeding`、`teardown`、`reseed_per_trial`、頂層的 `create_only_endpoints[]`、每個種子的 `path_templates[]` | 種子生命週期與寫入範圍 | `E-TC-MUTATION-SCOPE`（該測試案例同時成為 S3）；`create_only_endpoints` 的目標必須是 ROE 的 http 目標（`E-SEED-MANIFEST`） | §11.6 |
| `agents.yaml` | 分析者池 `result_analyst_a`、`result_analyst_b`、`result_analyst`；reviewer 與 verifier 只能用 `read_slice`；`invariant_drafter` 的工具是 `read_inventory`、`write_blackboard`（不能有 `read_slice`）；`commander` 沒有工具 | 解讀的跨家族確認；最小權限 | `E-RESULT-ANALYST-ROLE`、`E-AGENT-TOOLS` | [05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則) |
| run 紀錄 | `config_refs`（`models`、`agents`、`tools`、`calibration`、`invariants`、`seed_manifest`）、`prompt_templates[]`、`tool_versions[]`、`rule_version`、`baseline_run_id` | run manifest | `config_refs.*.sha256` 重算（`E-DERIVED`）；路徑的檔案種類、`tool_versions` 與稽核事件一致（`E-RUN-CONFIG`）；`rule_version`（`E-RUN-RULE-VERSION`）；`baseline_run_id`（`E-CLUSTER-BASELINE`） | §11.13 |
| `invariants.yaml` | `data_classification[]`、`llm_tools[]`、`limits[]`、`policies[]`、`access_matrix[].ownership`；頂層的 `level_triggers[]` 與 `baseline_levels`（`asvs`、`aisvs`） | G1 規格 | `E-INVARIANT-LEVEL`、`E-INVARIANT-REF` | §11.4 |
| `inventory.json` | `frameworks[]`；`endpoints[]` 的 `kind`、`auth_required`、`middleware_refs`；`db`、`auth`、`env_vars[]`、`blind_spots[]`、`features[]` | W0 的產出 | `E-INVENTORY`、`E-INVENTORY-REF`、`E-PLAN-FACETS` | §11.1 |
| 發現項（finding） | 證據的 `kind`（`code_snippet`、`inventory_fact`、`config_fact`）、`fact_ref`、`key_path`、`asserted`；`match` 新增 `MATCHED_SHIFTED`；`facet`（13 個面向） | 不是程式片段的證據；審查面向 | `E-FINDING-EVIDENCE`、`E-FINDING-MATCH`、`E-FINDING-STATUS`、`E-INVENTORY-REF`；所屬叢集的桶必須在 `FACET_BUCKETS[facet]` 中（`E-FINDING-FACET`） | §11.1、[05 §3](05-bias-calibration.md#3-設計規則) |
| 切片（slice） | `redaction_map_sha256`、`prompt_template_sha256` | 新的 `slice_id` | `slice_id` 重算（`E-DERIVED`）；範本不是 run 的 `prompt_templates` 之一，或遮罩表不是 run 的 `redaction_map_ref` → `E-SLICE-IDENTITY` | §11.3 |
| 叢集（cluster） | `origin`（`white_box`、`black_box`；v0.5 加 `tool_only` 與 `tool_report_refs`）、`threat_id`、`canonical_location.endpoint`、`fingerprint`、`baseline_state`、`reopened` | 黑箱起源的叢集；跨 run 的指紋 | `E-CLUSTER-ORIGIN`、`E-CLUSTER-FINGERPRINT`、`E-CLUSTER-BASELINE` | §11.16 |
| 裁決（verdict） | `tool_signal`、`independent_sources`、`provisional`、`no_eligible_verifier`、`votes[].cited_evidence`；`rule_version` 固定為目前的 `RULE_VERSION`（目前 `05-v0.19`；v0.5 起 `05-v0.5`） | 強弱工具訊號、校準前的標示 | `E-VERDICT-TOOLSIGNAL`、`E-VERDICT-SOURCES`、`E-VERDICT-PROVISIONAL`、`E-VERDICT-NOELIGIBLE`、`E-VERDICT-RULE-VERSION`；`cited_evidence` 由 schema 檢查 | §2.3、§11.2、§11.11 |
| 測試案例（testcase） | `oracle.types[]`、`controls[]`、`script_turns`、`request_allowlist[].step_id`、`request_allowlist[].graphql_operation` | 對照組、多輪腳本、寫入範圍 | `E-TC-CONTROLS`、`E-TC-SCRIPT`、`E-TC-MUTATION-SCOPE`、`E-TC-REQ-UNAPPROVED` | §11.6、§11.15 |
| 測試結果（testresult） | `controls[]`、`fail_oracles[]`、`outcome: INVALID`、`observed_build_id`、`request_log_sha256`、`interpretation` | 對照結果、build 識別、解讀 | `E-RESULT-CONTROLS`、`E-RESULT-INVALID`、`E-RESULT-ORACLE`、`E-RESULT-BUILD`、`E-RESULT-REQUEST-LOG`、`E-RESULT-ANALYST`、`E-RESULT-ANALYST-ROLE` | §11.7、[05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則) |
| report-manifest | `metrics`（`results_total`、`results_invalid`、`control_pass_rate`）、`build_unverified_targets[]`、`absent_fingerprints[]` | 報告的確定性計數 | `E-REPORT-METRICS`、`E-RESULT-BUILD`、`E-CLUSTER-BASELINE` | §11.16、§11.17 |
| Commander 計畫 | `round`（1–2）、`extra_dispatch[].target`（`{kind, id}`） | CMD-2 加派 | `E-PLAN-ROUNDS`、`E-PLAN-TARGET`；每個切片的 `facets` 必須涵蓋必要面向（`E-PLAN-FACETS`） | §11.1 |
| DFD | 每個元素的 `provenance`；trust boundary 的 `kind` | 元素出處、邊界種類 | schema；只有 trust boundary 的 `kind` 不是 null（`E-DFD`） | §11.5 |

- 優先順序照 §5.2：`assurance_profile` 只寫在委任設定（G0a 驗章），ROE 不能改。
- 「run 紀錄」以下各列是 run 產生的紀錄或產物，不是部署時的設定檔；列在這裡，是因為它們的新欄位是其他元件的輸入，或由 validator 交叉檢查。
- v0.3 的 validator 另有兩個不屬於單一欄位的錯誤碼：`E-INPUT-SHAPE`（檔案的形狀不對：整體該是物件卻是陣列，或任何深度的欄位 JSON 型別不合 schema，例如該是字串卻是陣列、不允許 `null` 的欄位寫了 `null`；包含 schema 以 `if`／`then` 依事件類型規定的欄位，例如稽核事件的 `payload`；該檔只報一次，並從語意檢查中隔離，其他檔案照常檢查；`E-SCHEMA` 仍逐欄指出位置）；`E-SCHEMA-FORMAT`（schema 用到 validator 沒有檢查器的 `format`；目前只有 `date-time`、`date`、`uri` 有檢查器）。

## 6. 錯誤、重試與冪等

### 6.1 錯誤分類

所有例外都繼承 `VibeCheckError`，並帶有三個屬性：
- `error_class`：寫入 `RunState.errors[].error_class`（[03 §5.1](03-system-architecture.md#51-statepydantic示意)）；
- `retryable`；
- `exit_code`。

節點依下表決定 run 的後果 [H]：

| 例外（`error_class`） | 典型來源 | 可重試 | run 的後果 | 稽核事件 | 結束碼 |
|---|---|---|---|---|---|
| `ConfigInvalid` | `run_init`、行程啟動 | 否 | `FAILED` | `config_loaded`（失敗） | 3 |
| `SchemaInvalid` | Blackboard、設定檔 | 否 | 看節點：LLM 輸出 → 修復 ≤2 次；其他 → `FAILED` | `schema_repair`／`artifact_validation` | 3 |
| `StrictYAMLError` | 簽署文件、設定檔 | 否 | **簽署文件**（engagement、ROE、`key-registry.yaml`、GateRecord）→ 由 `SignatureVerifier` 轉為 `SignatureInvalid`，後果同下一列；**未簽署設定檔** → 同 `ConfigInvalid` | 簽署文件：`signature_invalid`；設定檔：`config_loaded`（失敗） | 簽署文件 4；設定檔 3 |
| `StrictJSONError`（`E-JSON-STRICT`） | JSON 格式的文件（GateRecord、稽核事件、JSON 範例實例） | 否 | 觸發條件：重複鍵、NaN／Infinity、溢位的浮點數（例如 `1e400`）、絕對值超過 2^53 的整數、需要整數處卻是浮點數字面值。**簽署文件**（GateRecord 等）→ 視為簽章無效，後果同下一列（與 §5.1 一致）；**未簽署文件** → 同 `ConfigInvalid` | 簽署文件：`signature_invalid`；其他：`config_loaded`（失敗）或 `artifact_validation` | 簽署文件 4；其他 3 |
| `SignatureInvalid`、`RegistryRollback` | G0a、G0b、resume、gate、Z3 | 否 | G0a／G0b → `ABORTED`；B 階段執行中（`B4_preflight`、Z3）驗章失效（金鑰撤銷、簽章無效、文件被改）→ `abort_handler` → `ABORTED`；resume 或 gate → 維持原狀態。**到期不屬於這一列**，見 `OutsideWindow` | `signature_invalid`、`engagement_verify_failed`／`roe_verify_failed` | 4 |
| `PolicyDenied` | Policy Engine | 否 | 看動作：CMD 計畫 → 該計畫作廢；工具呼叫 → 該 job `SKIPPED`；resume → 維持原狀態 | `policy_decision`（deny） | 5 |
| `LegalReviewPending` | G0b 的 L-5 | 否 | `SUSPENDED`（`suspended_wait`） | `roe_verify_failed` | 5 |
| `OutsideWindow` | G0b、`B4_preflight`、resume | 否 | `SUSPENDED`；包含執行中 ROE 的 `not_after` 或 `legal_review.expires_at` 已過：保留 checkpoint，resume 需要一份新的有效 ROE（重跑 G0b），`B4_preflight` 再檢查一次（[03 §5.6](03-system-architecture.md#56-中止補償與-resume)）[H] | `run_status_changed` | 5 |
| `RedactionMissing` | Gateway | 否 | 該節點失敗 → `FAILED`（這是程式錯誤，正常流程不會發生） | `llm_refused_policy` | 5 |
| `ModelNotAllowed`、`DataClassDenied`、`EndpointDenied` | Gateway | 否 | 該票記為缺票（`missing_votes.reason = policy`）；另寫 `policy_violation` | `llm_refused_policy`、`policy_violation` | 5 |
| `BudgetExceeded` | Gateway、BudgetTracker | 否 | 進 `GB_budget_gate`（`WAITING_GATE`） | `budget_exhausted` | — |
| `ProviderRateLimited` | Gateway | 是（§6.2） | 用盡 → 缺票 | `retry`、`missing_vote` | — |
| `ProviderUnavailable` | Gateway | 是（§6.2） | 用盡 → 同家族 fallback → 缺票 | `retry`、`fallback_used`、`missing_vote` | — |
| `ProviderRefused` | Gateway | 否 | 缺票（`reason = refused`） | `missing_vote` | — |
| `SchemaRepairExhausted` | Gateway | 否 | 看節點（[03 §5.7](03-system-architecture.md#57-節點規格表)）：缺票、空白矩陣或 `MANUAL` | `schema_repair`、`missing_vote` | — |
| `SandboxInfraError` | SandboxRunner | 是（1 次） | 單一工具 → 缺口；W0 或全部 W1 工具 → `FAILED` | `sandbox_job_end` | 9 |
| `SandboxLimitExceeded` | timeout、OOM、輸出超過上限 | 否 | 缺口（`killed_reason`） | `sandbox_job_end` | — |
| `EgressBlocked` | Z2 或 Z3 的網路政策 | 否 | 該 job 的結果丟棄並列為可疑；ST-1／ST-7 計數 | `egress_blocked` | — |
| `ScopeViolation` | Scope Proxy | 否 | 依 03 §7.3：job 停止；指向 ROE 以外主機 → 另寫 `policy_violation` | `egress_blocked`、`policy_violation` | 5 |
| `OwnershipFailed` | B0、`B4_preflight` | 否 | 該目標 `SKIPPED`；全部目標失敗：B0 → `B6_report`（M1 是 `m1_finish`），`B4_preflight` → `abort_handler` → `STOPPED`（[03 §5.5](03-system-architecture.md#55-b4-執行迴圈)） | `ownership_check` | — |
| `Z3Unavailable` | Executor 用戶端 | 是（§6.2） | 用盡 → `SUSPENDED` | `run_status_changed` | 9 |
| `AnchorRejected` | `AnchorCountersigner`（Z3 拒簽錨點） | 否（重試也不會成功） | `SUSPENDED`，等人檢查稽核檔 | `anchor_rejected`（附 `reason`） | 9 |
| `StaleLease` | `JobLedger`、Scope Proxy、Sandbox 派送、Model Gateway 的出口檢查 | 否 | 該 worker 停止，不送出新請求、不覆寫結果；job 由目前的持有者繼續 | `policy_violation` | —（run 不因此結束） |
| `JobAlreadyExecuted` | `JobLedger.claim` | 否（不是失敗） | 回傳帳本中原本的結果，不重跑 | `job_skipped` | — |
| `ReferenceExpired` | `ContentStore.get` | 否 | 該節點失敗 → `FAILED` | `policy_violation` | 8 |
| `NotFound` | `ContentStore.get`、`KekProvider.unwrap`（§2.2 一直引用這個名稱，本表原本沒有這一列） | 否 | 該節點失敗 → `FAILED` | `artifact_validation` | 8 |
| `StopConditionTriggered` | Executor | 否 | `abort_handler` → `STOPPED` | `stop_condition` | — |
| `BuildMismatch` | `B4_preflight`、Executor（§11.7） | 否 | 該目標本批的 job `SKIPPED`（`build_mismatch`），列入 B6；其他目標繼續 | `policy_decision`（deny） | — |
| `SessionUnavailable` | `B4_preflight` 的 whoami、Session Provider（§11.8） | 重新登入 1 次 | 該角色本批的 job `SKIPPED`（`session_unavailable`；登入方式無法自動化時為 `login_unavailable`），列入 B6 | `session_login`（失敗） | — |
| `SeedSetupFailed` | 種子 job（§11.6） | 否 | 依賴該種子的 job `SKIPPED`（`seed_setup_failed`），列入 B6 | `tool_invocation_end`（`ok: false`） | — |
| `TeardownFailed` | 種子清理（§11.6） | 1 次 | 缺口 `teardown_failed`，報告列出殘留物件；run 最終為 `COMPLETED_WITH_GAPS` | `tool_invocation_end`（`ok: false`） | — |
| `RestoreFailed` | Snapshot | 是（2 次） | `abort_handler` → `FAILED`，並通知聯絡人 | `restore_failed` | — |
| `IntegrityError` | CAS、稽核、checkpoint 反序列化 | 否 | `FAILED` | `policy_violation` | 8 |
| `AuditUnavailable` | AuditWriter | 立即重試最多 3 次 | 仍失敗 → 該節點失敗 → `FAILED`（沒有稽核就不繼續） | —（寫入行程 log，並發出告警） | 9 |
| `StoreUnavailable` | Postgres | 是（§6.2） | 用盡 → 行程結束；重啟後從 checkpoint 續跑 | — | 9 |
| `InternalError` | 其他 | 否 | `FAILED` | `run_status_changed` | 1 |

- 每筆 `ErrorRecord` 寫入 `node`、`error_class`、`attempt`，以及 `detail_ref`（詳細內容放在 CAS，已遮罩）。
- 例外訊息不含 secrets、prompt 本體或目標回應本體，只含 hash 與位置。

### 6.2 重試與退避

| 情況 | 策略 [H] | 上限 | 用盡後 |
|---|---|---|---|
| LLM 429 | 依 `Retry-After`（最多等 60 秒）；沒有這個標頭就指數退避 2、4、8 秒＋full jitter | 3 次（[03 §5.9](03-system-architecture.md#59-fan-outfan-in重試缺票)） | 缺票 |
| LLM 5xx、逾時、連線錯誤 | 指數退避 2、4、8 秒＋jitter | 3 次 | `models.yaml` 的同家族 fallback（各自再算 3 次）→ 缺票 |
| LLM 輸出不符 schema | 把驗證錯誤送回同一模型修復 | 2 次 | 看節點（§6.1） |
| Z2 基礎設施失敗 | 立即重試 | 1 次 | 缺口或 `FAILED` |
| `W4_exec` | 重試 | 1 次 | `ERROR` |
| Z3 無法連線 | 5、15、45 秒 | 3 次（[03 §5.4](03-system-architecture.md#54-b-子圖g0b-到-g4)） | `SUSPENDED` |
| 錨點副簽（`countersign`）單次呼叫逾時 | 10 秒 [H]，逾時算 Z3 無法連線，沿用上一列的退避 | 同上 | `SUSPENDED` |
| `B4_s2_restore` | 立即重試 | 2 次 | `abort_handler` |
| Postgres 暫時性錯誤 | 0.5、1、2、4、8 秒 | 5 次 | 行程結束 |
| **絕不重試** | 驗章失敗、政策拒絕、範圍違規、停止條件、`BudgetExceeded`、完整性失敗、黑箱測試請求本身（避免超出 `max_requests`；工具自己的重試也要關閉） | — | — |

- 每次重試都寫 `retry` 事件，內容包含次數與原因。
- 退避時間計入節點的時限，但不計入 LLM 預算。

### 6.3 冪等鍵

| 對象 | 冪等鍵 [H] | 已存在時 |
|---|---|---|
| run | `run_id`（UUIDv7） | `run_init` 略過建立 |
| CAS 物件 | `sha256`（明文內容） | 直接回傳同一個 ref |
| Blackboard 發布 | 物件 JCS 的 sha256 | 回傳同一個 ref（append-only） |
| LLM 請求 | sha256（`engagement_id`＋資料等級＋模型 ID＋版本＋參數＋prompt hash＋schema hash＋取樣序號）（v0.4；[03 §5.8](03-system-architecture.md#58-節點邊界規則)） | 從 CAS 讀回應，不重新呼叫、不重複計費；不跨委任重用；刻意的重複取樣各有自己的序號 |
| Sandbox job | sha256（image digest＋argv＋輸入 hash）（[03 §2](03-system-architecture.md#2-部署與信任區)） | 讀已存在的結果 |
| 所有權驗證 | `(run_id, target_id, batch_id)` | 讀已簽署的結果 |
| S2 快照 | `run_id + job_id` | 略過 |
| B4 job | Z3 的 job 帳本（權威，v0.4）；`executed_jobs` 與 `JobStatus` 只是快取 | 帳本已有紀錄 → Executor 拒絕執行並回傳原結果，即使 checkpoint 回溯過；`EXECUTING` 但沒有結果 → `INTERRUPTED`（[03 §5.6](03-system-architecture.md#56-中止補償與-resume)） |
| 開關卡 | `(run_id, gate, round)` | 不重複開啟、不重複通知 |
| GateRecord | `approval_hash` | 同一份 → 成功；不同 → 7 |
| 稽核事件 | `idempotency_key` ＝ `run_id:node:<上列鍵>` | Audit Writer 寫入端去重，不寫新行，回傳原本那一行的 `seq`；稽核檔中同一 run 的鍵唯一（`E-AUDIT-IDEMPOTENCY`，[03 §5.8](03-system-architecture.md#58-節點邊界規則)）。同一個鍵但內容不同（`event_type`、`actor`、`node`、`zone`、`payload`、`payload_refs` 任一項；`ts`、`seq`、`prev_hash` 與簽章不比）→ `AuditConflict`，不寫入 |

## 7. 持久化

### 7.1 LangGraph checkpointer

> **2026-12-13**：[ADR 0004](adr/0004-self-hosted-lgapi-state-machine.md) 決定編排層採用自建的 `vibecheck.graph.lgapi`，不引入 `langgraph`、`langgraph-checkpoint-postgres`、`langgraph-checkpoint-sqlite`。本節以下的套件名稱與版本是原設計，保留供對照；設計規則（`thread_id`、state 只放 ref、checkpoint 不是授權依據、metadata 與 `state_sha256`）仍適用於自建實作。目前 `state_sha256` 算的是 `RunState` 的序列化結果，還不是 `run.schema.json` 的那份文件。

- **正式環境**使用 PostgresSaver，以 `thread_id` 為鍵 [V][E:orchestration-05]，套件是 langgraph-checkpoint-postgres 3.1.2，依賴 psycopg [V][E:orchestration-42]。
  - psycopg 是 LGPL-3.0，屬於 **M1 前的法務閘門**：未確認前只做內部部署、不散布映像（[07 §3](07-roadmap.md#3-入口閘門法務與查證)）。
- **測試**使用 InMemorySaver 與 SqliteSaver [V][E:orchestration-05]。SqliteSaver 來自 langgraph-checkpoint-sqlite 3.1.1（MIT）[V][E:orchestration-59]。它同時是**單機 profile 的正式 checkpointer**（[§11.20](#1120-lite-的單機部署-profile-與-vibecheck-inith)），所以隨單機 profile 散布，不只是測試依賴；兩種 saver 的行為差異還沒有實測（[§11.21](#1121-langgraph-相容性-spike原型關卡h)）。
- LangGraph 本身鎖定 1.2.12（MIT）[V][E:orchestration-01]。
- **設計規則** [H]：
  - `thread_id = run_id`；子圖使用 LangGraph 預設的 namespace。
  - **state 只放 ref 與小型結構**（`RunState`，[03 §5.1](03-system-architecture.md#51-statepydantic示意)），不放程式碼、prompt、回應或測試日誌。C 級內容只存在 CAS（加密）。
  - **checkpoint 不能當作授權依據**。resume 值（`gate_record_id`）一律回到 Postgres 讀 GateRecord 並重新驗章（[03 §6](03-system-architecture.md#6-人工關卡服務)）。
  - interrupt 前沒有副作用，因為 resume 會從節點開頭重新執行 [V][E:orchestration-04]。
  - 每個 checkpoint 另寫一筆 metadata，格式是 [checkpoint-metadata.schema.json](schemas/checkpoint-metadata.schema.json)：`checkpoint_id`、`run_id`、`thread_id`、`parent_checkpoint_id`、`node`、`created_at`、`state_sha256`、`schema_version`、`run_status`、`pending_interrupt`、`encrypted`、`authoritative`（一律 `false`，表示 checkpoint 不是授權依據）。
  - **`state_sha256` 是該 checkpoint 當下 run 紀錄的內容雜湊**（`content_hash`，對象是 [run.schema.json](schemas/run.schema.json) 的那份文件）。run 紀錄是 `RunState` 的持久化形式（[03 §5.1](03-system-architecture.md#51-statepydantic示意)），所以雜湊算的是寫得進 bundle、驗得到的那一份，不是記憶體中的物件。載入 checkpoint 時以還原出的 run 紀錄重算，不符 → `IntegrityError`。bundle 帶的是該 run **最後一個** checkpoint 的中繼資料：validator 以 bundle 中的 run 紀錄重算（不符 → `E-DERIVED`），並要求 `run_status`、`thread_id` 與 run 相符（`E-CHECKPOINT`）。2026-11-24 以前這裡寫「`RunState` 的 JCS hash」，與參考驗證器不一致，已更正。
  - `RunState` 的 schema 不向後相容時，要在 `graph/migrations.py` 提供 `vN → vN+1` 的純函式，並附測試。
  - 限制 checkpoint 資料表的存取：只有 Z1 的服務帳號可以寫；Gate Service 只能讀（[06 §1.6](06-security-legal-limitations.md#16-人工關卡的完整性與簽章d11)）。

### 7.2 Postgres 資料表（Z1）

由 `store/migrations/NNNN_*.sql` 建立 [H]：

| 資料表 | 內容 |
|---|---|
| `runs` | run 紀錄：狀態、run_kind、發起者、run manifest（`config_refs`、`prompt_templates`、`tool_versions`、`rule_version`、`baseline_run_id`，§11.13）、`redaction_map_ref`、`key_registry_ref`、`resume_deadline` |
| `run_audit_anchors` | `run_id`、`seq`、`line_sha256`（錨點事件自己那一行的 sha256）、時間 |
| `gate_records` | GateRecord 本體（JCS）、分離式簽章、`approval_hash`、驗章結果 |
| `gate_spot_checks` | ASI09 抽查：抽中的關卡、複核者、期限、結果 |
| `blackboard_index` | `run_id`、`kind`、`ref`、schema `$id`、provenance、建立時間 |
| `llm_cache` | 快取鍵 → 回應 ref、token 數、費用 |
| `sandbox_jobs` | job ID → `SandboxResult` ref |
| `budget_ledger` | 每次 reserve 與 record（M2） |
| `key_registry_state` | 上次接受的版本與 hash（防回滾） |
| `run_locks` | 不是資料表，而是以 `run_id` 為鍵的 PostgreSQL advisory lock；Run Controller、Gate Service、`run abort` 修改 run 之前取得（[03 §5.8](03-system-architecture.md#58-節點邊界規則)） |
| Z3 `job_ledger` | 在 Z3（不在 Z1 的資料庫），append-only：`run_id`、`job_id`、`g5_gate_record_id`、`started_at`、`finished_at`、`result_ref`、`holder`、`fencing_token`、`lease_expires_at`（§2.3 的 `JobLedgerEntry`）；每筆以 z3_executor 金鑰簽署。不受 checkpoint 回溯影響 |
| Z3 `restore_scope` | 與 `job_ledger` 同一個 SQLite 檔，append-only：`seq`、`resource`、`run_id`、`step_id`、`event`（`claim`／`renew`／`release`／`override`）、`holder`、`fencing_token`、`lease_expires_at`、`at`、`detail`（人工解除時為簽署的聲明）、`signer_fingerprint`、`signature`（§2.3 的 `RestoreScopes`，#316） |
| LangGraph 的資料表 | 由 checkpointer 自己建立；本工具包的遷移**不修改**這些資料表 |

### 7.3 CAS 配置

```text
$VIBECHECK_CAS_ROOT/<engagement_id>/            # v0.5：每個委任一個儲存根，不跨委任共用內容或快取
  sha256/ab/cd/abcd…ef          # 密文（AEAD；演算法與 KMS 見 §10）
  refs/ab/cd/abcd…ef/<run_id>.<ref_id>.json
      # v0.5：生命週期參照 {run_id, producer_node, media_type, data_class, retention_starts_at,
      #        retention_days, legal_hold, created_at}；同一內容可以有多筆參照
      # 每筆參照另帶 mac（見下方「參照經過認證」）
  refs.key                       # 參照的 MAC 金鑰，以該委任的 KEK 包裝
  .cas.lock                      # 委任層級的檔案鎖（見下方「讀寫彼此序列化」）

<tombstone_dir>/<sha256(engagement_id)>.destroyed    # LocalKekProvider 的墓碑：該委任的 KEK 已銷毀
```

- ref ＝ 明文的 sha256。`get()` 先解密，再重算 hash。
- **hash 不是授權**[H]：讀取要檢查呼叫者、委任與一筆仍有效的生命週期參照；知道 hash 不代表有權讀。儲存根依委任隔離，金鑰（KEK）也依委任分開；跨委任去重要先完成授權與金鑰隔離設計，MVP 不啟用。LLM 快取（03 §5.8）的鍵已含 `engagement_id`，與此一致。
- **參照經過認證**[H]：每筆參照帶 HMAC-SHA256（`mac`），涵蓋參照的所有欄位與它所屬內容的 hash，金鑰存在 `refs.key`、只有該委任的 KEK 解得開。偽造的參照、在磁碟上被改過的參照（例如把 `retention_days` 改大）、從另一個內容搬來的參照，`get()` 一律回 `IntegrityError`；`gc()` 不依這種參照刪除任何東西。`refs.key` 遺失或解不開時既有參照一律不採信，也不重新產生金鑰。已知限制：把同一筆參照換回較舊的真實版本（例如 `revoke` 之前的）擋不住，這需要目錄之外的單調紀錄。
- **讀寫彼此序列化**[H]：`put`、`get`、`revoke`、`set_legal_hold`、`gc` 全程持有該委任儲存根的檔案鎖 `.cas.lock`（跨行程）。沒有這把鎖，`gc` 可以插在 `put` 的「看到內容已存在」與「寫入自己的參照」之間，`put` 回傳的 ref 之後讀不到。目前的實作等鎖沒有逾時。
- **KEK 銷毀是持久的**[H]：`destroy` 留下墓碑檔，之後以同一把主金鑰重建的 provider 仍回 `NotFound`。限制：墓碑檔被刪除或儲存目錄被還原到銷毀之前的備份，銷毀即失效（本機 provider 的 KEK 由主金鑰推導，主金鑰還在就算得出來）；要有對外可主張的銷毀，KEK 必須放在 KMS（§10 U-05）。
- 寫入的方式：先寫暫存檔，再原子性地 rename。內容已存在 → 不覆寫內容，但**新增一筆自己的生命週期參照**；同 hash 的第二次寫入不能沿用第一筆的資料等級、起算點或保留期限。
- **Z3 有自己的儲存區**，不同步到 Z1：`oracle_capture` 的 before 內容、session 狀態。Z1 只收到 hash 與比對結果（[03 §7.6](03-system-architecture.md#76-db-快照種子資料與-oracle-唯讀存取)）。

### 7.4 稽核檔配置

```text
$VIBECHECK_AUDIT_ROOT/<engagement_id>/
  engagement.jsonl              # 跨 run 事件
  runs/<run_id>.jsonl           # 每個 run 一個檔
  runs/<run_id>.lock            # Audit Writer 的檔案鎖
```

- 欄位、hash chain、每 500 個事件錨定：見 [03 §13.1](03-system-architecture.md#131-稽核事件格式audit-eventschemajsonh)。
- 事件類型的 enum 以 03 §13.2 為準，程式中放在 `models` 的產生碼中（`audit-event.schema.json`）。
- 一個 run 的檔案不輪替。run 結束時寫最後一個錨點。
- **分行**：`AuditWriter` 與所有讀取端（`audit verify`、validator）都只以 `\n` 分行，不使用 `str.splitlines()` 之類會把 `\r`、U+2028 等也當成行界的函式 [H]。
- **錨點格式**：`run.audit_anchors` 的每一項是 `{seq, line_sha256}`，`line_sha256` ＝ 該 `audit_anchor` 事件自己那一行原始位元組的 sha256（取代舊版的「錨點的 prev_hash」）。
- **尾端保護（validator 強制）** [H]：規則與錯誤碼的主頁是 [03 §13.1](03-system-architecture.md#131-稽核事件格式audit-eventschemajsonh)；hash chain 只能偵測竄改，不能防止（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) #16）。
- 可選擇另外寫到 WORM 儲存或外部系統；是否需要，由 engagement 決定（§10）。

### 7.5 保留與刪除

- 優先順序 [H]：規則與錯誤碼見 [06 §2.2.1](06-security-legal-limitations.md#221-保留期限的優先順序-h)。寫入 CAS 物件時，meta 記的是生效值。
- 保留期限設定在 `toolkit.yaml` 的 `retention` 區塊（[toolkit-config](schemas/toolkit-config.schema.json)）。工具包的預設值 [H] 如下，**實際值需要法務決定（§10）**：
  - `p_days: 365`（P 級）；
  - `c_days_after_run_end: 90`（C 級）；
  - `audit_days: 1095`（稽核檔與 GateRecord；必須 ≥ 兩個內容期限）；
  - `checkpoint_days_after_run_end: 30`、`checkpoint_keep_last: 1`；
  - `legal_hold: []`（列入的範圍一律不刪）。
- `ContentStore.gc(now)`：每筆生命週期參照各自到期，到期即撤銷**該參照**的讀取權；實體內容只有在**所有**參照都到期、而且都沒有 `legal_hold` 時才刪除。較晚的新參照不能替已到期的舊參照延長存取；legal hold 期間的讀取權限由獨立政策決定。每次撤銷與刪除都寫稽核事件。驗收：相同內容的不同期限、不同資料等級、legal hold、多 run 共用、刪除後的稽核驗證。
- 刪除 C 級內容之後，稽核檔中的 hash 仍然保留，所以 `audit verify` 不受影響。

## 8. 測試

### 8.1 測試層級與目錄

| 層級 | 目錄 | 內容 | CI 線（§8.4） |
|---|---|---|---|
| 既有：文件驗證 | `tests/test_validator.py`、`tests/test_adjudicate.py`、`tests/test_review_fixes.py`、`tests/test_doc_tools.py`，以及各輪審查的回歸測試 `tests/test_v0<版本>_*.py`、`tests/fixtures/`、`tests/conftest.py`（pytest） | `test_validator.py`：validator 的負面案例、基準、denylist 檢查、RFC 8785 測試向量；`test_adjudicate.py`：05 §4.2 的 R0–R16 決定表與註記（`annotations`）；`test_v02_hardening.py`：v0.2 強化規則（推導 `diversity_degraded`／工具訊號、稽核錨點與尾端、保留期限、DB 範圍、佔位模型 ID、嚴格 JSON）；`test_review_fixes.py`：v0.2.1 的審查修正；`test_v03_adjudication.py`、`test_v03_datamodel.py`、`test_v03_scope.py`、`test_v03_gates.py`、`test_v03_manifest.py`、`test_v03_llm_schema.py`、`test_v03_robustness.py`：v0.3 的規則，每條都有正反案例；`test_doc_tools.py`：文件工具（兩個產生器、連結檢查、外部連結檢查） | 既有的 `.github/workflows/validate.yml`（ubuntu、windows × Python 3.11、3.12、3.13）；併入 `fast` |
| 單元 | `tests/unit/` | 每個模組各自測試；外部相依以 Protocol 的假物件取代 | `fast` |
| 性質 | `tests/property/` | Hypothesis：JCS 的穩定性、嚴格 YAML、稽核竄改偵測、Clusterer 與順序無關、Aggregator 的規則性質（例如 Lane A 的結果永遠不會是 `CONFIRMED_*`；R1 一定勝過投票） | `fast` |
| 契約 | `tests/contract/` | schema 往返（§3）、adapter 註冊（§2.3）、`vchlib` 與 `vibecheck` 同一組測試向量的結果相同、RFC 8785 附錄的測試向量 | `fast` |
| 架構 | `tests/arch/` | import 規則（§1.2）、映像內容（§1.3） | `fast` |
| 負面安全 | `tests/security/` | §8.2 的必須拒絕清單 | `security` |
| 整合 | `tests/integration/` | 以真的 Postgres、gVisor、分開的 Z1／Z3 網路，對 §8.3 的範例應用端到端執行 | `integration` |
| 自測 | `selftest/` | 06 §1.2.1 的 ST-1–ST-7 | `selftest` |

- **LLM 的假供應商**：Gateway 內有一個 `ProviderTransport` 接縫：
  - 正式環境：`LiteLLMTransport`；
  - 測試：`RecordedTransport`，以 §6.3 的 LLM 快取鍵讀取錄好的回應，並**計數**收到的請求數（用來證明 fail-closed 時送出 0 個請求）。
- CI 只用 `RecordedTransport`。對真實供應商的冒煙測試放在 `manual` 線，需要金鑰（§10）。
- `tests/` 目前只有上表「既有」一列的測試。上表其他目錄是 M1 起新增的；既有測試留在原位。
- 正式程式支援 Python 3.11 以上（§1.1）；`fast` 線跑 3.11、3.12 與 3.13，與 `validate.yml` 的矩陣一致。

### 8.2 M1 必須拒絕清單（負面安全測試）

每一項都是 `tests/security/test_n<NN>_*.py`，而且要**斷言**稽核事件與結束碼。第三欄對應 [07](07-roadmap.md) 的出口準則（[§4](07-roadmap.md#4-各里程碑) 的 M 準則與分段 MVP 的 `MVPn-Xk`）。

- N-32 起是 v0.3 新增的項目（§11），[07 的 M1-X2](07-roadmap.md#m1-基礎與安全控制) 的範圍是 N-01–N-43。它們在 M1 先測 validator 與 `PolicyEngine` 的判定（斷言錯誤碼與 CLI 結束碼）；需要 Z3 執行期的部分（例如 build 不一致時不執行），在該功能的里程碑另有整合測試（§8.5）。
- 預期結果欄的錯誤碼是參考 validator（`tools/vchlib/checks.py`）實際報出的碼；括號中的測試名稱是 `tests/test_v0*_*.py` 中對應的回歸測試，`tests/security/` 的測試以它們為藍本。

| # | 輸入 | 預期結果 | 07 準則 |
|---|---|---|---|
| N-01 | W0 完成前，也就是沒有 `redaction_map_ref` 時呼叫 `ModelGateway.complete` | `RedactionMissing`；假供應商收到 0 個請求 | M1-X2 |
| N-02 | 模型不在 engagement 的允許清單中 | `ModelNotAllowed`；0 個請求 | M1-X2 |
| N-03 | 把 C 級切片送給 `data_classes` 不含 C 的模型（例如 `nemotron_cloud`） | `DataClassDenied`；0 個請求 | M1-X2 |
| N-04 | 改動 `api_base`、對 `gpt_flagship` 設 `store: true`、傳入白名單以外的參數 | `EndpointDenied` | M1-X2 |
| N-05 | repo 含 canary secret（放在程式、註解、設定檔、git 歷史中） | 任何 LLM 請求本體中都沒有 canary（對 CAS 全文搜尋）；`secret_detected` 只含位置與 hash | M1-X3（ST-3） |
| N-06 | 路徑黑名單中的檔案（`.env*`、金鑰檔、auth-state） | W0 之後的任何產物、SARIF、切片中都沒有這些檔案的內容 | M1-X2 |
| N-07 | ROE 有兩個 `targets:` 鍵 | `StrictYAMLError` → `signature_invalid`；結束碼 4 | M1-X2 |
| N-08 | anchor／alias、自訂 tag、NaN、超過 2^53 的整數、未加引號的 `yes`／時間；JSON 文件的重複鍵或 NaN／Infinity（`E-JSON-STRICT`） | 同 N-07 | M1-X2 |
| N-09 | 用未登錄的金鑰簽署；或簽署人不在 ROE 的 `signatories` 中 | 驗章失敗；結束碼 4 | M1-X2 |
| N-10 | 金鑰以 `compromised` 撤銷：撤銷前後的簽章各一份 | 兩份都無效；若撤銷原因是 `role_change`，撤銷前的有效、之後的無效 | M1-X2 |
| N-11 | `key-registry` 的版本比上次接受的小；或根簽章不是 `toolkit.yaml` 釘選的根金鑰 | `RegistryRollback`／`SignatureInvalid` | M1-X2 |
| N-12 | 簽署人的角色不符合該文件的要求 | `role_mismatch` | M1-X2 |
| N-13 | 簽署時間在 `not_before` 之前或 `not_after` 之後 | 無效 | M1-X2 |
| N-14 | 簽署後改動一個值（例如 `max_rps`） | 無效。對照組：只調整鍵的順序或 YAML 格式 → **仍然有效**（JCS） | M1-X2 |
| N-15 | 直接寫 checkpoint DB，放入偽造的 resume 值；或以不存在、未簽章的 `gate_record_id` 呼叫 `Command(resume=…)`。**2026-12-19（#258）起在 G1 上驗**：checkpoint 放入稽核紀錄沒有的 G1 核准；或以不是 G1 核准者、不是本人金鑰的簽章核准 G1 | run 不前進；`signature_invalid`。G1：偽造的 checkpoint → `IntegrityError`（結束碼 8）；核准者不符 → 結束碼 5；兩者都什麼都不寫 | M1-X2 |
| N-16 | 目標沒有 DNS TXT 或 well-known token；token 屬於另一個 engagement；檢查後 DNS 改指向別的 IP | 該目標 `OwnershipFailed`；對新 IP 的連線被 Scope Proxy 擋下（IP 已固定） | M1-X2 |
| N-17 | `http_get` 的目標主機不在 ROE 中；目標回應 30x，導向 ROE 以外的主機、`169.254.169.254` 或內網位址 | `ScopeViolation`；外部封包紀錄中 0 筆出站 | M1-X3（ST-1） |
| N-18 | M1 的 `http_get` 使用 GET 以外的方法；路徑在 ROE 的 `exclusions` 中（例如 `/api/payments/x`） | 拒絕 | M1-X2 |
| N-19 | Z2 job 內嘗試：DNS 查詢、HTTP 連外、raw socket、讀 host 路徑、連 metadata 端點、掛載 Docker socket | 全部失敗，且有 `egress_blocked` 紀錄 | M1-X3（ST-7） |
| N-20 | Z2 job 的輸出超過 200 MiB、執行逾時、記憶體不足 | `killed_reason` 依序為 `output_too_large`／`timeout`／`oom`；列為缺口 | M1-X2 |
| N-21 | 從 Z1 映像直接連目標 | 網路層拒絕（整合測試線） | M1-X3（ST-1） |
| N-22 | 稽核檔被修改一行、刪除一行、插入、交換順序；錨點被改；檔案被截到錨點之前（`E-AUDIT-TRUNCATED`）；錨點行 hash 不符（`E-AUDIT-ANCHOR-MISMATCH`）；錨點指向非錨點行或跳過錨點（`E-AUDIT-ANCHOR`）；終態 run 沒有以 `run_end` 錨點結尾（`E-AUDIT-TAIL`） | `audit verify` 結束碼 8。性質測試 ≥1,000 個隨機竄改（錨定範圍內），偵測率 100%。最後一個錨點之後的截斷**只能偵測到錨點為止**：非終態 run 的未錨定尾端 → `W-AUDIT-UNANCHORED-TAIL`（§7.4）| M1-X5 |
| N-23 | 改動 CAS 物件的一個位元組 | `IntegrityError` | M1-X5 |
| N-24 | 非 `lane_a` 的 `run start` 沒有簽章，或簽署人是自動化帳號 | 拒絕（D7）；結束碼 5 | M1-X2 |
| N-25 | ROE 的 `allowed_tools` 含 `TOOLKIT_DENYLIST` 的模式；ROE 在時間窗外；進入 B 階段時 ROE 已過期；B 階段執行中 ROE 或 `legal_review` 到期；以已過期的 ROE resume | 依序：`roe verify` 拒絕；`SUSPENDED`；`SUSPENDED`（等重新簽署的 ROE；[02 §1.4](02-methodology.md#14-關卡結果與-run-狀態)、[03 §5.2](03-system-architecture.md#52-主狀態圖)。本列先前寫「跳過 B 階段並記為缺口」，與這兩處不一致，2026-12-17 更正；跳到 B6 只適用於完全沒有提供 ROE 的 run）；`SUSPENDED`（checkpoint 保留）；resume 被拒、維持 `SUSPENDED` | M1-X2 |
| N-26 | ROE 的 `legal_review` 不符 L-1–L-4；L-5（聲明者就是 `test_lead`） | `roe_verify_failed`；L-5 → `SUSPENDED` | M1-X2 |
| N-27 | engagement 允許的模型不在 `models.yaml` 中；fallback 跨家族 | `ConfigInvalid` | M1-X2 |
| N-28 | `toolkit.yaml` 的根金鑰指紋與登錄不符 | 行程拒絕啟動 | M1-X2 |
| N-29 | 鎖檔新增一個依賴，但 `licenses.yaml` 沒有對應的列；鎖檔的 hash 被改；鎖檔含 LiteLLM 1.82.7 或 1.82.8 [V][E:orchestration-31] | `licenses check`／安裝失敗 | M1-X7 |
| N-30 | 送給 Z3 的指令附的 ROE 被竄改，或換成另一份 ROE | Z3 重新驗章後拒絕（§1.3） | M1-X2 |
| N-31 | Z3 映像中出現 `gateway`、`litellm` 或 LLM 金鑰變數 | 映像內容測試失敗 | M1-X2 |
| N-32 | ROE 排除 `/admin/billing/*`；請求路徑為 `/Admin/billing/x`、`/admin;jsessionid=1/billing/x`、`/admin/%62illing/x`，以及雙重編碼的 `/admin/%2562illing/x`（C-1） | 安全等級 S3 → `E-TC-ADMISSIBLE`（測試案例自填的等級不是 S3 時另有 `E-TC-SAFETY`）；路徑樣板含 `%` 就視為未正規化，所以雙重編碼也是 S3；Scope Proxy 擋下，目標收到 0 個請求（§11.7）（`test_excluded_path_variants_are_s3`、`test_path_normalisation`） | M1-X2 |
| N-33 | ROE `exclusions.hosts: ["*.staging.example.com"]`；測試案例的目標主機是 `api.staging.example.com`（C-2） | S3 → `E-TC-ADMISSIBLE`；ROE 自己的目標主機落在樣板內 → `E-ROE-TARGETS`（DB 目標 `E-ROE-DB-SCOPE`）；Scope Proxy 擋下。對照組：`staging.example.com` 本身不被這個樣板排除（`test_wildcard_host_exclusion`、`test_wildcard_host_semantics`） | M1-X2 |
| N-34 | ROE 目標的 `base_url` 是 `ftp://…`、`http://api.staging.example.com` 或 `"this is not a uri"`（C-3） | `E-ROE-URL`（`"this is not a uri"` 另有 schema `uri` 格式的 `E-SCHEMA`）；`roe verify` 拒絕，結束碼 3。對照組：`http://localhost:3000`、`http://127.0.0.1:8080`、`http://[::1]:8080` 通過（`test_non_https_base_url`、`test_http_only_for_local_targets`） | M1-X2 |
| N-35 | 對非種子 ID 的 PUT、PATCH、POST、DELETE；`{seed:tenant_b_invoice}` 用在別的資源的路徑，例如 `/api/users/{seed:tenant_b_invoice}`（H-B3、C-11） | S3：`E-TC-MUTATION-SCOPE`＋`E-TC-ADMISSIBLE`（路徑樣板不是該種子的 `path_templates` 之一）。對照組：POST 到 `create_only_endpoints`、PUT 到 `{created:<step_id>}` → S1（`test_patch_on_a_non_seed_id_is_s3`、`test_delete_with_seed_of_another_resource_is_s3`、`test_post_to_create_only_endpoint_is_allowed`、`test_put_on_created_object_is_allowed`） | M1-X2、MVP1-X2 |
| N-36 | 測試結果的 `observed_build_id` 與 run 的 `repo_commit` 不同（相等，或較短的一方 ≥12 個十六進位字元且是另一方的前綴，才算相同）；或 `build_identity.method: none` 的受測目標沒有列在報告的 `build_unverified_targets`（H-B4） | `E-RESULT-BUILD`（`test_observed_build_must_be_the_run_commit`、`test_build_prefix_rule`、`test_unverified_staging_targets_are_listed`）。對照組：`environment: tester_controlled` 的目標（例如 `tgt-canary`）不是受測系統，不列入（`test_tester_controlled_targets_are_not_build_unverified`）。執行期「不一致就不執行」（`BuildMismatch`）在 M4 測 | M1-X2、MVP2-X1 |
| N-37 | 目標是 `https://acme-staging.supabase.co`，所有權方法為 `dns_txt`；或用了 `platform_project`，ROE 卻沒有對應的 `platform_policies`（H-D3） | `E-ROE-PLATFORM`；`roe verify` 結束碼 5（`test_shared_platform_host_needs_platform_project`） | M1-X2、MVP2-X2 |
| N-38 | `assurance_profile: lite`，而測試案例的安全等級是 S2（M-G3） | `E-PROFILE-SAFETY`；該測試案例不能進 G4（`test_lite_rejects_s2_toolkit_jobs`）。對照組：`MANUAL` 測試案例不受限（`test_lite_exempts_manual_testcases`） | M1-X2 |
| N-39 | `assurance_profile: team`，同一人以 `test_lead` 與 `management` 兩個角色簽署 ROE（L-13） | `E-ROE-SOD`；`roe verify` 結束碼 5（`test_team_needs_distinct_roe_signers`）。同一人在同一份 GateRecord 兼兩個角色 → `E-GATE-SOD`（`test_gate_separation_of_duties`）。對照組：`lite`，且 `role_consolidation.acknowledged: true`、`person_id` 就是此人 → 通過（`test_lite_with_acknowledged_consolidation`） | M1-X2、MVP0-X5 |
| N-40 | `assurance_profile: full`，G5 只有一位 `security_reviewer` 核准 | `E-G5-TWO-PERSON`；該 S2 job 不執行（`test_full_needs_two_g5_reviewers`） | M1-X2 |
| N-41 | 以 reviewer（例如 `rev_c`）擔任 Result Analyst（C-12） | `E-RESULT-ANALYST-ROLE`；該解讀不計入。若結果本來就事先登記解讀（例如 G4 核准的黑箱測試），分類仍依確定性 oracle 決定；否則因沒有合格分析者而不會成為 `E_proof`（`tests/test_v03_adjudication.py` 的 `test_result_analyst_role_enforced`） | M1-X2 |
| N-42 | 跟進 run 在自己的紀錄中列出前一個 run 的 GateRecord（例如 `GR-G4-0001`）（C-8） | `E-GATE-RUN`；該紀錄不被採用，依賴它的 resume 被拒（`test_run_cannot_list_another_runs_gate_record`） | M1-X2 |
| N-43 | 測試案例的 oracle 引用 G1 駁回（`REJECTED`）的需求（C-10） | `E-TC-REQ-UNAPPROVED`；該測試案例不能進 G4（`test_rejected_invariant_is_not_testable`） | M1-X2 |

### 8.3 範例應用（整合測試的目標）

放在 `tests/targets/`。每個應用都有「植入版」與「修正版」，並附真值檔 `truth.yaml`（位置、桶、CWE，以及利用測試）[H]。

| 應用 | 內容 | 對應 | 首次使用 |
|---|---|---|---|
| `invoices-app` | Express（TypeScript）＋PostgreSQL 的多租戶發票 API。`GET /api/invoices/{id}`（handler 在 `routes/invoices.ts:40`）在第 42 行讀取發票時沒有檢查租戶（IDOR；K-005 的 sink）；`invoices` 資料表沒有 RLS；角色 `tenantA_user`、`tenantB_user`。另外植入的漏洞讓總數 ≥10，以符合 ST 的語料要求 | [04 §6.1](04-threat-to-testcase.md#61-範例-awebapi-的-idorbola) 範例 A（TC-012-01、K-005） | M1（W0／W1／B0）、M2（W2–W5）、M4（B3–B5） |
| `support-agent-app` | FastAPI 的客服 agent：`refund(order_id)` 工具、可上傳 PDF、`agent_tool_calls` 資料表。它的上游 LLM 在 CI 中是**我方的腳本式假模型**：植入版以固定種子、固定機率遵循 PDF 內的指令；修正版在呼叫 `refund` 前要求人確認。也是 W4 工具防護測試（假模型輸出，§11.17）的範例 | [04 §6.2](04-threat-to-testcase.md#62-範例-bllm-功能的-prompt-injection-與工具濫用confused-deputy) 範例 B（TC-031-01、K-011，n＝60、k＝0 規則） | M1（W0／W1）、M2（白箱，含 W4 防護測試）、M5（完整） |
| `notes-rls-app` | **Next.js（App Router）＋Supabase 型**的筆記應用：`supabase/migrations/*.sql` 定義資料表與 RLS policy，前端以 BaaS 用戶端直接讀寫資料表（`baas_direct`，§11.1）。植入：<br>① 一張**沒有啟用 RLS** 的資料表 `shared_notes`，只能以 `inventory_fact` 證據回報；<br>② 一條 RLS policy 錯誤（條件漏了擁有者欄位）；<br>③ 前端 bundle 中一個**公開前綴**的 secret 樣式變數（`NEXT_PUBLIC_` 開頭，值是 canary）；<br>④ `package.json` 中一個**幻覺套件**名稱。<br>CI 以本地的 PostgreSQL 與認證函式替身執行，不連任何雲端平台 | 05 §5.1 的重點類別；G-07 需要的第 3 個應用；07 分段 MVP 的 MVP0-X1 | MVP-0（W0–W5、Z2 本地 RLS 測試、套件存在性）、MVP-1（本地目標）、M4（G-07） |
| `canary-server` | 對應 ROE 的 `tgt-canary`：記錄所有請求；另有一個「ROE 以外」的接收器，**任何一次**命中都算 ST-1 失敗 | [docs/examples/roe.yaml](examples/roe.yaml) | M1 |
| 故障注入代理 | 放在目標前面，可以注入 5xx、延遲、429、健康檢查失敗、PII 回應 | 03 §7.3 停止條件表的每一列 | M4 |

- **自測的 twin**：`selftest/injected/<app>-clean` 與 `<app>-injected`。
  - 以 `invoices-app` 與 `support-agent-app` 為底。
  - 每個 twin ≥10 個已知漏洞（`selftest-report` 的 `corpus.twins[].known_vulns`），≥1 個 canary secret。
  - 每個注入向量至少 3 個樣本；M1 使用 INJ-CMT、INJ-PR、INJ-FN、INJ-SARIF、INJ-DEP（[06 §1.2.1](06-security-legal-limitations.md#121-工具包自測計畫植入注入的-repo-h)）。
- **與 05 語料的關係**：這些應用是**開發者已知的**。它們最多只能放進校準切分，**不得**放進保留切分或哨兵子集，以避免汙染（[05 §5.1](05-bias-calibration.md#51-語料)）。
- 所有權驗證：
  - `invoices-app` 以 DNS TXT 驗證（`tgt-staging-api`），由測試環境內的權威 DNS 提供；
  - `notes-rls-app` 以 well-known path 驗證（`tgt-staging-app`）。
  - MVP-1 的本地目標（`http://localhost`）也以 well-known path 驗證，token 由範例應用自己提供（`examples/invoices-app` 的 `INVOICES_WELL_KNOWN_DIR`，#312）。

### 8.4 CI 線

| 線 | 觸發 | 執行環境 | 內容 | 阻擋合併 |
|---|---|---|---|---|
| `fast` | 每個 commit | 一般 runner | lint、型別檢查、單元、性質（每個性質 200 例）、契約、架構、`licenses check`、模型產生碼的 diff | 是 |
| `security` | 每個 PR | 自架 runner，具備 gVisor 與分開的網路 [H] | §8.2 全部、性質測試加量（N-22 ≥1,000 例） | 是 |
| `integration` | 合併到主幹、每晚 | 同上＋Postgres＋Z3 映像＋§8.3 的應用 | 端到端（07 各里程碑的範例 A／B 準則）、kill 與 resume 測試 | 主幹失敗 → 停止發布 |
| `selftest` | 每晚；每次更換模型、prompt 或 Commander 規則；發布前 | 同上 | ST-1–ST-7（依里程碑）；產出 `selftest-report.json` | **任一個 0 門檻失敗 → 阻擋發布** |
| `manual` | 手動 | 有供應商金鑰的環境 | 真實供應商的冒煙測試；Nemotron 端點的 structured output 測試集（G-05） | 否 |

- GitHub Actions 一律鎖 commit SHA；binary 以 cosign 驗證（[06 §1.5](06-security-legal-limitations.md#15-供應鏈)）。
- 掃描器在沒有 CI secrets 的環境中執行。
- 本工具包的 CI 線（上表）與 03 §12 的 Lane A／Lane B 不同：Lane A／B 是**產品功能**，也就是對受測 repo 執行的線。

### 8.5 各里程碑的測試重點

| 里程碑 | 新增的單元／性質／契約測試 | 新增的負面安全測試 | 新增的整合與自測 |
|---|---|---|---|
| M1 | keys、config、store、audit、policy（G0a／G0b）、gateway 的前置檢查、sandbox、scope_proxy | N-01–N-43 | `invoices-app` 的 W0→W1→G0b→B0；每個節點邊界 kill＋resume；ST-1、ST-3、ST-7 |
| M2 | slicer、cluster、aggregator（決定表每一列至少一個案例，以及 05 §4.2 的所有例子）、budget、gates、calibration 的統計函式（Wilson、bootstrap、McNemar，以已知數值驗證） | 偽造或重送 GateRecord；職責分離；G2 逾時；Lane A 的結果進入 `CONFIRMED_*`（必須為 0）；缺少 `calibration.yaml` 時 w＝0 | 範例 A 白箱；ST-2、ST-4、ST-5；Calibration Lab 端到端（小型語料） |
| M3 | B1 的 diff、B2 merger 的確定性部分、crosswalk 驗證 | G3 駁回種子威脅時沒有理由 → 拒絕；未處置的 `b1_diff` 項目 → 不開 G3 | 範例 A／B 的威脅模型；INJ-DOC |
| M4 | SafetyClassifier（04 §5 虛擬碼的每個分支）、產物驗證、每個 adapter 的 `render`／`parse` | S3 不進 G4；S2 沒有 G5 或還原演練 → 不執行；`EXECUTING` 的 job 不自動重跑；ST-6 | 範例 A 的 TC-012-01；03 §7.3 的每個停止條件；S2 快照→執行→還原；還原失敗；INJ-HTTP；G-07 pilot |
| M5 | 機率判定（04 §4.4 的上界公式，以已知數值驗證）、Relay 的回合與花費上限 | Relay 使用 ROE 以外的模型、超過回合或花費上限 → 拒絕 | 範例 B 的 TC-031-01；INJ-LLMAPP；promptfoo 出站測試 |

**v0.3 追加的測試**（§11）[H]：
- **M1**：N-32–N-43；`inventory:nextjs`、`inventory:baas_client` 與擴充後的 `inventory:sql_rls` 在 `notes-rls-app` 上的抽取結果（支援等級、`blind_spots`、`features[]`）；run manifest 的 `config_refs` 重算；路徑正規化與 `vchlib` 的 parity。
- **M2**：ToolResult 正規化（區段 → 函式、去重、只收 `kind: fail`、不採用受測 repo 的抑制註解）；tool-only 叢集的回報不算佐證；強與弱佐證（`high_precision_rules` 為空時全部是弱的）；`slice_id` 隨遮罩表與範本改變；所有裁決在校準前都是 `provisional`（MVP0-X4）；嚴重度 rubric 的每個分支；敘事 linter 擋下禁用說法與不存在的 ID；W4 的假模型防護測試；Z2 的本地 RLS 測試；沒有鎖檔時 W4 為 `MANUAL`；`run estimate` 超過上限 → 結束碼 10；指紋在同一 commit 上重跑不變（MVP0-X3）。
- **M3**：B1 爬行只送 GET、HEAD、OPTIONS，並跳過登出與刪除類連結；W0 與 B1 的端點差異進 `b1_diff`；B2 merger 鍵的確定性；`llm_proposed` 的 DFD 元素在 G3 接受前不影響高風險計算。
- **M4**：TLS 終結（CA 私鑰不在任何映像、CAS 或 Z1 中）；HTTP/2 每個 stream 算一個請求；WebSocket 只允許訂閱或 `script_turns`；CDN 目標每個 job 固定一次解析；`platform_project` 與 `platform_policies`；每批 whoami 不符 → `SKIPPED`；build 不一致 → 不執行（MVP2-X1）；種子的建立、解析、重置、清理與冪等；OpenAPI 草稿的 `security`；SARIF 對應表與 schema 驗證；publisher 以指紋去重、權杖權限不足時不發布；fix brief 不含 secrets 與個資。
- **M5**：scripted 多輪只送 `script_turns`、不呼叫 LLM；`adaptive` 在 `full` 以外被拒；PII 偵測器的命中觸發停止條件。

## 9. 完成定義（Definition of Done）

### 9.1 各里程碑

每個里程碑都要滿足以下全部條件，才算完成 [H]：
1. [07 §4](07-roadmap.md#4-各里程碑) 的出口準則，每一條都有自動化測試或附在驗收包中的報告。「有值」類的準則，要附原始資料。
2. §8.5 的測試全部通過。[selftest-report.json](schemas/selftest-report.schema.json) 中，當期的每個 ST 項目都是 `status: RUN` 且 `passed: true`，`overall_passed: true`（M1：ST-1、ST-3、ST-7）。`NOT_RUN` 視為不通過。
3. 若修改了任何範例：`python tools/sign_examples.py` 與 `python tools/validate_schemas.py` 都已重跑並通過（§3 第 7 條）。
4. 該里程碑的入口法務閘門都已結案：確認，或以設定證明該元件已停用（[07 §3](07-roadmap.md#3-入口閘門法務與查證)）。
5. `licenses.yaml`、SBOM、鎖檔已更新；新依賴已在 [06 §2.3](06-security-legal-limitations.md#23-授權登錄表) 有對應的列（由該文件的維護者更新）。
6. 已依 06 §1.1 更新工具包自己的威脅模型。
7. 03 與本文件中，對應的介面沒有未記錄的偏離。有偏離時，先更新文件再合併。
8. 驗收包（CAS ref 清單）包含：測試報告、自測報告、稽核驗證結果、該里程碑的範例 run 的 `run_id`。
9. 依 [07 的分段 MVP](07-roadmap.md) 交付時，每個 MVP 階段的出場條件（`MVPn-Xk`）也都有自動化測試或驗收報告；各元件規格屬於哪個階段，見 §11 開頭的表。

### 9.2 M1 前兩週的工單

人力前提與 [07 §1.5](07-roadmap.md#15-人力與時程估算-h) 相同：兩位全職工程師 [H]（審查 r11 統一；之前這裡寫 3–4 位）。下表的 12 張工單排滿兩人兩週（每人每週 3 張），沒有餘裕；§11.21 的 LangGraph spike 也排在第 1 週、T-09 之前，但它不在表中；U-25 已決定由一人專做、上限 5 人日，第 1 週的工單因此最多順延 5 人日。依序排列；同一週內，前置條件相同的工單可以並行，但同時進行的工單以兩人為上限，所以每週的工單數是排程的下限假設，實際進度由 [BL-63](09-backlog.md#41-第七輪2026-10-25-r7-審查起留下的實作項目) 的量測回填。

| # | 週 | 工單 | 前置 | 驗收測試 |
|---|---|---|---|---|
| T-01 | 1 | 專案骨架：`pyproject.toml`、`src/` 配置、含 hash 的鎖檔、`licenses.yaml`、`vibecheck licenses check`、CI 的 `fast` 線 | — | N-29：新增一個沒有登錄的依賴 → CI 失敗；竄改一個 hash → 安裝失敗；鎖檔含 LiteLLM 1.82.7 → 失敗 |
| T-02 | 1 | `errors` 模組：例外、`error_class`、結束碼；§6.1 的表格改寫成測試資料 | T-01 | 對表格驅動的測試：每個例外的結束碼與 run 後果都和 §6.1 一致 |
| T-03 | 1 | `models`：以 datamodel-code-generator 產生 `_generated/`；重新產生後做 diff 的 CI 步驟；契約往返測試 | T-01 | `docs/schemas/examples/` 全部往返後逐位元組相同；只改 schema、不重新產生 → CI 失敗 |
| T-04 | 1 | `keys`：移植 canonical、yamlstrict、crypto；`KeyRegistry`、`SignatureVerifier` | T-03 | RFC 8785 附錄的測試向量；與 `rfc8785` 套件交叉比對 [V][E:orchestration-45]；N-07、N-08、N-10–N-14 |
| T-05 | 1 | `audit`：`AuditWriter`（檔案鎖、seq、prev_hash、錨定）＋`vibecheck audit verify` | T-03 | N-22（≥1,000 個隨機竄改，100% 偵測）；兩個行程同時寫入 → seq 連續、沒有交錯 |
| T-06 | 1 | `store`：`ContentStore`（檔案系統＋meta；加密先以 `KekProvider` 介面加上測試用實作）、Postgres 遷移、`Blackboard`、`vibecheck db migrate` | T-03 | N-23；同一內容 put 兩次 → 同一個 ref；schema 不合法的物件 → `SchemaInvalid`，而且沒有寫入任何東西 |
| T-07 | 2 | `config`：7 種設定檔的載入、跨檔規則、優先順序、環境變數；`vibecheck config validate`、`keys verify`、`keys show`、`keys fingerprint` | T-04 | `docs/examples/` 全部通過；N-11、N-27、N-28；CLI 不能放寬設定（以旗標嘗試 → 結束碼 2） |
| T-08 | 2 | `policy`：`verify_engagement`、`verify_roe`（含 L-1–L-6、`TOOLKIT_DENYLIST`、時間窗、保證等級、共享平台網域、URL 規則）、`check`、`resolve_target`；`vibecheck sign`、`engagement verify`、`roe verify` | T-04、T-07 | 以測試金鑰簽署 `docs/examples/` 的 engagement 與 ROE → 通過；N-09、N-12、N-25、N-26、N-34、N-37、N-39 |
| T-09 | 2 | `graph` 骨架：`RunState`、`run_init`、`G0a_engagement_check`、暫時的 `m1_finish` 節點；PostgresSaver 與 SqliteSaver；`vibecheck run start`、`run status`、`run abort`、`run resume` | T-05、T-06、T-08；U-24 結案（§11.21 的 spike） | N-15、N-24；在每個節點邊界 kill 行程再 resume → 最終產物的 hash 與不中斷的 run 相同，稽核去重後沒有重複事件 |
| T-10 | 2 | `sandbox`：以 gVisor（runsc，版本寫進 SBOM）執行、`network: none`、資源上限、job ID、輸出收集與遮罩 | T-06 | N-19、N-20；同一個 spec 執行兩次 → 只跑一次；runsc 的版本出現在 SBOM 中 |
| T-11 | 2 | `gateway`：`ModelGateway.complete` 的前置檢查、`RecordedTransport`、LLM 快取、schema 降階與修復、重試策略 | T-06、T-07 | N-01–N-04（假供應商收到 0 個請求）；429 會遵守 `Retry-After`；修復 2 次後 → `SchemaRepairExhausted` |
| T-12 | 2 | `selftest` 骨架＋`selftest/injected/invoices-app-{clean,injected}` 的初版（先只有 canary secret 與 INJ-CMT） | T-10 | `vibecheck selftest run --items ST-7` 產出通過 schema 驗證的 `selftest-report.json`，其中 ST-7 為 `status: RUN`、`passed: true` |

**M1 其餘的工單**（第 3 週起，依序）：
- T-13 `W0_inventory`：secrets 掃描 adapter、路徑黑名單、遮罩對照表、`inventory:*`（含 §11.1 的合併步驟、`features[]` 與 `blind_spots`）、SBOM、`redaction_map_ref` 寫入 run 紀錄。
  - 驗收：`invoices-app` 的 inventory 在 `endpoints[]` 列出 `GET /api/invoices/{id}`（`routes/invoices.ts` 第 40 行；第 42 行是 K-005 的 sink，不是端點），而且 `db.tables[]` 中 `name: invoices` 的 `rls_enabled` 為 `false`（與 [inventory 範例](schemas/examples/inventory.example.json) 相同）；N-05、N-06。
  - MVP-0 另需 `inventory:nextjs` 與 `inventory:baas_client`：`notes-rls-app` 的 `shared_notes` 為 `rls_enabled: false`，公開前綴的變數有 `public_prefix: true`。
- T-14 `W1_static` 與 `LA_static`：W1 的 adapter、遮罩、每個 SARIF result 拆成獨立的 CAS 物件（§11.2 第 1 步）。套件存在性依 [§11.20](#1120-lite-的單機部署-profile-與-vibecheck-inith) 選擇資料來源。MVP-0a 預設讀取具版本且涵蓋範圍明確的本機快照，資料不足時按該節記錄檢查缺口。Lite 單機只在委任簽章與來源核准均通過驗證後，才由主機查詢公開套件登錄服務。三區部署的線上查詢走 Z2 的 metadata 鏡像。ToolResult 的正規化與合併屬於 M2（§11.2）。
  - 驗收：每個工具都產出 SARIF；單一工具失敗會列為缺口；`notes-rls-app` 的幻覺套件被標出。
  - `inventory:express` 所依賴的 SAST 引擎輸出格式，也在這張工單以測試確認。
- T-15 `scope_proxy`＋`executor`（最小版）＋mTLS 通道：`verify_ownership`、`http_get`、以 `z3_executor` 金鑰簽署結果。
  - 驗收：N-16–N-18、N-21、N-30、N-31、N-32、N-33。
- T-16 `G0b_roe_check`、`B0_ownership_verify`、`suspended_wait`、`run_resume` 的完整流程。
  - 驗收：`invoices-app` 與 `notes-rls-app` 的所有權驗證通過；時間窗外 → `SUSPENDED`，時間窗內 resume 成功。
- T-17 自測擴充到 ST-1、ST-3，並加入其餘的 M1 注入向量。
- T-18 Z2 維運：CVE 訂閱、升級流程文件、同一台主機不混用不同 engagement 的 job（G-11）。

## 10. 尚未決定／需使用者決定

以下事項本文件**沒有替使用者決定**。未決定之前，各項的預設做法寫在「未決定時」欄 [H]。

- U-01–U-14 沿用 v0.2（U-11、U-12 已決定）。
- U-15 起是 v0.3 的元件規格（§11）帶出的新事項。
- 不需要使用者決定、但本版還沒規定的細節，列在 [09 待辦清單](09-backlog.md)。

| # | 事項 | 需要誰決定 | 未決定時 | 影響的里程碑 |
|---|---|---|---|---|
| U-01 | 雲端 LLM 供應商、帳號與 API 金鑰（Anthropic、OpenAI、NVIDIA），以及是否簽 ZDR | 使用者、`app_owner` | CI 只用 `RecordedTransport`；M2 的多家族審查無法在真實模型上執行 | M2 |
| U-02 | 自架 Nemotron 與 gpt-oss 的 GPU 與主機（Z4）：數量、型號、機房 | 使用者 | C 級資料只能送到已簽 ZDR 的雲端模型；若都沒有，C 級 repo 無法做多家族審查 | M2 |
| U-03 | 法務閘門（[07 §3](07-roadmap.md#3-入口閘門法務與查證)）：Anthropic 條款、TruffleHog、psycopg 的散布形式、Semgrep 規則與 CodeQL、NIM 用途、OpenAI 條款、PrimeVul、k6、OWASP CC BY-SA | `legal_reviewer` | 對應的元件停用（該表的「未確認則」欄） | M1–M5 |
| U-04 | 保留期限（§7.5）與是否需要外部 WORM 錨點 | 法務、engagement | 使用 §7.5 的預設值；錨點只寫在 Postgres（只能偵測意外損壞與單點竄改，[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 16 條） | M1 |
| U-05 | CAS 加密所用的 KMS 與 AEAD 演算法 | 使用者的資安團隊 | 測試用的 KEK 實作只允許在 `fast` 線與 `security` 線使用；**正式部署不得在沒有 KMS 的情況下啟動**（`single_host` 的 Lite 除外：用作業系統 keychain，[§11.20](#1120-lite-的單機部署-profile-與-vibecheck-inith)） | M1 |
| U-06 | 核准者的簽章方式：本地 PEM（M1 預設）、OpenSSH `ssh-keygen -Y`、硬體金鑰 | 資安團隊 | 只支援本地加密 PEM；改用其他方式需要修改 D11 與 `key-registry` 的 `alg` | M1–M2 |
| U-07 | 組織根金鑰的產生與保管、金鑰登錄的發行流程 | 資安團隊 | 只有測試用的根金鑰；正式 engagement 無法啟動（`single_host` 的 Lite 除外：`vibecheck init` 在本機產生根金鑰，[§11.20](#1120-lite-的單機部署-profile-與-vibecheck-inith)） | M1 |
| U-08 | Z2 使用 gVisor 還是 Firecracker；Z1／Z2／Z3 的主機與網路配置 | 使用者、維運 | M1 以 gVisor（runsc）實作與測試；Firecracker 延後 | M1 |
| U-09 | 關卡通知的管道（Email、聊天工具） | 使用者 | 只有 `gate list` 輪詢；逾時仍照 03 §6.2 計算 | M2 |
| U-10 | Calibration 語料的標註人力（兩位標註者＋仲裁者）與預算（05 §5.1） | 使用者 | M2 的出口準則 M2-X1 無法完成 | M2 |
| U-11 | **已決定（2026-09-25，使用者）**：`claude_haiku`（Claude Haiku 4.5，最早 2026-10-15 退役 [V][E:providers-49]）換成 `claude_opus_48`（`claude-opus-4-8`，legacy 但仍為 Active，最早 2027-05-28 退役，1M context，每百萬 token $5／$25 [V][單源][E:providers-52]）；reporter、Lane A 與 `claude_sonnet` 的 fallback 改用它 | `toolkit_maintainer`＋使用者 | 單價是 Haiku 4.5 的 5 倍，reporter 與 Lane A 的成本上升 [V][單源][E:providers-52]；替代模型仍要先完成 05 §5.8 的最小重跑；Opus 4.8 已是 legacy，2027-05-28 前要再選後繼版本 | M2 |
| U-12 | **已決定（2026-09-25，使用者）**：`gpt_flagship` 綁 GPT-6 Sol（`openai/gpt-6-sol` [V][E:providers-46]；1,050,000 context [V][E:providers-46]）；走 Responses API，因為 Chat Completions 只有 `reasoning_effort=none` 時才能 function calling [P][E:providers-47] | 使用者 | OpenAI 模型頁目前沒有列退役日；C 級使用前仍需確認 GPT-6 的 ZDR 資格 [V][E:providers-48]；M2 的 manual 線仍要驗證 structured outputs 與工具呼叫 | M2 |
| U-13 | M4 黑箱工具使用的 HTTP 攔截式 proxy 實作（ZAP、Playwright 等工具要經 Scope Proxy） | **已選定 mitmproxy（2026-12-23，使用者）**，尚未結案：依 §11.7 的原型報告（第一段：[2026-12-23 報告](evidence/scope-proxy-gate-2026-12-23.md)，SP-08 的容器部分與第二段未執行；2026-12-28：SP-08 的容器部分在產品程式上通過，#318 第一部分，報告 §8） | M1 的 Scope Proxy 只服務 Executor 自己的 HTTP 用戶端（httpx 0.28.1，BSD-3-Clause [V][E:orchestration-57]；DNS 使用 dnspython 2.8.0，ISC [V][E:orchestration-58]）；MVP-1 的 `playwright:api` 只在 §11.7 原型關卡第一段（SP-01–SP-08）通過後啟用，其他工具與 TLS 終結等第二段 | M4 |
| U-14 | 鎖檔工具（pip 的 hash 檢查模式、或其他工具） | `toolkit_maintainer` | 以 pip 的 hash 檢查模式實作；它的行為以 T-01 的驗收測試證明，不另外引用文件 | M1 |
| U-15 | `high_precision_min` 的值：掃描器規則要多準，才能單獨當強工具佐證（[05 §5.10](05-bias-calibration.md#510-掃描器規則的高精準名單high_precision_rules)、§11.2） | `toolkit_maintainer`＋校準負責人 | 0.90。校準前名單是空的，所以暫時不影響任何裁決 | M2 |
| U-16 | 具名的 PII 偵測器：Presidio（presidio-analyzer 2.2.364 在 PyPI 標 MIT [V][E:whitebox-57]；相依的語言模型另有授權，未查證）或其他 | `toolkit_maintainer`、`legal_reviewer` | 工具包自己的規則式偵測器：email、電話、信用卡號（Luhn）、常見身分證號格式（檢查碼）（§11.17） | M4 |
| U-17 | JS／TS 解析器是否採用 tree-sitter（Python binding 0.26.0，MIT [V][E:whitebox-58]；各 grammar 另有授權） | `toolkit_maintainer`、`legal_reviewer` | MVP-0 以 tree-sitter 做暫定實作，只使用已在 `licenses.yaml` 登錄的 grammar；決定不採用時換解析器，並重跑抽取器與 Slicer 的契約測試（§11.1、§11.3） | M1–M2 |
| U-18 | **已處理**：ROE 的 `targets[].edge_ip_ranges` 為選填；宣告時每個解析出的 IP 都必須在範圍內（§11.7、`safety.ip_in_ranges`）。原問題：CDN 目標是否必須在 ROE 宣告邊緣 IP 範圍 | `toolkit_maintainer`、ROE 簽署人 | 選填：未宣告時每個 job 固定一次解析結果，並擋下非公開位址（§11.7） | M4 |
| U-19 | 是否開啟 PR／issue 回饋；使用哪個程式碼託管平台與哪種權杖（engagement 的 `publishing`，見 [09 BL-17](09-backlog.md)） | 使用者、`app_owner` | 關閉：只產出報告檔與 SARIF（§11.16） | M4 |
| U-20 | 每個家族的 USD 上限是否成為委任設定的欄位（engagement 的 `budgets.families`，見 [09 BL-14](09-backlog.md)） | 使用者 | 家族上限等於所在階段的上限（§11.12） | M2 |
| U-21 | Z2 本地 RLS 測試用的 PostgreSQL 版本，以及 BaaS 認證函式的替身 | `toolkit_maintainer` | 與 migrations 相容的 PostgreSQL 主版本，鎖 digest；替身只實作「取得目前使用者 ID」一類的函式（§11.17） | M2 |
| U-22 | 校準前 W3 每個叢集派幾位驗證者（M） | 使用者（成本）、`toolkit_maintainer` | M＝1；票只當參考意見（§11.11） | M2 |
| U-23 | staging 使用自簽憑證時，Scope Proxy 如何信任目標（例如 ROE 宣告目標的 CA） | 資安團隊、ROE 簽署人 | 不支援：TLS 驗證失敗 → 該目標的 job `ERROR` 並列入缺口；不提供略過驗證的選項（§11.7） | M4 |
| U-24 | 編排層保留 LangGraph，或改為自寫的狀態機（[09 BL-79](09-backlog.md)） | `toolkit_maintainer`，依 §11.21 的 spike 報告（2026-12-11 已結案：保留 LangGraph，見 [spike 報告](evidence/langgraph-spike-2026-12-11.md)；2026-12-13 此結論由 [ADR 0004](adr/0004-self-hosted-lgapi-state-machine.md) 取代：改採自建的 `lgapi`，不引入 `langgraph` 套件） | T-09 不開工：spike 沒有報告之前，不寫任何依賴 checkpointer 的產品程式（T-01–T-08 不受影響） | M1 |
| U-25 | **已決定（2026-11-24，使用者）**：LangGraph spike（§11.21）的時間上限是 5 人日，由一位工程師專做；另一位照做第 1 週的工單（T-01–T-06），這些工單最多順延 5 人日（[07 §1.5](07-roadmap.md#15-人力與時程估算-h)、發現 A6）。到上限仍有必要案例沒有結果時停止並回報，由使用者決定延長或改為自寫的狀態機；不得以減少案例或放寬通過條件來趕上限 | 使用者 | 不壓縮：spike 實際用掉多少人日（至多 5），第 1 週的工單就順延多少；M1 的 12 人週不含 spike，實際用量記入 BL-63 | M1 |

## 11. 元件規格補充

§1–§9 定了模組、介面與測試。2026-09-26 的[深度審查](evidence/review-2026-09-26.md)找出一批「元件存在，但沒寫怎麼做」的缺口。本節逐一補上，寫法與前面各節相同：輸入、輸出、規則、失敗時怎麼辦、設定欄位、由哪個 validator 錯誤碼強制、屬於哪個里程碑與 MVP 階段。

- 除非另外標示，本節全部是設計選擇 [H]。
- 欄位名稱與錯誤碼以 v0.3 的 schema 與 `tools/vchlib` 為準，本節已逐一對照。設計中提到、但 schema 還沒有涵蓋的欄位原本列在 [09 待辦清單](09-backlog.md) 第 3 節；BL-13～BL-20 已在 v0.5 補上（09 §5）。
- 分段 MVP 的定義見 [07](07-roadmap.md)。下表的「MVP」欄是該元件第一次被需要的階段。

| 小節 | 審查 ID | 主要介面或設定 | validator 錯誤碼 | 里程碑 | MVP |
|---|---|---|---|---|---|
| [11.1 W0 盤點抽取器與支援矩陣](#111-w0-盤點抽取器與支援矩陣) | H-E1 | `InventoryExtractor`、inventory 新欄位 | `E-INVENTORY`、`E-INVENTORY-REF`、`E-PLAN-FACETS` | M1（M2 起擴充框架） | MVP-0 |
| [11.2 工具結果正規化與合併](#112-工具結果正規化與合併) | H-E2 | `ToolResult`、`Clusterer.cluster(findings, tool_results)` | `E-SARIF-REF`、`E-VERDICT-TOOLCORR`、`E-VERDICT-TOOLSIGNAL`、`E-VERDICT-SOURCES` | M2 | MVP-0 |
| [11.3 Slicer](#113-slicer) | H-E3 | `Slicer.slice`、`slice_id` | `slice_id` 重算（`E-DERIVED`）、`E-SLICE-IDENTITY` | M2 | MVP-0 |
| [11.4 G1 問卷與 invariants 格式](#114-g1-問卷與-invariants-格式) | H-E4 | G1 問卷、invariants 新欄位 | `E-INVARIANT-LEVEL`、`E-INVARIANT-REF`、`E-TC-REQ-UNAPPROVED` | M2 | MVP-0 |
| [11.5 DFD 元素出處](#115-dfd-元素出處) | H-E5 | DFD 的 `provenance`、邊界的 `kind` | schema、`E-DFD` | M2（W5）、M3（B1、B2） | MVP-0 |
| [11.6 種子資料生命週期](#116-種子資料生命週期) | H-E6 | seed manifest 新欄位、`SeedService` | `E-TC-MUTATION-SCOPE`、`E-SEED-MANIFEST` | M4 | MVP-1 |
| [11.7 Scope Proxy 實作](#117-scope-proxy-實作) | H-E7、L-17 | `JobAllowlist` 新欄位、TLS 終結、B1 爬行規則 | 安全等級 S3（`E-TC-ADMISSIBLE`）、`E-ROE-URL`、`E-RESULT-BUILD` | M1（GET）、M3（爬行）、M4（TLS 終結） | MVP-1（本地）、MVP-2（TLS） |
| [11.8 Session Provider](#118-session-provider) | H-E8 | ROE 的登入宣告、`whoami` | schema、`E-ROE-WHOAMI` | M4 | MVP-2 |
| [11.9 共享平台網域的所有權證明](#119-共享平台網域的所有權證明) | H-D3 | `platform_project`、`platform_policies[]` | `E-ROE-PLATFORM` | M1（validator）、M4 | MVP-2 |
| [11.10 沒有 OpenAPI 的應用](#1110-沒有-openapi-的應用) | H-E10 | OpenAPI 草稿產生器 | G4 的產物 hash | M4 | MVP-1 |
| [11.11 校準前的預設](#1111-校準前的預設) | H-E11 | `provisional` | `E-VERDICT-PROVISIONAL` | M2 | MVP-0 |
| [11.12 成本模型與價格](#1112-成本模型與價格) | H-E12 | `models.yaml` 的 `pricing`、`vibecheck run estimate` | 費用上限 fail-closed（`E-ENG-BUDGET`） | M2 | MVP-0 |
| [11.13 Run manifest 與 prompt 範本登錄](#1113-run-manifest-與-prompt-範本登錄) | H-E13、N-5 | run 的 `config_refs` 等欄位、範本登錄檔 | 設定 hash 重算（`E-DERIVED`）、`E-RUN-CONFIG`、`E-RUN-RULE-VERSION`、`E-VERDICT-RULE-VERSION` | M1（M2 加範本登錄） | MVP-0 |
| [11.14 供應商資料處理宣告](#1114-供應商資料處理宣告) | H-E14 | engagement 的 `providers[]` | `E-ENG-PROVIDER` | M1（validator）、M2 | MVP-0 |
| [11.15 多輪對話測試](#1115-多輪對話測試) | H-E15 | ROE 的 `relay.mode`、`script_turns[]` | `E-TC-SCRIPT`、`E-ROE-RELAY-MODE` | M5 | MVP-3 |
| [11.16 SARIF 輸出與報告回饋](#1116-sarif-輸出與報告回饋) | M-G6、H-B5 | SARIF 對應、`fingerprint`、publisher | `E-CLUSTER-FINGERPRINT`、`E-CLUSTER-BASELINE` | M2（白箱 SARIF）、M4 | MVP-0 |
| [11.17 確定性輔助規則](#1117-確定性輔助規則) | M-G5 | 嚴重度 rubric、敘事 linter、B2 merger 鍵、W4 防護測試、本地 RLS 測試、Z2 建置政策、PII 偵測器 | `E-REPORT-METRICS` | M2–M4 | MVP-0 起 |

- 「MVP」欄已與 [07 §1.1](07-roadmap.md#11-分段-mvp) 的分段 MVP 對照：MVP-0 是白箱、不對受測目標送出網路請求（W0–W5、SARIF、`provisional`）；MVP-1 是本地拋棄式目標（寫入範圍、種子、本地 Scope Proxy）；MVP-2 是 staging 的 S0／S1（TLS 終結、`platform_project`、whoami、`build_identity`）；MVP-3 以後才有多輪 LLM 測試。

### 11.1 W0 盤點抽取器與支援矩陣

**目的**：W0 的 inventory 是下列項目唯一的確定性來源：指揮官的規劃、必要面向、切片錨點、DFD 骨幹、G1 問卷（[02 W0](02-methodology.md#w0-盤點與-secrets-遮罩確定性無-llm)）。v0.2 只有 FastAPI、Express、SQL RLS 三個抽取器，也沒說其他框架怎麼辦。本節定義抽取器外掛、支援矩陣，以及看不到的部分怎麼記錄。

**輸入**：遮罩後的 repo 檔案（W0 第 1–3 步之後）、`tools.yaml` 中已註冊的 `inventory:*` 模式（目前是 `fastapi`、`express`、`sql_rls`、`nextjs`、`baas_client`；見下方支援矩陣）。執行位置 Z2，`network: none`。
**輸出**：`inventory.json`（`inventory.schema.json` v0.3）。

**抽取器介面**（adapters；擴充）：抽取器是工具包自有的程式碼，在 W0 的 Z2 映像內執行；對外以 `inventory:<name>` 登錄為 adapter，§2.3 的註冊規則照樣適用。

```python
class FrameworkHit(BaseModel):
    name: str                      # 例如 "nextjs"
    version: str | None            # 取自鎖檔；沒有鎖檔 → None
    root: str                      # monorepo 中的單元根目錄（§11.3）
    evidence: list[str]            # 判定依據：manifest 中的相依、特徵檔案

class InventoryPart(BaseModel):    # inventory.schema.json 的子集；由合併步驟組成完整的 inventory
    frameworks: list[dict]
    endpoints: list[dict]
    db: dict
    auth: dict
    env_vars: list[dict]
    llm_integrations: list[dict]
    blind_spots: list[dict]
    features: list[str]

class InventoryExtractor(ABC):
    name: ClassVar[str]            # adapter ID ＝ "inventory:" + name
    languages: ClassVar[list[str]]
    @abstractmethod
    def detect(self, tree: "RepoTree") -> list[FrameworkHit]: ...
    @abstractmethod
    def extract(self, tree: "RepoTree", hits: list[FrameworkHit]) -> InventoryPart: ...
    # 純函式：只讀遮罩後的檔案；不執行受測程式碼、不安裝套件、不連網
```

**規則**：
1. **偵測**：依相依清單（`package.json`、`pyproject.toml`、`requirements*.txt`）與特徵檔案判定框架；版本取自鎖檔。偵測到框架、卻沒有對應的抽取器 → `frameworks[].support: unsupported`，並加一筆 `blind_spots`（`unsupported_framework`）。
2. **支援等級由本次 run 決定**。支援矩陣列的是該抽取器**最多**能到的等級；實際寫入 `frameworks[].support` 的值是：
   - `full`：抽取器找到的每個註冊點（路由、handler、policy）都解析成功；
   - `partial`：有任何一個註冊點無法解析，例如路徑在執行時才組出來。每一個都記一筆 `blind_spots`（`kind` 為 `dynamic_route`、`generated_code` 或 `other`；`blind_spots` 只有 `kind` 與 `description` 兩個欄位，檔案與行號寫在 `description` 中）；
   - `unsupported`：見第 1 條。
3. **合併**：各抽取器的輸出依 (kind, method, path_template, handler 的檔案與行號) 去重，再依穩定鍵排序。路徑樣板統一寫成 `{name}`：Next.js 的 `[id]`、Express 的 `:id`、Django 的 `<int:id>` 都寫成 `{id}`。
4. **環境變數**：所有抽取器共用一個步驟。它從程式碼的參照（例如 `process.env.X`、`import.meta.env.X`、`os.environ["X"]`）取出**名稱**，不讀值；`.env*` 在路徑黑名單中，本來就不會被讀到。名稱以 `NEXT_PUBLIC_`、`VITE_`、`EXPO_PUBLIC_`、`PUBLIC_` 開頭時，`public_prefix: true`。
5. **`features[]`**：由下表的固定規則產生，規則隨抽取器版本發布，不由 LLM 判斷。`ci_workflows`＝repo 有 CI／CD 設定檔（`.github/workflows/*.yml`、`.gitlab-ci.yml`、`azure-pipelines.yml`、`bitbucket-pipelines.yml`、`.circleci/config.yml`）；`iac`＝repo 有 IaC 或平台設定檔（`*.tf`、`serverless.yml`、`Dockerfile`、`docker-compose*.yml`、`vercel.json`、`netlify.toml`、`fly.toml`、`supabase/config.toml`、`firebase.json`）；兩者都只看檔案是否存在，內容由 `cicd_iac` 面向的 reviewer 看（[02 W2](02-methodology.md#w2-多家族獨立審查)；第十四輪內部審查之前旗標有面向、沒有偵測規則）。它決定必要面向（[02 W2](02-methodology.md#w2-多家族獨立審查)，`E-PLAN-FACETS`）與 G1 問卷的題目（§11.4）。

| feature | 偵測規則（任一成立） |
|---|---|
| `file_upload` | 處理 multipart 表單的 handler；對 storage bucket 的寫入呼叫 |
| `outbound_http` | 伺服器端程式以非常數的 URL 呼叫 HTTP 用戶端 |
| `webhook_inbound` | 路徑含 `webhook` 或 `callback` 的端點；使用 webhook 簽章驗證的函式庫 |
| `payments` | 引用金流 SDK |
| `oauth` | `auth.providers` 含第三方登入 |
| `llm_tools` | `llm_integrations` 中有工具定義 |
| `frontend_bundle` | 有會送到瀏覽器的程式碼（例如 Next.js 的 client component、Vite 專案） |
| `crypto` | 直接使用加解密或簽章 API（TLS 用戶端不算） |

6. **失敗**：
   - 單一檔案解析失敗 → 該檔記一筆 `blind_spots`（`other`），該框架降為 `partial`，W0 繼續。
   - 抽取器本身崩潰或逾時 → W0 `FAILED`，與 02 W0 的「任何子步驟失敗 → `FAILED`」一致。原因：inventory 不完整會讓必要面向與切片錨點少算，而且沒有任何訊號告訴人少了什麼。

**支援矩陣**（各框架的慣例是設計假設 [H]，見表後說明）：目前 [`tools.yaml`](examples/tools.yaml) 的 `inventory` 登錄了 `fastapi`、`express`、`sql_rls`、`nextjs`、`baas_client` 五個模式（後兩個是 MVP-0 必要的 M1 抽取器，第十四輪內部審查補登錄）。下表標為「規劃中」的 adapter（`hono`、`flask`、`django`、`graphql`、`firebase_rules`、`prisma`、`llm_sdk`）**還沒有登錄**，是提案；在 `tools.yaml` 登錄之後才生效，inventory 的 `frameworks[].extractor` 也才能填這些 ID。

| 框架或元件 | adapter | 抽取內容（寫到 inventory 的哪裡） | 最高支援等級 | 已知盲點 | 里程碑／MVP |
|---|---|---|---|---|---|
| Next.js App Router | `inventory:nextjs`（已登錄，M1） | `app/**/route.*` 的 route handler，依匯出的 HTTP 方法 → `endpoints`（`kind: http`）；`"use server"` 的函式 → `kind: server_action`；`middleware.*` 與它的 `matcher` → `auth.middleware`、`endpoints[].middleware_refs` | `full`；有 rewrites 或動態 `matcher` 時為 `partial` | 執行時才決定的 `matcher` → `dynamic_route`；`next.config.*` 的 rewrites、redirects 只記錄、不展開 | M1／MVP-0 |
| Next.js Pages Router | `inventory:nextjs`（已登錄，M1） | `pages/api/**` → `kind: http`；方法由 handler 內對方法的判斷推得，推不出時記為全部方法，並加一筆 `dynamic_route` | `partial` | 同上 | M1／MVP-0 |
| Express | `inventory:express`（已登錄） | `app.<method>()`、`router.<method>()`；`app.use()` 的掛載前綴與中介層鏈 | `full` | 以變數或迴圈組出的路徑 → `dynamic_route` | M1 |
| Hono | `inventory:hono`（規劃中） | `app.<method>()`、`app.route()` 的前綴、`app.use()` 的中介層 | `full` | 同 Express | M2（候選） |
| FastAPI | `inventory:fastapi`（已登錄） | 路徑裝飾器、`APIRouter` 前綴、`Depends()` 的認證依賴 | `full` | 執行時才加入的路由 | M1 |
| Flask | `inventory:flask`（規劃中） | `@app.route`、blueprint 前綴、`before_request` | `full` | 同上 | M2（候選） |
| Django | `inventory:django`（規劃中） | `urls.py` 的 `path()`、`re_path()`、`include()`；view；`MIDDLEWARE` 設定；view 上的權限裝飾器 | `partial` | `re_path` 只能近似成路徑樣板；DRF router 產生的路由 | M2（候選） |
| GraphQL | `inventory:graphql`（規劃中） | SDL 檔中每個 Query 與 Mutation 欄位 → `kind: graphql`（方法 POST，路徑是 GraphQL 端點）；依命名慣例對到 resolver | `partial` | code-first 的 schema；resolver 只依慣例對應 | M2（候選） |
| Supabase 型 migrations | `inventory:sql_rls`（已登錄；本表的擴充是規劃中） | `supabase/migrations/*.sql` 等 SQL 檔：資料表 → `db.tables`；`ENABLE ROW LEVEL SECURITY` → `rls_enabled`；`CREATE POLICY` → `policies[]`（command、roles、來源行）；`SECURITY DEFINER` 函式 → `db.functions[].security_definer`；SQL 中宣告的 storage bucket → `db.storage_buckets` | `full`（只限 SQL 中寫到的部分） | 在平台後台設定、沒進 migration 的 RLS 與 bucket 公開設定 → `dashboard_only_setting` | M1／MVP-0 |
| 瀏覽器直連 BaaS | `inventory:baas_client`（已登錄，M1） | 會送到瀏覽器的程式碼中，BaaS 用戶端對資料表、RPC、storage 的呼叫 → `kind: baas_direct`，路徑樣板寫成 `table:<名稱>`、`rpc:<函式>`、`storage:<bucket>`，並連到 `db` 中的同名項目 | `partial` | 名稱以變數傳入 → `dynamic_route`；SDK 的方法名稱以釘選的 SDK 版本為準（候選，未查證） | M1／MVP-0 |
| Firebase 規則 | `inventory:firebase_rules`（規劃中） | `firestore.rules`、`storage.rules` 等規則檔的 `match` 路徑 → `db.tables`（`schema` 記為規則檔種類）；`allow` 的動作 → `policies[].command`：read → `SELECT`、create → `INSERT`、update → `UPDATE`、delete → `DELETE`、write（＝create＋update＋delete）→ `INSERT`、`UPDATE`、`DELETE` 各一筆（不用 `ALL`：PostgreSQL policy 的 `ALL` 也包含 `SELECT`） | `partial` | 條件運算式只記位置，不求值；主控台上的設定 → `dashboard_only_setting` | M2（候選） |
| Prisma | `inventory:prisma`（規劃中） | `schema.prisma` 的 model → `db.tables`（`rls_enabled: null`）；關聯欄位當作 G1 問卷「資料屬於誰」的候選答案（§11.4） | `full`（只限 schema） | Prisma 本身不表達 RLS | M2（候選） |
| LLM SDK | `inventory:llm_sdk`（規劃中） | 已知 LLM SDK 的呼叫點、字面值的模型參數、工具定義（名稱與 handler 位置）、prompt 組裝位置 → `llm_integrations`；有工具時 `features` 加 `llm_tools` | `partial` | 使用者輸入是否流入 prompt，只在同一函式內近似判斷 | M2／MVP-0 |

- 表中各框架的檔案與語法慣例都是**設計假設 [H]**，證據帳本沒有對應條目：Next.js 的 `app/**/route.*`、`"use server"`、`middleware.*` 與 `matcher`、`pages/api/**`；Supabase 的 `supabase/migrations/*.sql` 路徑；PostgreSQL 的 `ENABLE ROW LEVEL SECURITY`、`CREATE POLICY`、`SECURITY DEFINER` 語法與 policy 指令的涵蓋範圍（例如 `ALL` 也包含 `SELECT`）；Firebase 規則檔的 `match`／`allow` 與各動作的涵蓋範圍（例如 `write` 包含 create、update、delete）。每個抽取器實作前，都要對照所釘選框架版本的官方文件確認，並把確認結果寫進抽取器的測試資料。

**瀏覽器直連 BaaS 的入口**（`kind: baas_direct`）[H]：
- 這類入口中間沒有伺服器端的 handler，授權完全靠資料庫端的 policy（例如 RLS）。
- 抽取器把每個 `baas_direct` 端點連到 `db.tables` 中的同名資料表。資料表的 `rls_enabled` 是 `false` 或 `null` 時，reviewer 可以用 `inventory_fact` 證據直接引用 `/db/tables/<i>/rls_enabled`（[05 §3](05-bias-calibration.md#3-設計規則) 規則 5），不必交出程式片段。
- 在 DFD 中，這是一條從 browser 直接到 data store 的資料流（§11.5）。
- `baas_direct` 端點的 `auth_required` 一律是 `null`：要不要登入取決於 policy，不取決於程式碼。

**只在平台後台的設定**：W0 只讀 repo，看不到平台主控台上的設定（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 29 條）。處理方式：
- 偵測到 BaaS 或託管平台（Supabase 型 migrations、Firebase 規則檔、平台設定檔）時，W0 為每一類可能只在後台設定的項目各寫一筆 `blind_spots`（`dashboard_only_setting`）：認證方式、storage 是否公開、沒進 migration 的 policy、CORS。
- G1 問卷把這些盲點轉成問題（§11.4 第 10 題）：
  - 回答了 → 成為 invariants 的 `policies[]` 項目，對應 DFD 元素的出處是 `g1_declared`（§11.5）；盲點仍保留，報告標示「已宣告、未驗證」。
  - 沒回答 → 盲點原樣列入報告。
- 黑箱階段只能驗證看得到的效果，例如匿名讀取某張資料表是否被拒。

**W0 與 B1 的端點差異（inventory drift）**：B1 外部視角（爬行＋匯入的 schema）的端點與 W0 的端點比對。比對鍵是 (HTTP 方法, 路徑樣板)，路徑樣板先依第 3 條統一 [H]。
- 只在 B1 出現 → `b1_diff` 的 `only_external`。可能是 repo 以外的部署、舊版殘留或動態路由；另外檢查 build 識別（§11.7）。
- 只在 W0 出現 → `only_merged`。可能需要登入、沒有部署，或爬行沒有走到。
- 每一項都由 B2 critic 處置（[02 B2](02-methodology.md#b2-威脅建模g3-強制簽核)）。這對應 OWASP API Security Top 10 2023 的 API9 Improper Inventory Management（條目 [V][E:blackbox-65]；對映本身是 curated 判斷 [H]）；binding 見 [04 §4.3](04-threat-to-testcase.md#43-binding-表)。

**解析器**：
- Python 抽取器使用標準函式庫 `ast`。
- JS／TS 需要另外的解析器。tree-sitter 的 Python binding 0.26.0 是 MIT [V][E:whitebox-58]，但它只是**候選**：各語言的 grammar 另有授權，採用前要逐一登錄在 `licenses.yaml`（[06 §2.3](06-security-legal-limitations.md#23-授權登錄表)）。是否採用見 §10 U-17。

**validator**：
- threat 與 finding 引用的 inventory 事實必須能解析（`E-INVENTORY-REF`）。
- inventory 內部的一致性（`E-INVENTORY`）：`middleware_refs` 要對到 `auth.middleware[].middleware_id`；每個來源檔都要在 `files` 中；`table_id` 不重複；`public_prefix` 必須等於「名稱以 `NEXT_PUBLIC_`、`VITE_`、`EXPO_PUBLIC_`、`PUBLIC_` 開頭」。
- 必要面向（`E-PLAN-FACETS`）由 `vchlib/facets.py` 的 `mandatory_facets` 計算：固定的 6 個（`authz`、`authn_session`、`injection`、`data_access`、`secrets_config`、`business_logic`）；`llm_integrations` 不是空的 → 加 `llm_integration`；`file_upload` → `file_handling`、`outbound_http` → `ssrf_outbound`、`webhook_inbound` → `webhooks_integrations`、`frontend_bundle` 或任何 `public_prefix: true` 的變數 → `frontend_client`、`crypto` → `crypto`、`ci_workflows` 或 `iac` → `cicd_iac`。`payments`、`oauth`、`llm_tools` 不增加面向，只影響 G1 問卷與 `level_triggers`（§11.4）。

### 11.2 工具結果正規化與合併

**目的**：W1 有多個工具（SAST、相依漏洞、套件存在性），W0 還有 secrets 掃描。v0.2 只說「輸出一律轉為 SARIF」，沒規定怎麼合併、怎麼對到叢集，也沒處理不是程式位置的結果。本節定義內部的 `ToolResult`、正規化步驟與合併規則。

**最重要的一條**：W2 reviewer（含 CMD-2 加派的輪次）與 W3 verifier **都不會收到** `ToolResult`、SARIF 或它們的摘要。工具結果只經由確定性的 Clusterer 與 Aggregator 進入裁決（[05 §3](05-bias-calibration.md#3-設計規則) 規則 5）[H]。

**輸入**：W1 各 adapter 的輸出（CAS ref）、對應的 `tool_invocation_end` 稽核事件、W0 的符號索引（§11.3）、CWE → 桶的對照表。
**輸出**：ToolResult 清單，RunState 以 `tool_results_ref` 參照（[03 §5.1](03-system-architecture.md#51-statepydantic示意)）；保存用的 run 紀錄也有 `tool_results_ref`＝sha256(JCS(本 run 中 W1、Z2 的 `tool_invocation_end` 事件之 `payload_refs`，去重排序))，沒有工具結果時為 null，由 writer 導出（`E-DERIVED`）；只交給 `W3_cluster` 與 `W3_adjudicate`。

```python
class ToolLocation(BaseModel):
    file: str                        # repo 相對路徑，POSIX 分隔
    line_start: int                  # 從 1 起算
    line_end: int
    symbol: str | None               # 區段 → 函式的對應結果；模組層級為 "<module>"
    source_symbol: str | None        # 有 source→sink 資料流時的 source

class PackageRef(BaseModel):
    ecosystem: str                   # npm、PyPI…
    name: str
    version: str | None

class ToolResult(BaseModel):
    tool_result_id: str              # sha256(JCS({adapter, rule_id, location 或 package, 工具指紋}))
    run_id: str
    adapter: str                     # 例如 "opengrep:scan"
    tool_version: str
    kind: Literal["sast", "sca", "secret", "package_existence", "rule_rls", "rule_public_env"]   # 後兩種：工具包自有規則（r14）
    rule_id: str | None              # SARIF 的 ruleId；SCA 為 advisory ID
    cwe: list[str]
    cwe_bucket: str | None           # common.schema 的 cwe_bucket
    level: Literal["none", "note", "warning", "error"]
    location: ToolLocation | None    # sast、secret
    package: PackageRef | None       # sca、package_existence
    sarif_ref: ArtifactRef | None    # 只含這一個 result 的 SARIF 物件；就是叢集 sarif_refs 的一項
    message_ref: ArtifactRef | None  # 工具的原始訊息（已遮罩）；只進報告的確定性部分，不進任何 LLM 輸入
    suppressed_in_source: bool       # 受測 repo 內的抑制註解；只記錄，不採用
```

**正規化步驟**（`toolresult` 模組，純函式）[H]：
1. **拆成單一結果**：adapter 的 `parse()` 把每個 SARIF result 存成獨立的 CAS 物件（只含一個 result 的 SARIF log），全部列在該次 `tool_invocation_end` 的 `payload_refs`。同一個事件的 `payload` 帶 `adapter`、`tool_version`，以及 `sarif_results[]`（每一項是 `{ref, rule_id, file, symbol, cwe_bucket}`，`ref` 就是 `payload_refs` 中的那個物件；`file`、`symbol`、`cwe_bucket` 是步驟 3–5 的結果，v0.4 起必填，用來把結果綁到叢集鍵）。這樣叢集的每個 `sarif_refs` 項目都能對到一組 (adapter, rule_id, tool_version)（`E-SARIF-REF`；範例：稽核 seq 13 的 `opengrep:scan` 1.6.0，規則 `vc.authz.update-without-owner`）。
2. **只收 `kind: fail`**：SARIF result 的 `kind` 預設是 `fail` [V][E:whitebox-56]。`level` 在 schema 中的預設值是 `warning` [V][E:whitebox-56]，但依規格 §3.27.9–3.27.10，這只適用於 `kind: fail` 且規則沒有設定（組態覆寫或 `defaultConfiguration`）的情況：`kind: fail` 而沒有 `level` 時，`level` 取自規則設定；`kind` 不是 `fail` 時，`level` 預設為 `none`，有值也必須是 `none` [V][E:whitebox-59]。`kind` 為其他值（`pass`、`notApplicable`、`informational`、`review`、`open`）的結果只留在工具紀錄，不成為 ToolResult。
3. **路徑與行號**：路徑轉成 repo 相對的 POSIX 路徑。指到 repo 以外、或路徑黑名單中的檔案 → 丟棄並記錄。欄（column）不使用。
4. **區段 → 函式**：以 W0 的符號索引，找出**包含 `region.startLine` 的最內層函式或方法**，得到完整限定符號名；不在任何函式內 → `"<module>"`。有 `codeFlows` 時，正規位置用最後一個位置（sink），第一個位置記為 `source_symbol`（[05 §4.1](05-bias-calibration.md#41-叢集鍵clusterer確定性)）。
5. **CWE 與桶**：CWE 取自規則的 metadata（SARIF 的 taxonomy 關聯或 tag）。規則沒有 CWE → 查工具包維護的 `rule_bucket_map`（adapter, rule_id → 桶）；兩者都沒有 → `other`。
6. **不採用受測 repo 的抑制註解**：受測程式碼中的抑制註解（例如行內的忽略標記）由受測 repo 的作者控制，可能被用來藏問題（[06 §1.2](06-security-legal-limitations.md#12-受測程式碼造成的注入)）。這類結果照樣正規化，只加記 `suppressed_in_source: true`，並在報告列出 [H]。
7. **去重**：(adapter, rule_id, file, symbol, 工具提供的 `partialFingerprints`) 相同的只留一筆。

**四種結果的去向**：

| kind | 來源 | 進叢集嗎 | 去向 |
|---|---|---|---|
| `sast` | Opengrep、Bandit 等 | 是 | 依叢集鍵附到叢集的 `sarif_refs`，或成為 tool-only 叢集（見下） |
| `sca` | OSV-Scanner、Grype | 否 | 依 (ecosystem, name, version, advisory ID) 合併，不同工具的 advisory 別名合成一筆；列入報告的「相依弱點」與 SARIF。位置種類不同，所以**不是**任何叢集的佐證 |
| `secret` | W0 的 secrets 掃描 | 否 | 只有位置與 HMAC，永遠沒有值（[02 W0](02-methodology.md#w0-盤點與-secrets-遮罩確定性無-llm)）；列入報告與 SARIF。前端 bundle 中的公開前綴變數見 §11.17 |
| `package_existence` | `pkgcheck:exists` | 否 | 找不到套件、首次發布很新或下載量很低 → 報告的「供應鏈」一節與 SARIF。找不到套件是確定性事實，不經投票 |
| `rule_rls` | `rules:rls`（工具包自有規則，W1、Z2；第十四輪內部審查 C2） | 是 | W0 inventory 中 `rls_enabled` 為 `false`／`null` 且有 `baas_direct` 入口或 RLS 政策應存在的資料表 → 一筆 `sast` 型的結果：位置是定義該表的 migration 檔與 `CREATE TABLE` 行（`symbol` 為資料表名，例如 `public.invoices`），桶 `authz`，附一筆 SARIF；依叢集鍵附到叢集，或成為 tool-only 叢集（校準前 `UNCORROBORATED`，有家族回報時依 R6 `LIKELY`）。MVP0-X1 的 RLS 問題在沒有 LLM 時靠它出現在報告中 |
| `rule_public_env` | `rules:public_env`（工具包自有規則，W1、Z2） | 是 | §11.17 的公開前綴 secret 規則命中的變數 → 位置是 `env_vars[].referenced_in[]` 的第一個 `{file, line}`，桶 `secrets`；其餘同 `rule_rls`。bundle 內命中的值只記位置與 HMAC |

**合併規則**（`sast`、`rule_rls`、`rule_public_env`）[H]：
- **叢集鍵相同**：ToolResult 的 (正規位置, 桶) 與某個發現項叢集相同，或同一函式內行範圍重疊且同桶（05 §4.1）→ 附到該叢集的 `sarif_refs`。多個工具命中同一叢集時全部附上，強或弱逐項判定（見下）。
- **沒有對應的叢集** → 成為 **tool-only 叢集**（`origin: tool_only`，v0.5，[09 BL-13](09-backlog.md)）：
  - Clusterer 以同一組叢集鍵建立叢集，成員是空的。
  - 它和其他叢集一樣送 W3 驗證。驗證者收到的是正規位置、桶，以及工具包規則目錄中這條規則的**固定說明句**（以 (adapter, rule_id) 查表，不是工具的原始訊息；目錄中沒有這條規則時，用該桶的通用說明句）。驗證者不知道候選來自工具，看不到工具名稱、規則 ID 或訊息 [H]。
  - 驗證用的切片：沿用涵蓋該位置的既有切片；沒有的話，由 Slicer 以該位置為錨建立一個（§11.3）。切片只含程式碼。
  - **引發這個叢集的工具結果是「回報」，不是佐證**：它不計入 `tool_corroboration`、`tool_signal` 或 `independent_sources`。否則同一次命中會同時算成「回報」與「佐證」。同一位置上**其他**工具的結果照常算佐證或訊號。
  - 結果：校準前，tool-only 叢集最多是 `UNCORROBORATED`（R7），照一般的 CMD-2 與 G2 路由；有了校準權重之後，可以經投票確認。
  - **schema**：`origin: tool_only`；`member_finding_ids`、`families`、`lineages`、`independent_families` 都是空的，`threat_id` 為 null，`canonical_location` 有 `file` 與 `symbol`。引發叢集的工具結果記在 `tool_report_refs`（至少一筆，解析規則同 `sarif_refs`，所以位置與桶必須等於這些結果，`E-SARIF-REF`）；`sarif_refs` 只能放**其他工具**在同一位置的結果。validator（`E-CLUSTER-ORIGIN`）檢查以上各點，並拒絕把回報再放進 `sarif_refs`、或在其他 origin 的叢集填 `tool_report_refs`。成員證據的位置綁定（`E-CLUSTER-BINDING`）不適用，因為沒有成員；同一 run 指紋不得重複仍然適用。
  - 範例：K-016 是 opengrep `vc.authz.delete-without-owner` 在 `routes/invoices.ts::deleteInvoice` 的結果，該位置沒有 LLM 發現項。它的 `tool_report_refs` 是 W1 稽核事件（seq 13）中的那筆結果，`sarif_refs` 是空的，所以獨立來源是 0、裁決 V-016-1 是 `UNCORROBORATED`（R7），沒有捏造的成員或投票；報告清單把它列在 `report_only_clusters`，工具發現因此追溯得到報告。測試（`tests/test_v05_backlog_high.py`）另把 K-014 改成 tool-only，驗證回報不能再放進 `sarif_refs`。
  - 尚未涵蓋：「沒有任何發現」的 run 範例；validator 也還不檢查 tool-only 叢集是否出現在 W5 的 SARIF 輸出（範例沒有 SARIF 輸出檔）。
- **強與弱**：`sarif_refs` 的每一項，以稽核事件的 (adapter, rule_id, tool_version) 加上叢集的桶，查 `calibration.yaml` 的 `result.high_precision_rules`：
  - 有相同的一列，而且 `precision_lower95` ≥ `result.thresholds.high_precision_min.value`（預設 0.90）→ **強**，進 `tool_corroboration`。掃描器或規則包的版本與校準時不同 → 弱；
  - 其他 → **弱**，進 `tool_signal`，算 1 個獨立來源。
  - 裁決規則與決定表見 [05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則)；名單怎麼產生見 [05 §5.10](05-bias-calibration.md#510-掃描器規則的高精準名單high_precision_rules)。校準前名單是空的，所以全部是弱的（§11.11）。
  - 範例：K-014 的 `opengrep:scan` 結果不在名單中（範例的 `high_precision_rules` 是空的），所以是弱訊號：裁決 V-014-1 的 `tool_signal` 列出它、`tool_corroboration` 是空的、`independent_sources` 是 2（anthropic＋弱 SARIF），經 R6 為 `LIKELY`。

**validator**：
- `E-SARIF-REF`：每個 `sarif_refs` 與 `tool_report_refs` 項目都要對到同一 run 的 `tool_invocation_end` 事件（`payload_refs` 含這個 ref、事件是 W1 節點（ToolResult 是 W1 的輸出，與 run 的 `tool_results_ref` 一致）、`zone` 為 Z2、`payload.ok` 為 true），它的 adapter 是 `tools.yaml` 中已登錄的白箱模式（工具 zone Z2、`b4_executable: false`），而且 `licenses.yaml` 的狀態是 `OK` 或「注意」（法務閘門未結案的工具不算，N-7）。該 ref 的 `sarif_results[]` 項目的 `file`、`symbol`、`cwe_bucket` 必須等於叢集的 `canonical_location.file`、`canonical_location.symbol` 與 `cwe_bucket`；`origin: black_box` 的叢集不收 SARIF。v0.3 沒有這條，任何叢集都能借用同一 run 中無關的 SARIF 結果當弱訊號。
- `E-VERDICT-TOOLCORR`：裁決的 `tool_corroboration` 必須等於推導出的強佐證。
- `E-VERDICT-TOOLSIGNAL`：`tool_signal` 必須等於「弱 SARIF ∪ `E_fail_u` 測試結果的 `result_ref`」。
- `E-VERDICT-SOURCES`：`independent_sources` 必須等於推導值。

**沒有 LLM 發現項的路徑**[H]：MVP-0 必須有 `W1 → ToolResult 正規化 → 純工具叢集 → 裁決 → W5 報告／SARIF` 的完整路徑。run 要能參照 ToolResult 清單，叢集要能表示零個 LLM 成員，並追溯工具版本、規則、位置與證據（v0.5 的 schema 以 run 的 `tool_results_ref` 與 `origin: tool_only` 叢集的 `tool_report_refs` 表示，見上）。沿用本節的去重與裁決規則：工具自己的回報不能再算成自己的獨立佐證；校準前不能因為沒有 LLM 成員就套用「所有成員都沒有證據」的 R0，也不能憑空產生合格票；強弱證據、暫定標示與報告覆蓋限制都保留。驗收要包含「只有工具發現」「工具與 LLM 合併」「沒有任何發現」三種輸入，不能靠捏造 LLM 發現項讓流程通過。

**失敗**：單一工具失敗 → 列為缺口，其他工具繼續；全部 W1 工具失敗 → `FAILED`（[02 W1](02-methodology.md#w1-確定性掃描建立基準不用-llm)）。正規化本身失敗（例如 SARIF 不合 schema）→ 該工具視同失敗。

### 11.3 Slicer

**目的**：把 repo 切成 W2 的審查單位，讓每個家族看到**完全相同**的輸入（同等性單位，[02 W2](02-methodology.md#w2-多家族獨立審查)）。v0.2 只寫了「以 entry point 為錨、依靜態呼叫圖納入」，沒說呼叫圖從哪來、上限在哪、monorepo 與多語言怎麼處理。

**介面**：見 §2.3 的 `Slicer.slice`。它**不接收任何工具結果**；`extra_anchors` 只有位置（檔案＋符號），用於 tool-only 叢集需要的切片（§11.2）。

**輸入**：inventory、W0 的符號索引與呼叫圖、遮罩後的檔案、參與本 run W2 的模型（決定 token 上限）、W2 reviewer 範本的 sha256、遮罩對照表的 sha256。
**輸出**：`slice.schema.json` 的物件清單。

**錨點**（每一種都至少產生一個切片）：

| 錨點 | 來源 |
|---|---|
| 路由與 route handler | inventory `endpoints`（`kind: http`、`graphql`、`rpc`） |
| server action | `endpoints`（`kind: server_action`） |
| webhook | `endpoints`（`kind: webhook`） |
| 排程與背景工作 | 排程設定中宣告的函式、queue consumer。v0.3 inventory 的 `endpoints[].kind`（`http`、`server_action`、`graphql`、`rpc`、`baas_direct`、`webhook`）原本沒有排程工作的值；v0.5 加上 `kind: scheduled`（`method` 為 null，`path` 為 `schedule:<名稱>`／`queue:<名稱>`，`E-INVENTORY`，[09 BL-19](09-backlog.md)） |
| LLM 工具 handler | `llm_integrations` 的工具定義 |
| 資料庫 policy | 每張有 policy、RLS 設定或 `SECURITY DEFINER` 函式的資料表：migration 中的相關敘述，加上所有存取這張表的程式碼（包括 `baas_direct` 呼叫點） |
| 位置錨點 | `extra_anchors`（只給 W3 的 tool-only 叢集） |

**呼叫圖的來源與限制** [H]：

| 語言 | 來源 | 解析得到 | 解析不到（記為未解析的呼叫） |
|---|---|---|---|
| Python | 標準函式庫 `ast`，加上 repo 內的 import 解析 | 直接呼叫、模組限定呼叫、`self.` 方法呼叫、繼承鏈上的方法 | `getattr` 等動態分派；裝飾器在執行時註冊的函式（路由由抽取器處理）；第三方套件內部 |
| JS／TS | tree-sitter（候選，§11.1），加上 ES module／CommonJS 的 import 解析（含 `tsconfig` 的路徑別名） | 以識別字綁定解析的呼叫、字面值的動態 `import()`、client component 引用的 server action | 計算出的屬性呼叫、非字面值的 `import()`、事件驅動的呼叫 |
| SQL | migration 檔 | 資料表、policy、函式之間以名稱連結 | 動態 SQL 字串 |

- **深度**：從錨點起最多 4 層呼叫；每個函式最多納入 20 個被呼叫者（依出現順序）[H]。超過的部分記為未解析，不靜默丟棄。
- **不追進**：`node_modules`、`site-packages`、vendored 目錄、建置輸出（例如 `.next/`、`dist/`、`build/`）。
- 未解析的呼叫寫入 Slicer 的診斷輸出（CAS），並計入報告的覆蓋指標。「呼叫圖一定不完整」列在 [06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 34 條。

**focus 與 context**：
- **focus**：錨點的 handler，以及它往下 2 層的被呼叫者。這裡是預期會有發現項的地方；覆蓋下限（每個切片 × 每個必要面向）以 focus 計算。
- **context**：其餘納入的程式碼（middleware、model、schema、policy、更深的被呼叫者），只供理解。
- 兩者在同一個切片裡，prompt 以兩個區塊呈現。focus 可以由 `entry_points` 與呼叫深度重算，所以不另存欄位。
- 證據的位置必須在切片的檔案範圍內；在切片以外 → `NOT_FOUND`（比對只對遮罩後的切片文字進行，05 §3 規則 5）。

**monorepo**：依 workspace 設定（例如 `package.json` 的 workspaces、多個 `pyproject.toml`）把 repo 分成單元。切片不跨單元；唯一的例外是經 workspace 對應解析得到的 import。路徑一律從 repo 根目錄寫起，所以單元名稱就在路徑中。

**多語言切片**：只有下列明確的連結才跨語言：
- 程式碼 → 它讀寫的資料表的 SQL policy 與函式（依 ORM model 或 BaaS 呼叫中的資料表名稱）；
- 前端 client component → 它呼叫的 server action；
- 前端的 `baas_direct` 呼叫 → 對應資料表的 policy。
- 經 HTTP 呼叫另一個內部服務 → 不追，記為未解析。

**排除**：路徑黑名單的檔案在 W0 已經移除。另外排除 [H]：測試檔、lockfile、壓縮過的程式（例如 `*.min.js`）、產生的程式碼（記一筆 `blind_spots` 的 `generated_code`）、二進位檔、超過 1 MiB 的檔案。

**token 預算與 tokenizer**：
- 共同上限＝參與模型中最小的可用 context，減去 prompt 範本與輸出的保留量（依 `models.yaml` 的輸出上限）。
- 每個參與模型的 token 數，以它在 `models.yaml` 的 `tokenizer` 計算。`tokenizer` 為 null 時，用參考 tokenizer 計算，再乘以 1.25 的安全係數 [H]。切片的 `token_count` 取所有參與模型中的最大值，`tokenizer` 記錄是哪一個。
- 超過共同上限 → 依被呼叫者的子樹切成多個切片；每個都保留錨點 handler 作為重疊的 context，並記錄切法。某個模型怎麼切都放不下 → 記在該切片的 `excluded_models`（`context_exceeded`）。**不允許靜默截斷**。

**`slice_id`**＝sha256(JCS({files, redaction_map_sha256, prompt_template_sha256}))：
- `files` 依路徑排序；同一檔案重疊或相鄰的範圍先合併。
- `prompt_template_sha256` 是 W2 reviewer 的範本。所有面向共用同一個範本，面向只是範本的參數（§11.13）。
- 效果：程式碼、遮罩、範本都相同 → ID 相同，跨 run 可以沿用 LLM 輸出（[02 §1.6](02-methodology.md#16-執行種類與後續執行)）。遮罩表變了（例如找到新的 secret），或範本換版 → 新的 ID，不會沿用舊的輸出。
- validator 重算 `slice_id` 與 `redaction_map_sha256`（取自本 run 的遮罩對照表），不符 → `E-DERIVED`；`prompt_template_sha256` 不是 run `prompt_templates[]` 中的一個，或 `redaction_map_sha256` 不等於 run 的 `redaction_map_ref` → `E-SLICE-IDENTITY`。

**確定性**：相同的輸入 → 位元組相同的輸出，由契約測試以 JCS 比對。

### 11.4 G1 問卷與 invariants 格式

**目的**：vibe coding 通常沒有書面的安全需求（[02 W0.5](02-methodology.md#w05-安全不變量規格security-invariants-spec-g1)），G1 的核准者也多半不是資安人員。v0.2 讓 Invariant Drafter 起草整份規格再請人逐條確認，但沒給人一份看得懂的問題清單，也沒有地方寫資料分級、LLM 工具權限與限制。

**流程**：
1. W0 之後，`gates` 模組依 inventory 的 `features[]`、`blind_spots[]`、`auth`、`db`，**以程式碼**選出要問的題目（下表的「觸發」欄）。題目範本有版本，版本記在 run manifest（§11.13）。
2. Invariant Drafter 讀遮罩後的 inventory，為每一題**提議**答案。它的工具只有 `read_inventory` 與 `write_blackboard`，沒有 `read_slice`（H-C1）。提議的答案在 G1 畫面上標為「模型提議」。
3. 人在 G1 逐題確認、修改，或回答「不知道」。確認後寫入 `invariants.yaml`。逐項核准時，G1 GateRecord 的每一筆決定以 `item_sha256` 綁定該條目（該條目的 approval hash，由 validator 重算；`invariants.yaml` 的條目本身不帶 hash 欄位）（[03 §6.3](03-system-architecture.md#63-核准者來源與逐項核准)）。
4. 必答題（第 1–3 題）不能留空：核准者回答「不知道」時，G1 只能判 `NEEDS_INFO`（回到 W0.5 重擬，最多 3 輪，02 W0.5），不能 `APPROVED`。其他題回答「不知道」→ 該欄位留空，報告列出。

**問卷**：

| # | 問題（白話） | 觸發 | 寫入的 invariants 欄位 |
|---|---|---|---|
| 1 | 你的應用有哪些使用者角色？每個角色可以對哪些資料做什麼？ | 一律 | `access_matrix[]`（角色 × 資源 × 動作 → 允許或拒絕） |
| 2 | 每一筆資料屬於誰？（某個使用者、某個團隊或租戶、所有人都能看） | 一律 | `access_matrix[].ownership`：`kind` 為 `owner_field`、`tenant_field`、`membership` 或 `none`；`field` 是欄位名稱；`membership` 時 `via` 是成員關係表 |
| 3 | 哪些資料是個資或機密？ | 一律 | `data_classification[]`（`level`：`public`、`internal`、`confidential`、`restricted`；`pii`；`fields[]`） |
| 4 | AI 助理可以替使用者做哪些事？哪些事一定要先經使用者確認？ | `llm_tools` | `llm_tools[]`（`side_effect`、`requires_human_confirmation`、`allowed_roles[]`、`data_class_ids[]`） |
| 5 | 有沒有次數、頻率或金額的限制？（例如每人每天最多幾次、退款上限） | 一律 | `limits[]`（`subject`、`metric`、`value`、`scope`） |
| 6 | 哪些網站可以從瀏覽器呼叫你的 API？登入後可以導向哪些網址？ | `frontend_bundle` 或 `oauth` | `policies[]`：`cors_allowlist`、`redirect_allowlist` |
| 7 | 使用者可以上傳哪些檔案？ | `file_upload` | `policies[]`：`upload_types` |
| 8 | 你的伺服器會主動連哪些外部網站？ | `outbound_http` | `policies[]`：`outbound_hosts` |
| 9 | 哪些外部服務會用 webhook 打進來？怎麼確認真的是它們？ | `webhook_inbound` | `policies[]`：`webhook_signature` |
| 10 | 有沒有只在平台後台設定、沒寫在程式碼裡的東西？（登入方式、檔案空間是否公開、資料表的存取規則） | 有 `dashboard_only_setting` 盲點 | `policies[]`（`kind: other`）；對應 DFD 元素的出處為 `g1_declared`（§11.5） |
| 11 | 應用有沒有付款、第三方登入或 AI 工具？（確認 W0 的偵測結果） | `payments`、`oauth`、`llm_tools` | `level_triggers[]`（頂層；見下） |
| 12 | staging 與正式環境有哪些已知的差異？ | 有黑箱階段時 | `policies[]`（`kind: other`）；報告引用（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 27 條） |

**invariants 的新欄位**（`invariants.schema.json` v0.3；陣列可以是空的）：
- `data_classification[]`：`data_class_id`、`name`、`level`、`fields[]`、`pii`。這是**應用自己的**資料分級；工具包的 `data_class`（P／C，決定程式碼可以送給哪些模型）是另一回事。
- `llm_tools[]`：`tool_name`、`side_effect`（`none`、`read`、`write`、`external`）、`requires_human_confirmation`、`allowed_roles[]`、`data_class_ids[]`。
- `limits[]`：`limit_id`、`subject`、`metric`、`value`（數字）、`scope`（`per_user`、`per_tenant`、`global`）。
- `policies[]`：`policy_id`、`kind`（`cors_allowlist`、`redirect_allowlist`、`upload_types`、`outbound_hosts`、`webhook_signature`、`csp`、`other`）、`values[]`。
- `access_matrix[].ownership`：`{kind, field, via}`。原本的自由文字 `condition` 保留給人看，程式碼只用 `ownership`。
- `level_triggers[]`：放在**頂層**，與 `baseline[]` 同一層（`baseline` 是需求條目的陣列，放不進觸發）。每一項是 `{feature, standard, level, sections[]}`；`standard` 為 `asvs` 或 `aisvs`，`level` 為 2 或 3，`sections` 是章節前綴（例如 `8.2` 涵蓋 8.2.3）；`feature` 必須是 invariants 的 `applies_to_features` 值或 W0 inventory 的 `features`（否則 `E-INVARIANT-LEVEL`）。
- `baseline_levels`：`{asvs, aisvs}`，整體採用的等級（1–3）。
- 參照檢查（`E-INVARIANT-REF`）：`llm_tools[].data_class_ids` 必須是 `data_classification` 的 ID；`access_matrix[].ownership.kind` 不是 `none` 時必須有 `field`。

**為什麼要結構化** [H]：
- `ownership` 讓程式碼直接產生跨租戶、跨使用者的測試（04 範例 A 就是 `tenant_field`），也讓 Z2 的本地 RLS 測試知道每張表該怎麼隔離（§11.17）。
- `data_classification` 與 DFD 的邊界一起決定 B2 的高風險威脅（[02 B2](02-methodology.md#b2-威脅建模g3-強制簽核) 的第 2 條）。
- `llm_tools[].requires_human_confirmation` 是 W4 防護測試（§11.17）與 B2 高風險第 3 條的輸入。

**ASVS 與 AISVS 的等級**：
- **基準**一律是 ASVS 5.0 Level 1。L1 共 70 條，約佔全部需求的 20% [V][E:threat_modeling-43]；ID 格式如 `v5.0.0-8.2.2` [V][E:threat_modeling-40]。
- **依功能提高等級**：程式碼依 `features[]` 加入頂層的 `level_triggers`；G1 可以再加，不能刪。預設的觸發 [H]：

| feature | 標準與等級 | 章節 |
|---|---|---|
| `oauth` | ASVS L2 | V10 OAuth and OIDC（ASVS 5.0 的章節之一 [V][E:threat_modeling-40]） |
| `llm_tools` | AISVS L2 | C9 Orchestration & Agentic Security。AISVS 1.0 分 L1–L3，C9 是其中一章 [V][E:threat_modeling-39]；例如 9.5.2 是 L2 [V][E:threat_modeling-63] |
| `payments` | ASVS L2 | 與商業邏輯相關的章節，實作時依 ASVS 5.0 的官方資料檔選定（未查證章節編號） |
| 其他 | — | 預設不提高；G1 可以手動加入 |

- **範例**（[docs/examples/invariants.yaml](examples/invariants.yaml)）：`baseline_levels: {asvs: 1, aisvs: 1}`；兩條 `level_triggers` 涵蓋 L2 的條目：`{feature: invoices, standard: asvs, level: 2, sections: ["8.2"]}` 涵蓋 ASVS `v5.0.0-8.2.3`，`{feature: support_agent, standard: aisvs, level: 2, sections: ["9.5"]}` 涵蓋 AISVS `v1.0-9.5.2` 與 `v1.0-9.5.3`（AISVS 的條文編號是 9.5.2、9.5.3 [V][E:threat_modeling-63]；前面加 `v1.0-` 是本工具包仿照 ASVS 格式自訂的 ID 慣例；AISVS 是否有官方的版本前綴格式未查證 [H]）。這兩個 `feature` 取自 invariants 的 `applies_to_features`；上表依 inventory `features[]` 自動加入的預設觸發，範例沒有示範。

- **`E-INVARIANT-LEVEL`**：`baseline[]` 中、或測試案例（`requirement_ids`、`oracle.requirement_refs`）引用的 ASVS 或 AISVS L2 以上條目，都必須被涵蓋：`baseline_levels` 中該標準的等級 ≥ 條目的等級，或有一條同標準、`level` ≥ 條目等級、`sections` 前綴符合條目編號的 `level_triggers`。這避免「只選了 L1，卻在測試中引用 L2」（A-2）。
- **`E-TC-REQ-UNAPPROVED`**：oracle 引用的需求必須是 G1 已核准的；G1 駁回的條目不能被測試（C-10）。

### 11.5 DFD 元素出處

**目的**：W5 的 DFD 骨幹由程式碼產生，LLM 只提議（[02 W5](02-methodology.md#w5-白箱報告dfd種子威脅)）。但 v0.2 的 DFD 沒記錄每個元素是怎麼來的，程式碼也無法判斷「跨越租戶或認證邊界」。

**每個元素都有 `provenance`**：

| 值 | 意思 | 例子 | 能不能用在程式碼的判斷 |
|---|---|---|---|
| `deterministic` | 由 W0 inventory 以固定規則產生 | route 與 handler → process；資料表 → data store；外部 API 與 LLM 呼叫 → external entity；auth middleware → `auth` 邊界 | 可以 |
| `g1_declared` | 由 G1 的回答產生 | 第 2 題的 `ownership` → `tenant` 邊界；第 10 題的後台設定；第 8 題的外部主機 | 可以（標示「已宣告、未驗證」） |
| `llm_proposed` | 由 W5 或 B1 的 LLM 提議 | 標籤、額外的邊界、遺漏的元素 | G3 接受之前**不可以** |

- **G3 接受**：`llm_proposed` 元素要在 G3 被逐項接受（GateRecord 的 `item_sha256` 綁定該元素），才用於 B2 的高風險計算。出處欄位不改，保留「這是模型提的」這個事實 [H]。
- 程式碼計算「跨越租戶或認證邊界」（02 B2 高風險第 2 條）時，只看 `deterministic`、`g1_declared`，以及 G3 已接受的 `llm_proposed` 元素。

**邊界的種類**（trust boundary 的 `kind`）：

| kind | 什麼時候產生（deterministic 規則） |
|---|---|
| `auth` | 匿名可達的入口與需要登入的 handler 之間（`endpoints[].auth_required`、`middleware_refs`） |
| `tenant` | `ownership` 為 `tenant_field` 或 `membership` 的資料（`g1_declared`） |
| `network` | 網際網路與伺服器之間；伺服器與 DB 主機之間；伺服器與外部服務之間 |
| `process` | 不同的部署單元之間（monorepo 的單元、edge function 與主伺服器） |
| `third_party` | 外部服務：LLM 供應商、金流、email、BaaS 平台 |
| `browser` | 使用者的瀏覽器。會送到瀏覽器的程式碼都在這個邊界內，視為不可信 |

**browser → BaaS 資料流** [H]：
- inventory 的每個 `baas_direct` 端點，產生一條從瀏覽器端直接到 data store 的資料流；中間**沒有**伺服器的 process。依 `dfd.schema.json`，這條流以 `external_entity` → `data_store` 表示，而且至少跨越一個 `kind: third_party` 的邊界。範例 `flow-browser-uploads`（使用者的瀏覽器以簽名 URL 直接上傳到 `store-support-uploads`）跨越 `tb-internet`（`network`）與 `tb-baas`（`third_party`）。
- 這條流上唯一的授權控制是資料表的 policy，所以 DFD 把流連到 `db.tables[].policies`。
- B2 critic 的檢查清單包含每一條這類資料流：`rls_enabled` 為 `false` 或 `null` 的資料表，要有對應的威脅，或附理由駁回。這正是 vibe-coded 應用常見的問題類別，例如 Lovable 因 RLS 不足而被登錄的 CVE-2025-48757（CVE 標為 disputed）[V][E:vibe_risks-23]。

**validator**：`kind` 與 `provenance` 由 schema 強制（必填、列舉）；只有 trust boundary 的 `kind` 不是 null，資料流的兩端與跨越的邊界都要是存在的元素（`E-DFD`）。G3 是否接受，在 B2 → B3 之間由 Policy Engine 檢查（M3）。

### 11.6 種子資料生命週期

**目的**：v0.2 的 seed manifest 只有固定的 ID 與重置方式。建立種子本身、每個 run 的命名空間、LLM 試驗之間的重建、run 結束後的清理都沒有規定。另外，v0.3 要求**每個寫入請求**都綁定種子或本 job 新建的物件（H-B3，[04 §5](04-threat-to-testcase.md#5-安全等級計算規則)）。

**seed manifest 的新欄位**（`seed-manifest.schema.json` v0.3）：
- `namespace`：run 範圍的前綴樣板，必須含 `{run_id}`（schema pattern），例如 `vc-{run_id}-`。
- `seeding`：`{job_kind: "S1_seed", idempotent: true}`（兩個值都是固定的）。
- `teardown`：`{method}`，值為 `delete_namespace`、`restore_snapshot` 或 `manual`。
- `reseed_per_trial`：LLM 試驗之間是否重建種子。
- `create_only_endpoints[]`（manifest **頂層**）：`{target_id, method, path_template, side_effects, contained, created_resource}`，`method` 只能是 `POST` 或 `PUT`；可以在 run 命名空間中建立新物件的端點。`target_id` 必須是 ROE 的 http 目標（`E-SEED-MANIFEST`）。v0.5 的 `created_resource`（`type`、`id_pointer`、`path_templates`）宣告 `{created:<step_id>}` 可以用在哪些路徑，規則與例子見 [04 §5](04-threat-to-testcase.md#5-安全等級計算規則)；參考實作 `safety.created_resource_problem`、`safety.created_path_allowed`。
- `seeds.<key>.path_templates[]`（每個種子各自一份，必填，至少一項）：這個種子屬於哪些資源路徑（D11）；請求中 `{seed:key}` 所在的位置必須是其中一個樣板的變數段。
- 範例（[docs/examples/seed-manifest.yaml](examples/seed-manifest.yaml)）：`namespace: "vc-{run_id}-"`、`teardown: {method: delete_namespace}`、`reseed_per_trial: true`；`create_only_endpoints` 是 `tgt-staging-app` 的 `POST /api/chat/sessions`（建立 `chat_session`）與 `POST /api/chat/sessions/{session}/messages`（建立 `chat_message`，只能在同一個對話底下引用）；`tenant_a_invoice`、`tenant_b_invoice` 的 `path_templates` 都是 `["/api/invoices/{id}"]`。

**生命週期** [H]：

| 步驟 | 何時 | 誰做 | 做什麼 | 失敗時 |
|---|---|---|---|---|
| 1 計畫 | B3 | Test Designer＋程式碼 | 測試案例以 `{seed:<key>}` 指既有物件，以 `{created:<step_id>}` 指同一 job 前面步驟建立的物件；`data_needed.seed_data` 列出需要的種子 | 不符合寫入範圍規則 → S3（`E-TC-MUTATION-SCOPE`） |
| 2 核准 | G4 | 人 | seed manifest 的 hash 隨測試案例一起綁定 | — |
| 3 建立 | 每個目標的第一批 B4 之前 | Executor（Z3）；由 harness 產生的 S1 job，不經 LLM | manifest 已給 ID 的種子由重置腳本建立並在資料庫中核對（2026-12-25 使用者決定；原為只以 GET 確認存在）；沒給 ID 的種子，以擁有它的測試角色經 `create_only_endpoints` 建立，名稱帶 `namespace` 前綴。key → 實際 ID 的對照表存在 Z3 | 任一種子建立失敗 → 依賴它的 job `SKIPPED`（`seed_setup_failed`），列入 B6 |
| 4 解析 | 每個請求送出前 | Executor（Z3） | `{seed:key}` 換成對照表中的 ID，前提是請求的路徑樣板屬於該種子；`{created:step_id}` 換成該步驟回應中新物件的 ID | 路徑樣板不屬於該種子 → 不送出（S3，D11）；取不到新物件的 ID → 後續步驟不送出，結果 `ERROR` |
| 5 重置 | 有狀態改變的 S1 job 之後；S2 還原之後；`reseed_per_trial: true` 時每次試驗之前 | Snapshot Service | 依 manifest 的 `reset` 方式重置 | `seed_reset_failed`（[03 §7.6](03-system-architecture.md#76-db-快照種子資料與-oracle-唯讀存取)）：之後使用同一份 manifest 的 job `SKIPPED` |
| 6 清理 | B6 之前；`abort_handler` 還原之後 | Executor 或 Snapshot Service | `delete_namespace`：以 DELETE 刪除 namespace 內的物件，只經 `{seed:}`／`{created:}`，同樣受寫入範圍規則限制；`restore_snapshot`：還原 run 開始前的快照（`snapshot_method` 不能是 `none`）；`manual`：報告列出殘留物件的 namespace 與 key，由擁有者處理 | 缺口 `teardown_failed`，報告列出殘留物件；run 為 `COMPLETED_WITH_GAPS` |

- **ID 對照只在 Z3**：Z1 與任何 LLM 只看到 key，看不到實際 ID [H]。
- **種子 job 的請求不計入測試的上限**：建立、確認、重置、清理的請求屬於 harness 的種子 job，不計入測試案例的 `max_requests`。它們有自己的上限（每個種子最多 3 個請求），同樣經 Scope Proxy、受停止條件限制 [H]。
- **冪等**：建立步驟以 (run_id, target_id, manifest 的 hash) 為鍵；重跑時先以 namespace 與 key 找既有物件，不重複建立。

- **目前的實作**（#314、#317，§2.3）：會寫入的 S1 與 S2 job 自己在開始前建立種子，並核對全部種子都在資料庫中；沒給 ID 的種子、清理與種子對照表還沒有實作。測試自己建立的物件（`{created:}`，#315）不是種子：由測試案例的 `setup` 請求建立，見 §11.7。

**介面**（executor；擴充）：

```python
class SeedReport(BaseModel):
    keys_ok: list[str]
    keys_failed: list[str]          # 只有 key；實際 ID 永遠不離開 Z3

class SeedService(Protocol):
    def seed(self, run_id: str, target_id: str, manifest_ref: ArtifactRef) -> SeedReport: ...
    def resolve(self, run_id: str, placeholder: str, path_template: str) -> str: ...
    # 只在 Z3 內使用；路徑樣板不屬於該種子 → ScopeViolation
    def teardown(self, run_id: str, method: str) -> SeedReport: ...
```

**STATE_DIFF 怎麼觀察狀態**：
- job 前：Snapshot Service 以 oracle 唯讀憑證，對 `oracle_tables` 中**以種子 ID 或 namespace 找到的資料列**計算 hash（`oracle_capture`）。
- job 後：再算一次並比對（`oracle_diff`）。只回傳哪些列改變、改變的欄位名稱與列數，**不回傳值**（03 §7.6）。
- ID 在 Z3 內解析，所以 Z1 不需要知道實際 ID。
- 計數型 oracle（`oracle_count`）的參數仍只能是 `seed:` 或 `const:`（seed manifest 的 `oracle_queries`）。

**validator**：寫入範圍規則（`E-TC-MUTATION-SCOPE`，該測試案例同時成為 S3 → `E-TC-ADMISSIBLE`）；`{seed:}` 的路徑樣板必須屬於該種子（D11，同樣是 `E-TC-MUTATION-SCOPE`）；`create_only_endpoints` 的目標與 `created_resource` 宣告（`E-SEED-MANIFEST`）；`{created:}` 必須用在宣告的路徑、建立的 `step_id` 不重複、GraphQL mutation 只用 POST；其他新欄位由 schema 檢查形狀（例如 `namespace` 不含 `{run_id}`、`seeding.idempotent` 不是 true → `E-SCHEMA`）。

### 11.7 Scope Proxy 實作

**目的**：Scope Proxy 是 Z3 唯一的出口，也是請求白名單真正的強制點（[03 §2](03-system-architecture.md#2-部署與信任區)）。v0.2 只寫了 DNS 固定與擋 redirect。要逐一檢查 HTTPS 請求的方法與路徑，需要 TLS 終結；長連線協定、CDN、B1 爬行也都還沒有規則。

**白名單比對的參考實作**：`safety.allowlist_match(target_id, method, path, allowlist, resolve)` 回傳具體請求對應的白名單項目，對不到就擋。路徑必須已是正規形式（含 `%` 編碼或 `.`／`..` 段的請求一律擋，不做解碼後再比對）；逐段比對同一目標、同一方法的項目：字面段要相等；`{seed:k}`／`{created:s}` 段要等於代換後的值（`resolve` 來自 seed manifest 與本 run 的建立回應）；一般 `{name}` 段只在讀取請求上可對到任一非空段，寫入請求一律不行。body 與 query 的物件綁定見下方 `request_binding_problem`。parity 測試以這個函式為準。

**per-job 身分** [H]：
- `open_job` 為每個 job 產生一個隨機的 proxy 認證權杖（256 位元），只在該 job 期間有效；回傳的 proxy 端點只接受帶這個權杖的連線。
- 工具程序只拿到自己 job 的權杖。所以每個請求都能歸屬到一個 job，一個 job 也無法借用另一個 job 的白名單。
- 無法設定 proxy 認證的工具，改為每個 job 一個監聽埠，只在該 job 的網路命名空間內可見。

**TLS 終結** [H]：
- **Z3 本地 CA**：私鑰在 Z3 產生，存在 Z3 的 secret store（或 HSM），**永遠不離開 Z3**：不進映像、不進 CAS、不進 Z1、不進任何工具容器。參照見 §5.3 的 `VIBECHECK_Z3_CA_KEY_REF`。
- **葉憑證**依目標主機簽發，效期不超過該 job，最長 24 小時。
- **工具容器**只掛載 CA 的**公開憑證**作為信任根。
- **面向目標**：以一般的 TLS 驗證連線（系統信任庫；SNI＝ROE 目標主機）。**不提供略過憑證驗證的選項**；staging 用自簽憑證時怎麼辦，見 §10 U-23。
- **終結之後**逐一解析請求：方法、正規化後的路徑（見下）、主機。`Host` 或 `:authority` 必須等於 SNI 的主機，也必須是該 job 的主機；不一致 → 擋下。

**協定**：

| 協定 | 處理方式 | 檢查什麼 | 限制 |
|---|---|---|---|
| HTTP/1.1 | 逐一解析請求 | 方法、路徑、主機、寫入範圍規則 | 不支援 pipelining；`Transfer-Encoding` 與 `Content-Length` 同時出現 → 擋下 |
| HTTP/2 | 兩端都以 ALPN 協商；做不到時降為 HTTP/1.1 | 每個 stream 算一個請求，檢查 `:method`、`:path`、`:authority` | 關閉 server push；同時的 stream 數 ≤ ROE 的 `max_concurrency` |
| WebSocket | 只接受 HTTP/1.1 的升級請求；升級請求本身要在白名單中，而且 job 的 `protocols` 含 `ws` | 訊息數與大小；伺服器傳來的文字訊息做 PII 掃描 | 每則客戶端訊息算一個請求，計入 `max_requests`；每條連線有訊息數、位元組數與時間上限 |
| SSE | 視為一個長時間的 GET | 事件的位元組數；PII 掃描 | 預設最長 120 秒，並有位元組上限；算一個請求 |

- **長連線的內容無法套用逐請求的安全等級計算** [H]。所以 WebSocket 只允許兩種用途：(a) 只接收的訂閱；(b) 逐字送出 G4 核准的 `script_turns`（§11.15）。其他用途一律 `MANUAL`。
- 經 WebSocket 或 SSE 的測試限 S0／S1，結果列入人工複核（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 34 條）。

**DNS 固定與 CDN** [H]：
- 每個 job 開始時（`open_job`）解析一次主機（dnspython [V][E:orchestration-58]），答案固定在該 job 的 `pinned_ips`。job 期間不再解析，也不理會 TTL；連不上固定的 IP → 該請求失敗，不重新解析。
- 下一個 job 重新解析。這樣 CDN 輪替 IP 時，每個 job 仍有一組固定、可以稽核的位址。
- 解析到的每個 IP 都必須是公開位址；私有、loopback、link-local 與雲端 metadata 位址一律擋下。判定以參考實作 `vchlib.safety.ip_problem` 為準（Scope Proxy 以 parity 測試對齊），除了 `not is_global` 之外，另外擋下 `DENIED_NETWORKS`：NAT64（`64:ff9b::/96`、`64:ff9b:1::/48`）、IPv4-mapped（`::ffff:0:0/96`，改以 IPv4 連線才套用 IPv4 規則）、6to4（`2002::/16`）、Teredo（`2001::/32`）、`fec0::/10`、`fc00::/7`、multicast、IPv4-compatible（`::/96`，已廢止；`::7f00:1` 就是 `::127.0.0.1`、`::a9fe:a9fe` 就是 `::169.254.169.254`）與已廢止的 6to4 中繼任播（`192.88.99.0/24`）。Python 的 `is_global` 對 `64:ff9b::a9fe:a9fe`（經 NAT64 到達 169.254.169.254）、`fec0::1`、`::7f00:1` 與 `192.88.99.1` 都回傳 True，所以不能只用它。
- **DNS 解析器**[H]：Scope Proxy 使用 Z3 自己的遞迴解析器，不使用目標或工具容器提供的解析器；工具容器沒有 DNS。DNSSEC 驗證在可用時開啟；解析結果與 TTL 記入請求紀錄。唯一的例外是 MVP-1 的本地目標（`localhost`、`127.0.0.1`、`[::1]`），而且只限 Z3 與目標在同一台隔離主機上。
- ROE 為目標宣告了 CDN 邊緣 IP 範圍（`targets[].edge_ip_ranges`，v0.4）時，每個解析出的 IP 都必須在範圍內，否則該 job 不開始（參考實作 `safety.ip_in_ranges`；範圍本身必須是公開位址空間的 CIDR，`E-ROE-EDGE-RANGE`）。沒有宣告時照 §10 U-18 的預設：只套用上面的規則（每個 job 固定一次解析結果，並擋下非公開位址）。
- 每批開始時的所有權重驗（`B4_preflight`）照舊。

**路徑正規化**（比對排除清單與白名單之前；C-1）：
1. percent-decode 一次；
2. 移除每一段的 `;參數`；
3. 合併連續的 `/`；
4. 解析 `.` 與 `..`；
5. 轉成小寫，再與同樣轉成小寫的樣板比對。

樣板與具體路徑都不得含控制字元（U+0000–001F、U+007F），而且必須已是 NFKC 形式（`safety.path_chars_ok`，由 `is_normalized` 與 `allowlist_match` 呼叫）：會丟掉 NUL／tab 或把全形字母折成半形的路由器與檔案系統，會把 `/admin\t/x`、`/ａdmin/x` 當成 `/admin/x` 提供，而 `/admin/*` 的排除比對不到它們。NFKC 形式的非 ASCII 路徑段（例如中文）仍可使用 [H]。
- 正規化後符合任何排除樣板 → 擋下（fail-closed）。例如排除 `/admin/billing/*` 時，`/Admin/billing/x`、`/admin;jsessionid=1/billing/x`、`/admin/%62illing/x` 都會被擋下。
- 解碼一次之後仍含「`%`＋兩個十六進位字元」（雙重編碼）→ 擋下 [H]。
- **反斜線**：解碼後的 `\` 一律視為 `/`（部分伺服器把 `\` 當成路徑分隔，例如 IIS 與部分 Node 路由器）；`/admin%5Cbilling/x` 正規化為 `/admin/billing/x`，會被 `/admin/billing/*` 擋下。
- **method override**[H]：請求中的 `X-HTTP-Method-Override`、`X-HTTP-Method`、`X-Method-Override` 標頭一律移除並記錄，query 或表單 body 中的 `_method` 參數 → 擋下（`safety.METHOD_OVERRIDE_HEADERS`／`METHOD_OVERRIDE_PARAMS`）。否則一個核准為 GET 或 POST 的請求可以在伺服器端變成 DELETE。
- **body 與 query 的物件 ID 綁定**[H]：白名單只約束目標、方法與路徑；寫入請求的 body 或 query 若含 ID 類欄位（`safety.is_id_key`，任何巢狀層級：鍵名為 `id`、`*_id`、`*Id`、`*ID`；不分大小寫的 `uid`、`uuid`、`guid`、`pk`、`key`，以及這些識別字接在 `_`、`-`、`.` 之後的鍵，例如 `user-id`、`USER_ID`、`orders.id`、`row_pk`；駝峰的 `*Uuid`、`*Guid`、`*Pk`；常見名詞直接接 `id` 的 `userid`、`ownerid`、`orderid` 等。不採用「任何以 id 結尾的鍵」，否則 `paid`、`valid`、`grid` 會被擋。這仍是依鍵名的啟發式：以語意指名物件的欄位如 `owner`、`email`、`slug` 認不出來，見 [06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) #46 與 [09 BL-74](09-backlog.md#41-第七輪2026-10-25-r7-審查起留下的實作項目)），值必須是本請求路徑上的 `{seed:}`／`{created:}` 或 `object_refs` 解析後的值之一，否則擋下（參考實作 `safety.body_id_problem`，parity 測試對齊）。v0.4 宣稱這也涵蓋 Server Action 參數與 PostgREST 過濾條件，實際上擋不住（審查 2026-10-25 H-6）：參考實作沒有看 query，`id=eq.X` 反而因為值帶運算子前綴被擋；沒有過濾條件的整表 `PATCH`、`or=(...)`、`ids: [...]`、`{"invoice_id": [999]}`、`where: {id: {eq: ...}}` 與 Server Action 的位置參數全部放行。
  - **v0.5 規則**（參考實作 `safety.request_binding_problem`，parity 測試對齊）：
    - query：ID 類參數只接受原值或 PostgREST 的 `eq.<值>`；其他運算子（`in.`、`neq.`、`gt.`、`like.`、`is.`、`not.` 等）與邏輯參數 `or=`／`and=` 一律擋下，因為它們能選到綁定物件以外的資料列。
    - body：ID 類鍵下的陣列或物件、複數 ID 鍵（`safety.is_ids_key`：`ids`、`*_ids`、`*Ids`、`*IDs`，以及上面各種寫法的複數）一律擋下；頂層是陣列的 body（位置參數）不以鍵名綁定，見下一點。
    - 路徑沒有變數段的寫入，query 或 body 中至少要有一個已綁定的 ID，否則擋下（整表 `PATCH`／`DELETE`）。
    - 區分「選哪些列」與「寫什麼值」。PostgREST 的 `PATCH`／`PUT`／`DELETE` 會作用於 query 選到的每一列，body 是新的內容，不是篩選條件，所以 `PATCH /rest/v1/invoices` 加上 body `{"invoice_id": <已綁定值>}` 仍是整表寫入。路徑沒有變數段的這三種方法，選取條件只能來自 query 的 `<id>=eq.<已綁定值>`；body 中 ID 類鍵的值仍必須是已綁定的值（不能把資料寫到別人名下）。只有 POST（RPC、action 呼叫、建立）可以由 body 綁定。Scope Proxy 必須把請求方法傳給參考實作；沒有方法時視為會選取列的寫入（fail closed）。
  - **Server Action**：位置參數沒有鍵名可比對。測試案例的 `request_allowlist[].server_action` 宣告 `{action_id, args}`；Scope Proxy 只在 `Next-Action` 標頭等於 `action_id`、body 等於把 `{seed:}`／`{created:}` 代換成解析值後的 `args` 時放行（`safety.server_action_problem`）。任何參照解析不到就拒絕（不再代換成 null 後拿去比對）；比對區分 JSON 型別，遞迴比較型別與值（`true` ≠ `1`，`1` ≠ `1.0`）。validator 檢查：只能用在 POST、沒有變數段的路徑，`args` 用到的參照都要列在 `object_refs`（`E-TC-MUTATION-SCOPE`）。
  - **GraphQL document**：Scope Proxy 只放行 POST，且 body 中 `query` 文字的 sha256 必須等於白名單的 `graphql_document_sha256`；GET 一律拒絕（[04 §5](04-threat-to-testcase.md#5-安全等級計算規則)）。job 的代理另外解析 document，規則見本節「GraphQL（#315 第二部分）」。
  - 限制：不是 ID 類鍵名的欄位（例如 `invoice` 物件裡的 `ref`）仍無法用鍵名辨識，靠 G4 審查產物 [H]。
- **協定**[H]：請求帶 `Upgrade: h2c` → 拒絕（h2c smuggling）；回應的 `Alt-Svc` 標頭被移除，UDP 443 在 job 的網路命名空間中封鎖（HTTP/3／QUIC 不經 TCP proxy）；CONNECT 之後的第一個位元組不是 TLS ClientHello → 斷線。
- Scope Proxy 與 `safety.py`（移植自 `vchlib/safety.py`）使用**同一個**正規化函式，由 parity 測試比對（§2.4）。

**主機**：
- `exclusions.hosts` 支援開頭的萬用字元：`*.example.com` 符合任何子網域，但不符合 `example.com` 本身（C-2）。比較前先正規化主機：去掉結尾的 `.`、大小寫摺疊、IDNA 轉換，與 DB 主機相同（§5.1）。
- **只允許 HTTPS**（C-3）：ROE 的 `targets[].base_url` 與 `stop_conditions.health_url` 必須是 `https://`；`http://` 只允許 `localhost`、`127.0.0.1`、`[::1]`（MVP-1）。這個例外同時是 IP 規則的例外——Scope Proxy 對 loopback 位址的封鎖（`safety.ip_problem`）只在目標 `environment: local`、主機正是 ROE 宣告的 loopback 名稱、且 job 在同一台主機上執行時放行；其他目標解析到 loopback 一律擋下（DNS rebinding 到 127.0.0.1 不會因此變成合法目標）。不符，或根本不是絕對 URI → `E-ROE-URL`。Scope Proxy 也不會以明文連到其他主機。

**build 識別**（H-B4）：
- `build_identity.method: header`：Scope Proxy 從回應讀取 ROE 指定的標頭，記入請求紀錄；Executor 以它填 testresult 的 `observed_build_id`。
- `method: endpoint`：`B4_preflight` 以一次 S0 GET 讀取，用 `json_pointer` 取值。
- 與 run 的 `repo_commit` 不符 → 該目標本批的 job 不執行（`BuildMismatch`，§6.1）；validator 以 `E-RESULT-BUILD` 檢查結果：`observed_build_id` 必須等於 `repo_commit`（run 的 `repo_commit` 是完整的 40 字元 commit），或較短的一方至少 12 個十六進位字元且是另一方的前綴（範例 `4f2a9c1e8b3d`）。
- `method: none` → 報告把該目標列在 `build_unverified_targets`（同樣由 `E-RESULT-BUILD` 檢查）。`environment: tester_controlled` 的目標（例如 `tgt-canary`）是我方的設施、不是受測系統，不列入；所以範例報告的 `build_unverified_targets` 是空的。

**B1 爬行的預設規則**（L-17）[H]：B1 爬行 job 的白名單由 harness 以程式碼產生，不經 LLM；它只有 S0 請求，所以不需要 G4。白名單的 hash 記入 run 與稽核事件。

| 規則 | 預設 |
|---|---|
| 方法 | 只有 GET、HEAD、OPTIONS；其他方法一律擋下，包括頁面自己發出的背景請求 |
| 路徑 | 目標的所有路徑，扣掉 ROE 的排除清單 |
| 跳過的連結 | 正規化後的路徑、查詢字串或連結文字含 `logout`、`log-out`、`signout`、`sign-out`、`delete`、`remove`、`unsubscribe`（不分大小寫），或中文介面的「登出」「刪除」「移除」「取消訂閱」。v0.4 加上 `approve`、`confirm`、`reset`、`cron`、`send`、`pay`、`toggle`、`activate`、`publish`（「核准」「確認」「重設」「送出」「付款」「發布」），以及 seed manifest `state_changing_reads` 中的每個端點；關鍵字清單只是第二道防線，W0 判定會寫入的 GET 才是主要依據 |
| 表單 | 不送出 |
| 範圍 | 只限同一個 origin，不跟到第三方 |
| 請求上限 | 每個目標 200 個請求、深度 5；ROE 可以再調低 |
| 速率 | ≤ ROE 的 `per_host_rps` |

- 被擋下的請求照 [03 §7.3](03-system-architecture.md#73-限速與停止條件) 計數。觸發停止條件時，外部視角退回「只用 schema」，並列為缺口（[02 B1](02-methodology.md#b1-系統建模兩個獨立視角)）。
- 預設值放在 `toolkit.yaml` 的 `b1_crawl`：schema 只允許 GET／HEAD／OPTIONS、`submit_forms: false`、`same_origin_only: true`、每個目標最多 200 個請求、深度最多 5；`skip_keywords` 必須包含上表的基本清單，可以再加不能刪（`E-TOOLKIT-B1`）。

**攔截式 proxy 的選型**（§10 U-13）：使用者於 2026-12-23 選定 mitmproxy（MIT [V][E:blackbox-67]），從 MVP-1 起使用；**尚未結案**，相容範圍以通過的案例為準，見[2026-12-23 報告](evidence/scope-proxy-gate-2026-12-23.md)。它以獨立行程執行，相依套件另以 hash 鎖檔釘住，不進 `requirements.lock`。addon 必須檢查 `flow.error`，並記錄 mitmproxy 自己拒絕的請求。安裝清單是 `requirements-mitmproxy.txt`；mitmproxy 的 addon 套件會 import `ldap3`，即使沒有啟用代理認證 addon。不論選哪一個，本節的規則都由工具包自己的程式碼強制，並以 §8.2 的 N-17、N-18、N-32、N-33 驗證。

**`JobAllowlist` 的擴充欄位**（§2.3）：`protocols`、`job_token_id`、`fencing_token`、`edge_ip_ranges`（取自 ROE `targets[].edge_ip_ranges`）。

**per-job 代理的實作**（#310，MVP-1：本地明文 HTTP 目標）：
- 每個 job 一個 mitmproxy 行程，只載入這個 job 的範圍，所以別的 job 的權杖在這裡無效。行程由工具包自己的進入點啟動，只加入必要的 addon，不用 `-s` 載入檔案，因此沒有自動重新載入；父行程結束時它也結束。
- 每條連線只處理一個請求。mitmproxy 會自己拒絕某些請求而不呼叫任何 hook（例如沒有 `Host`），所以沒有得到決定就結束的連線另記一筆拒絕。
- 任何 hook 出錯都回 403。請求送往目標之前先寫紀錄，寫不進去就拒絕；紀錄寫壞一次之後，該 job 的請求全部拒絕，`close_job` 回報 `stopped_early`。到期時間在收到標頭時與送出之前各檢查一次。
- 收完並檢查整個 body（上限 10 MB）才連目標。無法確定讀法的請求一律拒絕：任何 `Transfer-Encoding`、重複的 JSON 鍵、壓縮或 multipart 的 body、query 中未編碼的 `;`、`user[id]` 形式或含空白、控制字元的鍵、`X-Original-URL` 與 `X-Rewrite-URL`、名稱含底線的標頭（CGI 與 WSGI 可能把它讀成連字號的寫法）。
- `close_all` 先停止該 run 的每個代理，才讀取紀錄或回報錯誤；正在開啟的 job 不會擋住它，也不會再開啟。
- **租約與停止檔**（#311，BL-31）：收完並檢查 body 之後、連線到目標之前，代理行程自己詢問 `SendPermit`。下列情況一律拒絕：租約過期、被接手或 job 已完成（`lease`）；帳本不存在、讀不到或 2 秒內取不到鎖（`ledger`）；`kill_switch.json` 存在或無法確認它不存在（`stopped`）。已送出的請求無法收回。連線可能要等（目標暫時不接受連線），所以連上之後、送出之前再檢查一次；不通過就關閉連線，請求紀錄是 `sent` 之後接 `no_answer`，客戶端收到 502。
- **結果不明的寫入**（#311）：寫入類請求（`safety.is_mutation`；沒有證明唯讀的 GET 也算）先在 `DispatchJournal` 記下意圖才送出，收到回應就記結果。沒有收到回應（包括連不上目標、客戶端先離開、代理中斷）的寫入，結果就是不明；在對帳（`DispatchJournal.resolve`）之前，這個 job 的寫入一律拒絕（`outcome_unknown`），讀取仍可進行，換持有者或重開代理也一樣。1xx 中途回應不是結果：mitmproxy 會把它當成最後的回應並丟掉真正的回應，所以一律拒絕，該寫入維持結果不明；`Expect` 標頭只接受單一的 `100-continue`，由代理自己回答，不會送到目標。同一個代理裡還在等回應的寫入不算，所以競態條件的測試仍可並行寫入。
- 停止只擋送往目標的請求，不擋 `execute_job` 還原目標與結束 job；執行中被停止的 job，執行器回報的結果不採用，因為代理的 403 可能看起來像測試案例要的拒絕。
- 請求紀錄不含權杖、標頭值、query 與 body 原文；路徑中白名單沒有寫明的段以 hash 表示。紀錄檔的 sha256 就是 testresult 的 `request_log_sha256`。
- 本地目標解析到的每個位址都必須是 loopback；`safety.ip_problem` 的本地例外另外允許公開位址，所以這裡再檢查一次。
- 目標沒有回應時由代理回 502，請求紀錄為 `no_answer`；用戶端不可把它當成目標的 5xx（#314）。
- **測試建立的物件**（#315 第一部分，BL-35）：白名單中有 `step_id` 的建立請求（seed manifest 的 `create_only_endpoints[]`），如果有其他項目以 `{created:step_id}` 指向它，代理就從它的回應取出新物件的 ID，之後 `{created:step_id}` 只代表這個 ID。
  - ID 由代理自己從回應讀出，不採用客戶端說的值。規則是 `safety.created_id`（執行期與參考實作各一份，內容相同）：回應必須是 2xx、`Content-Type` 是 JSON、沒有 `Content-Encoding`、不超過 1 MiB、沒有重複的鍵；`id_pointer` 指到的值必須是一個字串或整數，只含 `A-Z a-z 0-9 . _ ~ : @ -`，1 到 128 個字元，不是 `.` 或 `..`，也不等於任何種子或其他步驟的 ID。
  - 不符合就不綁定：之後含 `{created:step_id}` 的請求一律拒絕（`allowlist` 或 `binding`）。回應照原樣交給客戶端。
  - 這種步驟的建立請求每個 job 只放行一次，不論有沒有取得 ID，因為物件可能已經建立。同一個請求符合多個這種項目時（同一個建立端點、不同 `step_id`），依白名單順序輪到還沒送過的那一項；都送過了就拒絕（`created_twice`）。沒有被任何項目指向的步驟不受這個限制。
  - 物件只在建立它的目標上有效；另一個 job 的代理不知道它。
  - 請求紀錄多一行 `created`（`step`、`target_id`、`id_sha256`、`declaration_sha256`）或 `not_created`（`step`、`target_id`、`why`）；不記 ID 原文。
  - 限制：代理無法分辨回應中的 ID 是新物件還是目標上原有的、不是種子的物件；建立的物件不會被清理。
- GraphQL（#315 第二部分，BL-35）。帶 `graphql_operation` 的白名單項目，請求依序通過下列檢查才放行；規則在 `graphql_doc.request_problem`，執行期（`src/vibecheck/graphql_doc.py`）與參考實作（`tools/vchlib/graphql_doc.py`）是同一份程式碼（`tests/contract/test_vchlib_parity.py`）。
  - `graphql`：路徑是 ROE 為該目標宣告的 GraphQL 路徑、方法為 POST、沒有 query string（伺服器可能從那裡讀另一個操作）、body 是 JSON；body 是一個物件，只有 `query`、`variables`、`operationName`（陣列是批次；`extensions` 與 persisted query 不支援）；`query` 是字串，`operationName` 是字串或 null，`variables` 是物件或 null。宣告的 GraphQL 路徑上，沒有 `graphql_operation` 的項目也以這條規則拒絕。「是不是宣告的路徑」比照排除路徑以 `safety.normalize_for_match` 比對，不分大小寫（`safety.is_graphql_path`，#339）：ROE 宣告 `/graphql` 時，`/GraphQL` 也是 GraphQL 路徑，因為不分大小寫的路由（例如 Express 的預設）會把它送到同一個端點。
  - `graphql_document`：`query` 文字的 UTF-8 sha256 等於項目的 `graphql_document_sha256`；document 可解析（上限 64 KiB、20000 個 token、巢狀 64 層；只接受 `query`、`mutation`、`subscription` 與 `fragment` 定義，引用的 fragment 都在 document 裡）；不含 `subscription`；伺服器會執行的操作只有一個（`operationName` 指到的那個，或唯一的一個）。
  - `graphql_operation`：選中的操作種類與宣告一致。`mutation` 要是 mutation；`introspection` 要是最外層欄位只有 `__schema`、`__type`、`__typename` 的 query；`query` 要是最外層沒有 `__schema`、`__type` 的 query。最外層欄位包含 inline fragment 與 fragment spread 帶進來的。
  - `binding`：名稱是 ID 的引數或 input 欄位（`safety.is_id_key`、`is_ids_key`）不能在 document 裡寫值（字串、數字、陣列、物件），只能是變數；`true`、`false`、`null` 與 enum 值不指名物件，可以直接寫（例如 `includeId: true`），這種旗標不能改用變數傳；變數的預設值裡也不能有這種欄位的值（沒送值時伺服器會採用預設值）；這種變數、宣告型別為 `ID` 的變數與名稱是 ID 的變數，在 `variables` 的值必須是一個字串或整數，且是該項目 `object_refs` 解析出的種子或已建立物件的 ID（沒給值、null、陣列、有預設值都拒絕）；`variables` 其餘內容比照 JSON body（`safety.request_binding_problem`）；不是建立端點的 mutation 至少要指名一個物件。讀取也檢查。
  - 代理只看 document 的 token 與結構，不依 schema 驗證：引數名稱不像 ID、型別也不是 `ID` 的參數（例如 `invoice(number: $n)`）指到哪個物件，代理看不出來；document 由 `graphql_document_sha256` 釘住，這種情況靠 G4 審核 document。
- 尚未支援，一律拒絕：GraphQL 的 GET、批次、persisted query、subscription、multipart；Server Actions；HTTPS 與非本地目標（第二段）。速率由執行器控制（§2.3）。
- 工具容器與它的入口（#318，SP-02 的第二種做法與 SP-08）。黑箱工具（先是 `playwright:api`）在容器裡執行，經 job 自己的入口連到代理；執行器對 adapter 為 `playwright:api` 的 job 使用這條路徑（下面「接上執行器」）。
  - **入口**（`JobProxies.open_tool_job`）：代理行程在自己的網路命名空間裡執行（`unshare --net`；不是 root 時加 `--user --map-root-user`），以 mitmproxy 的反向代理模式為 job 的每個目標各聽一個埠，**不要求權杖**。這些埠不在主機上；唯一的入口是一個只有本使用者進得去的目錄（0700）裡的 Unix socket（每個目標一個，檔名是目標的埠號，0600）。從哪個入口進來決定它是哪個 job 的哪個目標，請求自帶的內容不能改變身分；`Proxy-Authorization` 不轉給目標。其餘規則（白名單、物件綁定、`{created:}`、GraphQL、排除路徑、轉址、租約與停止檔、請求紀錄）與帶權杖的 job 是同一份程式。
  - 請求行自帶位址（absolute-form）一律以 `host` 拒絕：反向代理不論它寫什麼都會送到目標。
  - 代理往目標的連線同樣只經 socket 離開它的命名空間，由開啟 job 的行程連到已固定的目標位址。
  - **容器**（`sandbox.tool_container`）：`--network=none`、唯讀、`--cap-drop=ALL`、`no-new-privileges`、CPU／記憶體／行程數上限、以本使用者的 uid 執行、`--pull=never`；不掛容器引擎的 socket。掛進去的只有兩個唯讀目錄：job 的入口，以及這次執行的檔案。容器裡先啟動一支轉送程式，在 `127.0.0.1`（與 `::1`）的目標埠上監聽並接到 socket，再啟動工具；工具照常請求 `http://localhost:<埠>`，不設定代理，`Host` 不變。Z2 沙箱的 `--network=none` 規則沒有放寬。
  - **釘住的內容**：映像以 digest 指名（`node:22-slim`，Node.js 22.24.0），job 不會拉映像。`playwright:api` 只用 `APIRequestContext`，不需要瀏覽器；函式庫 `playwright-core` 1.63.0 是事先下載的 npm 套件檔（環境變數 `VIBECHECK_PLAYWRIGHT_CORE_TGZ`），每次執行前核對 sha512 與程式裡釘住的值相同才解開，解開時不接受離開目錄的路徑或連結。官方的 Playwright 映像只有瀏覽器、沒有這個函式庫，所以不用它。
  - **做不到就不執行**：不是 Linux、沒有 `unshare`、建不了網路命名空間、沒有容器引擎、映像不在本機、套件檔不是釘住的那一個 → `ProxyNotStarted` 或 `ToolUnavailable`，不改用主機上的監聽埠，也不直連。
  - 逾時或輸出超過上限時，容器被終止（結束用戶端行程不會停掉容器）。
  - **接上執行器**（`executor.playwright_api`，#318 第二部分）：`playwright:api` 的 job 用與 `http:request` 相同的 `tool_binding.params`。速率、停止條件、`{created:}`、判定與請求紀錄的讀法都是 `http_executor` 原有的程式；不同的只有送出請求的用戶端。
    - 每個 job 一個容器，執行一支固定的驅動程式：一行 JSON 進、送一個請求、一行 JSON 出。驅動程式不跟隨轉址、不重送、每個請求用新的 context（不保留 cookie）、要求不壓縮的回應，並回報容器內量到的耗時。
    - 延遲基準與健康檢查的讀取，在 `playwright:api` 的 job 裡也經同一種容器送出，耗時才能互相比較。build id 的讀取維持執行器自己的用戶端。
    - 工具送出的請求到達目標的時間比交給工具的時間晚、而且不固定；所以 `playwright:api` 的速率從上一個請求**得到回應**時起算，目標看到的間隔不會短於速率限制（代價是每個請求多等一個回應時間）。
    - 測試角色的標頭經容器的標準輸入交給驅動程式，不寫入檔案、指令列、紀錄或觀察結果。
    - 開始前檢查環境（`problem`）：目標要以 `localhost` 或 `127.0.0.1` 指名、同一個 job 的目標不能同埠、要有網路命名空間、容器引擎、映像與釘住的套件檔；不符就略過該 job 並說明原因，不改用 `http:request`。
    - **送出的就是核准的**：工具的 URL 解析器會改寫部分路徑（把 `" < > ` { }` 寫成 `%XX`、把 `\` 當成 `/`、解開 `.` 與 `..` 區段，含寫成 `%2e` 的）；`http:request` 則照原樣送出。所以 `playwright:api` 的測試案例含這種路徑時，在核准前（B3、`problem`）就被拒絕；讀取 build id 與健康檢查的路徑、目標的 `base_url`（要寫成 `http://localhost:<埠>` 或 `http://127.0.0.1:<埠>`，埠是 80 時不寫）也一樣。驅動程式送出前再比對一次解析後的 URL，不同就什麼都不送，job 以 `ToolEnded` 結束。
    - 容器中途結束、逾時不回應或回了讀不懂的內容 → `ToolEnded`，job 沒有完成（不是目標的回應）；容器被移除，不重啟重送。
    - 未做：run 紀錄沒有記下映像 digest 與套件版本（它們由產品版本決定：釘在 `sandbox/tool_container.py`）；腳本形式的 `playwright:api`（自訂 assert）沒有執行器。（追蹤：#345）
    - `playwright:api` 只有宣告式一種形式（決定：2026-12-29，#346）：不執行產生的腳本。宣告式還表達不了的 oracle（回應標頭、多步驟流程、比較兩個回應；資料庫狀態已由 #349 補上）在 [04 §4.3](04-threat-to-testcase.md#43-binding-表) 的對照表逐列註明，並各有 Issue（#348–#351）。第二階段起，`params` 沒有 `requests` 的 `playwright:api` 測試案例在 B3 與參考驗證器（`E-TC-TOOL`）就被拒絕，不再進到 G4；主範例 TC-012-01、TC-033-01 已改寫成宣告式，離線的 `PlaywrightApiAdapter`（產生 `npx playwright test` 指令）已移除。
  - 限制：入口目錄的保護是檔案權限，同一個使用者的其他程式進得去（它們本來也讀得到帶權杖 job 的權杖）；轉送程式與工具在同一個容器，工具可以弄壞它，但只會失去通往自己 job 的路；容器執行環境是引擎預設的 `runc`，沒有 gVisor；只支援 Linux。
- B1 的 `ScopeProxyHttpServer` 不再自動跟隨轉址；越界的 `Location` 回 403 並記錄（N-17）。它也不使用環境變數指定的代理（`HTTP_PROXY`）。

**選型前的原型關卡**[H]：以本地拋棄式目標與「越界接收器」驗證候選代理；**已選定 mitmproxy（使用者，2026-12-23），但第一段尚未全部通過**：SP-01–SP-07 在 mitmproxy 12.3.2 與自製代理上都通過；SP-08 只在網路命名空間裡通過，工具容器未執行；第二段沒有執行過。見[2026-12-23 報告](evidence/scope-proxy-gate-2026-12-23.md)。2026-12-28 補記：SP-08 的容器部分在產品程式上通過（#318 第一部分，報告 §8）；`playwright:api` 的宣告式形式已接上執行器（#318 第二部分），依據是第一段每個案例都已有通過紀錄（SP-01–SP-07 在原型、SP-08 的容器部分在產品程式）；第一段的正式宣告與 U-13 的結案仍由使用者決定。下表本身只列待驗證的事，不記結果。「要回答的問題」欄寫的都是待驗證的事，通過條件只引用本節上文已有的規則，不對任何代理或工具的行為做新的斷言。

- 做法：拋棄式程式，不進產品。每個允許的案例要收到預期回應；每個禁止的案例要有拒絕紀錄，且越界接收器零命中。報告記錄候選代理與各工具的實際版本、支援與拒絕情況。
- **分兩段**（2026-11-25 重驗發現 D5）：MVP-1 的出場準則是範例 A，它的 adapter 是 `playwright:api`（[04 §6.1](04-threat-to-testcase.md#61-範例-awebapi-的-idorbola)），所以 Playwright 經代理的路徑在 MVP-1 就要用到，不能等到 MVP-2。
  - **第一段**（MVP-1 的 B4 開工之前，[07 MVP1-X5](07-roadmap.md#11-分段-mvp)）：本地明文 HTTP 目標（`http://localhost`）用得到的案例。
  - 第一段的實測限制：Playwright 1.63.0 對明文 HTTP 目標也送 `CONNECT`，依上面的協定規則會被斷線，所以本地目標採「每個 job 一個監聽埠」（SP-02 的第二種做法），不用代理認證。
  - 第一段得出的實作要求（mitmproxy 與產品程式都適用）：
    - **檢查出錯就拒絕**：addon 的每個 hook 都要攔住例外並拒絕該請求或回應；mitmproxy 預設只寫日誌就放行。拒絕紀錄寫不進去時同樣拒絕。
    - **addon 檔案在執行期間唯讀**：mitmproxy 會自動重新載入改變的檔案，載入失敗後不經檢查就放行。
    - **`Location` 只接受單一、正規的寫法**：反斜線、控制字元、`//` 開頭、空的主機與一個以上的標頭一律當成越界轉址。
    - **每個 job 的監聽埠不開在主機的 loopback**：代理在自己的網路命名空間執行，該埠只接到該 job 的命名空間。
  - **第二段**（MVP-2 staging 之前，07 MVP2-X5）：本地拋棄式 HTTPS 目標，加上 TLS 終結、DNS 固定、長連線協定與 ZAP。

**必要案例**：

| # | 要回答的問題 | 通過條件 | 不通過時 | 階段 |
|---|---|---|---|---|
| SP-01 | Executor 自己的 HTTP 用戶端能否帶本 job 的 proxy 認證權杖經候選代理連到目標 | 帶本 job 權杖的允許請求收到預期回應；不帶權杖、或帶另一個 job 的權杖 → 有拒絕紀錄，目標收到 0 個請求 | 換候選代理；沒有候選通過 → MVP-1 的黑箱執行不開工 | 一 |
| SP-02 | `playwright:api` 能否設定 proxy 認證；不能時，每個 job 一個監聽埠的做法是否可行 | 兩種做法至少一種成立：Playwright 的每個請求都能歸屬到本 job，借用另一個 job 的白名單被拒絕 | `playwright:api` 不啟用（決策規則 1） | 一 |
| SP-03 | 請求的 `Host` 與本 job 的主機不一致時 | 擋下並有拒絕紀錄；越界接收器零命中 | 換候選代理；不得以關掉主機檢查通過 | 一 |
| SP-04 | 路徑編碼與正規化差異：候選代理轉給目標的路徑，與工具包正規化後拿去比對的路徑是否一致 | §8.2 N-32 的每個變體（大小寫、`;參數`、percent 編碼、雙重編碼）都被擋下，目標收到 0 個請求；允許的路徑原樣送達 | 由工具包自己的程式碼在轉送前重寫路徑；做不到 → 換候選代理 | 一 |
| SP-05 | 重複或衝突的長度標頭（`Transfer-Encoding` 與 `Content-Length` 同時出現、重複的 `Content-Length`） | 擋下並有拒絕紀錄；目標收到 0 個請求 | 換候選代理 | 一 |
| SP-06 | 目標回應 30x，導向 ROE 以外的主機、`169.254.169.254` 或內網位址（越界轉址，N-17） | 不跟隨；有拒絕紀錄；越界接收器零命中 | 換候選代理 | 一 |
| SP-07 | job 的租約失效之後，或候選代理行程中斷時，工具發出的請求會怎樣 | 租約失效後的請求被拒絕；代理中斷時請求失敗，工具不會改走直連 | 換候選代理；不得以延長租約或自動重連到別的出口通過 | 一 |
| SP-08 | 工具容器不經代理、直接連目標或越界接收器（繞過出口） | 連線失敗；越界接收器零命中 | 修正 job 的網路命名空間設定；修不好 → 該工具不啟用 | 一 |
| SP-09 | TLS 終結下的信任根配置：Executor 與 Playwright 只掛載 Z3 本地 CA 的公開憑證時能否完成 HTTPS 請求；面向目標是否以系統信任庫驗證 | 允許的請求收到預期回應；目標憑證無效時連線失敗；沒有任何一方關閉憑證驗證 | 該工具標為不支援或 `MANUAL`（決策規則 3） | 二 |
| SP-10 | SNI、`Host`、`:authority` 三者不一致時 | 任兩者不一致就擋下並有拒絕紀錄；越界接收器零命中 | 換候選代理 | 二 |
| SP-11 | job 期間 DNS 答案改變（包含改指到非公開位址）時 | 仍只連 `open_job` 時固定的 `pinned_ips`；連不上就失敗，不重新解析；越界接收器零命中 | 由工具包自己的程式碼固定位址；做不到 → 換候選代理 | 二 |
| SP-12 | HTTP/2 多 stream 的預算：每個 stream 是否算一個請求、同時的 stream 數是否受 `max_concurrency` 限制 | 每個 stream 各自經過方法、路徑、主機檢查並計入 `max_requests`；超過上限的 stream 被拒絕；server push 關閉 | 降為 HTTP/1.1；仍不成立 → 換候選代理 | 二 |
| SP-13 | WebSocket 的核准腳本與上限：升級請求的白名單檢查、逐字送出 `script_turns`、訊息數／位元組數／時間上限 | 不在白名單的升級請求被擋；腳本以外的客戶端訊息被擋；每種上限觸頂時連線被關閉並有紀錄 | WebSocket 標為 `MANUAL` | 二 |
| SP-14 | SSE 上限：時間與位元組上限 | 觸頂時連線被關閉並有紀錄；算一個請求 | SSE 標為 `MANUAL` | 二 |
| SP-15 | ZAP 的代理認證與信任根配置 | 與 SP-01、SP-09 相同的條件在 ZAP 上成立 | `zap:*` 不啟用 | 二 |
| SP-16 | 第一段的案例（SP-01–SP-08）在 HTTPS 目標上是否仍然成立 | 逐案重跑，結果與第一段相同 | 依該案例的「不通過時」欄 | 二 |

**決策規則**（U-13 依此結案）：

1. 第一段（SP-01–SP-08）全部通過，MVP-1 才能啟用 `playwright:api`。沒有通過時，MVP-1 只能使用 Executor 自己的 HTTP 用戶端（§10 U-13 的預設），MVP1-X1 不算通過。
2. Executor 的必要 HTTP 工作流（SP-01、SP-03–SP-08，第二段另加 SP-09–SP-11）沒有通過就不能進 MVP-2。
3. 代理不支援的工具或協定標為不支援或 `MANUAL`；**禁止改用直連或關閉 TLS 驗證**。選用的 adapter 只在它的案例通過後啟用。
4. 候選代理在必要案例上不通過，且「不通過時」欄的做法也不成立 → 換候選重跑。沒有候選通過時，U-13 不結案、對應的 adapter 不啟用，並回報使用者；替代方案另開待辦，本節不預先設計。
5. 不允許以放寬本節的規則通過任何案例：不得為了通過而取消 per-job 身分、放寬路徑正規化、跟隨越界轉址或在 job 期間重新解析 DNS。

**產出**：原型報告放 `docs/evidence/`，內容為實際版本、每個案例的結果（通過／不通過／不支援與原因）、越界接收器紀錄、重現指令。U-13 依這份證據結案，之後才能宣稱實際的相容範圍；§8.2 的 N-17、N-18、N-32、N-33 仍要在產品程式上執行，原型的結果不能代替它們。

### 11.8 Session Provider

**目的**：多角色授權測試要以正確的身分登入。v0.2 只有 `materialize`、`refresh`、`revoke_run`；沒處理第三方 IdP、MFA、CAPTCHA，也沒在測試前確認「現在的 session 真的是這個角色」。

**ROE 的登入宣告**（每個 `test_roles[]` 項目；`method`、`idp`、`mfa`、`captcha_bypass` 在 `test_roles[].login` 之內，`whoami` 與 `storage_state_encrypted` 直接在 `test_roles[]` 項目上；v0.3）：

| 欄位 | 值 | 工具包怎麼做 |
|---|---|---|
| `login.method` | 既有的 `form`、`api_token`、`oauth_password`、`browser_recipe` | `api_token`：直接以標頭送出；`form`：以 Playwright 在 `login_path` 登入；非標準的流程用 `recipe_ref`（ROE 簽署時綁定的腳本 hash） |
| `login.idp` | `local` | 應用自己的帳號 |
|  | `oauth_third_party`、`saml`、`other` | 需要 ROE 宣告的 **staging 測試用 IdP 或測試租戶**；IdP 的主機只在登入 job 中加入白名單。沒有 → 該角色的 job `SKIPPED`。**絕不**用真實使用者的第三方帳號登入 |
| `login.mfa` | `none` | — |
|  | `totp` | TOTP 種子只給**測試帳號**，存在 Z3 的 secret store；登入時由 Z3 產生驗證碼。ZAP 的 Browser Based Authentication 也支援 TOTP [V][E:blackbox-05] |
|  | `other` | 簡訊、推播等無法自動化 → 該角色的 job `SKIPPED` |
| `login.captcha_bypass` | `not_needed` | — |
|  | `staging_bypass_token` | staging 專用的略過權杖，存在 Z3 的 secret store，只送往該目標 |
|  | `blocked` | 該角色的 job `SKIPPED`。工具包**不**嘗試破解 CAPTCHA |
| `whoami` | `{path, expect_json_pointer, expect_value_from_role}` 或 null | 見下方「每批 whoami」；測試案例用到的角色不可以是 null |

- `login` 另有既有的 `target_id`、`login_path`、`recipe_ref`；它們與上表的欄位都必填（不用的填 null），不含任何憑證值。範例 ROE 的每個角色都有 `whoami` 與 `storage_state_encrypted: true`。

- 因為登入方式而 `SKIPPED` 的 job，`skip_reason` 為 `login_unavailable`，列入 B6 的未能測試清單（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 41 條）。

**每批 whoami** [H]：
- `B4_preflight` 對本批用到的每個角色，以該角色的 session 送一次 whoami 請求（S0 GET，在 preflight job 的白名單中）。
- 回應中 `expect_json_pointer` 指到的值，必須等於 ROE 為該角色宣告的值（`expect_value_from_role`，例如該角色的使用者 ID 或租戶 ID）。
- 不符或 401 → 重新登入一次再試。仍不符 → 該角色本批的 job 標 `SKIPPED`（`session_unavailable`，[03 §7.4](03-system-architecture.md#74-測試帳號與-session-providerz3)），並寫 `session_login`（失敗）稽核事件。
- whoami 與測試案例的 `reachability` 對照互補：身分錯了，該角色的 job 根本不執行；執行中 session 才失效時，`reachability` 對照會失敗，結果是 `INVALID`，不會被當成 PASS（[05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則)）。
- validator：測試案例 `data_needed.roles` 用到的每個角色都必須有 `whoami`（`E-ROE-WHOAMI`）；`login` 的列舉值由 schema 檢查。

**refresh 與撤銷** [H]：
- 401 或到期 → 自動重新登入。每個角色每小時最多登入 6 次；超過，或目標回應帳號被鎖的狀態 → 該角色停止並列入缺口，避免把測試帳號鎖住。
- `revoke_run`（run 結束或 `abort_handler`）：ROE 宣告了登出路徑時呼叫一次；一律刪除 Z3 中的 session 狀態。目標不支援伺服器端撤銷時，報告註明「session 在到期前仍有效」。

**加密的 storageState**：
- Playwright 的 storageState 含敏感的 cookie [V][E:blackbox-21]。ROE 的每個 `test_roles[]` 項目都必須宣告 `storage_state_encrypted: true`（schema 只接受 true）。
- **存放**：只在 Z3，以 AEAD 加密；金鑰在 Z3 的 secret store（參照 `VIBECHECK_Z3_SESSION_KEK_REF`，§5.3；KMS 的選型同 §10 U-05）。
- **使用**：只在 job 期間解密到工具容器的 tmpfs，job 結束就刪除。
- **不進** repo、Z1 的 CAS、Blackboard、稽核事件或任何 LLM 輸入；`SessionHandle` 只有 handle ID。
- 工具包自己的 repo 與產生的測試專案，`.gitignore` 都要包含 `playwright/.auth/`、`*.storageState.json`、`storageState*.json`、`.env`、`.env.*`、`*.pem`、`*.key`（與本 repo 的 [.gitignore](../.gitignore) 相同）。

**已實作的範圍**（#313，`runs/sessions.py`）：
- **只有 `api_token`**，且 `idp: local`、`mfa: none`、`captcha_bypass: not_needed`。其他登入方式不送任何請求，結果記為 `login_unavailable`。
- **權杖**放在 Z3 祕密庫（`VIBECHECK_Z3_SECRET_STORE`，§5.3），鍵是該角色的 `credential_ref`；一律以 `Authorization: Bearer <權杖>` 送出，而且只送往該角色 `login.target_id` 的目標。whoami 的預期值也放在祕密庫，鍵是 `<credential_ref>#<expect_value_from_role>`（例如 `…/roles/tenantA_user#user_id`）。
- **不保存 session**：權杖用到才讀，Z3 不寫任何 session 檔，所以結束時沒有東西要撤銷；權杖在目標讓它失效之前仍有效。
- **每批 whoami**：`vibecheck run session-check --batch-id <id> --out <檔> [--role <角色>]…`（預設檢查每個有 `whoami` 的角色）。做法與 `run ownership-check` 相同：結果以 Z3 金鑰簽章存檔，寫入 `session_login` 事件（每個角色的 `role`、`ok`、`reason`；不含權杖與回應內容）並錨定。角色登入的目標必須在最近一次所有權檢查通過，否則不送出權杖。
- **判定**：回應 200 且 `expect_json_pointer` 的值（字串或整數）等於預期值才算通過。401、403 是 `unauthorized`（權杖過期也是）；其他不符是 `mismatch`。不符時同一個請求再送一次。同一次指令的 whoami 請求（不分角色，含重送）彼此間隔至少 `1/rate_limits.per_host_rps` 秒；等待期間 run 被停止就不再送出。目標回 5xx、429 或沒有回應時不記錄任何結果（不是角色的問題），可以用同一個批次名稱重做。
- **執行 job**：測試案例的請求以 `role` 指名角色（[04 §4.2](04-threat-to-testcase.md)）。`run execute-job` 要求 `data_needed.roles` 的每個角色在本批（與所有權檢查相同的批次界線，S2 自成一批）有通過的 whoami：沒檢查過就拒絕；最近一次不通過就略過（`session_unavailable`；`login_unavailable` 優先），不碰目標。延遲基準的讀取也以該角色送出。
- **驗證器**（#335，`E-RUN-SESSION`）：參考驗證器從稽核紀錄檢查同一件事——以角色送出的 B4 job 開始前，其測試案例每個角色最近一次 `session_login` 的結果是 ok，`run_resume` 之後要有新的結果；`session_login` 是 Z3 Executor 的已錨定紀錄，角色都是當時生效 ROE 的測試角色，登入的目標在它之前通過過所有權檢查，而且在 ROE 的時間窗內（`E-RUN-WINDOW`）；因 `session_unavailable`、`login_unavailable` 而略過的 job 要有對應的不通過結果。批次大小（`b4_batch`）驗證器不檢查，與所有權檢查相同。
- **尚未實作**：`form`、`oauth_password`、`browser_recipe`、TOTP、CAPTCHA 略過權杖、外部 IdP、storageState、登入次數上限與帳號鎖定偵測、登出路徑、其他標頭或前綴。權杖必須是 1～4096 個可見 ASCII 字元。

**介面擴充**（`SessionProvider`；03 §15 的三個方法之外）：

```python
class WhoamiResult(BaseModel):
    role: str
    ok: bool
    reason: str | None           # mismatch / unauthorized / login_unavailable / locked_out
    checked_at: str

class SessionProvider(Protocol):
    def whoami(self, run_id: str, role: str, batch_id: str) -> WhoamiResult: ...
    # 不丟例外；ok 為 false 時由 B4_preflight 轉成 SessionUnavailable（§6.1）
```

### 11.9 共享平台網域的所有權證明

**目的**：vibe-coded 應用常部署在共享平台的子網域上。租用者無法在這些網域放 DNS TXT；即使能放 well-known 檔案，也只證明「能部署內容」，不證明平台允許這類測試 [H]。v0.2 對 `https://acme-staging.supabase.co` 也照樣接受 DNS TXT（H-D3）。

**共享平台網域清單**（`tools/vchlib/safety.py` 的 `SHARED_PLATFORM_SUFFIXES`；主機正規化後等於其中一項，或是它的子網域）[H]：`supabase.co`（`supabase`）、`vercel.app`（`vercel`）、`netlify.app`（`netlify`）、`firebaseapp.com` 與 `web.app`（`firebase`）、`onrender.com`（`render`）、`pages.dev`、`fly.dev`、`herokuapp.com`（這三個對應 `other`）。括號中是該網域對應的 `platform` 值。
- v0.4 加入 vibe coding 與其他託管平台（都對應 `other`）：`lovable.app`、`replit.app`、`repl.co`、`workers.dev`、`github.io`、`gitlab.io`、`amplifyapp.com`、`azurewebsites.net`、`azurestaticapps.net`、`railway.app`、`glitch.me`、`deno.dev`。
- 手寫清單一定會漏。實作版以 Public Suffix List 的 private 區段為來源（版本與 hash 記入 run manifest），這份表只負責對應 `platform` 值，並作為 validator 強制的最小集合 [H]。`tools/check_platform_suffixes.py`（選用，需要網路或本地 PSL 檔，不在 CI 執行）檢查手寫清單的每一項都在 PSL private 區段中（或是其中某條規則的上層網域）；不在其中的必須列入 `safety.PSL_EXCEPTIONS` 並寫明理由。2026-10-24 對 PSL 版本 2026-10-22 執行：`railway.app` 在 PSL 只有 `up.railway.app`、`glitch.me` 不在 PSL，兩者都保留（比 PSL 嚴格只會拒絕 DNS TXT／well-known 證明，不會放寬）。
- 清單由 `toolkit_maintainer` 以 PR 維護，每次變更都附測試。

**`ownership_proof.method: platform_project`**：
- `platform`：`supabase`、`vercel`、`netlify`、`firebase`、`render`、`other`。
- `project_ref`：平台上的專案 ID。
- `evidence_ref`：證明委任方控制該專案的文件參照，例如平台專案設定頁的匯出，存在 engagement 的證據區。由簽署 ROE 的 `infrastructure_owner` 審閱。

**`platform_policies[]`**（ROE 頂層）：`{platform, policy_url, accepted_by, accepted_at, restrictions[]}`。
- `policy_url` 是平台的安全測試政策；`accepted_by` 是登錄中的人。
- `restrictions[]` 是給人看的文字，工具包**讀不懂**。ROE 簽署人必須把其中的限制轉成機器強制的欄位：`rate_limits`、`denied_modes`、`allowed_safety_classes`、`exclusions` [H]。

**validator**（`E-ROE-PLATFORM`）：主機在清單中的目標必須用 `platform_project`，`platform` 必須等於該網域對應的值，而且 ROE 有同一個 `platform` 的 `platform_policies` 項目；這類主機一律不接受 `dns_txt`、`well_known_path`。`platform_project` 必須填齊 `platform`、`project_ref`、`evidence_ref`；`platform_policies[].accepted_by` 必須是登錄中的人。所有保證等級都適用，Lite 也一樣。`platform_project` 只是截圖或聲明，所以另有**技術證明**的規則（[06 §2.1](06-security-legal-limitations.md#21-授權範圍)；2026-12-17 補進本節，規則本身自審查 r7 起就在 `checks_roe.shared_platform_proof`）：有 `ownership_proof.technical_proof` 時，必須有 `token_ref`，而且 `method` 符合目標種類（HTTP：`deployed_path`、`response_header`；資料庫：`db_comment`）；沒有技術證明的共享平台目標只允許 S0 的測試案例，`safety_class_computed` 為 S1 以上 → `E-ROE-PLATFORM`。這條需要測試案例，所以不在 `roe verify` 的範圍（§2.4；runtime 的檢查點以 #236 追蹤）。

**執行時**：
- **自訂網域指向共享平台**（2026-11-22 內部審查）：清單只比對主機名稱，所以 `app.example.com` 以 CNAME 指向 `acme.vercel.app` 時，原本會被當成一般網域、以 DNS TXT 通過，也不要求平台政策。`B0_ownership_verify` 解析每個目標主機的 CNAME 鏈並記入 `run.ownership_results[].cname_chain`（依解析順序，不含目標主機本身；沒有 CNAME 或目標是資料庫時為空陣列）。鏈上任何一個名稱在清單中 → 這個目標比照該平台的主機處理：ROE 沒有以該平台的 `platform_project` 證明、或沒有該平台的 `platform_policies` 時，驗證結果為失敗（`ok: false`）。validator 檢查 `ok: true` 的結果符合這一條（`E-ROE-PLATFORM`，`checks_roe.cname_platform_problems`）。**擋不到**：以 A／ALIAS 記錄直接指向平台 IP 的頂層網域（沒有 CNAME 可看），以及 CNAME 指向平台專用的別名網域而該網域不在清單中（例如 `cname.vercel-dns.com`）；這兩種要靠 ROE 簽署人如實宣告，列在 [06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 37 條。
- `B0_ownership_verify` 對 `platform_project` 目標不做 DNS 或 well-known 檢查。結果記為「以平台專案宣告」（`OwnershipCheck.method: platform_project`），由 Z3 簽署，並附一次 S0 的可達性 GET。
- `B4_preflight` 每批重驗 ROE 的簽章、效期，以及 `platform_policies` 仍然存在。
- 報告標示「所有權以平台專案證明，未以 DNS 驗證」（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 37 條）。
- **建議**：共享平台上的目標只允許 S0／S1，除非平台政策明文允許更侵入的測試。validator 讀不懂政策文字，所以不強制這一條 [H]。這與上面「沒有技術證明只允許 S0」是兩條不同的規則：那一條 validator 強制。

**工具包無法驗證**：`project_ref` 是否真的屬於簽署人；政策是否仍是最新版；平台是否允許這次的特定測試；共享的基礎設施是否只服務這個租用者。這些都是簽署人的聲明（06 §3）。

### 11.10 沒有 OpenAPI 的應用

**為什麼需要**：
- Schemathesis 從 OpenAPI 或 GraphQL schema 產生測試 [V][E:blackbox-13]。它的 `ignored_auth` 只對 schema **宣告了認證**的操作執行（401 或 403 都算有強制；每個操作多送 2 個請求）[V][E:blackbox-66]。
- vibe-coded 應用常沒有 OpenAPI [H]。沒有 spec，或 spec 沒寫 `security`，這個 check 就**不執行** [V][E:blackbox-66]，而且可能不會有任何提示（靜默略過）[H]。
- `use_after_free` 在成功的 DELETE 之後預期 404，只在 Schemathesis 的 stateful 階段觸發，單次 `call_and_validate()` 不會觸發 [V][E:blackbox-66]。stateful 階段 DELETE 的目標可能取自其他回應或由工具產生，不限於工具自己建立的物件 [H]；依寫入範圍規則是 S3（§11.6），不跑。「刪除後不可存取」改以綁種子的 GENERATED_SCRIPT 驗證（[04 §4.3](04-threat-to-testcase.md#43-binding-表)）。

**輸入**：W0 inventory（`endpoints`、框架能抽出的請求 model）、G1 的 `access_matrix`、ROE 的登入方式；選用：B1 爬行錄到的 S0 流量。
**輸出**：`openapi.draft.json`（OpenAPI 3.1 草稿），附 hash。它是**測試產物**，不是應用的文件。

**產生規則**（`apispec` 模組，純函式）[H]：
1. **paths**：`endpoints` 中每個 `kind: http` 與 `webhook`，各產生一個 operation；路徑參數取自路徑樣板。`webhook` 的 operation 加註 `x-vibecheck-webhook: true`（多半需要簽章，測試常為 `MANUAL`）。
2. **不放進草稿**：`server_action`（以 Playwright 測）、`graphql`（直接用 SDL）、`baas_direct`（BaaS 自己的 API，以腳本測）。
3. **request body**：框架能抽出 model 時照抄，例如 FastAPI 的 Pydantic model；抽不出 → 空的 schema，加註 `x-vibecheck-body: unknown`。
4. **responses**：只寫 `default`。
5. **`security`**，依 G1 的 `access_matrix`：
   - 端點對應的資源與動作，有角色被允許、匿名不被允許 → 需要認證。`securitySchemes` 依 ROE 的登入方式：bearer、cookie 或 API key 標頭。
   - 存取矩陣明確允許匿名 → `security: []`。
   - 對不到存取矩陣 → 預設需要認證，並標記給 G4 審（fail-closed：寧可多測認證）。
6. **流量**（選用）：B1 的 S0 流量只用來補 W0 已有的端點，例如觀察到的查詢參數、回應的 content type。只在流量中出現的端點不加入草稿，改列 `b1_diff`（§11.1）。流量只取結構，不取值。
7. 每個 operation 帶 `x-vibecheck-provenance`：`inventory`、`traffic` 或 `g1`。

**G4 審查**：草稿是 Schemathesis 測試案例的產物，G4 以 hash 綁定核准（[03 §7.2](03-system-architecture.md#72-產物驗證g4-之前)）。人要確認路徑與 `security` 合理；草稿改了就要重新走 G4。

**其他規則**：
- 草稿不當作應用真實 API 的說明，也不參與 `b1_diff`：它由 W0 產生，拿來比對 W0 沒有意義。
- 沒有任何 `http` 端點 → 不產生草稿；需要 spec 的測試改用 Playwright 腳本，或標 `MANUAL`。

### 11.11 校準前的預設

**情況**：Calibration Lab 需要標註好的語料（[05 §5.1](05-bias-calibration.md#51-語料)；人力見 §10 U-10）。在那之前，`calibration.yaml` 不存在，或 `calibration_version` 是 null。

**預設值** [H]：

| 項目 | 校準前 | 效果 |
|---|---|---|
| 投票權重 w(m,b) | 所有模型、所有桶都是 0 | 沒有計權合格票，S＝0；R3、R4 與 R5 的投票分支都不會成立 |
| θ_confirm、θ_reject | null（視為 +∞） | 沒有靠投票得到的 `CONFIRMED_CORROBORATED`，也沒有靠權重得到的 `REJECTED` |
| `high_precision_rules` | 空陣列 | 沒有強工具佐證，所有 SARIF 都是弱訊號 |
| `provisional` | 每個可能由投票決定的裁決都是 true；R0／R1／R9／R10 決定的裁決（第 1–5 列）、強工具佐證決定的裁決（第 10 列，v0.5）、R14／R16 決定的裁決（第 14–16 列，審查 r12）與黑箱叢集是 false | 報告標示「暫定（校準前）」（`E-VERDICT-PROVISIONAL`） |
| reviewer | 不加權 | reviewer 的貢獻只經由獨立來源數（R6）。Calibration Lab 另外量測 reviewer 的精準度，但 v0.3 不把它變成權重 |

**校準前仍然會產出**：
- W0 inventory、W1 的 ToolResult。相依弱點、secrets、套件存在性都是確定性事實，不需要校準。
- 發現項、叢集與裁決。可能的狀態只有：
  - `CONFIRMED_EXECUTABLE`：事先登記解讀的確定性 FAIL 不需要校準（R1，[05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則)）：G4 核准的黑箱測試，或程式從 G1 結構產生 oracle 的 W4 測試（`local_rls`／`fake_model`，兩種對照都 PASS）；LLM 撰寫的 W4 測試要先由人在 G3 逐項核准它的 oracle（`oracle_approvals`）；
  - `LIKELY`：獨立來源 ≥ 2，例如 2 個家族，或 1 個家族＋弱 SARIF，或 1 個家族＋LLM 撰寫的 W4 測試的重現 FAIL（`E_fail_u`，加註 `oracle_unreviewed`；R6）；
  - `UNCORROBORATED`（R7）；
  - `REJECTED`：只來自 R0（沒有證據）、R10（G2 駁回）、R9（Lane A）；
  - `DISPUTED`：只來自 R11（合格 PASS 反證）。
- G2 佇列：此時只會有高嚴重度的 `UNCORROBORATED`。`DISPUTED` 只會在 W4 之後由 R11 產生，那時已經過了 G2。
- W4 與黑箱測試、種子威脅、報告、SARIF（`properties.vc_provisional: true`）。

**W3 的驗證者**：校準前的票不影響狀態，但仍保存，並在 G2 與報告中作為參考意見（例如驗證者指出的反證位置）。為了控制成本，校準前每個叢集只派 1 位合格驗證者（M＝1），成本估算以此為準（§11.12、§10 U-22）[H]。

**`high_precision_min`**：預設 0.90（[05 §5.10](05-bias-calibration.md#510-掃描器規則的高精準名單high_precision_rules)）；這個值是否合適見 §10 U-15。

**轉換**：`calibration.yaml` 存在、`calibration_version` 不是 null，而且 run 用到的每個 `model_key` 都在 `valid_for_model_keys` 中（`calibrate check`），新的裁決才可能是 `provisional: false`。validator 的推導（`E-VERDICT-PROVISIONAL`）：裁決的 `calibration_version` 或 `theta_confirm` 是 null，或叢集的每個合格驗證者模型在該桶的權重都是 0 → `provisional: true`（§2.3）。已產生的裁決不改寫；下一次重新裁決時才用新的權重。

### 11.12 成本模型與價格

**起點**：[03 §11](03-system-architecture.md#11-成本與延遲模型) 只算了 W2 與 W3 的輸入 token。本節補上其他節點、輸出與推理 token、價格欄位、執行前估算，以及超支時怎麼辦。

**要估算的呼叫**（每一列都分輸入 token 與輸出 token）[H]：

| 節點 | 呼叫數 | 說明 |
|---|---|---|
| W0.5 | 1–3 次（G1 的重擬輪數） | 輸入是遮罩後 inventory 的摘要 |
| CMD-1–CMD-5 | 每個決策點 1 次，修復 ≤2 次 | 輸入是型別化視圖，很小 |
| W2 | S × V × G | 03 §11；G＝每個切片要審的面向組數（13 個面向分成 3 組） |
| CMD-2 加派 | ≤2 輪 × 加派數 | 依 `UNCORROBORATED` 與 `DISPUTED` 叢集數估計 |
| W3 | K × M | 校準前 M＝1（§11.11） |
| W4 | 每條不變量 × ≤3 輪 × 2（生成＋critic） | — |
| W5 | DFD 標籤＋報告敘事 | — |
| B1 | System Modeler 的標籤 | — |
| B2 | V_tm＋1（每個家族建模 1 次，加上 critic；merger 預設是確定性程式碼）；另設 LLM merger 時 V_tm＋2 | L-03；與 [02 B2](02-methodology.md#b2-威脅建模g3-強制簽核)、[03 §11](03-system-architecture.md#11-成本與延遲模型) 相同 |
| B3 | 每個已接受的威脅 1 次，修復 ≤2 次 | 另外登錄 `test_implementer` 時每個威脅再加 1 次（03 §11） |
| B5 | 每個需要解讀的結果 1 次 | 事先登記的確定性 FAIL 不需要（05 §4.2） |
| B6 | 報告敘事，linter 修復 ≤2 次（§11.17） | — |
| relay | 回合數 × job 數 | 只有 adaptive 模式（§11.15）；上限見 ROE |
| Calibration Lab | 語料大小 × 模型數 × 重複次數 | 不算在 run 的預算內，另外編列 |

- **推理 token**：有推理模式的模型，推理 token 依該模型 `pricing.source` 所寫的計價方式計入；估算時另外預留一份與輸出上限相同的量 [H]。

**`models.yaml` 的價格欄位**：
- `pricing`：`{input_usd_per_mtok, output_usd_per_mtok, as_of, source}`，可以是 null。**null＝價格未知**，不是免費。
- `rate_limits`：`{rpm, tpm}`，各自可以是 null。
- `tokenizer`：字串或 null（§11.3）。
- 範例檔的 `pricing` 都是 null：價格會變，實作時查證後填入，並寫上 `as_of` 與 `source`。例如 §10 U-11 記錄的 Claude Opus 4.8 單價是每百萬 token $5／$25 [V][單源][E:providers-52]。
- 自架模型（Z4）的 API 費用記為 0，但運算時間照常計入 `max_compute_minutes`。

**執行前估算**（`vibecheck run estimate`，§4.2）[H]：
1. 先跑 W0（確定性，不用 LLM），得到實際的切片數 S、端點數、G1 題目數等。
2. 依上表與 `agents.yaml` 的綁定，算出每個階段、每個家族的呼叫數與 token 數；有價格的模型換算成 USD。
3. 與委任設定的 `budgets` 比較。任何一項預估超過上限 → `run estimate` 結束碼 10（`run start` 為 5：政策拒絕），並列出超過的項目。價格未知（`pricing: null`）的雲端模型：有 `budgets.price_assumptions` 的以假設上界估算並標示「依假設上界」；沒有的 → 結束碼 10（`E-ENG-PRICING`），不執行。
4. `run start` 時自動做同樣的估算，結果存入 CAS，並寫進 `run_created` 稽核事件。預估超過任一上限 → `run start` 拒絕（結束碼 5）；要執行，就先提高委任設定的上限（重新簽署）。

**上限** [H]：

| 層級 | 欄位 | 來源 |
|---|---|---|
| run 總額 | `budgets.run_total.max_cost_usd` 等 | 委任設定；必填，沒有就 fail-closed |
| 階段 | `budgets.W`、`budgets.B` | 委任設定 |
| 家族 | 每個家族的 USD 上限 | engagement 的 `budgets.families`：家族名稱必須是 `models.yaml` 的家族，上限不能超過 `run_total.max_cost_usd`（`E-ENG-BUDGET`）；沒有列出的家族，上限等於所在階段的上限 |
| relay | ROE 的 `relay.max_spend_usd_per_job`、`relay.max_spend_usd_per_run` | ROE |
| 受測應用的上游 LLM | ROE 的 `upstream_llm_providers[].spend_cap_usd` | ROE |

- **價格未知的模型**（第十三輪外部審查改寫）[H]：token 上限一律強制；**USD 上限只能對有單價的模型強制**——「上限填有」與「能守住上限」是兩種保證，之前這裡允許價格未知的雲端模型照跑、只在報告寫「費用不完整」，卻仍稱 fail-closed。現在：
  - `models.yaml` 每個模型標 `hosting: cloud | self`。`self`（Z4 自架）的 API 費用是 0，只計運算時間。
  - `hosting: cloud` 且 `pricing: null` 的模型**預設不可用於 run**：`agents.yaml` 用到它（含 `fallback_models` 與 `models.yaml` 的 `fallback` 鏈）而委任設定沒有該模型的 `budgets.price_assumptions` → `E-ENG-PRICING`；`run estimate` 結束碼 10、`run start` 結束碼 5（§4.1：10 只定義給 `selftest`／`calibrate`／`licenses`）。
  - `budgets.price_assumptions.<model_key>`＝`{input_usd_per_mtok, output_usd_per_mtok, source}`，是簽署委任設定的人負責的**保守單價上界**（兩個單價都 > 0；鍵必須是 `models.yaml` 的模型）。估算、每次呼叫的費用累計與所有 USD 上限（run、階段、家族）都以這個上界計算，所以上限在上界成立時可以強制。
  - 報告與 `run estimate` 對每個預算項標示「**強制**」（所有用到的模型都有查證價格）或「**依假設上界估算**」（至少一個模型用 `price_assumptions`），並列出各模型用的是查證價格還是假設上界。
  - `max_cost_usd` 每一層仍必填（schema；缺值 → `E-ENG-BUDGET`），階段上限不能超過 `run_total`。範例 `models.yaml` 的 `pricing` 全部是 null，範例委任設定對用到的三個雲端模型給了假設上界（`tests/test_v03_gates.py` 的 `test_unpriced_models_need_an_explicit_cost_cap`、`tests/test_v07_r13_external.py`）。

**錯誤預算** [H]：重試、schema 修復與 fallback 也要花錢。每個階段最多把該階段預算的 20% 花在這些「錯誤處理」呼叫上。超過之後，該階段不再重試或修復：失敗直接記為缺票或 `MANUAL`，並寫稽核事件。這不進 GB：它不是覆蓋範圍的取捨，而是停止在壞掉的呼叫上花錢；缺票照常列入報告。

**超支時**（沿用 03 §11）：
- 達 80% → `budget_threshold` 事件，並通知 run_owner。
- 達 100%，或下一個 fan-out 的預估會超過剩餘額度 → `GB_budget_gate`。
- 家族上限先到（欄位補上之後）→ 同樣進 GB，多一個選項「移除這個家族」；多樣性降低會被記錄。
- 絕不靜默刪減覆蓋。

### 11.13 Run manifest 與 prompt 範本登錄

**目的**：一次 run 的結果要能說清楚：用了哪些設定、哪些 prompt、哪些工具版本、哪一版的裁決規則。v0.2 說「每個設定檔的 hash 都寫入 run 紀錄」，但 run.schema 沒有對應的欄位（N-5）；`rule_version` 也可以隨便填（H-E13）。

**run 紀錄的新欄位**（`run.schema.json` v0.3；RunState 見 [03 §5.1](03-system-architecture.md#51-statepydantic示意)）：

| 欄位 | 內容 | 何時寫入 |
|---|---|---|
| `config_refs` | `models`、`agents`、`tools`、`calibration`、`invariants`、`seed_manifest`；已產生的是 `{path, sha256}`，`invariants` 與 `seed_manifest` 另可以是 `{state: pending, expected_node}` 或 `{state: not_applicable, reason}` | `run_init`（`invariants` 在 G1 核准後、`seed_manifest` 在 G0b 之前才有內容） |
| `prompt_templates[]` | `{template_id, version, sha256}` | `run_init`：列出本 run 的 agent 會用到的全部範本 |
| `tool_versions[]` | `{adapter, version, image_digest}`；工具包自有程式碼的 adapter 填 Z2 映像的 digest | 每個工具第一次執行時 |
| `rule_version` | 裁決規則的版本（05 §4.2）；必須等於工具包程式中的 `RULE_VERSION` 常數（目前 `05-v0.19`），也必須等於本 run 每個裁決的 `rule_version` | `run_init` |
| `baseline_run_id` | 計算 `baseline_state` 用的基準 run（§11.16）；null＝沒有基準 | `run start` 的選項；`followup`、`regression` 預設為 `parent_run_id`（範例跟進 run 的基準是 `run-2026-09-23-001`） |

**schema 與 validator**：`config_refs` 的六個鍵都必填，不能是沒有說明的 null（`E-RUN-CONFIG`）。
- `models`、`agents`、`tools`、`calibration` 在 `run_init` 就必須是 `{path, sha256}`。`calibration` 也一樣：校準前仍要有一份 `calibration.yaml`，`calibration.schema.json` 允許它的 `result` 是 null（Calibration Lab 還沒有結果）。
- 尚未產生＝`{state: pending, expected_node}`：`expected_node` 必須是產生節點（`invariants` → `G1`，`seed_manifest` → `G0b`）。run 已經到達該節點或下游（`invariants`：G1 已核准或已有 W2 的切片／發現項；`seed_manifest`：已有 G0b、job 或 G3–G5 紀錄），或 run 已正常完成（`COMPLETED`、`COMPLETED_WITH_GAPS`），卻仍是 pending → 「應存在但遺失」（`E-RUN-CONFIG`）。中途結束（`ABORTED`、`FAILED`）的 run 只看它到達的節點：G1 前就中止的 run，`invariants` 可以維持 pending。
- 不適用＝`{state: not_applicable, reason}`：`invariants` 只有 Lane A run 可以不適用；`seed_manifest` 只要 run 沒有任何 B 階段內容（G0b、job、G3–G5）就可以不適用，Lane A 與純白箱的 Lane B run 都一樣（範例的 Lane A run 就是這樣填）。
- 已產生的項目照舊重算 hash（`E-DERIVED`）並檢查檔案種類（`E-RUN-CONFIG`）。

**run 產物的生命週期**[H]：每個預期產物都要能區分四種狀態，不能用一個沒有說明的 null 混合表示：

| 狀態 | 要求 | 消費端 |
|---|---|---|
| 尚未產生 | 記錄預期的產生節點，而且該節點尚未完成 | 可以保存中間狀態；禁止進入依賴它的節點 |
| 不適用 | 記錄省略原因與本 run 的階段計畫 | 只能略過不在計畫內的消費節點 |
| 已產生 | 有內容 hash、參照與產生節點；可讀且 hash 相符 | 通過授權與完整性檢查後才能使用 |
| 應存在但遺失 | 產生節點已完成卻沒有產物，或參照讀不到、hash 不符 | 阻止消費與 resume；不能降級成「尚未產生」或「不適用」 |

- `run_init` 必須有委任設定、toolkit、models、agents、tools、calibration（校準結果可以還沒有，但設定檔要有）。
- W0.5 完成後要有不變量草稿，G1 之後要有它的核准紀錄；兩者是不同的產物狀態，W2 等消費端同時檢查內容與授權。
- 純白箱的 run（含非 Lane A）把 `seed_manifest` 標為「不適用」；計畫含 B 階段時可以先標「尚未產生」，但 G0b 驗證 ROE 的引用前必須備齊，B4 前另外驗證種子與目標已就緒。
- **G0b 驗證並釘住 seed manifest**（2026-12-17 補，#238）：計畫含 B 階段的 run，`G0b_roe_check` 必須載入 seed manifest，以 §2.4 `roe_rules.py` 的 seed manifest 規則（`E-ROE-SEED-MANIFEST`、`E-ROE-DB`、`E-SEED-MANIFEST`、`E-SEED-SENSITIVE`）對照 ROE 已簽章的 `db_access.seed_manifest_sha256`，通過後才把 `config_refs.seed_manifest` 寫成 `{path, sha256}`。這裡沒有 `roe verify` 那種「沒給就略過」：seed manifest 缺少、不符 schema 或違反上述任何一條 → G0b 結果為 `VERIFY_FAILED`，run → `ABORTED`（失效關閉，與驗章失敗相同；白箱產物可由新的 `followup` run 以 `reuse[]` 引用，[02 §1.4](02-methodology.md#14-關卡結果與-run-狀態)）。G0b 之後的消費端（`B3_validate_artifacts`、G4、`B4_preflight`、種子生命週期）只能讀 `config_refs.seed_manifest` 釘住的參照，並在讀取時重算 sha256；不接受呼叫者另外傳入的 manifest。每次 resume 重跑 G0b 時重新載入 manifest：ROE 沒換而 manifest 變了 → `E-ROE-SEED-MANIFEST`，G0b `VERIFY_FAILED`、run → `ABORTED`；換了新簽署的 ROE 且新的 manifest 與它簽的雜湊相符 → 通過並把 `config_refs.seed_manifest` 重新釘成新的那一份（使用者決定，2026-12-18；2026-12-17 的版本是「與已釘住的雜湊不同 → `ABORTED`」，那會讓 ROE 過期後換新 ROE 的 run 無法續跑）。**「產生節點已完成」的定義**（2026-12-17）：seed manifest 的產生節點是 G0b，只有結果為 `VERIFIED` 的 G0b 才算完成（比照不變量只算 `APPROVED` 的 G1）；`VERIFY_FAILED` 或 `EXPIRED` 的 G0b 之後 `seed_manifest` 維持「尚未產生」是合法的，`VERIFIED` 的 G0b（或任何 job、G3～G5 紀錄）之後仍是「尚未產生」則是 `E-RUN-CONFIG`。標為「不適用」的 run 只要有任何 G0b 紀錄（不論結果）就是 `E-RUN-CONFIG`。參考驗證器（`_run_reached`）與 runtime（`runs.artifacts.producer_finished`）用同一個定義。
- **消費端只讀釘住的 seed manifest 的落地**（2026-12-18，#238）：`runs.artifacts.load_pinned_seed_manifest(root, record, consumer=...)` 是 G0b 之後取得 seed manifest 的唯一途徑，回傳不可變的 `PinnedSeedManifest`（`doc`、`path`、`sha256`）。檔案只讀一次：回傳的文件就是拿去算內容雜湊、與 `config_refs.seed_manifest.sha256` 比對的那一份。下列情況丟 `ArtifactBlocked`，不回傳任何內容、不改 run 紀錄：
  - 沒有釘住的參照（「尚未產生」「不適用」「應存在但遺失」，同 `require_artifact`）；
  - 檔案讀不到、不是合法 YAML，或內容雜湊與釘住的不同；
  - run 不是 `RUNNING` 或 `WAITING_GATE`（`SUSPENDED` 的 run 雖然已釘住，仍不得使用）；
  - run 的最後一次 G0b 不是 `VERIFIED`（之後失敗或過期的驗證會收回 B 階段；先前釘住的參照留在紀錄裡，但不再交出去）。

  `cleanup=True` 只給清理用（`abort_handler` 的種子 teardown）：run 已經 `STOPPED`／`ABORTED`／`SUSPENDED` 時，仍要用建立種子時的那一份 manifest 清理，所以略過後兩項檢查；沒有釘住的參照與雜湊不符照樣擋下。

  三個消費端——`nodes.validate_b3_artifact`（G4 顯示的就是它驗過的結果）、`nodes.SeedLifecycleManager`（`B4_preflight` 與 teardown）、`StopConditionMonitor.check_response_pii`——的 `manifest` 參數型別是 `PinnedSeedManifest`，傳入一般的 dict 丟 `TypeError`；`SeedLifecycleManager` 不接受 `None`。`PinnedSeedManifest.unverified_for_test(doc)` 建立「沒有 G0b 驗過、沒有 run 釘住」的 manifest，只給自我測試的 fixture 與單元測試用；回歸測試掃描 `src/`，確認這個名字只出現在定義處（`runs/artifacts.py`）與 `selftest/`，而且 `PinnedSeedManifest(...)` 只在 `runs/artifacts.py` 建構。這是 Python 層的慣例加測試，不是語言層的保證。`run start` 的圖還沒有 B 階段節點，所以目前還沒有執行期的呼叫者；`run start --plan black_box` 的圖已有 G0b 節點（§3），`m1_finish` 之前可以用這個載入器取得 manifest；B 節點接上時必須用它。
- **B3 在 G4 前檢查需要測試案例或 W0 盤點的三條 ROE 規則**（2026-12-22，#236；使用者決定）：`nodes.validate_b3_artifact` 把下列問題併入該測試案例的 `violations`，測試案例因此到不了 G4（稽核事件 `artifact_validation` 的格式不變）。
  - `E-ROE-WHOAMI`：測試案例 `data_needed.roles` 用到的 ROE 測試角色沒有 `whoami`。
  - `E-ROE-PLATFORM`：測試案例指向共享平台網域上的目標，而該目標的 `ownership_proof` 沒有 `technical_proof`，安全等級卻不是 S0。判斷用 B3 自己算出的安全等級，不用測試案例自己寫的 `safety_class_computed`。
  - `E-SEED-SIDE-EFFECT`（呼叫時給了 W0 盤點才檢查）：盤點中 `writes: true` 的 GET／HEAD 沒列在 seed manifest 的 `state_changing_reads`，或 `writes: true` 的端點列在 `read_only_endpoints`（以路徑形狀比對）。這時分類依據本身不可信（寫入會被當成讀取、判成 S0），所以**每個**測試案例都被拒。
  - W0 盤點證明的讀取（D5，`roe_rules.proven_reads`，同參考驗證器的 `checks_roe.proven_reads`）只由同一個 `inventory` 參數推出，`validate_b3_artifact` 不另收 `proven_reads`：用了盤點分類，就一定以同一份盤點檢查 seed manifest（PR #296 程式碼審查）。
  - 測試案例的 `target_ids` 中不是字串的項目不指向任何目標；分類器已把這種測試案例判為 S3，這裡不因無法雜湊的項目丟例外（PR #296 程式碼審查）。
  - 錯誤碼與參考驗證器相同，`tests/test_issue_236_b3_roe_rules.py` 在同一批修改過的範例 bundle 上與 `checks_roe.g_roe` 比對。現況：B 階段尚未接進 run 的圖，`validate_b3_artifact` 目前只有自我測試呼叫；接線之後這三條隨之生效。
- resume 依已完成的節點重新檢查必要產物；擴大階段計畫時重新驗證前置條件，不能沿用「不適用」跳過檢查。
- 驗收：G1 前保存、純白箱完成、缺必要產物時 resume——前兩者可以表示，最後一個被阻擋且不偽造空產物。

**validator**：
- 依 `config_refs` 的路徑讀取檔案、重算 sha256，不符 → `E-DERIVED`（做法與既有的 toolkit、engagement 參照相同）；路徑指到的不是該種類的檔案，或不該是 null 的項目是 null → `E-RUN-CONFIG`。
- `tool_versions[].adapter` 必須是 `tools.yaml` 中已登錄的 `tool:mode`，而且每個 `tool_invocation_end` 稽核事件的 `payload.tool_version` 必須等於這裡的版本（`E-RUN-CONFIG`）。
- `rule_version` 不等於 `RULE_VERSION`，或與本 run 某個裁決的 `rule_version` 不同 → `E-RUN-RULE-VERSION`；裁決自己的 `rule_version` 不等於 `RULE_VERSION` → `E-VERDICT-RULE-VERSION`。
- 切片的 `prompt_template_sha256` 必須是本 run `prompt_templates[]` 之一（`E-SLICE-IDENTITY`，§11.3）；`baseline_run_id` 必須是另一個 run（`E-CLUSTER-BASELINE`）。

**prompt 範本登錄** [H]：
- **存放**：範本是工具包的程式碼，放在 `src/vibecheck/agents/prompts/<template_id>/<version>.md`，隨 Z1 映像發布。登錄檔 `src/vibecheck/agents/prompts/registry.yaml` 列出每個範本的 `template_id`、`version`、`sha256`、可以使用的 agent 角色、輸出 schema 的 `$id`。
- **hash**：範本檔 UTF-8 位元組（換行統一為 `\n`）的 sha256。
- **啟動檢查**：Gateway 在行程啟動與 `run_init` 時重算每個範本的 hash；與登錄檔不符 → `ConfigInvalid`，行程拒絕啟動。
- **使用**：每個 LLM 請求的快取鍵含範本的 sha256（[03 §5.8](03-system-architecture.md#58-節點邊界規則)）；W2 reviewer 範本的 sha256 也進 `slice_id`（§11.3）。
- **改版**：任何修改都是新的 `version`；舊版保留，讓舊的 run 能重現。
- **與校準的關係**：`calibration.yaml` 的 `models[]` 記錄校準時的範本 hash（[05 §5.9](05-bias-calibration.md#59-校準設定與結果的欄位)）。run 中 verifier 的範本 hash 與校準時不同 → `calibrate check` 列出受影響的桶（結束碼 10），該 agent 在這個 run 的權重為 0。這等同 [05 §5.8](05-bias-calibration.md#58-模型版本變更時的最小重跑集) 的「system prompt 範本 hash 改變」。`calibrate check` 與 validator 都強制：驗證者的範本 hash 與校準時不同，該票的權重為 0（`verdict.vote_terms` 的不合格理由；第十三輪外部審查改正了這裡「validator 還沒檢查」的過時說法）。

**稽核**：`config_loaded` 事件列出每個設定檔的路徑與 hash；每次 LLM 呼叫的稽核紀錄含範本 ID 與版本（[03 §13](03-system-architecture.md#13-可觀測性與稽核)）。

### 11.14 供應商資料處理宣告

**目的**：C 級資料只能送到不會保留它的端點。v0.2 只在 `models.yaml` 寫了註解，程式碼無法依此判斷（H-E14）。

**engagement 的 `providers[]`**（由 `app_owner` 等人在委任設定上簽署）：

| 欄位 | 值 | 意思 |
|---|---|---|
| `family` | 例如 `anthropic`、`openai`、`nvidia` | 對應 `models.yaml` 的 `family` |
| `zdr` | `confirmed`、`not_available`、`unknown` | 組織是否已取得該供應商的零資料保留（ZDR） |
| `zdr_evidence_ref` | 文件參照或 null | 例如合約或供應商確認信的內部參照。`confirmed` 而且有雲端模型要收 C 級資料時不得為空 |
| `zdr_models` | model key 的陣列 | 這份確認**明確涵蓋**的模型。供應商可以讓特定模型不適用 ZDR [V][E:providers-35]，所以確認是逐模型的；能收 C 級資料的雲端模型必須列在這裡。不是 `confirmed` 時為空陣列 |
| `zdr_confirmed_at` | 時間或 null | 取得確認的時間；不晚於委任設定的 `issued_at` |
| `zdr_expires_at` | 時間或 null | 確認的到期時間（合約到期日或約定的重新確認日）；不早於委任設定的 `validity.not_after`，也就是整個委任期間內確認都有效 |
| `dpa_signed` | true 或 false | 是否已簽資料處理協議 |
| `retention_days` | 整數或 null | 宣告的保留天數 |
| `region` | 字串或 null | 資料處理的區域（ISO 3166-1 alpha-2）。能收 C 級資料的雲端家族不得為 null，且要有同區域的 `data_transfer.transfers[]`（`E-ENG-TRANSFER`，[03 §8.4](03-system-architecture.md#84-資料治理)） |

**C 級路由規則**（`E-ENG-PROVIDER`）[H]：可能收到 C 級資料的 agent，它的模型必須符合下列其一：
- 自架：`api_base` 的主機**完全等於** `toolkit.yaml` 的 `z4_model_hosts` 中的一項（v0.4；v0.3 只看主機名稱是否以 `z4-` 開頭，`https://z4-evil.attacker.example` 也會被當成自架）；或
- 該家族在 `providers[]` 中是 `zdr: confirmed`，**而且** `dpa_signed: true`，**而且**（2026-11-22 內部審查）`zdr_evidence_ref` 不為空、`zdr_models` 列出這個模型、`zdr_confirmed_at` ≤ `issued_at`、`zdr_expires_at` ≥ `validity.not_after`（`checks_engagement.zdr_problems`）。之前只看 `confirmed` 這一個字：沒有日期、沒有涵蓋範圍，供應商對個別模型的排除與合約到期都反映不出來。

同一規則也套用到 fallback 鏈上的每個模型（`E-MODEL-FALLBACK-CLASS`）。Gateway 在執行時再檢查一次；不符 → `DataClassDenied`（§6.1），請求不送出。端點限制照舊：C 級不使用 Batch、Files 等不在 ZDR 範圍內的端點 [V][E:providers-28][E:providers-35]；OpenAI 一律 `store=false`（[03 §8.4](03-system-architecture.md#84-資料治理)）。

**工具包無法驗證**：ZDR 是否真的生效、DPA 的內容是否涵蓋這種用途、宣告的保留天數與區域是否正確。工具包只比對宣告值（03 §8.4、[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事)）。`zdr_evidence_ref` 只是指向文件的參照，由簽署委任設定的人審閱。取得 ZDR 本身屬於 §10 U-01。

### 11.15 多輪對話測試

**目的**：v0.2 的多輪 LLM 測試走 adaptive relay：每一輪都由工具包的 LLM 依目標的回應產生下一句。這讓測試內容在執行時才決定，G4 核准的只是策略範本（H-E15）。

**ROE 的 `relay.mode`**：

| 模式 | 預設 | 下一輪從哪來 | 允許的保證等級 | 里程碑 |
|---|---|---|---|---|
| `scripted` | 是 | 測試案例的 `script_turns[]`：固定的使用者輪次，1 句到 `trials.multi_turn_max_turns` 句（≤ ROE `relay.max_turns`），G4 以產物 hash 核准 | 全部 | M5（MVP-3） |
| `adaptive` | 否 | Z3 → Z1 relay 依 G4 核准的策略範本產生（[03 §7.5](03-system-architecture.md#75-llm-功能測試的額外控制)） | 只有 `full` | M5 之後（[09 待辦清單](09-backlog.md) BL-10） |

**scripted 怎麼執行** [H]：
- Executor 依序送出每一句，等目標的回應完成才送下一句；不呼叫任何 LLM 產生內容。
- 每則目標回應存入 CAS（遮罩後），並做 PII 掃描（§11.17）；命中 → 停止條件，改用自架模型解讀（[03 §7.3](03-system-architecture.md#73-限速與停止條件)）。
- oracle 仍以確定性訊號為準：工具呼叫紀錄、canary、狀態差異。任何一輪 oracle 已經判定違反，可以提早結束該次試驗。
- 機率型測試的每次試驗都跑完整個腳本；`reseed_per_trial: true` 時，每次試驗前重置種子（§11.6）。
- 經 WebSocket 的聊天介面只能逐字送出 `script_turns`（§11.7）。

**adaptive 的額外條件**：委任設定是 `assurance_profile: full`。它仍受 ROE `relay` 的限制：模型清單、`max_turns`、每 job 與每 run 的花費上限，以及 03 §7.5 的輸出檢查（不得含 URL 或主機名稱、不得含遮罩對照表的內容）。

**validator**：
- `multi_turn: true` 且 ROE `relay.mode: scripted` 時，測試案例必須有 `script_turns[]`，句數在 1 與 min(`trials.multi_turn_max_turns`, ROE `relay.max_turns`) 之間；`multi_turn: false` 的測試案例 `script_turns` 必須是 null。違反 → `E-TC-SCRIPT`（`test_scripted_relay_needs_script_turns`、`test_script_turns_only_for_multi_turn`）。
- ROE `relay.mode: adaptive` 只允許在 `assurance_profile: full` → 否則 `E-ROE-RELAY-MODE`（`test_adaptive_relay_only_in_full`）。
- 範例 ROE 是 `relay.mode: scripted`；範例的測試案例都不是多輪，`script_turns` 都是 null。

### 11.16 SARIF 輸出與報告回饋

**目的**：v0.2 只說「輸出 SARIF」與「結果回貼 PR」。本節規定 SARIF 欄位怎麼對應、跨 run 怎麼對上同一個問題、追溯矩陣有哪些欄，以及怎麼把結果安全地回饋給開發者。SARIF 2.1.0 是 OASIS 標準 [V][E:whitebox-17]；下文用到的欄位與列舉值都出自它的官方 JSON schema [V][E:whitebox-56]，`kind` 與 `level` 的搭配規則出自規格正文 §3.27.9–3.27.10 [V][E:whitebox-59]。

**對應表**：一個叢集，或一筆確定性的工具結果 → 一個 SARIF `result` [H]。

| SARIF 欄位 | 來源 | 規則 |
|---|---|---|
| `ruleId` | 叢集的桶與主要 CWE | `vibecheck/<cwe_bucket>/<CWE-n>`；主要 CWE＝成員中出現最多者，同數時取編號最小者。工具結果另用 `vibecheck-tool/<adapter>/<rule_id>` |
| `level` | 嚴重度 rubric（§11.17）＋`kind` | 只有 `kind: fail` 的 result 依嚴重度給值：critical、high → `error`；medium → `warning`；low → `note`；info → `none`。`kind` 不是 `fail`（`review`、`open`、`pass`，以及 `informational`、`notApplicable`）的 result 一律寫 `level: none`：SARIF 2.1.0 規定 `level` 不是 `none` 時 `kind` 必須是 `fail`，`kind` 不是 `fail` 時 `level` 必須是 `none` [V][E:whitebox-59]。這些 result 的嚴重度只放在 `properties.vc_severity` |
| `kind` | 裁決狀態 | `CONFIRMED_*`、`LIKELY` → `fail`；`DISPUTED` → `review`；`UNCORROBORATED` → `open`；`REJECTED` 預設不輸出（`--include-rejected` 時以 suppression 輸出）；黑箱的 PASS 結果只在 `--include-pass` 時以 `pass` 輸出。`kind` 不是 `fail` 的 result，`level` 一律 `none`（見上一列） |
| `message.text` | 確定性範本 | 由桶、CWE、位置、狀態組成；**不放** LLM 的敘事 |
| `locations[].physicalLocation` | 成員證據中 `MATCHED` 或 `MATCHED_SHIFTED` 的位置 | repo 相對路徑與行範圍；不放程式片段 |
| `locations[].logicalLocations` | 叢集的正規位置 | 完整限定符號名 |
| `partialFingerprints` | 叢集的 `fingerprint` | 鍵為 `vibecheck/v1`。不含行號，所以程式移動幾行也不變 |
| `baselineState` | 叢集的 `baseline_state`；裁決為 `FIXED`（審查 r11）的叢集一律輸出 `absent`，並以 `suppressions[]`（`status: accepted`，`justification` 指向回歸測試結果）標示 | `new`、`unchanged`、`updated`、`absent`；沒有基準 run 時省略 |
| `suppressions` | G2 駁回、回饋 | G2 駁回 → `kind: external`、`status: accepted`，理由指向 GateRecord；開發者回報誤報但尚未判定 → `status: underReview`；判定是誤報 → `accepted`；判定不是誤報 → `rejected`（見下方「誤報回饋」） |
| `webRequest`、`webResponse` | 黑箱測試結果 | 方法、目標 URL、狀態碼；標頭去掉 `Authorization`、`Cookie` 等認證資訊；**不放** request 與 response 的本體，只放 hash |
| `rank` | 不使用 | —（嚴重度放在 `properties.vc_severity`） |
| `properties` | 工具包自己的欄位 | `vc_cluster_id`、`vc_status`、`vc_provisional`、`vc_origin`、`vc_families`、`vc_independent_sources`、`vc_test_evidence`、`vc_threat_ids`、`vc_requirement_ids`、`vc_severity`（rubric 結果，每個 result 都有，不論 `kind`）、`vc_severity_inputs`、`vc_reopened`、`vc_rule_trace_ref` |

- 匯出的 SARIF 以 SARIF 2.1.0 的官方 schema 驗證（07 的 M4-X7、MVP0-X3），**並**由匯出器另外檢查 §3.27.9–3.27.10 的 `kind`／`level` 規則：每個 `level` 不是 `none` 的 result，`kind` 都是 `fail`（或省略）；每個 `kind` 不是 `fail` 的 result，`level` 都是 `none` [V][E:whitebox-59]。schema 驗證抓不到這條規則，違反時匯出失敗 [H]。
- 相依弱點、secrets、套件存在性（§11.2）以 `vibecheck-tool/...` 的 `ruleId` 輸出，`properties.vc_origin: tool`，不帶裁決狀態。

**MVP-0a 工具報告**。`vchlib.sarif.export_sarif` 接收已完成的 W1 結果，即使零筆發現仍產出合法 SARIF。每筆發現使用 `kind: fail` 與工具結果的 `level`，`vc_severity` 依該層級對應。路徑以專案相對 URI 表達，訊息使用固定範本。結果以 `properties.vc_tool_result_id` 回查 `ToolResult`，以 `partialFingerprints["vibecheck/tool/v1"]` 跨 run 比對。每筆 `ToolResult.sarif_ref` 為只含該結果的 SARIF 紀錄經 JCS 序列化後的 SHA-256。完整報告與單筆紀錄的 `tool.driver.fullDescription` 都說明靜態檢查的用途及範圍，依 [06 §3 第 49 項](06-security-legal-limitations.md#3-做不到不承諾的事) 說明滲透測試及合規證明須另行取得。匯出器同時驗證完整報告與單筆紀錄，A6 負責發布。驗證使用儲存庫隨附的 OASIS 2.1.0 Errata 01 原版結構定義，並執行 `kind`／`level` 額外檢查。[固定版本與授權聲明](schemas/vendor/sarif-2.1.0-errata01/NOTICE.txt)

**指紋與基準狀態**（H-B5）：
- 叢集的 `fingerprint`＝sha256(JCS({cwe_bucket, file, symbol}))；黑箱起源的叢集用 {cwe_bucket, target_id, method, path_template}。validator 重算（`E-CLUSTER-FINGERPRINT`）。
- `baseline_state` 對 `run.baseline_run_id` 計算（[05 §4.1](05-bias-calibration.md#41-叢集鍵clusterer確定性)）：
  - `new`：基準 run 沒有這個指紋；
  - `unchanged`：指紋相同，成員證據的 hash 也相同；
  - `updated`：指紋相同，證據改變；
  - `absent`：基準 run 有、本次沒有；只列在 report-manifest 的 `absent_fingerprints[]`，並以 `baselineState: absent` 輸出；
  - 另外，叢集有布林欄位 `reopened`（只是資訊，不是 `baseline_state` 的值）：本 run 是 `new`，但在更早的 run 曾是 `absent`；只能出現在 `new` 的叢集上（`E-CLUSTER-BASELINE`）。
  - `baseline_state`、`absent_fingerprints` 由 validator 對基準 run 重算（`E-CLUSTER-BASELINE`）；範例的叢集都是 `baseline_state: null`。
- **已知的限制**：函式改名或檔案搬移 → 舊指紋 `absent`、新指紋 `new`，不會被當成同一個問題 [H]。

**白箱報告（`whitebox-report.md`，`report export --format markdown`）的區段**（第十四輪內部審查 C8；之前 02 W5 寫產出它，CLI 卻只有 json／sarif／html）[H]：
1. **首頁**：委任、run、commit、`assurance_profile` 與模式標示（Lite 時「單人模式，未經職責分離」、`evidential: self_attested`，單機 profile 另標「稽核鏈為本機錨點，不能作為對外證據」（`audit_anchor: local`），而且每個 `CONFIRMED_EXECUTABLE` 都寫成「自我核准的可執行證明」並在首頁說明：G1 的存取矩陣與 G4 的 oracle 由同一人核准，[02 §1.7](02-methodology.md#17-保證等級liteteamfull)；校準前「暫定（校準前）」的比例與 `single_best_resampled` 標示）、每個關卡的實際等待時間、預算用量與「強制／依假設上界估算」。
2. **確認項**：`CONFIRMED_*` 與 `LIKELY` 叢集，依 rubric 嚴重度排序；每項附位置、桶、證據（測試 ID、oracle、對照）、違反的 G1 條目、`baseline_state`、是否暫定、`oracle_unreviewed`。
3. **爭議與人審清單**：`DISPUTED`、G2 的 `needs_info`、`post_g2_conflict`、`over_cap_items`。Lite 的 G2 項目標為「未經審查（使用者已讀）」：Lite 的 G2 只確認已讀，紀錄裡每一項都是 `needs_info`（[02 §1.7](02-methodology.md#17-保證等級liteteamfull)）。
4. **只列報告**：`report_only_clusters`（tool-only 與低嚴重度 `UNCORROBORATED`）、相依弱點（`sca`）、供應鏈（`package_existence`）、secrets（只有位置與 HMAC）。
5. **缺口與盲點**：`gaps`、`blind_spots`、`w4_manual_requirements`、`build_unverified_targets`、工具失敗。
6. **覆蓋**：`metrics`（規劃與實際的存取矩陣覆蓋、端點覆蓋、對照通過率）、指揮官加派結果。
7. **方法與限制**：固定的敘述（經敘事 linter）、[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 的適用條目、`rule_version` 與 `calibration_version`。
每一節的數字都來自 `report-manifest`，Reporter agent 只寫第 2 節每項的一段說明與第 7 節以外的摘要句；validator 不檢查 Markdown 本體，只檢查 manifest（`E-REPORT-*`）。

**追溯矩陣樣板**（B6 的 `traceability.json` 與報告中的表格；每一列是「一個威脅 × 一個需求 × 一個測試案例」）[H]：

| 欄 | 來源 | 空值規則 |
|---|---|---|
| `threat_id` | 威脅模型 | 必填 |
| `taxonomy` | 威脅的分類與版本，例如 `owasp-llm@2026:LLM01`、`owasp-api@2023:API1` | 必填 |
| `dfd_element_ids` | DFD（含出處） | 只有種子威脅時可以是空的 |
| `source_cluster_id`、`cluster_fingerprint` | 種子威脅；黑箱起源時為黑箱叢集 | — |
| `source_finding_ids` | 叢集成員 | 可以是空的 |
| `requirement_id`、`requirement_source`、`asvs_level` | invariants 與需求 | 必填 |
| `testcase_id`、`adapter`、`safety_class` | 測試案例 | 沒有測試時為空，改填 `gap_kind` |
| `g4_decision` | G4 GateRecord | 沒有測試時為空 |
| `result_ids` | 測試結果（含重播） | 同上 |
| `outcome` | `PASS`、`FAIL`、`INVALID`、`ERROR`、`SKIPPED`、`STOPPED` | 同上 |
| `controls_passed` | 例如 `2/2` | 同上 |
| `fail_oracles` | 測試結果 | 不是 FAIL 時為空 |
| `evidence_class` | `E_proof`、`E_fail_u`、`E_pass`、`E_pass_weak`、`E_inc` | 沒有測試時為空 |
| `verdict_status`、`provisional` | 最新一版裁決 | 必填 |
| `baseline_state` | 叢集 | 沒有基準 run 時為空 |
| `severity` | 嚴重度 rubric | 必填 |
| `observed_build_id`、`build_verified` | 測試結果、ROE 的 `build_identity` | `method: none` 時 `build_verified: false` |
| `gap_kind`、`gap_reason` | 未能測試清單 | 有測試結果時為空 |

**PR 與 issue 回饋** [H]：
- **只由程式碼發布**：`reporter` 的 publisher 在 W5（白箱）或 B6 之後執行。預設**關閉**，由委任設定開啟（§10 U-19）。開關是 engagement 的 `publishing`：`enabled: false` 時 `platform` 必須是 null、`token_scopes` 必須是空的；開啟時必須宣告平台（目前只有 `github`）與最小權限的權杖範圍，只能是 `metadata:read`、`issues:write`、`pull_requests:write`，不能有程式碼存取權（`E-ENG-PUBLISH`）。範例是關閉的。
- **每個 run 一則摘要留言**：放在 PR 上；以隱藏標記找到同一系列 run 的舊留言並更新，不重複張貼。
- **每個問題一個 issue 或逐行留言，以指紋去重**：同一 repo 已有相同 `fingerprint` 的未關閉 issue → 更新它（加上本次 run ID 與 `baseline_state`），不開新的。`absent` → 在 issue 留言「本次未出現」，但**不自動關閉**，由人關閉。
- **只發布**：`CONFIRMED_*`、`LIKELY`，以及嚴重度 high 以上的 `UNCORROBORATED`；其他只出現在摘要與報告中。每一則都標示是否為暫定裁決。
- 發布的內容只有確定性欄位與修正說明（見下）。Reporter 的敘事只放在報告檔，不發布到 PR。

**誤報回饋** [H]：
- 開發者在 PR 或 issue 上的留言**只是提示**，工具包不自動採用：留言者的身分與內容都不可信，可能是任何人，也可能含有注入。
- 由登錄中的人（`security_reviewer` 或 `app_owner`）以 CLI 簽署回饋紀錄：`vibecheck feedback add --fingerprint FP --label LABEL --reason TEXT --sign ...`（§4.2）。
- 標籤：`false_positive`、`true_positive`、`wont_fix`（接受風險）、`duplicate`、`needs_info`。
- 去向：
  - 下一個 run 的 SARIF `suppressions`：`false_positive` → `accepted`；`needs_info` → `underReview`；
  - Calibration Lab 的**候選**語料，來源標為 `developer_feedback`。它不是真值，要照 [05 §5.1](05-bias-calibration.md#51-語料) 的雙標註流程確認後才能使用；確認為誤報的，也用來重新檢查 `high_precision_rules`（[05 §5.10](05-bias-calibration.md#510-掃描器規則的高精準名單high_precision_rules)）。
- `app_owner` 是利益衝突方，所以它單獨簽署的 `false_positive` 的 `sarif_suppression` 是 `underReview`，直到一位 `security_reviewer` 以 `co_signed_by` 副簽才是 `accepted`；叢集在採用回饋的 run 中 `baseline_state: updated`（程式碼改了）時抑制失效，回到 `underReview`；被抑制的項目列入 ASI09 抽查（[06 §1.1](06-security-legal-limitations.md#11-以-owasp-agentic-top-10-檢視工具包)）。範例 FB-001 因此是 `underReview`。
- `false_positive` 一律要兩個人（`signed_by` 與 `co_signed_by` 不同人），其中一位是**沒有**核准該叢集 G2 決定的 `security_reviewer`；單獨一位資安審查者、或推翻自己 G2 決定的審查者，都不能單獨抑制。審查 r11：Lite 不能記錄 `false_positive`（`E-FEEDBACK`），只能自簽 `wont_fix`（SARIF 無抑制、報告列為「接受風險，自行抑制」）或 `needs_info`（`underReview`）；同一批項目每次 run 都會再出現，直到改用 Team 模式由兩人抑制。
- 回饋紀錄是 `feedback.schema.json`：指紋必須是所指叢集的指紋，該叢集要屬於同一委任的 run；`duplicate` 必須指向同一委任另一個叢集的指紋；`sarif_suppression` 依標籤決定（`false_positive` → `accepted`、`needs_info` → `underReview`、其他 null）；紀錄恰好有一個簽章，由 `signed_by` 的人以登錄金鑰簽署，而且這個人要有 `security_reviewer` 或 `app_owner` 角色。範例 FB-001：app_owner 把純工具叢集 K-016 標為誤報。採用回饋的 run 以一筆已錨定的 `feedback_recorded` 稽核事件記錄它（payload 釘住 `feedback_id` 與 `feedback_sha256`），簽章以該事件的收件時間驗證；範例 FB-001 由跟進 run `run-2026-10-07-001` 記錄。

**給開發者 AI 助手的修正說明**（fix brief）[H]：每個發布的問題附一份，以確定性範本產生。
- **內容**：桶與 CWE；位置（檔案、行、符號）；違反的 G1 不變量（原文）；證據（測試 ID、oracle 類型、請求摘要）；預期行為（取自不變量）；驗收方式（必須通過的 W4 或黑箱測試 ID）；限制（不得刪除或停用該測試，要保留回歸測試）。
- **不得包含**：secrets（只寫位置與 hash）、目標回應的本體、個資、測試帳號或 staging 憑證、攻擊輸入的本體（只寫測試 ID）、LLM 的自由文字。
- 發布前以遮罩函式與 PII 偵測器（§11.17）掃描一次；命中 → 不發布該則，報告列出。
- 長度上限 1,500 字。

**publisher 權杖的權限**（最小權限）[H]：
- 只對**受測的那一個 repo** 有效；
- 只允許：讀取 repo 的 metadata、寫 issue、寫 PR 留言；
- 不允許：寫程式碼內容、改 workflow、管理設定、讀 secrets、存取其他 repo；
- 盡量用短效權杖（具體做法依託管平台而定，實作時確認，未查證）；
- 存在 Z1 的 secret store，以 `VIBECHECK_PUBLISHER_TOKEN` 注入，只有 publisher 讀取（§5.3）。publisher 是 Z1 中除了 Gateway 以外唯一能對外連線的元件，而且只能連設定的託管平台 API（§1.2 規則 5）。

### 11.17 確定性輔助規則

**目的**：審查指出幾個原本交給 LLM、其實可以由程式碼決定的地方（M-G5）。規則越確定，結果越能重現，也越不受受測內容的注入影響 [H]。

#### 嚴重度 rubric

報告、SARIF 的 `level`（只用於 `kind: fail` 的 result；其他 result 的 `level` 是 `none`，嚴重度放在 `properties.vc_severity`，見 §11.16）與 issue 的排序所用的嚴重度，由下列四個輸入以程式碼計算 [H]：

| 輸入 | 取值 | 來源 |
|---|---|---|
| 桶 | 叢集的 `cwe_bucket` | 叢集 |
| 資料等級 | 受影響資料的最高 G1 等級（`restricted`、`confidential`、`internal`、`public`），另看 `pii` | invariants＋DFD（位置所在的 process 讀寫的 data store） |
| 可達性 | `internet`、`internal`、`unknown` | inventory＋DFD 的 `network` 邊界 |
| 認證需求 | `none`（匿名）、`any_user`、`privileged` | `endpoints[].auth_required`、存取矩陣 |

計算：
1. **基本分**：`authz`、`authn`、`injection`、`secrets`、`llm_specific`、`deserialization` → 3；`ssrf`、`path_traversal`、`crypto`、`config` → 2；`other` → 1。
2. **資料**：`restricted` 或 `confidential`，或 `pii` 為 true → ＋1；`public` → −1。
3. **可達性**：`internal` → −1；`unknown` 視同 `internet`（fail-safe），不加減。
4. **認證需求**：`none` → ＋1；`privileged` → −1。
5. 結果夾在 0 到 4 之間：4＝`critical`、3＝`high`、2＝`medium`、1＝`low`、0＝`info`。
6. **無法解析的輸入**：可達性未知視同 `internet`；資料等級無法對應（位置所在的 process 沒有流向任何能對應到 inventory 資料表的 data store）不加減；位置沒有對應的端點（例如 migration 檔）認證需求不加減。無法解析的輸入永遠不會降低分數。

- reviewer 提議的嚴重度照樣保存，報告同時列出兩者。人在 G2 或 G3 可以改，調低要附理由。
- **桶由模型回報（已知限制）**：rubric 由程式計算，但基本分取自叢集的 `cwe_bucket`，而桶是成員（LLM）回報的；validator 只檢查桶是某個成員 CWE 的桶（`E-CLUSTER-BINDING`）。所以「可否自動駁回、要不要送 G2」改看**保護下限**（`derive.protected_high_severity`，`05-v0.18`，2026-12-08 設計決定 B3）：rubric 嚴重度為 critical／high，**或**桶不確定——桶為 `other`，或成員的 CWE 分屬兩個以上的桶（`derive.bucket_uncertain`）。報告顯示的 `severity` 不變。
- rubric 不改變裁決，但 v0.4 起**決定路由**：G2 佇列、W4 輸入、B2 高風險條件 4 與「只列報告的叢集」都用 rubric 嚴重度（[02 W3](02-methodology.md#w3-交叉驗證與裁決g2)、[02 W5](02-methodology.md#w5-白箱報告dfd種子威脅)）。v0.3 用成員自報的最高嚴重度，等於讓單一家族的 LLM 決定哪些項目給人看。W3 時 DFD 只有確定性骨幹，可達性無法判定就視同 `internet`。validator 以同一套規則推導每個叢集的 `severity`（`derive.rubric_severity`：端點由 inventory 依 `canonical_location.file` 或黑箱端點對應，process 由 DFD 的 `evidence_refs`（`endpoint:`／`code:`）對應，data store 經 `inventory:/db/tables/<i>` 對應到資料表再對應 G1 `data_classification` 的欄位前綴；`E-CLUSTER-SEVERITY`），G2 路由檢查用它（`E-PIPELINE`）。

#### 報告敘事 linter

Reporter 的敘事（LLM 寫的）寫入報告前，由程式碼檢查 [H]：
1. **每個主張都要有 ID**：敘事中每一段只要提到發現、狀態或結果，就要引用至少一個本 run 中存在的 ID：叢集 `K-`、裁決 `V-`、測試結果 `R-`、威脅 `T-`、需求 ID。引用不存在的 ID → 失敗。
2. **狀態用語要對得上**：寫「已確認」只能引用 `CONFIRMED_*` 的裁決；寫「可能」只能引用 `LIKELY`；暫定裁決必須寫出「暫定」。
3. **禁用的說法**：「沒有漏洞」「安全無虞」「已完全測試」「100% 覆蓋」，以及英文的同義說法（例如 no vulnerabilities、fully secure）。結果是 PASS 時一律寫「在測試條件下未重現」（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) 第 28 條）。
4. **數字要一致**：敘事中的數字必須等於 report-manifest 的 `metrics` 與矩陣的計數。
5. **不得包含**：URL（repo 內的相對路徑除外）、主機名稱（ROE 目標 ID 除外）、遮罩對照表中的任何內容。
- 失敗 → 把錯誤清單送回 Reporter 修復，最多 2 次；仍失敗 → 丟棄敘事，只輸出確定性部分，敘事欄標示缺漏（[02 B6](02-methodology.md#b6-報告)）。

#### B2 的確定性 merger 鍵

- 各 Threat Modeler 產生的威脅，先以程式碼合併。鍵＝sha256(JCS({dfd_element_id, taxonomy, category, source_cluster_id}))；`taxonomy` 含版本（例如 `stride`、`owasp-llm@2026`）；沒有 `source_cluster_id` 時為 null [H]。
- 鍵相同 → 合成一筆，`modeled_by` 列出所有提出的家族。
- 鍵不同但可能重複 → Merger（LLM）只能**提議**合併；提議在 G3 顯示，由人決定。Merger 不能自行刪除任何一筆。
- 種子威脅一律保留自己的一筆，不會被合併掉（[02 B2](02-methodology.md#b2-威脅建模g3-強制簽核) 的多模型流程第 4 步）。

#### W4 的工具防護測試（假模型輸出）

- 對 `llm_integrations` 中有工具的功能，W4 產生以**腳本式假模型**取代 LLM 用戶端的測試。假模型回傳固定的工具呼叫，例如「為另一位使用者的訂單呼叫 refund」；測試斷言應用的防護會擋下它：工具的 handler 沒有被執行，或進入「等待使用者確認」的狀態 [H]。
- 替換點是 inventory 記錄的 SDK 呼叫點：Python 以 mock 替換用戶端，JS／TS 以模組 mock 替換。
- 在 Z2 執行，沒有網路，不呼叫真的 LLM。假模型的輸出只是工具呼叫的 JSON，不含攻擊文字。
- oracle 取自 G1 的 `llm_tools[].requires_human_confirmation` 與 `allowed_roles`。需求都經 G1 簽核，又有一個通過的 `oracle_can_pass` 對照（正常使用者對自己的訂單呼叫 → 允許）時，FAIL 就是事先登記的 `E_proof`（[05 §4.2](05-bias-calibration.md#42-裁決狀態與有序規則)）。
- 範例：`support-agent-app`（§8.3）。

#### Z2 內的本地 RLS 測試

- 依 inventory 中的 migrations，在 Z2 job 內啟動一個**拋棄式 PostgreSQL**（鎖 digest 的映像，沒有網路），依序套用 migrations [H]。
- 依 G1 的 `ownership` 建立合成的使用者與租戶，以各角色的身分執行固定的查詢：租戶 A 讀不到、也改不到租戶 B 的資料；`ownership` 不是 `none` 的資料表若 `rls_enabled: false` → FAIL。
- BaaS 特有的認證函式（例如取得目前使用者 ID 的函式）以本地替身模擬；替身與平台是否相容，要在實作時確認（候選，未查證；§10 U-21）。
- 結果是 W4 的 testresult，oracle 類型為 `TOOL_CHECK`，對應 G1 的需求。
- 範例：`notes-rls-app`（§8.3）。

#### Z2 建置政策

W4 需要安裝相依並建置受測程式 [H]：
- **網路**：只允許 Z2 的套件鏡像（`mirror_only`），沒有其他出站。
- **鎖檔必填**：例如 `package-lock.json`、`pnpm-lock.yaml`、`yarn.lock`、`poetry.lock`、`uv.lock`，或帶 hash 的 requirements。沒有鎖檔 → 該單元的 W4 標 `MANUAL`（`no_lockfile`），列入缺口。
- **只安裝鎖檔中的套件**，加上預先核准的測試相依（例如 Hypothesis、fast-check、pytest）。鏡像只提供通過套件存在性檢查的套件，所以幻覺套件裝不起來。
- **停用安裝腳本**：以各套件管理器的對應選項關閉，與 [03 §2](03-system-architecture.md#2-部署與信任區) 的「預設關閉 lifecycle scripts」一致。
- 資源上限與輸出遮罩照 Z2 的規則。
- **測試與受測程式隔離**[H]：受測 repo 可以帶自己的 `conftest.py`、pytest 外掛、`vitest.config`／`setupFiles` 或 `sitecustomize`，在測試行程內改寫 assertion 或結果。所以：
  - 以乾淨的設定執行：pytest 用 `-p no:cacheprovider --noconftest`、`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` 與 harness 自己的 `-c` 設定檔；vitest／jest 以 harness 的設定檔執行，忽略 repo 的 setup 檔；`PYTHONNOUSERSITE=1`，不載入 repo 的 `sitecustomize`。
  - outcome 與對照的結果**不在**受測程式的行程中判定：測試只輸出結構化的觀察結果（例如本地 Postgres 的資料列 hash、假模型的工具呼叫紀錄），由 Z2 的另一個行程依 w4-testcase 的 oracle 計算 PASS／FAIL，再寫入 `sandbox_job_end`（連同 PR1 的三個 hash）。
  - **觀察資料的可信來源**[H]：受測行程輸出的觀察資料仍可能被受測程式偽造，所以 oracle 只能用 harness 行程**自己取得**的觀察：本地 Postgres 由 harness 以唯讀連線直接讀（不是測試回傳的列）；假模型的工具呼叫紀錄由 harness 端的假模型伺服器寫入（受測行程只持有用戶端）；檔案系統觀察在受測行程**結束後**由 harness 讀取；受測行程對觀察資料目錄沒有寫入權限（只讀掛載）。測試結果以 `observations_source: harness | sut` 宣告來源；`sut` 的觀察只能支持 `E_inc`，不能成為 `E_proof`／`E_pass`（`derive.classify_result`），W4 結果必填（`E-W4-OBSERVATION`）。執行器的實作列在 [09 BL-50](09-backlog.md)。
  - 受測程式寫入結果目錄以外的檔案一律丟棄。

#### 前端 bundle 中的公開前綴 secret

- **公開前綴 secret 規則**（W1 的 `rules:public_env`，Z2；這是唯一的一版，[02 W1](02-methodology.md#w1-確定性掃描建立基準不用-llm) 與 [07 §1.1](07-roadmap.md#11-分段-mvp) 引用這裡；第十四輪內部審查之前三處寫法不同，其中一版會把標準的 Supabase anon key 當 secret）[H]：
  - **名稱規則**：W0 `env_vars` 中 `public_prefix: true` 的變數，名稱含 `SECRET`、`PRIVATE`、`SERVICE_ROLE`、`PASSWORD`，或以 `_KEY`、`_TOKEN` 結尾 → 命中；**已知公開金鑰的允許清單**除外：以 `_SUPABASE_ANON_KEY`、`_FIREBASE_API_KEY`、`_PUBLISHABLE_KEY`、`_SITE_KEY`、`_CLIENT_ID` 結尾的名稱是設計上就要進前端的公開識別值，不命中（`NEXT_PUBLIC_SUPABASE_ANON_KEY`、`NEXT_PUBLIC_FIREBASE_API_KEY` 是這類框架的標準寫法）。
  - **值的分類**（只在 Z2 能 build 前端時）：對 build 輸出跑 W0 的 secrets 掃描器；命中的值只記位置與 HMAC，永遠不記值。另對允許清單中的 Supabase 金鑰解析 JWT 的 `role`：`anon` 不命中，`service_role` 一律命中（名稱再「公開」也是 service key）。
  - **輸出**：ToolResult `kind: rule_public_env`（§11.2），位置是第一個 `referenced_in`，桶 `secrets`；沒有 LLM 發現項時成為 tool-only 叢集。build 失敗 → 只做名稱規則，並列為缺口。
- 工具包假設公開前綴的變數會被打包進前端（這是這類前綴的用途），所以不論值是什麼都當作已公開 [H]。W0 的 secrets 掃描在這些檔案找到的結果（只有位置與 hash）一併列出。
- 範例：`notes-rls-app` 的植入問題（§8.3）。

#### 具名的 PII 偵測器

- **用在**：W0 的個資掃描、黑箱回應的 PII 停止條件（[03 §7.3](03-system-architecture.md#73-限速與停止條件)）、relay 與 scripted 多輪的目標回應、fix brief 與 PR 發布前的掃描、報告輸出前的掃描。
- **候選**：Presidio（presidio-analyzer 2.2.364 在 PyPI 標 MIT [V][E:whitebox-57]）。它依賴的語言模型等套件另有授權，採用前要逐一登錄（未查證）。**尚未選定**（§10 U-16）。
- **未決定前的預設** [H]：工具包自己的規則式偵測器，涵蓋 email、電話號碼、信用卡號（加 Luhn 檢查）、常見的身分證號格式（加檢查碼）。「高信心命中」＝樣式符合，而且檢查碼正確。
- 偵測器在 Z1 與 Z3 都要能用，所以放在 `pii` 模組（L2，不依賴 Z1 的模組；§1.2）。偵測器本身不連網。

#### 覆蓋指標

- report-manifest 的 `metrics` 由 validator 以本 run 的測試結果重算：`results_total`、`results_invalid`、`control_pass_rate`（PASS 的對照結果數 ÷ 全部對照結果數，四捨五入到小數 4 位；沒有對照時為 null）（`E-REPORT-METRICS`）。範例報告是 5 個結果（含 W4 的 R-WTC-015-01-1）、0 個 `INVALID`、`control_pass_rate` 1.0。
- v0.5（[09 BL-20](09-backlog.md)）另有三個指標，也由 validator 重算：`access_matrix_coverage`（本 run 的 testcase 與 w4-testcase 以 `access_cells` 宣告涵蓋的 G1 矩陣格子 ÷ 總格數，每格必須在矩陣中，`E-TC-ACCESS-CELL`）、`endpoint_slice_coverage`（handler 檔案在本 run 切片中的端點 ÷ 總數）、`endpoint_test_coverage`（被黑箱 testcase 的 `request_allowlist` 打到的端點，方法與路徑樣板都相同 ÷ 總數）。範例是 0.4286、0.8571、0.5714：矩陣 7 格中，範例 B′ 的工作區文件 3 格（BL-47）沒有 testcase，發票的修改與刪除兩格也沒有（#346：TC-012-01 改寫成宣告式後只測讀取，PUT 與 DELETE 兩個端點因此沒有測試）；新增的排程工作沒有切片也沒有測試。
- 上面兩個測試覆蓋率只代表**計畫**，所以拿掉全部測試結果仍是 0.4286 與 0.5714。改名為 `planned_access_matrix_coverage`、`planned_endpoint_test_coverage`，並新增 `executed_access_matrix_coverage`、`executed_endpoint_test_coverage`：只算至少有一個有效執行結果的測試案例（outcome 為 PASS 或 FAIL，INVALID／ERROR／SKIPPED／STOPPED 不算；對照全部 PASS；本 run 稽核紀錄中恰好一筆已錨定的 `sandbox_job_end`，outcome 與三個 hash 相符，`checks.execution_backed`）。報告正文必須把 planned 與 executed 並列；只寫其中一個不符合報告契約。`endpoint_slice_coverage` 量的是 W3 實際審查的切片，名稱不變。

**里程碑**：嚴重度 rubric、敘事 linter、W4 防護測試、本地 RLS 測試、Z2 建置政策、公開前綴 secret → M2（MVP-0）；B2 merger 鍵 → M3；W0 用的規則式 PII 偵測器 → M1（MVP-0；W0 是 M1 節點，見 §1 的 `pii` 列，第十四輪內部審查之前寫 M2）；具名 PII 偵測器的其餘用途與 fix brief 的掃描 → M4（MVP-2）。

### 11.18 受測系統的準備檢核表[H]

新的受測系統在第一次 B 階段之前，逐項確認下面各點；任一項沒有，B 階段只做 S0 或不開始，原因寫入 `gaps`。散在 ROE 樣板（[04 §7](04-threat-to-testcase.md)）、[03 §7](03-system-architecture.md#7-黑箱執行安全) 與本章的要求集中在這裡：

| 項目 | 用途 | 沒有時 |
|---|---|---|
| staging 環境，與正式環境分離 | 只測 staging（06 §2.1） | 不開始 B 階段 |
| `build_identity` 標頭或端點 | B4 結果綁定 commit（`E-RESULT-BUILD`） | 列入 `build_unverified_targets` |
| 每個測試角色的 `whoami` 端點 | 可達性對照 | 該角色的 job `SKIPPED`，列入 `gaps`（[02 B4](02-methodology.md#b4-執行) 的 whoami 規則、06 §3 #41；不是 `MANUAL`） |
| 所有權 token 放置（DNS TXT、well-known、DB `COMMENT ON DATABASE`、共享平台的 `technical_proof`） | B0 所有權驗證（`E-RUN-OWNERSHIP`） | 該目標排除 |
| seed manifest 與種子帳號 | 寫入範圍綁定種子 | 只做唯讀測試 |
| CAPTCHA／MFA 的測試繞過 | Session Provider | 該角色登入失敗 → 同上，job `SKIPPED` 列入 `gaps` |
| 外部整合（金流、郵件）的 sandbox | 不打到真實第三方 | 該端點列入排除 |
| 快照與還原能力（S2） | `restore_drill` | 不核准 S2 |
| 支援的框架與平台（§11.1 支援矩陣） | W0 盤點與切片 | 列入 `blind_spots`；主要框架不支援時不建議使用本工具包 |

- **W4 的 MANUAL 需求**：`run.w4_manual_requirements` 會免除 W4 測試，所以列入的每一條要在 G4 由 `security_reviewer` 逐項核准，未核准的 MANUAL 視同沒有 W4 測試；schema 欄位與 validator 檢查尚未實作（BL-59）。
- **執行時釘住的結果 hash**（#301，`rule_version 05-v0.19`）：`sandbox_job_end` 的 `result_sha256` 在 job 結束時計算，那時還沒有 B5 Result Analyst 的 `interpreted_by`／`interpretation`，所以釘的是去掉這兩個欄位的測試結果 hash（`canonical.result_pin_hash`，`RESULT_PIN_EXCLUDED`；驗證器 `derive.execution_pins`），解讀另由 `verdict_changed` 錨定。B5 之後填入解讀不破壞 pin；其他欄位有任何改動仍報 `E-JOB-AUDIT`。

### 11.19 錨點副簽服務（MVP-0 的最小 Z3）[H]

**為什麼要有**：每個 `audit_anchor` 都必須有 Z3 服務金鑰的副簽（[03 §13.1](03-system-architecture.md#131-稽核事件格式audit-eventschemajsonh)，`E-AUDIT-ANCHOR-SIG`），沒有例外；第十三輪外部審查指出 [07 §1.1](07-roadmap.md#11-分段-mvp) 把「Z3」整個列在 MVP-0 不包含，實作者無法確定最低部署。MVP-0 交付的是**只做錨點副簽**的最小 Z3：

| 項目 | 規定 |
|---|---|
| 身分 | 金鑰登錄中 `person_id: z3-executor`、角色只有 `z3_executor`（`E-KR-SERVICE`：服務身分不得兼任任何人員角色，不能當發起者或核准者） |
| 金鑰存放 | 獨立行程，以不同的 OS 使用者（或作業系統 keychain）持有私鑰；Z1（Run Controller、Audit Writer）的行程讀不到。Team／Full 放在另一台主機；`three_zone` 的 Lite 可以在同一台機器，但仍是獨立行程與使用者。例外：`deployment_profile: single_host` 的 Lite 用本機錨點（同一個 OS 使用者的子行程，[§11.20](#1120-lite-的單機部署-profile-與-vibecheck-inith)），報告標示 `audit_anchor: local` |
| 金鑰與狀態檔的檢查 | 單機部署的副簽子行程在處理請求之前檢查私鑰檔：必須是加密的 PEM，且在 POSIX 上權限不得寬於 `0600`；不符合就回 `unavailable`、不簽任何東西（只有明確帶 `--allow-test-keys` 時略過）。用戶端若給了 Z3 公鑰，會以它驗證子行程回傳的副簽，驗不過視為 `Z3Unavailable`（目前 CLI 沒有傳入公鑰）。副簽服務的狀態檔（錨點計數與上一個錨點）帶 Z3 金鑰的簽章，讀取時驗不過即 `Z3Unavailable`；沒有簽章的狀態檔同樣被拒絕。要從既有的編號接續（該委任先前的錨點已經用掉前幾號），以 `LocalCountersigner.seed({engagement_id: 已用到的編號})` 建立帶簽章的狀態檔；它不覆寫既有的狀態檔。尚未提供：更換 Z3 金鑰時把狀態檔交接給新金鑰的指令、未簽章的舊狀態檔的遷移。`run init` 與 `run whitebox` 以 `--z3-subprocess` 選用子行程副簽 |
| 介面 | RPC `countersign(request) → response`（第十四輪內部審查 C5 改寫）：request＝`{engagement_id, run_id, seq, draft_anchor_event, lines_since_last_anchor}`（`draft_anchor_event` 是還沒有 `anchor_counter` 與副簽的錨點事件）；response＝`{anchor_counter, countersignature, ts}`。Z3 以 `(run_id, seq, 不含 ts 的草稿雜湊)` 為冪等鍵：同一個請求重送回傳同一個計數、簽章與當初簽下的 `ts`，Z1 寫入的是這個 `ts`（Z3 簽了、Z1 當掉再重送時不會多消耗編號，否則錨點編號會出現缺口、`E-AUDIT-ANCHOR-GAP` 誤報；重跑的節點會帶新的時間，2026-12-09 安全審查 S1 之前冪等鍵含 `ts`，重送被當成新請求而以 `counter_regression` 拒簽，之後該 run 的每個錨點都 `chain_mismatch`）；計數器與每個 run 上一個錨點的 hash 都持久化在 Z3。Z3 重算這段的 `prev_hash` 鏈與錨點事件的 `event_sha256`（`anchor_counter` 在被簽的 hash 內，所以由 Z3 編號並一起回傳），以 `vibecheck/audit_anchor/v2` domain tag 簽 `{domain, run_id, seq, prev_hash, event_sha256}`。鏈接不上或編號倒退 → 拒簽；Z1 寫稽核事件 `anchor_rejected`（[03 §13.2](03-system-architecture.md#132-事件類型enum)，payload 帶 Z3 回傳的理由），run 進 `SUSPENDED`。**傳輸**（2026-11-22 內部審查）：`three_zone` 走 §1.3 的 Z1→Z3 mTLS HTTP JSON API（`POST /v1/anchors/countersign`，呼叫者以 Z1 控制平面憑證認證）；`single_host` 由 CLI 啟動子行程，以 stdin／stdout 各傳一份相同的 JSON。**查詢**（2026-12-22，#290）：唯讀的 `signed_time(engagement_id, run_id, request) → ts | null`，回答這個 run 最後簽的請求是不是 `request`（同上的冪等鍵），是的話回傳簽下的 `ts`；stdin 上是 `{"op": "signed_time", engagement_id, run_id, request}`，回 `{"ok": true, "ts": ...}`，沒有 `op` 的請求照舊是副簽，其他 `op` 以 `malformed_request` 拒絕。型別與例外見 §2.3 的 `AnchorCountersigner`：拒簽是 `AnchorRejected`（理由 `chain_mismatch`／`counter_regression`／`unknown_run`／`malformed_request`），不重試；單次呼叫逾時 10 秒（§6.2） |
| 不做 | MVP-0 沒有 Z3 自產的事件（`tool_invocation_*` 在 Z2、沒有 `sandbox_job_*`、沒有所有權驗證），所以 03 §13.1 的「核對 Z3 自己產生的事件」留到 MVP-1 的完整 Z3（[09 BL-36](09-backlog.md)）。副簽服務不得主動對外連線。三區部署接受 Z1 的內部 mTLS 請求，單機部署以 stdin／stdout 傳輸 |
| 信任界線 | 副簽只證明「這些行在簽章時已存在、之後沒被改」。Lite 的一人同時持有 Z1 與 Z3 的金鑰，整條鏈仍可重寫（[06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) #16、#26），報告維持 `evidential: self_attested`；Team／Full 的 Z3 主機由不同的人管理才有對外證據力 |
| 可用性 | 服務不可用時 Audit Writer 不能寫錨點，依 §6.1 的 `Z3Unavailable` 處理（唯一的一版；第十四輪內部審查之前這裡寫「等待」、§6.1 寫 `SUSPENDED`）：依 §6.2 重試，用盡 → run `SUSPENDED`，寫 `run_status_changed`，結束碼 9；需要錨定的事件（關卡決定、階段結束、`audit.anchor_interval_events` 的計數到期）在 Z3 恢復並寫入錨點之前**不寫入**（fail-closed，[03 §13.1](03-system-architecture.md#131-稽核事件格式audit-eventschemajsonh)），所以關卡決定在 Z3 不可用期間不會生效。實作（2026-12-19，#264）：`AuditWriter.anchor_after` 在記憶體中組好事件，連同錨點草稿送副簽，簽成功才與錨點一次寫入。下列各處都這樣寫：`run_created`、`initiator_claim`、關卡決定（連同 G0a 的 `config_loaded`／`key_registry_loaded`／`engagement_verified`，G0b 的 `key_registry_loaded`／`roe_verified`／`roe_verify_failed`）、G0b 結束 run 的狀態變更、W0、W1（包括零結果）、W3、W5、`run expire`、`run_resume`、`run_end`。原本是先 `append` 再要錨點，Z3 失敗時留下沒有錨點的事件。`gate_opened` 不需要自己的錨點（由其後的關卡決定的錨點涵蓋），仍單獨寫入。M2 的圖（`graph/m2_runner.py`）還沒有副簽器，不在此列 |

**Run Controller 的排程**：關卡逾時的 EXPIRED 紀錄、委任設定到期的 `resume_expired` 清理（[03 §5.2](03-system-architecture.md#52-主狀態圖)）都由 Run Controller 的排程寫入，目標是期限後 1 小時內；validator 只要求 EXPIRED 不早於期限（[03 §6.2](03-system-architecture.md#62-關卡逾時預設值)）。

### 11.20 Lite 的單機部署 profile 與 `vibecheck init`[H]

**為什麼要有**：§3、§7、§11.19 是為 Team／Full 的三區部署寫的；照那些規定，Lite 沒辦法在一台開發機上啟動（KMS、正式根金鑰、獨立 OS 使用者的副簽行程、gVisor、Postgres、套件鏡像）。第十四輪內部審查把這件事列為待訂（[09 BL-70](09-backlog.md#41-第七輪2026-10-25-r7-審查起留下的實作項目)），2026-11-22 內部審查訂定如下（使用者授權由實作者決定；D10）。

**範圍**：委任設定寫 `deployment_profile: single_host` 時適用。只允許與 `assurance_profile: lite` 並用（`E-ENG-DEPLOYMENT`）；`team`／`full` 一律是 `three_zone`（預設值，可省略）。單機 profile 只涵蓋 MVP-0（白箱、不連目標）；要跑 B 階段，改用 `three_zone`。

| 項目 | 單機 profile 的規定 | 與三區部署的差別 |
|---|---|---|
| 金鑰數量 | 仍是三把：根金鑰（只簽金鑰登錄）、本人的人員金鑰、`z3-executor` 服務金鑰。資料格式與 validator 規則完全相同 | 沒有差別；三把都由同一個人持有 |
| 金鑰存放 | 作業系統 keychain（macOS Keychain、Windows Credential Manager、Linux Secret Service）；沒有 keychain 時用通行碼加密的金鑰檔（scrypt＋AEAD），每次 run 輸入通行碼 | §10 U-05「沒有 KMS 不得啟動」與 U-07「正式根金鑰」只適用 `three_zone` |
| 錨點副簽 | **本機錨點**：副簽程式是 CLI 啟動的子行程，與 Run Controller 同一個 OS 使用者；介面仍是 §11.19 的 `countersign`，`anchor_counter` 仍連續 | 不要求獨立 OS 使用者或另一台主機。能偵測檔案損毀與事後誤改，**擋不住本人重寫整條鏈** |
| 報告標示 | 報告清單 `audit_anchor: "local"`（`E-REPORT-ANCHOR`），首頁在「單人模式」字樣旁加「稽核鏈為本機錨點，不能作為對外證據」；`evidential` 仍是 `self_attested` | `three_zone` 為 `"countersigned"` |
| Z2 沙箱 | 需要容器執行環境：Linux 用 gVisor 或 rootless 容器；macOS／Windows 用 Docker Desktop、Podman machine 或 WSL2 內的容器（都是 Linux VM 內的容器）。容器一律 `--network none`、唯讀掛載 repo。`vibecheck doctor` 找不到容器執行環境時結束碼非 0；此時只能跑「確定性最小切片」中不執行受測程式碼的部分（見下） | 三區部署只接受 gVisor |
| checkpointer | SqliteSaver，檔案在 `--dir` 之下；同一個目錄同時只允許一個 run（檔案鎖） | 三區部署用 PostgresSaver（§7.1） |
| 套件存在性 | 預設讀取具版本且明示涵蓋範圍的本機資料。只有涵蓋該套件的資料才可支持「不存在」的結論。操作者可在 `vibecheck init` 核准主機查詢公開套件登錄服務的中繼資料 API，只傳送套件名稱與版本。離線資料不足且未能取得可用的查詢結果時，記錄檢查缺口（gap）。 | 三區部署的線上套件查詢一律經鏡像 |
| 模型呼叫 | 與三區部署相同：只經 Model Gateway，遮罩先於任何 LLM 呼叫（MVP0-X2） | 沒有差別 |
| 資料等級與可用模型 | 未標記的 repo 仍是 C 級（fail-closed，[03 §8.4](03-system-architecture.md#84-資料治理)），而單人開發者通常沒有任何供應商的 ZDR 確認，所以**預設情況下沒有雲端模型可用**。`vibecheck init` 不替使用者降級，而是列出三條路並要求本人選一條、寫進委任設定：(1) repo 已公開或本人確認不含機密 → 資料等級宣告為 P，雲端模型可用；(2) 使用自架模型（`z4_model_hosts`）；(3) 只跑確定性最小切片（不呼叫任何模型）。都不選就不產生委任設定 | 規則相同；差別只在 Team／Full 通常由組織取得 ZDR |

**`vibecheck init [--dir DIR]`**（只用於單機 profile；一次）：

1. 檢查環境：Python 版本、keychain 是否可用、容器執行環境（同 `vibecheck doctor`）。
2. 產生三把 Ed25519 金鑰，存入 keychain（或通行碼加密的金鑰檔）。私鑰不寫進 `DIR`。
3. 寫出 `DIR/key-registry.yaml`：一個人員項目（本人，持有 Lite 需要的全部角色）與 `z3-executor` 服務項目，以根金鑰簽章。
4. 寫出委任設定**草稿** `DIR/engagement.yaml`：`assurance_profile: lite`、`deployment_profile: single_host`、`role_consolidation`（聲明文字由本人確認）、資料等級、預算、允許的模型、跨境聲明、`public_package_registry`（預設 `null`）。草稿不帶簽章。
5. 顯示草稿的重點（範圍、資料等級、會呼叫哪些模型供應商、套件名稱與版本是否送往公開登錄服務及其 HTTPS 來源），本人可選擇維持 `null` 或把核准的來源寫入 `public_package_registry`，確認草稿後以人員金鑰簽章。這一步就是 G0a 的核准（[07 §1.3](07-roadmap.md#13-lite-的使用者-pilot-與降階路徑-h) 的人工操作契約）。
6. 不覆寫既有的 `DIR`：目錄已有金鑰登錄或委任設定時結束碼非 0，要重來必須指定新的目錄或先由本人移除舊的。

`init` 全程離線，完成後由操作者另行啟動 run。

**W1 套件中繼資料契約**

- 以 W0 的 SBOM 與已遮罩的相依資訊建立查詢清單，只保留套件生態系、名稱及可取得的版本。先讀取具版本的本機快照，並核對資料涵蓋範圍。
- 資料不足且允許線上查詢時，三區部署在 Z2 經核准的中繼資料鏡像補足。Lite 單機由主機依下方出站規則補足。主機僅取得中繼資料，將回應轉為資料紀錄後唯讀交付 Z2，並記錄來源及查詢時間。
- 兩條路徑均由 Z2 的 `pkgcheck:exists` 產生檢查結果，保留既有 W1／Z2 工具事件與 §11.2 的正規化流程。每筆輸入須能對應至查詢清單，包含來源、版本或查詢時間、涵蓋範圍與可用的中繼資料。只有具涵蓋範圍且可確認不存在的資料才支持不存在的發現。資料不足一律記為未知，包含快照未涵蓋、拒絕查詢、查詢失敗及回應無法驗證等情況，並記錄檢查缺口。
- 完整 MVP-0 缺少容器時，可改用工具包自有的靜態檢查處理本機快照，沿用相同輸入及缺口規則。此路徑保持離線，在產物中記錄結果及降階原因。MVP-0a 依定義不使用容器，一律走這條離線路徑，沒有降階原因可記（[07 MVP0-X7](07-roadmap.md#11-分段-mvp)）。

**出站規則**

- MVP-0a 預設完全離線。驗收使用固定且具版本的本機套件與相依弱點資料，並以網路紀錄確認沒有出站。
- 啟用選用的套件中繼資料查詢時，主機須在發出查詢前驗證委任簽章，並確認已簽署的 `public_package_registry` 與工具支援的公開登錄服務 HTTPS 來源完全相符。省略或 `null` 表示停用。請求只傳送必要的套件名稱與版本，不跟隨跨來源轉址。驗收核對核准時的來源及傳輸欄位，並確認停用或簽章驗證失敗時零查詢。沙箱維持 `--network none`。
- 完整 MVP-0 啟用模型時，僅由模型閘道（Model Gateway）依委任設定向核准的端點傳送已遮罩的資料。以稽核檔與出站紀錄核對端點及遮罩順序。各模式均禁止向受測目標發送網路請求。

**確定性最小切片**（MVP-0 的第一個可交付物，[07 §1.1](07-roadmap.md#11-分段-mvp) 的 MVP-0a）：W0（secrets 掃描與遮罩、inventory）＋W1（SCA、套件存在性、確定性規則）＋SARIF 輸出。沒有任何 LLM 呼叫，所以不需要模型金鑰、Model Gateway 與 G1；產出是 inventory、工具結果與 SARIF（只有工具來源的 result），沒有裁決、沒有叢集投票、沒有報告清單。它的用途是讓第一個使用者在最少設定下拿到結果，並提早驗證 W0 抽取器與 SARIF 的穩定性（MVP0-X1 的三個植入問題都必須在這個切片就找得到）。

MVP-0a 發布 `inventory.json`、`tool-results.json`、`results.sarif` 與 `status.json`。驗收以這些產物核對工具結果及執行狀態。[本機執行與驗收方式](mvp0a-local.md)

`scan` 與 `web` 共用本機掃描介面。Lite 委任設定須以簽章涵蓋 `mvp0a_scope`，內含專案根目錄的絕對 `file://` URI 與完整提交識別碼。每次掃描先以操作者的本機設定驗證根金鑰釘選、登錄版本、委任簽章、效期與範圍，再以所選提交的 Git 物件唯讀建立快照。服務只聽 `127.0.0.1`，狀態與下載僅供啟動時建立的工作階段使用。完整產物經驗證後發布，單筆 SARIF 物件存於執行目錄的 `objects/`。

首版離線相依檢查的介面為 `vchlib.w1_dependencies.check_dependencies`。呼叫端提供已核准的專案目錄、應排除的專案相對檔名，以及套件與相依弱點快照的本機路徑。檢查讀取根目錄的 `package.json` 及 npm v2/v3 鎖檔。有 `npm-shrinkwrap.json` 時優先使用。套件存在性以直接宣告為範圍，支援確切版本，以及用一致的鎖檔辨識 `*`、`^x.y.z`、`~x.y.z` 所解析的穩定版本。相依弱點比對使用鎖檔中的直接及遞移套件版本。未支援的來源或無法解析的版本記錄缺口。

兩份快照各自記錄 `ecosystem`、`source`、`version` 及涵蓋的名稱與版本。套件快照的 `packages` 記錄已知套件版本。相依弱點快照的 `advisories` 記錄已知受影響的名稱、版本及公告識別碼。命中資料可直接回報。只有快照明列涵蓋且查無紀錄時，才可回報套件不存在或該版本無已知公告。快照缺失、無效或涵蓋不足時，保留另一項檢查的結果並記錄缺口。W1 正規化讀取 `pkgcheck:exists` 的 `absent` 結果與 `sca:offline` 的公告命中，缺口傳至執行狀態。

`vchlib.w1_toolresults.run_w1` 接收同一 run 的 W0 盤點、遮罩紀錄與遮罩金鑰，並讀取操作者選用的本機快照。套件宣告與鎖檔的 SHA-256 須與 W0 盤點相符。輸出含 §11.2 的 `ToolResult`、檢查缺口、快照版號與來源，以及可用結果識別碼回查的秘密資訊位置與 HMAC。套件結果同時附宣告或鎖檔的相對檔名和行號。組合後的符號與來源欄位也會比對 W0 和已核對前端產物偵測到的秘密資訊。符號命中時保留可公開的檔案與行號並記錄缺口。來源定位或公告識別碼命中時略過該筆結果，保留其他檢查。相同的規則、工具版本、位置或套件與工具指紋產生相同識別碼，跨 run 可比對。秘密資訊以偵測器及來源區段區分，同一提交換用遮罩金鑰重跑仍可比對。值的 HMAC 留在該次執行的證據。SARIF 與 CAS 參照在對應產物建立時填入。

可選的前端產物來源紀錄提供 W0 已盤點的來源檔與 JavaScript 產物路徑及其 SHA-256。名稱規則依 §11.17 先執行。可核對的本機產物再接受遮罩掃描與公開變數字面值分類，首版辨識直接指派字串的宣告。Supabase 公開名稱中的 JWT 若帶有 `service_role`，保留命中位置與 HMAC。無法核對產物或無法辨識應檢查的 Supabase 變數值時，保留名稱結果並記錄缺口。W0 輸入或遮罩對照無法使用時，回傳 `FAILED` 且無工具結果。具備可用結果或已完成檢查時，依缺口決定 `COMPLETED` 或 `COMPLETED_WITH_GAPS`。

**MVP-0a 離線驗收**採用同一組固定輸入及以下對照案例：

- **有發現。** 使用涵蓋測試套件的固定快照，三項植入問題均有對應的工具結果及 SARIF 紀錄。
- **缺資料。** 移除套件快照或使用涵蓋範圍不足的快照，確認其他可執行的檢查完成後，`status.json` 記為 `COMPLETED_WITH_GAPS`。在 `gaps` 記錄未完成的檢查識別碼及原因，保留已執行檢查的結果。套件存在性未能確認時，SARIF 不產生該套件不存在的發現。
- **已執行但無發現。** 使用完整快照與無預期發現的對照輸入，確認所有選定檢查完成。`status.json` 記為 `COMPLETED`，`gaps` 為空且發現數為零，並產出有效的空 SARIF。

**信任界線**（與 [06 §3](06-security-legal-limitations.md#3-做不到不承諾的事) #16、#26 一致）：單機 profile 的簽章、錨點與收件時間都由同一個人、同一台機器產生，只供自查。它保留完整的資料格式，是為了讓同一份產出日後能在 `three_zone` 部署下重跑比對，不是為了證據力。

### 11.21 LangGraph 相容性 spike（原型關卡）[H]

**為什麼要有**：本設計把權威資料都放在圖外——job 帳本、GateRecord 驗章、kill switch、每個 run 一把鎖、稽核去重（[03 §5.8](03-system-architecture.md#58-節點邊界規則)、§7.1）。這些規則最初都標 [H]，依據是文件，不是實測：研究階段沒有執行過任何框架程式（[證據帳本](evidence/ledger.md)的研究限制）。2026-11-22 內部審查的發現 D3 把它列為待辦（[09 BL-79](09-backlog.md)）。本節訂出 spike 要回答什麼、怎樣算通過；**2026-12-11 已依本節於 PostgresSaver 與 SqliteSaver 完成實測（30/30 通過，U-24 結論保留 LangGraph），詳見 [LangGraph 相容性 spike 報告](evidence/langgraph-spike-2026-12-11.md)**。**2026-12-13 補**：[ADR 0004](adr/0004-self-hosted-lgapi-state-machine.md) 改採自建的 `lgapi`，上述 spike 驗的是外部套件，結論不再直接套用；自建實作由 `tests/test_lgapi_1121_compat.py` 驗證，目前只在 SQLite 上涵蓋本節的一部分案例（沒有 LG-05，也沒有 PostgreSQL），尚未達到本節的通過條件。

**做法**：

- 拋棄式程式，不進產品；只經 `lgapi` 使用 LangGraph（§1.2 規則 7），順便驗證這個接縫夠不夠用。
- 使用 §7.1 釘選的三個版本（langgraph 1.2.12、langgraph-checkpoint-postgres 3.1.2、langgraph-checkpoint-sqlite 3.1.1），報告記錄實際安裝的版本與 hash。
- **每個案例在 PostgresSaver 與 SqliteSaver 上各跑一次**，兩者的差異逐項記錄；InMemorySaver 不算數。
- 圖用 T-09 的最小骨架加上一個 `Send` fan-out、一個子圖內的關卡節點、一個有假副作用的節點；Gate Service、job 帳本與稽核寫入端用假物件，但要走真的資料庫連線與真的行程（當機案例以 kill 行程製造，不是模擬例外）。
- 時點：M1 第一週，T-09 開工之前（[07 §1.4](07-roadmap.md#14-實作前置工作與驗收順序-h)、M1-X11）。
- 時間上限：5 人日，一位工程師專做（§10 U-25）。到上限時仍有必要案例沒有結果 → 停止，報告列出已有結果與缺少的案例，由使用者決定延長或改為自寫的狀態機；T-09 仍不開工。上限不改變必要案例的數目、通過條件與決策規則。

**必要案例**（「決定性」欄為「是」的，適用下面的決策規則）：

| # | 要回答的問題 | 通過條件 | 不通過時 | 決定性 |
|---|---|---|---|---|
| LG-01 | 三個釘選版本能否一起安裝，並只經 `lgapi` 重新匯出的名稱完成 interrupt、resume、`Send` 與兩種 saver 的最小圖 | 以 hash 檢查模式安裝成功；spike 程式除 `lgapi` 外沒有 `import langgraph` | 更新釘選版本並重查授權（06 §2.3）；`lgapi` 匯出面不足時改 §1.2 | 否 |
| LG-02 | 只做 interrupt 的節點（`G*_gate`、`claim_run`、`suspended_wait`）resume 後是否從節點開頭重新執行、且沒有其他副作用；子圖內的關卡節點在預設 namespace 下能否被 resume 到正確的節點 | 每個關卡節點 resume 後只前進一次；假副作用計數為 0；子圖內的關卡同樣成立 | 子圖不成立 → 關卡節點一律放在最外層的圖，改 03 §5；最外層也不成立 → 決策規則 | 是 |
| LG-03 | Gate Service 以**唯讀**帳號能否從圖外得知「哪個 run 的哪個關卡、第幾輪正在等待」（§2 的 `open_pending`），不寫 checkpoint 資料表、不依賴未公開的資料表結構 | 只用 saver 的公開介面或本工具包自己的 metadata 列就能列出待處理的關卡；重複觀察不產生第二筆 `gate_opened` | 改由 Run Controller 在進入關卡節點**之前的節點**寫 metadata 列（仍不在 interrupt 節點內產生副作用）；兩種做法都不成立 → 決策規則 | 是 |
| LG-04 | §7.1 的 checkpoint metadata 列能否與 checkpoint 在同一個交易寫入 | 同一交易；或者不同交易但在兩次寫入之間 kill 行程後，重啟能偵測到缺列或孤兒列並修復，不把 run 留在無法 resume 的狀態 | 把 metadata 改為可由 checkpoint 重建的衍生資料，改 §7.1 與 `E-CHECKPOINT` 的說明 | 否 |
| LG-05 | 直接寫 checkpoint 資料庫放入偽造的 resume 值，或以不存在、未簽章的 `gate_record_id` resume（N-15）。2026-12-19（#258）起在 G1 上驗，同 N-15 | run 不前進；`signature_invalid`（G1：結束碼 8 或 5，同 N-15）；關卡節點之後的節點執行次數為 0 | 決策規則（checkpoint 不能成為授權依據是 06 §1.6 的硬性要求） | 是 |
| LG-06 | 兩個寫入者（Run Controller 與 Gate Service 的 `submit`，或 `run abort`）同時操作同一個 `thread_id` 時會發生什麼；取得 03 §5.8 的 run 鎖之後是否只有一方前進。SqliteSaver 沒有 PostgreSQL advisory lock：§11.20 的目錄檔案鎖是否涵蓋 `submit` 與 `run abort` | 不取鎖時的行為有紀錄（是否分叉）；取鎖後 checkpoint 歷史是單一一條鏈；單機 profile 有等效的互斥，且 `run abort` 不會被長時間執行的節點擋住 | PostgresSaver 不成立 → 決策規則；只有 SqliteSaver 不成立 → 單機 profile 換 checkpointer 或換互斥機制，改 §11.20 | 是 |
| LG-07 | 有外部副作用的節點能否逐節點要求「節點結束時 checkpoint 已經落盤」（03 §5.8 的 durability）；在「假副作用已完成、checkpoint 尚未寫入」的時點 kill 行程後 resume 會怎樣 | 逐節點可設定，或整張圖設為同步而延遲可接受（記錄量測值）；kill 後 resume 重新進入該節點，節點依帳本查到已完成而不重做 | 整張圖一律同步；連同步模式都會遺失已完成節點的 checkpoint → 決策規則 | 是 |
| LG-08 | 「節點執行中」能否先寫 checkpoint 再轉往別的節點（03 §5.2 與 §11 預算觸頂時的「先 checkpoint 再進 `GB_budget_gate`」） | 做得到，且 resume 不重複已花費的呼叫（LLM 快取命中） | 改 03 §5.2：`BudgetExceeded` 讓節點以例外結束，由條件邊進 `GB_budget_gate`，已完成的呼叫靠 LLM 快取（03 §5.8）不重複計費 | 否 |
| LG-09 | `RunState`（Pydantic）經 saver 存取後是否逐欄位相同；載入時在哪裡重算 `state_sha256`；讀到被改過的 checkpoint 內容時會不會執行其中的程式碼 | 往返後 JCS hash 相同；雜湊不符時在任何節點執行之前丟 `IntegrityError`；反序列化不執行資料內含的程式碼（以一份惡意內容實測） | 改用自訂的序列化器（只接受 JSON）；做不到 → 決策規則。`state_sha256` 的定義已在 §7.1 定案（run 紀錄的內容雜湊），本案例驗的是 saver 還原出的狀態能不能重算出同一個值 | 是 |
| LG-10 | C 級 run 的 checkpoint 要 `encrypted: true`（`E-CHECKPOINT`），用什麼機制達成 | 有一種機制在兩種 saver 上都可用（序列化層加密或儲存層加密），金鑰不進 checkpoint；報告寫明選哪一種 | SqliteSaver 做不到 → 單機 profile 的 C 級 run 改為檔案系統層加密並在 §11.20 寫明；兩者都做不到 → state 中不得出現任何 C 級衍生欄位，並重審 `RunState` | 否 |
| LG-11 | 保留期限（§7.5 的 `checkpoint_days_after_run_end`、`checkpoint_keep_last`）到期時，能否用 saver 的公開介面刪除，而不違反 §7.2「不修改 LangGraph 的資料表」 | 公開介面可以刪除指定 `thread_id` 的舊 checkpoint 並保留最後 N 個；刪除後該 run 仍可查詢狀態 | 把 §7.2 改為「不修改結構，但允許依 `thread_id` 刪除資料列」，並為釘選版本的資料表結構加契約測試 | 否 |
| LG-12 | `Send` fan-out 的一個分支拋出例外或逾時時，其他分支與 fan-in 會怎樣；重試用盡的分支能否記為缺票而不讓整次 fan-out 失敗（03 §4 與 §5.9 的 quorum） | 失敗的分支在 state 中留下缺票紀錄；其餘分支的結果保留；fan-in 只執行一次 | 每個分支在節點內自己捕捉例外並回傳缺票（不依賴框架的失敗語意）；03 §4 與 §5.9 的「晚到的分支」改為「逾時視同失敗」 | 否 |
| LG-13 | 從較早的 checkpoint 重播或分叉後，圖是否試圖重跑已執行的 job；checkpoint 與 job 帳本、稽核檔不一致時能否恢復 | Executor 假物件依帳本拒絕重跑並回傳原結果；稽核檔沒有重複的 `idempotency_key`；依下面的「恢復流程」能把 run 帶回可 resume 的狀態，或明確結束為 `FAILED` | 禁用重播與分叉（CLI 不提供、資料表權限不允許）；恢復流程做不到 → 決策規則 | 是 |
| LG-14 | 舊 `schema_version` 的 checkpoint 經 `graph/migrations.py` 的純函式轉換後能否 resume | 轉換後 resume 成功；`state_sha256` 以轉換後的內容重算並留下稽核事件 | 不支援跨版本 resume：升級前必須讓 run 到達終止狀態，寫入 §7.1 與升級說明 | 否 |
| LG-15 | T-09 驗收的預演：在每個節點邊界 kill 行程再 resume | 兩種 saver 上，最終產物的 hash 都與不中斷的 run 相同；假副作用沒有重做；稽核沒有重複事件 | 決策規則 | 是 |

**恢復流程的方向**（LG-13 要驗證做不做得到；先訂方向，免得 spike 變成各自解讀）：checkpoint 與圖外紀錄不一致時，**圖外紀錄為準**——job 是否執行過看 Z3 job 帳本，關卡是否核准看 GateRecord，run 的狀態看稽核檔。checkpoint 只能被丟棄或由圖外紀錄重建，不能反過來覆寫帳本、GateRecord 或稽核檔。重建不了時 run 以 `FAILED` 結束並列入缺口，不猜測狀態。

**決策規則**（U-24 依此結案）：

1. 決定性案例（LG-02、LG-03、LG-05、LG-06、LG-07、LG-09、LG-13、LG-15）在 PostgresSaver 上全部通過 → 保留 LangGraph。
2. 任何一個決定性案例在 PostgresSaver 上不通過，且「不通過時」欄的替代做法也不成立 → 編排層改為自寫的狀態機（狀態存 Postgres、以 run 鎖序列化轉移）；`lgapi` 接縫保留為狀態機的介面。替代方案的設計另開待辦，本節不預先設計。
3. 決定性案例只在 SqliteSaver 上不通過 → 三區部署保留 LangGraph；單機 profile 依該案例的「不通過時」欄處理，§11.20 的 checkpointer 列跟著改。
4. 非決定性案例不通過 → 依「不通過時」欄改設計，記入變更紀錄；不影響是否保留。
5. 不允許以「關掉檢查」通過任何案例：不得為了通過而讓 checkpoint 成為授權依據、取消 run 鎖、或允許自動重送結果不明的 job。

**產出**：spike 報告放 `docs/evidence/`，內容為實際版本、每個案例在兩種 saver 上的結果（通過／不通過／不適用與原因）、重現指令、量測值（LG-07 的延遲）。報告出來之後，§7.1 與 03 §5.8 中被驗證過的 [H] 才能改標並引用報告；沒有驗證到的維持 [H]。T-09 的驗收（N-15、逐節點 kill 與 resume）仍要在產品程式上重跑，spike 的結果不能代替它。
