# 變更紀錄

格式參考 [Keep a Changelog](https://keepachangelog.com/)；版本是設計文件的版本，不是軟體發行版本。

**版本規則**（v0.7 補，審查 r8）：設計文件版本（v0.x）只在整套文件重寫或合併分支時升；裁決規則版本（`rule_version 05-v0.x`，`vchlib.adjudicate.RULE_VERSION`）在任何改變裁決語意的變更時升，與文件版本無關；程式與 schema 註解中的「v0.7」指第八、九輪審查這一批變更（第九輪的註解另標 review r9）。目前：設計文件 v0.5，`rule_version 05-v0.19`，`toolkit_version` 與 `pyproject` 版本 0.5.0。歷程：`05-v0.4`（v0.4）→ `05-v0.5`（v0.5 第 2 組）→ `05-v0.6`（第七輪第 3 組）→ `05-v0.7`（第八輪第 3 組）→ `05-v0.8`（第九輪 PR2）→ `05-v0.9`（第十輪 PR2）→ `05-v0.10`（第十一輪 PR2）→ `05-v0.11`（第十二輪 PR2）→ `05-v0.12`（第十二輪外部審查，PR5）→ `05-v0.13`（第十二輪第二次外部審查，PR6）→ `05-v0.14`（第十三輪外部審查，PR1）→ `05-v0.15`（第十四輪內部審查，PR2）→ `05-v0.16`（2026-11-22 內部審查，使用者決定 D2／D4／D6）→ `05-v0.17`（同一次審查，使用者決定 D3）→ `05-v0.18`（2026-12-09，使用者決定）→ `05-v0.19`（2026-12-23，#301，使用者決定：`sandbox_job_end` 的結果 pin 去掉 B5 解讀欄位）。



## 執行期：regression run 的帶入叢集與裁決（2027-01-02，#372 第四部分 c）

- **問題**：regression run 的 `run adjudicate` 替同一個威脅做一個全新的黑箱叢集，指紋與 parent 的相同，驗證器回 `E-CLUSTER-CARRY` 與 `E-CLUSTER-BASELINE`；測試通過也只得到 `UNCORROBORATED`，沒有 `FIXED`。
- **試跑的結論**：黑箱叢集只在執行測試之後才存在（`E-VERDICT-PHASE`），所以不在 W3 寫第一版；帶入叢集由 B5 直接做出來，第一版就依結果裁決。G3 之後的 W0、所有權檢查、G4、`run plan-job`、`run execute-job` 不需修改。
- **變更**（`src/vibecheck/runs/b5.py`、`__main__.py`）：
    - `vibecheck run adjudicate` 新增 `--parent-run`、`--parent-audit-log`、`--plans-dir`、`--parent-cluster`、`--parent-verdict`（regression run 必給，其他 run 給了就拒絕）。
    - 與 parent 的叢集指紋相同的黑箱叢集帶 `carried_from`，`baseline_state` 為 `unchanged`（parent 沒有的是 `new`）。
    - 裁決帶入 parent 的狀態：草稿的測試全部合格通過 → `FIXED`（R14）；再次證明 → `CONFIRMED_EXECUTABLE`；其他 → 沿用 parent 的狀態（R16）。
    - parent 的檔案只讀不寫，且不照單全收：裁決要是 parent 稽核紀錄已定錨的那一份，叢集要是該裁決所指的那一份，計畫要是本 run 由它產生的那一份。
- **驗證**：`tests/test_issue_372_regression_b5.py`（24 項；變更前 23 項失敗）：修正後的範例 app → `FIXED`、未修正 → 仍 `CONFIRMED_EXECUTABLE`，兩者驗證器皆無錯誤；突變清單 `tests/mutations/issue_372_regression_b5.json`。
- **尚未實作**：沒有測試結果的帶入叢集、白箱來源、regression run 的報告。

## 執行期：regression run 的 G3 沿用 parent 的核准（2027-01-02，#372 第四部分 b）

- **問題**：G3 把每個威脅的 `carried_from` 固定寫成 null，regression run 的威脅只能重新審。
- **變更**（`src/vibecheck/gates/decide.py`、`gates/writer.py`、`__main__.py`）：
    - `vibecheck gate approve --gate G3 --carry-from <parent 的 G3 gate record> --parent-run <parent 的 run 紀錄> --item …`：每個指定的威脅 `accept` 並帶 `carried_from`（`E-GATE-CARRY`）；威脅檔不變。G0b 不需修改。
    - 拒絕且不寫入：不是 regression run、來源不是 parent 持有的 G3 紀錄（或已過期、簽章驗不過）、兩個 run 的 ROE 不同、威脅檔的 `review` 不是指向來源且 `ACCEPTED`、任一項不是來源 `accept` 的同一個 hash、同時給 `--decisions`。
    - G1 與 G3 共用來源檢查（`carried_source`、`carried_row`）。
- **驗證**：`tests/test_issue_372_regression_g3.py`（15 項；變更前全部失敗）；突變清單 `tests/mutations/issue_372_regression_g3.json`。
- **尚未實作**：帶入叢集與第一版裁決（第四部分 c）。

## 執行期：regression run 的 G1 沿用 parent 的核准（2027-01-02，#372 第四部分 a）

- **問題**：regression run 在 G0a 之後就走不下去。`gate approve --gate G1` 拒絕 parent 的不變量檔（「was drafted for run」）；自己另寫一份又通不過驗證器（一個資料夾一份 `invariants.yaml`，屬於 parent）。
- **變更**（`src/vibecheck/gates/writer.py`、`__main__.py`；決定：2027-01-02，有項目變動就整道門拒絕）：
    - `vibecheck gate approve --gate G1 --carry-from <parent 的 G1 gate record>`：每一項 `accept` 並帶 `carried_from`（`E-GATE-CARRY`），紀錄由本 run 的核准人簽。
    - 不變量檔逐位元不變；run 紀錄的 `config_refs.invariants` 指向它，`invariants_ref` 維持 null。
    - 拒絕且不寫入：不是 regression run、來源不是 parent 的 G1 紀錄、來源不是不變量檔簽核所指的那一筆（parent 最後一次的 G1；PR 376 審查發現）、不變量檔被改寫過（hash 不在 `reuse[]`）或不是 parent 的、來源紀錄簽章驗不過、任一項不是來源 `accept` 的同一個 hash、同時給 `--decisions`。
- **驗證**：`tests/test_issue_372_regression_g1.py`（12 項；變更前 10 項失敗，另 1 項是原有的拒絕）；突變清單 `tests/mutations/issue_372_regression_g1.json`。
- **尚未實作**：G3 沿用（第四部分 b）、帶入叢集與第一版裁決（第四部分 c）。

## 執行期：由草稿開始 regression run（2027-01-01，#372 第三部分）

- **問題**：run 紀錄建立時 parent 與基準固定是空的，而 `run_created` 釘住基準，事後補不上（`E-RUN-COMMIT`、`E-RUN-FOLLOWUP`），所以第二部分寫出的草稿無法啟動任何 run。
- **變更**（`src/vibecheck/runs/regression.py`、`runs/manifest.py`、`__main__.py`；決定：2027-01-01，G1 改為逐項沿用）：
    - `vibecheck run init --kind regression --parent-run … --parent-audit-log … --plans-dir … --draft FD-001`：新 run 的紀錄帶著 parent、基準（= parent）、草稿所在的計畫、`reuse[]`（parent 的不變量與該計畫的 hash）。parent 的檔案只讀不寫。
    - 拒絕且不寫任何檔案：parent 未 `COMPLETED`、稽核紀錄不是以報告與 `run_end` 錨點結尾、沒有該草稿或不是 regression 草稿、計畫檔與釘住的不同、engagement 不同、沒有整體預算、起始時間不晚於 parent 的結束（PR 375 審查發現）。
    - 計畫釘在 G0a 的下一秒；G0a 是現在決定的話先等過這一秒，下一步才不會因時間倒退被拒絕（PR 375 審查發現）。
    - `vibecheck gate verify --gate G0a --plans-dir …`：regression run 的 G0a `VERIFIED` 後，在它的稽核紀錄釘住同一份計畫（驗證器要求在 G0a 之後，`E-GATE-ORDER`）；計畫檔不是建立時那一份就拒絕。
    - `initial`／`lane_a` 的 run 不能有 parent、基準、草稿計畫或 `reuse`；`vibecheck run start --kind regression` 因此被拒絕（之前寫出沒有 parent 的 regression run）。
- **與先前決定不同**：不為新 run 另寫不變量草稿（驗證器一個資料夾只認一份 `invariants.yaml`）；G1 將逐項沿用 parent 的核准（下一階段）。
- **尚未實作**：G1／G3 沿用、帶入叢集、R14／R15／R16、報告的 `FIXED`。
- **測試**：`tests/test_issue_372_regression_start.py`、`tests/mutations/issue_372_regression_start.json`。

## 執行期：`run report` 寫出 regression 草稿（2027-01-01，#372 第二部分）

- **問題**：證明了缺陷的 run 結束時沒有任何草稿，之後的 regression run 無從開始（`E-RUN-FOLLOWUP` 要求引用 parent run 的草稿）。
- **變更**（`src/vibecheck/runs/b6.py`；決定：2026-12-31、2027-01-01）：
    - 固定規則、不呼叫 Commander：最新裁決是 `CONFIRMED_EXECUTABLE` 的叢集各一筆 `regression` 草稿，`testcase_ids` 是裁決中 `E_proof` 結果的測試案例。確認但沒有測試證明的叢集沒有草稿。
    - 草稿寫在一份 CMD-5 計畫（`commander-plan.<run>-cmd5.example.json`），以 `artifact_stored` 釘住、自成一個錨點（`cmd5_plan`），在報告的三行之前。
    - run 紀錄記下 `plan_ids` 與 `followup_drafts`；報告清單加 `followup_draft` 項目；`run report` 的輸出加 `followup_drafts`；`limitations.md` 改寫。
    - 沒有這種叢集的 run 不寫計畫，行為不變。
    - 草稿寫下之後 `run plan-job` 拒絕再規劃 job：計畫只釘一次，之後多出的證明會讓報告永遠被拒絕（PR 374 審查發現）。
    - 文件：docs/03 §4、docs/08 §2.3、範例 README。
- **不變**：驗證器、schema、裁決規則。草稿不會啟動任何 run。

## 驗證器：follow-up／regression run 可以帶入 tool-only 叢集（2026-12-31，#372 第一部分）

- **問題**：`origin: tool_only` 的叢集不論是否帶入，都要有本 run 的工具結果（`tool_report_refs`，`E-CLUSTER-ORIGIN`）。regression run 在修正後的 commit 上，工具不會再回報，所以工具發現的問題無法帶入，也就永遠不會是 `FIXED`。帶入的 white_box 叢集自 v0.7 起不需要自己的成員，tool_only 沒有對應的規則。
- **變更**（決定：2026-12-31；`tools/vchlib/checks_trace.py`）：
    - 帶入的 tool_only 叢集不需要 `tool_report_refs`，而且必須是空的（`E-CLUSTER-CARRY`）：它的回報是來源叢集的。本 run 的工具在同一位置仍回報時記在 `sarif_refs`（05 決定表第 15 列）。
    - 帶入的叢集 `origin` 必須與來源相同（`E-CLUSTER-CARRY`）。
    - 來源的回報工具仍是帶入叢集的回報工具（沿 `carried_from` 找到第一個有 `tool_report_refs` 的叢集）：來源的最新裁決不是 `CONFIRMED_*` 時，該工具在本 run 的結果不能放進 `sarif_refs`（`E-CLUSTER-ORIGIN`）。否則同一個掃描工具再跑一次就成了自己的佐證（PR 373 審查發現）。來源已確認時可以放：那是第 15 列的輸入。
    - 沒有帶入的 tool_only 叢集規則不變。
    - docs/02 §1.6、docs/schemas（`cluster.schema.json` 的說明、README 錯誤碼表）。
- **不變**：裁決規則與 `rule_version` 沒有改；執行期程式沒有改。

## 範例：Z3 測試金鑰的有效期延到與其他金鑰相同（2026-12-31）

- **問題**：範例金鑰登錄簿中 `z3-executor`（TEST ONLY）的 `not_after` 是 2026-12-31 23:59:59 +08:00，比其他金鑰早一年。以實際時間讓 Z3 簽錨點的測試（以指令走流程的那些，40 個）從那一刻起在任何 commit 上都失敗（`E-AUDIT-ANCHOR-SIG`：signature time outside key validity）。
- **變更**：`not_after` 改為 2027-12-31 23:59:59 +08:00；範例與變體以 `tools/sign_examples.py`、`tools/build_variants.py` 重新簽署。新增 `tests/test_example_keys_validity.py`：使用中的金鑰同一天到期。
- **限制**：這只把到期日往後移一年。以實際時間簽章的測試在 2027-12-31 之後會再失敗，需要另外處理（測試固定時鐘，或金鑰不設這麼近的到期日）。

## 路線圖：MVP1-X1 改為描述行為，並以 `playwright:api` 驗證（2026-12-31，#363 第四部分）

- **問題**：MVP1-X1 指名範例檔的 TC-012-01，執行期的 run 不會產生這個測試案例；MVP1-X5 說範例 A 用 `playwright:api`，但端到端測試只用 `http:request`。
- **變更**（決定：2026-12-31）：
    - docs/07 MVP1-X1：改寫為行為——白箱的工具發現成為種子威脅，同一個 run 的黑箱測試不經 LLM 分析者把它裁決為 `CONFIRMED_EXECUTABLE`，run 出報告並 `COMPLETED`；修正版 PASS、control 全過。列出驗證它的測試檔。
    - 測試：端到端測試多斷言「沒有分析者、沒有票、control 全過」；新增 `tests/test_issue_363_playwright_run.py`（同一個 run，測試案例由工具容器裡的 Playwright 送出，CI 的 tool-container 工作）；`tests/test_issue_363_roadmap.py` 釘住用語。
    - docs/08 §2.3：寫明 B1–B3 目前是放入檔案、由 G3／G4 核准，以及白箱來源的指令順序。範例應用程式的 README 同步。
- **不變**：執行期程式沒有修改。M4-X1 仍指名 TC-012-01（較早的里程碑，另有測試）。
- **另案**：B1–B3 的 run 層級指令、回歸 R14。

## 執行期：有白箱叢集的 run 可以出報告並結束（2026-12-31，#363 第三部分）

- **問題**：`run report` 拒絕任何有白箱叢集的 run。測試證實了白箱發現之後，run 沒辦法結束，也沒有報告。
- **變更**（`runs/b6.py`，CLI 參數不變）：
    - 白箱叢集不重建，改為核對它是 W3 版指的那一份、各版裁決是一條鏈；有結果的叢集要先有 B5 的版本。
    - 沒有測試的種子以 W3 的裁決列入，被 G2 駁回的以 `REJECTED` 列入；追溯矩陣填 `source_cluster_id`。
    - W3 與 `G2_apply` 的裁決版本整批共用一個錨點：改為要求緊接在該步驟自己的錨點之前。B5 的版本仍要有自己的錨點。
    - 只支援 tool-only 叢集。
    - docs/08 §2.3：B6 一節。
- **結果**：範例應用程式植入版的 run 以 `COMPLETED` 結束，白箱叢集在報告中是 `CONFIRMED_EXECUTABLE`；修正版是 `UNCORROBORATED`。參考驗證器不報錯。
- **限制**：評審找到的（有票或有成員 finding 的）白箱叢集還不支援；沒有任何測試案例的 run 沒有試過。

## 執行期：B5 替白箱來源叢集寫下一版裁決（2026-12-31，#363 第二部分）

- **問題**：測試案例帶 `source_cluster_id`（種子威脅的來源叢集）時，`run adjudicate` 把結果放在一旁（`not_here`，結束碼 4）。白箱叢集不論測試結果如何都停在 W3 的裁決，白箱發現到不了 `CONFIRMED_EXECUTABLE`。
- **變更**：
    - `run adjudicate` 多三個輸入：`--cluster`、`--verdict`、`--seed-threats`。結果落在白箱叢集上時，替它寫下一版裁決（接續的 ID、`supersedes_verdict_id`、`g2_decision_ref`），叢集檔不重寫。
    - 核對叢集、各版裁決與種子威脅都和稽核紀錄釘住的相符，且種子裡有這個叢集與這個威脅；不符就拒絕，什麼都不寫。
    - 只支援 tool-only 叢集；有票或有成員 finding 的叢集拒絕。
    - W3 之後已有一版裁決的白箱叢集（B5 的，或 G2 駁回的），`run plan-job` 拒絕再登記它的 job。
    - 回傳值不再有 `not_here`。
    - docs/08 §2.3：B5 裁決一節新增「白箱來源叢集的下一版裁決」。
- **結果**：範例應用程式的 `tool_only` 叢集，W3 是 `UNCORROBORATED`；植入版測試後第二版是 `CONFIRMED_EXECUTABLE`，修正版維持 `UNCORROBORATED` 並註記 `test_not_reproduced`。參考驗證器不報錯。
- **限制**：有票的白箱叢集還沒做。

## 執行期：G2 逐項決定叢集，W5 留下種子威脅（2026-12-31，#363 第一部分）

- **問題**：同一個 run 裡有白箱叢集又有黑箱結果，執行期產生不出來。
    - 白箱 run 在 W5 寫報告並結束；黑箱 run 沒有白箱叢集，也沒有程式寫種子威脅。
    - G2 決定的是一個「主題檔」，`item_id` 是檔名；參考驗證器以叢集 ID 找 G2 的決定，找不到，所以高嚴重度的 `UNCORROBORATED` 叢集一律報 `E-PIPELINE`。
- **變更**：
    - `gate approve --gate G2 --item <叢集檔>`：G2 逐項決定叢集，做法同 G3／G4；`--subject` 移除。整關一律 `APPROVED`，駁回與 `needs_info` 寫在決定檔。
    - G2 拒絕：不是這個 run 的白箱叢集；G0b 之後；種子威脅寫入之後；叢集的駁回已經套用；`assurance_profile: lite` 而有不是 `needs_info` 的決定。
    - 新指令 `vibecheck run seed-threats`（`runs/seeds.py`）：先替 G2 駁回的叢集寫一版 `G2_apply` 裁決（`REJECTED`），再寫種子威脅並以 `artifact_stored`（W5）釘住；run 不結束。
    - 種子步驟的檢查：叢集與裁決要和稽核紀錄、W3 裁決與 G2 紀錄相符；該進 G2 的叢集沒有 G2 決定 → 拒絕；每條 G1 核准的不變量要附上改以人工處理的原因（`--manual`）。
    - 每個會成為種子的叢集都要有一個威脅（`--threat`）；沒有就拒絕。
    - 中斷後重跑可以接續（run 紀錄少的裁決與錨點會補回）；種子文件只寫一次。
    - docs/08 §2.3：新增「G2 逐項決定叢集，W5 只留下種子威脅」。
- **結果**：範例應用程式的黑箱 run 加上 W1、W3、G2 與種子威脅後，job 的結果記在白箱叢集上，參考驗證器在每一步之後都不報錯。
- **限制**：不做「只列報告」的剪枝、G2 佇列上限與 W4；威脅檔要在種子步驟之前備妥。

## 執行期：黑箱 run 的報告與結束（2026-12-30，#362）

- **問題**：黑箱 run 沒有結束的步驟。job 跑完、裁決寫完之後 run 一直是 `RUNNING`：沒有報告清單（report manifest）、沒有 `report_published`、沒有 `run_end` 錨點，也就沒有報告裡的對照通過率（MVP1-X3）。
- **變更**：
    - 新指令 `vibecheck run report`（`runs/b6.py`）：寫報告清單、JSON 報告（含追溯矩陣）與 SARIF，把 `report_published`、狀態轉換與 `run_end` 錨點一次寫進稽核紀錄，再更新 run 紀錄。
    - 未能測試清單（`run.gaps`）由 run 的紀錄推導（`runs/gaps.py`，與參考驗證器同一套規則）；少的項目由指令補上。只有 `manual` → `COMPLETED`，否則 `COMPLETED_WITH_GAPS`。
    - 清單的 `metrics` 八項都由執行期算出：對照通過率、存取矩陣與端點測試覆蓋率（計畫／已執行）等。
    - 輸入都要和已簽的紀錄相符：結果、測試案例、威脅、裁決、叢集、gate record、inventory；不符就拒絕，什麼都不寫。
    - 還有未結束的 job、有結果的叢集沒有裁決、run 不是 `RUNNING` 時拒絕。
    - 重跑不重複寫入；上一次在「稽核紀錄已寫、run 紀錄未寫」之間中斷時，補記 run 紀錄。
    - `report-manifest.schema.json`：`artifacts[].kind` 加上 `blackbox_report`（黑箱的 JSON 報告）。
    - docs/08 §2.3：新增「B6 報告與 run 的結束」。
- **結果**：範例應用程式的 run 走到 `COMPLETED`：對照通過率 1.0、植入版 `CONFIRMED_EXECUTABLE` 1 個，參考驗證器對整包不報錯（植入版與修正版）。
- **限制**：有白箱叢集的 run 還不能出報告（#363）；沒有人讀的敘事、回饋任務草稿與基準比較；`STOPPED` 的 run 要先 resume；`report show／export／publish` 還不能讀這份報告。

## 執行期：FAIL 之後在同一個指令內重播（2026-12-30，#361）

- **問題**：執行器不做重播，結果一律 `replays: 0`。確定性測試的 FAIL 要每次重播都失敗才算重現（docs/04 §4.4），所以範例應用程式植入版的裁決停在 `E_inc`，到不了 `CONFIRMED_EXECUTABLE`（MVP1-X1）。
- **變更**：
    - `run execute-job`：確定性測試得到 `FAIL` 後，接著重播 `trials.replay_n` 次；`replays`、`replay_k` 寫進同一份結果，schema 不變。
    - 一次重播是整個 job 再跑一次（setup、對照、試驗）；那一次是 `FAIL` 才算重現。
    - 每次重播有自己的 Scope Proxy 入口、請求紀錄與請求上限（`max_requests_per_trial`，沒有宣告時是 `max_requests`），不計入本 job 的 `max_requests`；上限不夠一次重播用的測試案例在執行前拒絕。
    - 會寫入的 job 每次重播前重置種子（S2 還原快照），不論 `reseed_per_trial`。
    - 全有或全無：重播被停止條件、時間窗或 proxy 擋下時 `replays: 0`，第一批的 `FAIL` 保留。
    - `sandbox_job_end` 的 `payload_refs` 加上每次重播的請求紀錄 hash。
    - 範例測試案例（`examples/invoices-app`）的 `max_requests_per_trial` 由 1 改為 6：一次重播要送 3 個以上的請求。
    - docs/02、docs/04、docs/08：「另開重播 job」改寫為「同一個指令內、有自己的入口與額度、記在同一份結果」。
- **結果**：範例應用程式植入版 → `FAIL`、重播 2 次都失敗 → `E_proof` → `CONFIRMED_EXECUTABLE`，不經 LLM 分析者，參考驗證器對整包不報錯；修正版 → `PASS`，沒有重播。
- **限制**：機率型測試（`sampled`、`multi_turn`、記錄 `target_model`）不重播；setup 建立的物件每次重播各建一次（#342）。

## 執行期：B5 寫入——由測試結果建立黑箱叢集與裁決（2026-12-30，#360）

- **問題**：B5 的判定函式（`nodes/b5_readjudicate.py`）只有自我測試在呼叫，run 裡沒有任何步驟使用。`run execute-job` 留下的測試結果指向一個沒有人建立的叢集，參考驗證器因此對每個黑箱結果回報 `E-CLUSTER-ORIGIN` 與 `E-TRACE`；黑箱 run 也沒有裁決（MVP1-X4 未達成）。
- **變更**：
  - 新指令 `vibecheck run adjudicate`（`runs/b5.py`）：替沒有白箱來源叢集的威脅建立 `origin: black_box` 的叢集與 B5 裁決，寫入 `verdict_changed`（節點 B5）與它自己的錨點，再記進 run 紀錄。
  - 結果檔、測試案例、威脅與 inventory 都要和已簽的紀錄相符（`sandbox_job_end` 釘住的雜湊、G3 的核准雜湊、W0 釘住的 inventory），不符就拒絕，什麼都不寫。G4 是否核准以 job 開始當時為準。
  - 裁決列出叢集的全部結果，所以一個叢集只裁決一次：還有未結束的 job 時先等；裁決之後 `run plan-job` 拒絕再登記同一個叢集的 job。
  - `tests/test_issue_360_b5_adjudicate.py`：#357 的整條 run 執行新指令之後，參考驗證器對整個 bundle 沒有任何訊息（有漏洞版與修正版）。CI 的 `scope-proxy` 工作加跑。
- **結果仍然保守**：沒有重播的確定性 FAIL 是 `E_inc`，叢集停在 `UNCORROBORATED`（註記 `test_inconclusive`），不會成為 `CONFIRMED_EXECUTABLE`。重播是 #361。
- **限制**：白箱來源叢集的第二版裁決（#363）、run 的結束與報告（#362）、Result Analyst 都還沒做；嚴重度不讀合併 DFD；同一個 run 兩個威脅落在同一個端點與 CWE 分類時拒絕。

## 執行期：第二位認領者的認領沒有寫進稽核紀錄；不走捷徑的端到端測試（2026-12-30，#357）

- **問題**：
  - `runs/claim.py` 的 `claim_run` 替每一筆認領寫的錨點（audit_anchor）用同一個冪等鍵（idempotency key）。第二個人認領時，寫入程式在紀錄裡找到「同一個」錨點，就當成已經寫過：**簽署的 `initiator_claim` 沒有寫入**，run 紀錄的 `initiators` 卻多了這個人。參考驗證器會報 `E-RUN-CLAIM`；G4 的核准者要是發起人之一，這個人就能在沒有簽署認領的情況下核准。`vibecheck run claim` 走同一段程式。
  - 這個缺陷一直被測試的「捷徑」蓋住：B4 的測試把 `E-RUN-CLAIM` 與「inventory 沒經過 W0 就釘住」（`E-AUDIT-ARTIFACT`）兩個訊息排除在比對之外，另外一個（inventory 的 commit 與 run 不同，`E-RUN-COMMIT`）因為只看這個 run 的檔案而沒被看到。沒有任何一個測試讓 run 不靠手動放入的東西走完整條鏈。
- **變更**：
  - `claim_run`：每個人的認領有自己的錨點（鍵含 `person_id`）。同一個人重複認領仍然不會寫第二次。
  - 新測試 `tests/test_issue_357_whole_run.py`：範例應用程式（有漏洞版 FAIL、修正版 PASS）上的一個 run，依序 `run_init`、認領、G0a、W0（`record_w0`）、G1、第二位認領（`vibecheck run claim`）、G0b、G3、所有權檢查（`run ownership-check`）、G4、`run plan-job`、`run execute-job`（真正的 Scope Proxy 與執行器）。結束後參考驗證器對**整個 bundle** 只剩兩個訊息：`E-CLUSTER-ORIGIN` 與 `E-TRACE`，都在講這個結果還沒有叢集——那是 B5 的工作（#358）。
  - `tests/test_issue_303_execute_job.py` 的 `SHORTCUTS` 拿掉 `E-RUN-CLAIM`（認領現在真的寫入了）。
  - CI 的 `scope-proxy` 工作加跑新測試。
- **仍然不是真的**（寫在測試裡）：W0 的掃描本身沒有執行——W0 的抽取器不支援範例應用程式這種 Python 專案，所以 inventory 的內容取自範例，只是改成這個 run 與它的 commit，再由 `record_w0` 記錄。威脅與測試案例是放進 bundle 的檔案（B1–B3 沒有 run 層級的指令）。關卡由函式決定，不是 `vibecheck gate` 指令。只涵蓋一個 S0 的 job。
- **既有的紀錄**：升級前寫下的第一筆認領，錨點用的是舊的鍵。對那樣的 run 重新執行同一個人的認領，會多寫一個不含新事件的錨點；不影響驗證。

## 執行期：`playwright:api` 的腳本寫法在 B3 就拒絕（2026-12-29，#346 第二階段）

- **問題**：`playwright:api` 只做宣告式（第一階段的決定），但 `params` 沒有 `requests` 的舊寫法仍通過 B3 與參考驗證器、進到 G4 讓人簽核，執行時才被略過。主範例的兩個測試案例就是這種寫法。
- **變更**：
  - `executor/http_program.py` 的 `declared()`：adapter 是 `playwright:api` 就當宣告式檢查，不再看有沒有 `requests`。B3 因此回報 `requests: Field required` 等問題；參考驗證器回報 `E-TC-TOOL`（no requests）。
  - 主範例改寫成宣告式：TC-033-01（列表）與 TC-012-01（跨租戶讀取單張發票），都只用 `STATUS_AND_BODY`，都通過 B3 的全部檢查（含 Scope Proxy 的規則）。雜湊、簽章、稽核鏈與四個變體由 `tools/sign_examples.py`、`tools/build_variants.py` 重新產生。
  - 移除離線的 `PlaywrightApiAdapter`（它產生 `npx playwright test` 指令，沒有任何執行路徑使用）；`default_b4_registry()` 不再有 `playwright:api`。
  - docs/04 §4.2 與 §6.1 的範例、docs/08 §11.7 與 §11.17 的覆蓋率數字、`docs/schemas/README.md` 的 `E-TC-TOOL`。
- **TC-012-01 變小了**（決定：使用者，2026-12-29）：宣告式一個測試案例只有一個測試請求。原本的敘述是「對 B 的發票送 GET、PUT、DELETE」，而且用資料庫狀態判定；它確認的叢集 K-005 在 GET 的 handler，所以改寫後只保留跨租戶的 GET。
  - 安全等級 S1 → S0；`oracle.types` 去掉 `STATE_DIFF`，不再有 `oracle_query_id`；`request_allowlist` 四列變兩列；`access_cells` 只剩 read。
  - 範例報告的覆蓋率因此下降：存取矩陣 0.5714 → 0.4286（發票的修改與刪除兩格沒有測試案例），端點測試 0.8571 → 0.5714（PUT 與 DELETE 兩個端點）。
  - 資料庫狀態 oracle 的範例在 `examples/invoices-app/testcase.cross-tenant-write-state.json`（#349）。測試裡需要「會寫入的 TC-012-01」的地方改用 `tests/fixtures/testcase.cross-tenant-delete.json`。
- **沒有改**：裁決規則（`rule_version` 不變）；selftest 的固定資料（只有 B5 讀得到的欄位，不經過 B3）。

## 執行期：宣告式請求可以用資料庫狀態判定（2026-12-29，#349）

- **問題**：`http:request` 與 `playwright:api` 的 oracle 只能是 `STATUS_AND_BODY`。目標回 403 卻照樣寫入、或回 200 卻什麼都沒做，只看回應分不出來；需要 `STATE_DIFF` 的測試（IDOR 的寫入、mass assignment、稽核紀錄）無法執行。
- **決定**（使用者，2026-12-29）：新增第五種條件 `state: changed|unchanged`，而不是固定規則「沒變才算通過」——這樣能表達「稽核表必須多一列」，正對照也能證明查詢看得到變化。
- **變更**：
  - `executor/http_program.py`：`state` 條件與它的檢查（與 `STATE_DIFF`、`oracle_query_id` 三者一致；查詢在 seed manifest、hash 相符、表在 `db_tables` 與 `oracle_tables`）。B3 與參考驗證器（`E-TC-TOOL`）同樣檢查。
  - `executor/http_executor.py`：在有 `state` 條件的請求前後各問一次；事前問不到就不送出，問不到或兩組條件都不成立就沒有判定。`fail_oracles` 會含 `STATE_DIFF`。
  - `snapshot/local_postgres.py`：`oracle()` 以唯讀帳號、唯讀交易執行已簽署的查詢，只回傳結果的 hash。拒絕以超級使用者執行。
  - `runs/execute_job.py`：`JobStep.state_of`、`TargetState.oracle`；不寫入的 job 用到 `state` 條件時拒絕。
  - 範例：`examples/invoices-app/testcase.cross-tenant-write-state.json` 與 `invoice-row.sql`。
  - docs/04 §4.2 與威脅對照表（原本標「缺②」的列）、docs/08 §2.3。
- **資安審查後修正**：oracle 查詢的 SQL 檔是否相符，只在 job 開始前檢查，不在還原前檢查。原本中斷的 job 若 SQL 檔不見或被改過，目標會還原不了；還原用不到這個查詢。
- **程式碼審查後修正**（兩項都已在範例應用程式上重現）：
  - 多次試驗（`trials.n > 1`）時，第二次起的同一個寫入會讓資料列「沒變」，變成沒有判定；`fail_k_min` 大於 1 時，有漏洞的目標得到 ERROR。現在 B3 要求這種測試案例的 seed manifest 設 `reseed_per_trial`，否則拒絕。
  - 不寫入的測試案例帶 `state` 條件時，B3 原本放行，`run execute-job` 卻每次都拒絕。現在 B3 就拒絕。
- **與計畫不同**：計畫寫「唯讀的 job 用到 DB oracle 時也檢查所有權」；實作改為直接拒絕這種 job，只支援會寫入的 job，沿用它們既有的所有權、租約與搜尋路徑檢查，不另開一條檢查較少的路徑。
- **限制**：只支援本機直連的 PostgreSQL；一個測試案例一個查詢；兩次查詢之間的其他寫入者會造成誤判（靠重播確認）；回應之後才寫入的目標看不到。
- **未做**：主範例 TC-012-01 還沒改寫成宣告式（#346 第二階段）。

## 文件：`playwright:api` 只做宣告式（2026-12-29，#346 第一階段）

- **問題**：docs/04 把 `playwright:api` 寫成「自訂 assert」的腳本，威脅對照表有 47 列綁它；能執行的卻只有宣告式（#318）。
- **決定**（使用者，2026-12-29）：維持宣告式，不執行產生的腳本。
- **變更**（只改文件，行為不變）：
  - docs/04 §4.1、§4.2、§8：`playwright:api` 只有宣告式一種形式；腳本的說法移除。
  - 威脅對照表綁 `playwright:api` 的 47 列逐列加上〔宣告式：…〕：17 列現在就能表達，其餘註明缺哪一項能力或為什麼不支援。這是對照格式所做的判斷，不是執行結果。
  - 缺的四項能力各開一個 Issue：回應標頭的條件（#348）、以資料庫狀態判定（#349）、多步驟流程（#350）、比較兩個回應（#351）。
- **未做**：B3 與驗證器還放行沒有 `requests` 的 `playwright:api`（執行時略過）。改為拒絕是第二階段：主範例 TC-012-01 用 `STATE_DIFF`，要先改寫成宣告式（寫這一段時宣告式還不支援它；#349 已補上）。

## 執行期：執行器可執行 `playwright:api`（2026-12-28，#318 第二部分）

- **問題**：沒有執行器能執行 `playwright:api`，測試案例只能用 `http:request`。
- **決定**（使用者，2026-12-28）：沿用宣告式步驟——`playwright:api` 用與 `http:request` 相同的 `tool_binding.params`，只把送出請求交給容器裡的 Playwright；腳本與自訂 assert 的形式不做。
- **新增**：`executor.playwright_api`（驅動程式、`PlaywrightClient`、環境檢查）；`ToolContainers.open` 與 `ToolSession`（一行一行對話的容器）；`http_program.declared`；範例 `examples/invoices-app/testcase.cross-tenant-read-playwright.json`。
- **行為**：
  - 速率、停止條件、判定與 `http:request` 是同一份程式；`playwright:api` 的速率從上一個請求得到回應時起算。
  - `params` 列有 `requests` 的 `playwright:api` 測試案例，B3 與參考驗證器依 `http:request` 的規則檢查（`artifact_sha256` 必須是 `params` 的 hash）；沒有 `requests` 的（腳本形式）照舊，但沒有執行器會執行它。
  - 環境不符（不是 Linux、沒有容器引擎或命名空間、映像或套件檔不在、目標不是以 `localhost`／`127.0.0.1` 指名）時 job 被略過，不改用 `http:request`。
  - 容器中途結束或回了讀不懂的內容，job 沒有完成，不重送。
- **修正**：`unpack` 解開的是核對過 sha512 的那份內容，不再重新讀檔。
- **審查後修正**（2026-12-28）：Playwright 的 URL 解析器會改寫部分路徑（例如把 `"` 寫成 `%22`），送出的就不是 G4 核准的路徑，代理會把它擋下。現在這種路徑在核准前就被拒絕（`http_program.parser_rewrites`；`http:request` 不受影響），讀取用的路徑與 `base_url` 也檢查；驅動程式送出前再比對一次，不同就不送。
- **修正**：請求到達代理時測試時段剛好結束（代理回 `expired`），job 現在回報「測試時段已結束」，與在等待中結束時相同；兩種 adapter 都適用。
- **未做**：run 紀錄沒有記下映像 digest 與套件版本。

## 執行期：工具容器與 job 的免權杖入口（2026-12-28，#318 第一部分）

- **問題**：黑箱工具沒有地方執行。工具容器強制 `--network=none`，連自己 job 的 Scope Proxy 都連不到；Playwright 對明文 HTTP 的目標也向代理要求 `CONNECT`，所以現有的「一般代理加權杖」接不上。原型關卡的 SP-08 沒有在容器上跑過。
- **決定**（使用者，2026-12-28）：代理放進自己的網路命名空間，job 的入口不開在主機上；映像用 `node:22-slim`，另外提供釘住的 `playwright-core`（官方 Playwright 映像只有瀏覽器，沒有函式庫）。
- **新增**：`JobProxies.open_tool_job` 與 `ToolEntry`（每個目標一個 Unix socket，反向代理模式，不要求權杖）；`sandbox.tool_container`（`ToolContainers`、`ToolSpec`、`tool_command`、釘住的 `NODE` 與 `PLAYWRIGHT_CORE`）；`JobScope.entry`。
- **行為**：容器沒有網路，只拿到自己 job 的入口；容器裡的轉送程式讓工具照常請求 `http://localhost:<埠>`。入口套用與其他 job 相同的規則。做不到（不是 Linux、沒有命名空間、沒有引擎、映像不在本機、套件檔不符）就不執行，不改用主機上的埠。
- **驗證**：SP-02（做法二）與 SP-08 在產品程式上通過，含有網路的對照組；CI 新增 `tool-container` 工作。
- **當時尚未做**：把 `playwright:api` 接上執行器（見上一節）。
- **環境**：使用工具容器需要 Docker、`unshare`，以及環境變數 `VIBECHECK_PLAYWRIGHT_CORE_TGZ`（`playwright-core` 1.63.0 的 npm 套件檔）。

## 驗證器與執行期：GraphQL 路徑比對不分大小寫（2026-12-28，#339）

- **問題**：ROE 宣告 `/graphql` 時，白名單裡沒有 `graphql_operation` 的 `POST /GraphQL` 被驗證器與 job 的 Scope Proxy 當成普通 JSON 寫入，GraphQL 的規則完全不套用；路由不分大小寫的伺服器會把它送到 GraphQL 端點，任意 mutation 都能送出。路徑完全相同的一般項目，驗證器也不擋（只有代理在執行期拒絕）。
- **決定**（使用者，2026-12-28）：比對時不分大小寫，沿用排除路徑的 `normalize_for_match`。
- **新增**：`safety.is_graphql_path`（參考實作與執行期相同）；`graphql_declared`、安全等級計算與 `job_rules` 都改用它。
- **行為**：落在宣告的 GraphQL 路徑上（不分大小寫）、沒有 `graphql_operation` 的白名單項目 → 安全等級 S3，代理以 `graphql` 拒絕；帶 `graphql_operation` 的 `/GraphQL` 視為宣告的路徑，套用 document 規則。
- **影響**：大小寫敏感的伺服器上，`/GraphQL` 若是另一個非 GraphQL 端點，也會被要求帶 `graphql_operation`。

## 執行期：Scope Proxy 解析 GraphQL document（2026-12-28，#315 第二部分）

- **問題**：帶 `graphql_operation` 的測試案例一律被執行器與 job 的 Scope Proxy 拒絕（`graphql_not_supported`），GraphQL 目標無法測試；`graphql_operation` 只是設計者的宣告，沒有東西核對實際送出的操作。
- **決定**（使用者，2026-12-28）：先比對 document 的 sha256，再以自寫的小型解析器確認操作種類，不加相依套件；物件 ID 由 `variables` 傳入並比照 JSON body 檢查，document 裡寫死的 ID 拒絕。
- **新增**：`graphql_doc`（`src/vibecheck/graphql_doc.py` 與 `tools/vchlib/graphql_doc.py` 同一份程式碼，只用標準函式庫）；代理的拒絕規則 `graphql`、`graphql_document`、`graphql_operation`，以及既有的 `binding`（docs/08 §11.7）。
- **行為**：body 只能是 `query`／`variables`／`operationName` 的單一物件；document 要與 `graphql_document_sha256` 相同、可解析、沒有 subscription，選中的操作唯一且種類與宣告一致（`introspection` 只能問 `__schema`／`__type`／`__typename`，`query` 不能問 schema）；ID 引數只能是變數，變數的值要是 `object_refs` 的種子或已建立物件；GraphQL 路徑上有 query string 的請求拒絕。
- **計畫之外的補強**：只看 `variables` 的鍵名會放過 `invoice(id: $x)` 搭配 `{"x": "別人的 ID"}`。解析器因此回報哪些變數被用作 ID 引數、或宣告為 `ID` 型別，它們的值一律要在允許的 ID 裡。
- **審查後修正**（PR #338）：(1) 變數預設值裡名稱是 ID 的欄位原本沒被看見，`query Q($w: In = {id: "別人的 ID"})` 不送 `variables` 就能放行；現在算作寫死的 ID 而拒絕。(2) 名稱像 ID 的旗標（`includeId: true`、`key: TITLE`）原本被當成寫死的 ID，這類 document 完全送不出去；現在 `true`／`false`／`null` 與 enum 值可以直接寫。
- **移除**：拒絕規則 `graphql_not_supported`；執行器不再拒絕含 `graphql_operation` 的白名單（Server Actions 仍拒絕，訊息改為 "Server Actions are not supported yet"）。
- **範例**：invoices app 新增 `POST /graphql`（讀發票、改金額兩個固定 document）與 `testcase.cross-tenant-graphql.json`。
- **尚未支援**：GraphQL 的 GET、批次、persisted query、subscription、multipart；依 schema 驗證（名稱不像 ID、型別也不是 `ID` 的引數指到哪個物件，代理看不出來）；Server Actions。

## 執行期：測試自己建立物件再使用（`{created:}`，2026-12-27，#315 第一部分）

- **問題**：白名單含 `{created:}` 的測試案例一律被執行器拒絕，job 的 Scope Proxy 只認得種子的 ID，所以「先建立物件，再由另一個租戶存取」這類測試無法執行。
- **決定**（使用者，2026-12-27）：這次只做 `{created:}`，GraphQL document 解析留到下一個 PR（仍然拒絕）；建立請求每個 job 送一次。
- **新增**：`http:request` 的 `setup[]`（docs/04 §4.2）；`safety.created_id`（執行期與參考實作相同）；代理從建立請求的回應取出 ID 並綁定到步驟（docs/08 §11.7）；請求紀錄的 `created`／`not_created`；拒絕原因 `created_twice`。
- **行為**：ID 只接受一個字串或整數，字元限於 `A-Z a-z 0-9 . _ ~ : @ -`，最長 128，不是 `.`／`..`，不等於種子或其他步驟的 ID。取不到 ID 時不再送出任何請求，結果是 `INVALID`。ID 原文不寫入請求紀錄、觀察紀錄與 testresult。
- **拒絕**：`{created:}` 指向沒有 `setup` 請求建立的步驟；seed manifest 的 `reseed_per_trial` 為 true、測試案例有 `setup`，而試驗不只一次或對照不是已證明的讀取（重置可能移除剛建立的物件，所以這種 job 不在 `setup` 與試驗之間重置）。
- **審查後修正**（PR #337）：(1) `reseed_per_trial` 為 true 的案子原本完全不能執行有 `setup` 的測試案例；現在單次試驗、對照唯讀的 job 可以執行。(2) 同一個建立端點原本在一個 job 只能建立一個物件，第二個請求被讀成同一個步驟；現在依白名單順序對應到各自的步驟，執行器與代理的讀法相同。(3) 對照都讀取新物件時原本不量延遲基準，「p95 超過基準 3 倍」的停止條件不生效；現在 `setup` 完成後才量，經過獨立的唯讀代理，請求紀錄同樣不含 ID 原文。
- **範例**：invoices app 新增聊天工作階段（`POST /api/chat/sessions`、`GET /api/chat/sessions/{id}/messages`）與 `testcase.cross-tenant-created.json`。
- **介面改變**：`JobGate.check_body` 回傳 `Creating | None`，新增 `JobGate.bind`、`JobGate.resolve`；`http_program` 新增 `Draft`、`Setup`、`Unbound`，`load` 多一個 `created` 參數。
- **尚未支援**：GraphQL 與 Server Actions；清理建立的物件；非 JSON 的建立回應；代理無法分辨回應中的 ID 是新物件還是目標上原有的非種子物件。

## 驗證器：使用角色的 job 之前要有通過的 session_login（2026-12-27，#335）

- **問題**：#313 之後執行期要求使用角色的 job 在本批有通過的 whoami，但參考驗證器沒有任何規則讀 `session_login`，所以沒檢查過角色就執行的 run 套件仍被接受。
- **決定**（使用者，2026-12-27）：檢查範圍比照所有權規則（不查批次大小）；補事件 schema，run 紀錄不加欄位。
- **新增**：錯誤碼 `E-RUN-SESSION`（job 之前每個角色最近一次結果通過、續跑後重查、事件是 Z3 Executor 的已錨定紀錄、角色屬於當時生效的 ROE、登入目標先通過所有權檢查、因 session 而略過的 job 有對應的不通過結果）；`E-RUN-WINDOW` 納入 `session_login`。
- **schema**：`audit-event.schema.json` 補上 `session_login` 的 payload（`batch_id`、每個角色的 `role`／`ok`／`reason`，不接受其他欄位）。
- **範例**：主範例與 `regression` 變體的稽核紀錄各補一個 `session_login` 事件並重新簽章；其他變體隨主範例重建。
- **審查後修正**（PR #336）：「登入目標先通過所有權檢查」原本看事件之前最近一次檢查，執行期補記的 `session_login`（結果已簽章、Z3 當時無法副簽）若排在較晚一次失敗的檢查之後會被誤判；改為之前有任何一次通過即可。
- **不檢查**：批次大小（`b4_batch`）；Z3 上的已簽章結果檔（不在套件裡）。

## 執行期：測試角色的 session 與每批 whoami（2026-12-27，#313）

- **問題**：需要角色登入的測試案例一律拒絕；沒有元件保管測試帳號的憑證，也沒有東西在測試前確認「這個 session 真的是這個角色」。
- **決定**（使用者，2026-12-27）：權杖一律以 `Authorization: Bearer` 送出，不改 ROE 格式；每批的 whoami 是獨立指令。
- **新增**：`runs/sessions.py`（`api_token`）；指令 `vibecheck run session-check`；`http:request` 測試案例的請求可以用 `role` 指名測試角色（docs/04 §4.2、docs/08 §11.8）。`examples/invoices-app` 支援 API 權杖與 `GET /api/me`，並新增以兩個角色送出的範例測試案例。
- **行為改變**：`data_needed.roles` 不再被拒絕，但其中每個角色都要被某個請求使用。使用角色的 job 在本批沒有通過的 whoami 時不執行：沒檢查過就拒絕，不通過就略過（`session_unavailable`、`login_unavailable`）。
- **不外洩**：權杖只在送出請求時加入標頭；測試案例、請求紀錄、進度檔、testresult、稽核事件與錯誤訊息都不含權杖，也不含 whoami 的回應內容。權杖只送往該角色登入的目標，而且該目標要先通過所有權檢查。
- **審查後修正**（PR #334）：whoami 請求原本不遵守 ROE 的 `rate_limits.per_host_rps`（角色之間不等待，重送最多只等 5 秒）；現在每個請求都依這個速率間隔。
- **介面改變**：`HttpExecutor` 新增 `sessions`；`target_checks` 新增 `SessionChecker`、`SessionObservation`、`check_sessions`。
- **尚未支援**：`form` 等其他登入方式、MFA、CAPTCHA、外部 IdP、storageState、其他標頭；遠端目標（與所有權檢查相同，只支援本機）。

## 執行期：S2 的快照、還原與還原演練（2026-12-25，#317）

- **問題**：沒有東西能對資料庫做快照，所以 S2 job 與 `run restore-drill` 一律拒絕。會寫入的 S2 在還原後重置種子時，也沒有可以比對的指紋。
- **決定**（使用者，2026-12-25）：受測應用程式的資料庫帳號寫在 ROE，由基礎設施擁有者簽署；先支援本機直接連線，TCP 轉送與遠端資料庫另開 #326。
- **新增**：`snapshot/logical_dump.py` 以 `pg_dump`、`pg_restore` 對本地 PostgreSQL 做整庫快照、還原與 checksum，並查詢其他寫入者；環境變數 `VIBECHECK_Z3_SNAPSHOT_DIR`；ROE 選填欄位 `db_access.application_roles`（docs/08 §2.3、§5.3）。`examples/invoices-app` 附一份 S2 測試案例。
- **行為改變**：S2 job 在快照之前先建立種子；`reseed_per_trial` 時每次試驗前還原快照；還原並核對後刪除快照檔，失敗時保留。還原演練開始前先比對 seed manifest 與 ROE 簽署的 hash，並重新確認資料庫的所有權。
- **資安修正**（#317 資安審查）：受測應用程式在資料庫裡建立的同名函式或運算子，原本可能以快照帳號或 oracle 帳號的身分執行。現在本工具的 SQL 以 `pg_catalog` 優先並使用確切型別；其他帳號能在搜尋路徑上建立物件時，會寫入的 job、S2 與還原演練拒絕；S2 與還原演練拒絕超級使用者當快照帳號。**行為改變**：以超級使用者當快照帳號，或 `public` 開放 `CREATE` 的環境，要先調整才能執行。審查後補強（PR #328，3 項）：其他帳號已建立的函式或運算子、搜尋路徑上還不存在而別人能建立的 schema 也會拒絕，腳本執行當下在同一連線再檢查一次；中斷的 job 要還原時不套用這些檢查；oracle 帳號的檢查把快照帳號視為可信（原本兩個帳號不同時會一律拒絕）。
- **修正**（#317）：逾時後結束資料庫工作階段時，現在會等到它確實消失才繼續（最多 5 秒）。PostgreSQL 的結束是非同步的，原本後續步驟可能在工作階段還在時就開始。
- **資安修正**（#329）：應用程式帳號擁有的資料表上的觸發程序，原本會在種子腳本寫入時以快照帳號執行。現在資料庫裡有資料表或檢視屬於其他非超級使用者帳號、其他帳號有 `TRIGGER` 權限、或觸發程序的函式屬於其他帳號時，會寫入的 job、S2 與還原演練拒絕，腳本執行當下也再檢查一次。**行為改變**：應用程式帳號擁有自己資料表的環境，要先把資料表改由快照帳號擁有（`ALTER TABLE … OWNER TO …`）才能執行會寫入的 job。審查後補強（PR #330，1 項）：帳號所屬的角色擁有的權限也算在內，即使它不繼承該角色（它能 `SET ROLE`）；適用於 schema 與資料庫的 `CREATE`、資料表的 `TRIGGER`。
- **資安修正**（#331、#332）：資料表的預設值、產生欄位、條件約束、索引、檢視、資料列政策或觸發程序所依賴的函式屬於其他帳號時，會寫入的 job、S2 與還原演練拒絕（原本函式會在種子腳本寫入時以快照帳號執行）。oracle 帳號讀取種子與執行驗證查詢的當下，在同一個連線再檢查一次；原本只在 job 開始前檢查。審查後補強（PR #333，2 項）：依賴關係不論記在哪裡都算（domain、運算子、聚合函式、函式本體）；指令長度的事前檢查與實際執行的指令一致。**行為改變**：資料庫裡有物件引用其他帳號函式的環境要先調整。
- **審查後修正**（PR #327，6 項）：進度檔寫不進去時（例如磁碟已滿），不再還原剛刪掉的快照而誤鎖資料庫；擴充套件所在的 schema 與設定資料表不還原，原本會讓還原失敗；快照與 checksum 確認是同一個狀態；演練的修改一定會改變 checksum；中斷時不留下沒有紀錄的快照檔；快照帳號有 `ALTER DEFAULT PRIVILEGES` 時拒絕，否則還原會讓應用程式多出權限。
- **介面改變**：`TargetState` 新增 `discard`；`DrillDriver` 新增 `use`、`refusal`、`not_ours`、`discard`。
- **限制**：快照檔沒有加密；快照帳號必須擁有所有物件；其他人透過同一個應用程式寫入的資料會被還原蓋掉而無法發現；資料庫以外的效果無法還原。
- **尚未支援**：遠端資料庫（#326）、`provider_api`、以快照重置種子。

## 執行期：會寫入的 S1 job 與種子重置（2026-12-25，#314 第二部分）

- **問題**：會寫入的 S1 job 一律拒絕，因為沒有東西能把種子資料復原；資料庫目標的所有權也無法驗證。
- **決定**（使用者，2026-12-25）：以 `psql` 對本地 PostgreSQL 執行 hash 相符的 SQL 腳本；會寫入的 S1 也要在同一批證明資料庫的所有權。
- **新增**：`snapshot/local_postgres.py` 建立、重置並核對種子；`db_comment` 所有權驗證（#312 的一部分）；環境變數 `VIBECHECK_Z3_SQL_DIR`；`reseed_per_trial`（docs/08 §2.3、§5.3、§11.6）。`examples/invoices-app` 可以修改發票，並附種子腳本與跨租戶修改的測試案例。
- **行為改變**：會寫入的 job 在開始之前建立種子，失敗時略過（`seed_setup_failed`）；ROE 沒有 `db_access` 時拒絕。
- **審查後修正**（PR #325，7 項）：`psql` 15 以前的版本拒絕；種子以主鍵確認存在；寫入前以現在的憑證再核對資料庫註解；排除任一本機名稱就排除整台本機；停止條件成立後不再重置種子；伺服器不支援連線檢查（Windows）時仍可使用，逾時改由程式結束連線；過長的 SQL 在碰資料庫之前拒絕。
- **資安審查後修正**（PR #325）：使用中的 seed manifest 直接與 ROE 所簽的 hash 比對；原本比對的是重驗 ROE 時再讀一次的內容，中間換過檔案就不會發現。docs/08 補充重置用的資料庫帳號不可以是超級使用者。
- **介面改變**：`TargetState` 新增 `use`、`refusal`、`not_ours`、`setup_seeds`，`reset_seeds` 多收指紋；`JobStep` 新增 `reseed`。
- **尚未支援**：S2、快照與遠端資料庫（#317）、`dns_txt` 與 `platform_project`（#312）、登入（#313）、`{created:}`（#315）。

## 執行期：執行 S0 與不寫入的 S1 job（2026-12-24，#314 第一部分）

- **問題**：`run execute-job` 沒有執行器，一律拒絕；測試案例也沒有可以直接執行的格式。
- **決定**（使用者，2026-12-24）：步驟寫在測試案例的 `tool_binding.params`；先做 S0 與不寫入的 S1；run 層級的停止條件觸發後，同一個 run 拒絕之後的 job。
- **新增**：`http:request`（docs/04 §4.2）：宣告式的請求與條件，不執行產生的程式碼；`executor/http_program.py` 供 B3 與執行器共用，參考驗證器有對應的 `E-TC-TOOL`。`executor/http_executor.py` 經 per-job 代理執行，並接上停止條件、build ID 與健康檢查（docs/08 §2.3）。`examples/invoices-app` 可以回應 build ID，並附一份跨租戶讀取的測試案例。
- **修正**：停止條件的 p95 延遲原本一個慢回應就會停止 run，現在依 docs/03 §7.3 至少要 20 個請求；429 的時間窗改用自己的設定，原本用了共同的時間窗。
- **審查後修正**：健康檢查只送到這一批已驗證所有權的目標；代理不會轉送的標頭、含空白的路徑在執行前拒絕；停止條件的計數跨 job 累計（`sandbox_job_end` 的 `stop_state`）；延遲基準改量 job 的對照請求，3 倍上限至少 300 ms；PII 逐一檢查每個字串；`build_identity.path` 可以帶 query；參考驗證器遇到不是清單的 `params.requests` 不再當掉。
- **資安審查後修正**：`run execute-job` 執行前依目前的 ROE、`tools.yaml` 與 seed manifest 重新計算安全等級；原本只有 `run plan-job` 會算，新簽的 ROE 禁用工具後，先前規劃的 job 仍會執行。
- **介面改變**：`Executor` 的方法多收 `JobStep` 與 `permit`，並新增 `problem`；`JobObservation` 新增 `stop`；`TargetState` 可以沒有。
- **尚未支援**：會寫入的 S1（#314 第二部分）、S2（#317）、登入（#313）、`{created:}` 與 GraphQL（#315）、HTTPS、重播。

## 執行期：本地目標的所有權驗證（2026-12-24，#312 第一部分）

- **問題**：`run ownership-check` 沒有實作，一律拒絕；沒有所有權驗證，任何 B4 job 都不能執行。
- **新增**：`runs/ownership.py` 以 `well_known_path` 驗證本地的 http 目標，請求經 per-job 代理；`keys/secret_store.py` 由 `VIBECHECK_Z3_SECRET_STORE` 指定的檔案讀取 token（docs/08 §2.3、§5.3）。`examples/invoices-app` 可以提供 token 檔。
- **尚未支援**：`dns_txt`、`platform_project`、`db_comment` 與 https 目標還不能檢查。無法檢查時整批拒絕、不留紀錄，不記成驗證失敗，因為失敗會讓該目標的 job 永久略過；以 `--target` 選能檢查的目標。
- **修正**：per-job 代理原本要求 ROE 目標的 `environment` 是 `local`，但 ROE schema 沒有這個值，所以符合 schema 的 ROE 開不了代理。現在只看主機是否為 `localhost`、`127.0.0.1`、`[::1]`；解析出的位址仍必須是 loopback。
- **介面改變**：`OwnershipVerifier.verify` 多收 `OwnershipStep`（run、ROE、停止檔），並新增 `problem`；`CannotCheck` 表示無法檢查。

## 執行期：Scope Proxy 放行前檢查租約與停止檔（2026-12-24，#311）

- **問題**：失去租約的舊 worker 仍能經代理送出請求；`run abort` 停不了執行中的 job；沒有收到回應的寫入可能被工具自動重送（BL-31）。
- **決定**（使用者，2026-12-24）：代理直接檢查 `run abort` 寫入的 `kill_switch.json`，`run abort` 的用法不變。
- **新增**：`executor/dispatch.py` 的 `SendPermit`；代理在每個請求送出前詢問它，不確定就拒絕。寫入先在 `DispatchJournal` 記下意圖；結果不明時，該 job 之後的寫入一律拒絕。`JobProxies.kill`（docs/08 §11.7）。
- **介面改變**：`JobProxies.open_job` 必須給 `permit`；`Executor.run` 多收一個 `permit`。
- **行為改變**：執行中被停止的 job，執行器回報的結果不採用；目標仍會還原。
- **資安審查後的修正**（開 PR 前）：目標先回 1xx 中途回應時，寫入原本會記為完成，現在維持結果不明；等待連線期間 run 被停止或失去租約時，請求原本仍會送出，現在連上之後再檢查一次。

## 執行期：B4 的 per-job Scope Proxy（2026-12-24，#310）

- **問題**：現有的本機代理只支援 B1 的唯讀爬行：沒有 per-job 權杖、丟掉請求 body、自動跟隨轉址，也沒有套用測試案例的白名單（BL-38）。
- **新增**：每個 job 一個 mitmproxy 行程（`scope_proxy/job_rules.py`、`mitm_process.py`、`job_proxy.py`）。規則重用 `safety.py`，並以 parity 測試對齊參考實作；無法確定讀法或還不支援的請求一律拒絕；每個決定都寫入請求紀錄（docs/08 §11.7）。
- **相依**：新增 `requirements-mitmproxy.txt`（附 hash），裝在獨立的虛擬環境，由 `VIBECHECK_SCOPE_PROXY_PYTHON` 指定；不是執行期或驗證器的相依套件。CI 新增 `scope-proxy` job。
- **行為改變**：B1 的 `ScopeProxyHttpServer` 不再自動跟隨轉址，越界的轉址回 403。
- **還沒有接上**：`run execute-job` 要等 #311 與 #314，目前仍拒絕執行。
- **審查後的修正**（PR #321，合併前）：
  - job 到期後才送完 body 的請求原本仍會送出；現在送出之前再檢查一次到期時間；
  - `close_all` 原本遇到第一個錯誤就停下，並會等待正在開啟的 job；現在先停止每個代理再回報錯誤；
  - 請求紀錄寫壞的 job 原本回報成正常結束；現在 `stopped_early` 為真；
  - 含空白或控制字元的參數名稱，以及名稱含底線的標頭，原本能避開物件綁定與標頭檢查；現在拒絕；
  - B1 代理原本會使用環境變數 `HTTP_PROXY` 指定的代理；現在不使用。

## 執行期：整庫還原的排他租約（2026-12-23，#316）

- **問題**：整庫快照還原會連別人的寫入一起還原，而原本只有每個 run 一把檔案鎖，擋不住另一個 run、指向同一資料庫的另一個目標別名，或外部寫入（BL-28）。
- **決定**（使用者，2026-12-23）：租約存在 Z3 的 SQLite 帳本；由程式檢查其他寫入者，不明就拒絕；還原並核對後才放行。
- **新增**：`executor/restore_scope.py`（資料庫層級的租約，每列簽署）；`run execute-job` 與 `run restore-drill` 從快照前持有到還原完成；CLI `run release-scope`，由 `infrastructure_owner` 簽署解除。
- **行為改變**：`run restore-drill` 必須給 `--job-ledger`；同一個資料庫上會寫入的 job 一次只能跑一個；`TargetState` 與 `DrillDriver` 新增 `resource()`、`other_writers()`；演練結果多了 `restored`、`resource` 與 `fencing_token`。
- **審查後的修正**（PR #320，合併前）：
  - 稽核紀錄、run 紀錄與進度檔一起被換回舊版時，原本會簽署釋放仍是改過狀態的資料庫；現在碰目標前先確認紀錄最後的錨點就是 Z3 最後簽的那一個（job、演練與所有權驗證）；
  - 快照前當機的 job，重做時被略過或拒絕，原本會一直鎖住資料庫；
  - 應拒絕的演練原本先查詢資料庫才拒絕；checksum 看不到修改的演練原本算成已還原；
  - 指令因錯誤結束而目標仍是改過的狀態時，說明並列出聯絡人；仍被鎖住的資料庫會印出名稱與解除方法；
  - 帳本無法讀取，或 `release-scope` 遇到 run 正被使用時，原本直接當掉，現在以結束碼 9、7 說明。
- **第二次審查後的修正**（PR #320，合併前）：
  - 快照沒有傳回參照時不再修改資料（演練），也不再執行 job；只有看過 checksum 因修改而改變、又回到原值，演練才算已還原。修改步驟丟例外而 checksum 沒有變過時，資料庫因此保持鎖住；
  - 快照前才發現其他寫入者或失去租約的演練是拒絕，不再記成失敗的演練；
  - 帳本沒有回應或 run 紀錄寫不進去時，仍先說明目標沒有還原並列出聯絡人；
  - job 自己的舊租約還沒到期時不再略過並結案（結束碼 7）；
  - Ctrl-C：還沒碰目標就釋放資料庫，碰過就保持鎖住並列出聯絡人。
- **限制**：只對使用同一份帳本的 run 有效；真正的資料庫驅動程式是 #317，在那之前兩個指令仍然拒絕。

## 證據：Scope Proxy 原型關卡第一段（2026-12-23，#309）

- **執行**：SP-01–SP-08 在 mitmproxy 12.3.2 與自製的標準函式庫代理上逐案執行；報告在 `docs/evidence/scope-proxy-gate-2026-12-23.md`，原型程式與逐項紀錄在 `docs/evidence/scope-proxy-gate/`。不改產品程式。
- **結果**：SP-01–SP-07 兩個候選都通過；SP-08 只在網路命名空間裡通過，工具容器未執行。第一段尚未全部通過，`playwright:api` 維持停用（#318）。
- **決定**（使用者，2026-12-23）：從 MVP-1 起採用 mitmproxy，不用自製代理。U-13 尚未結案；它的相依套件 `ldap3`、`urwid` 是 LGPL，打包散布前要由法務確認。
- **發現**：Playwright 1.63.0 對明文 HTTP 目標也送 `CONNECT`，所以本地目標要用每個 job 一個監聽埠的做法。
- **程式碼審查的 6 個發現**（PR #319，合併前修正；關卡重跑兩次，判定相同）：
  - mitmproxy 的 addon 出錯時會放行請求，改為每個 hook 都拒絕；docs/08 §11.7 列為實作要求；
  - 用反斜線或多餘斜線寫的 `Location` 可以把 Playwright 導到越界主機；
  - 兩個 `Location` 標頭只比對第一個；
  - 接收器沒有計算 HEAD、PUT、不合法的請求與沒有內容的連線；
  - 每個 job 的監聽埠開在主機的 loopback，主機上的程序都能冒用該 job；
  - docs/07 §3 的閘門清單漏列 `ldap3` 與 `urwid`。

## 執行期：執行 B4 job 並記錄（2026-12-23，#303）

- **問題**：G5 核准後的 S2 job 停在 `AWAITING_G5`，S0／S1 停在 `PENDING`；沒有程式寫入 `snapshot_created`、`sandbox_job_*`、`snapshot_restored`／`restore_failed`、testresult、`executed_jobs` 與 `testresults`。
- **決定**（使用者，2026-12-23）：第一版只附介面與測試用的假實作（真正的執行器為 #304）；沒有白箱來源的威脅，結果先寫入保留的叢集編號；前置檢查只略過或拒絕，不轉 `STOPPED`（#307）；會寫入的 S1 結束後重置種子。
- **新增**：`runs/execute_job.py` 與 CLI `run execute-job`（docs/08 §2.3）；`runs/jobs.py` 的 `approved_testcase`，由 `plan_job` 與執行前的檢查共用。
- **驗證器修正**（`E-RUN-OWNERSHIP`）：原本每一筆所有權結果都必須早於對該目標的第一個 B4 job，所以依 docs/03 §5.5 每批重驗、或 resume 後重驗的 run 一定被判錯；最近一次驗證失敗後才開始的 job 反而沒有報錯。現在改為：每個 B4 job 開始前，對其每個目標的最近一次 `ownership_check` 必須是 ok。不影響裁決，`rule_version` 不變。
- **程式碼審查的 10 個發現**（PR #308，合併前修正）：
  - 改寫 run 紀錄的指令從讀取到寫回都持有每個 run 一把的檔案鎖；原本 job 執行期間別的指令寫入的內容會被蓋掉，同一個 run 的兩個 job 也能同時執行；
  - `run abort` 之後不再執行 job；原本只看 run 紀錄的 `kill_switch`，而沒有程式會把它設成 true；
  - 前置檢查的略過先存進度再寫紀錄；原本 Z3 簽署後寫不進去時，稽核紀錄永久卡住；
  - `MANUAL` 與沒有 `artifact_sha256` 的測試案例不送到執行器；
  - 先領取租約才寫進度；原本第二個程序會洗掉執行中 job 的進度；
  - 續租結束後才在帳本標記完成；原本兩個執行緒可能簽同一列，留下沒有簽章的列；
  - 失去租約的程序不再還原，也不再寫紀錄；
  - 還原失敗又寫不進紀錄時，指令會說明並列出聯絡人；
  - S2 之後的 S0／S1 要重新驗證所有權；
  - 帳本一次沒有回應不會停止續租。
- **資安審查的 2 個漏洞**（PR #308，合併前修正；攻擊者能寫入狀態目錄但沒有金鑰）：
  - 授權取自沒有簽章的 run 紀錄：把 S2 job 的 `safety_class` 改成 `S0`，就在沒有 G5、演練、快照與還原的情況下執行。現在與紀錄所釘、有簽章的 G4 比對；`roe_ref` 與 `repo_commit` 也與紀錄比對；
  - 稽核紀錄沒有驗證就採信：偽造的「演練成功」或所有權結果能讓 job 執行，截短紀錄能讓已中止的 run 繼續。現在先驗證整份紀錄，讓 job 執行的行必須有自己步驟的錨點，每個 job 開始前先取得 Z3 的錨點。

## 執行期：所有權驗證與還原演練的紀錄（2026-12-23，#302）

- **問題**：沒有任何執行期程式寫入 `ownership_check`、`restore_drill` 事件，也不填 `ownership_results` 與 `restore_drill_ref`；B4 執行 job 後，驗證器必報 `E-RUN-OWNERSHIP`，S2 job 另報 `E-RUN-RESTORE-DRILL`。
- **決定**（使用者，2026-12-23）：第一版只做「介面＋假實作」。真正的實作需要 Scope Proxy 關卡（BL-32）與還原範圍排他權（BL-28），併入 #304；在那之前兩個指令明確拒絕。
- **新增**：
  - `runs/target_checks.py`：`check_ownership`、`run_restore_drill` 與兩個介面；CLI `run ownership-check`、`run restore-drill`（docs/08 §2.3）；
  - `roe_rules.cname_platform_problem`：驗證器 `cname_platform_problems` 的執行期版本。
- **修正**：`SnapshotService.restore_drill` 在修改種子資料之後的步驟失敗時，原本直接記為失敗，修改留在資料庫裡；現在會再還原一次，並在 `detail` 寫明結果。
- **程式碼審查的 6 個發現**（PR #306，合併前修正）：
  - 碰目標之前先建立 `--out`；原本寫不進去時，要等目標碰過才發現；
  - 演練中途被終止時，`--out` 留下「已開始」的記錄，重做會被拒絕；原本沒有痕跡，重做會把改過的資料當成基準；
  - 檢查期間或重做之前稽核紀錄有別的行時，事件取最後一行的時間；原本永遠寫不進去（`E-AUDIT-TS`）。resume 之前的所有權結果不能在 resume 之後補記；
  - `restore_drill_ref` 一律指向最後一次演練；原本重做較舊的演練會改回去；
  - 還原演練只採計最後一次 `VERIFIED` G0b 之後的所有權驗證；原本新 ROE 把同一個目標 ID 換到別的資料庫時，舊結果仍有效；
  - 驗證器對單一目標回傳不合格式的內容時，只有該目標失敗；原本整批遺失，或 run 紀錄寫不進去。
- **已知限制**：`checked_at` 是檢查開始的時間，檢查跨過時間窗結尾時紀錄看不出來。補記時若稽核紀錄最後一行已在時間窗外，事件時間也在時間窗外，驗證器會報 `E-RUN-WINDOW`。依結果略過 job、全部目標失敗時 `STOPPED`、演練 7 天新鮮度的執行期檢查屬於 #303。
- **測試**：`tests/test_issue_302_target_checks.py`；突變清單 `tests/mutations/issue_302_target_checks.json`（37 個）。

## `sandbox_job_end` 的結果 pin 去掉 B5 解讀欄位（2026-12-23，#301，使用者決定，`rule_version 05-v0.19`）

- **問題**（BL-59，實作 B4 時發現的矛盾）：docs/08 §11.18 規定 `result_sha256` 釘的是去掉 `interpreted_by`／`interpretation` 的測試結果 hash。驗證器的 `derive.execution_pins` 卻釘整份結果（`content_hash`）。`sandbox_job_end` 在 job 結束時寫入，那時 B5 還沒有解讀；B5 填入解讀後，結果就對不上執行它的那筆 `sandbox_job_end`，驗證器報 `E-JOB-AUDIT`，`pinned_job_end` 也找不到執行紀錄，結果不能當證據。範例是事後一起簽的，所以先前看不出這個問題。
- **決定**（使用者，2026-12-23）：依 docs/08 修正；#299 拆成 #301–#304，本項先做。
- **修正**：
  - `tools/vchlib/canonical.py` 與 `src/vibecheck/keys/canonical.py` 新增 `RESULT_PIN_EXCLUDED` 與 `result_pin_hash`；
  - `derive.execution_pins` 改用 `result_pin_hash`，四個檢查點（`checks`、`checks_audit` 的 `E-JOB-AUDIT`、`checks_w4`、`expectations`）與 `pinned_job_end` 一起生效；
  - `RULE_VERSION`（`vchlib.adjudicate`、`vibecheck.aggregator.rules`）升為 `05-v0.19`。
- **範例**：`rule_version` 改為 `05-v0.19`，以 `sign_examples.py` 重算到穩定。`audit-event.run-2026-09-23-001` 的 5 個 `result_sha256` 由 expectations 重新推導，四個變體重建。
- **文件**：各文件陳述「目前規則版本」的句子（`check_rule_version.py`）、docs/08 §11.18、docs/09 BL-59 的狀態。BL-59 另一半（W4 的 MANUAL 需求在 G4 逐項核准）仍未實作。
- **測試**：`tests/test_issue_301_result_pin.py`。修正前有 3 個失敗；另 2 個（解讀以外的欄位被改動時仍報錯）是守門測試，修正前後都通過。

## 執行期：G3 決定後改寫 threat 檔的 `review`（2026-12-23，#298）

- **問題**：#295 讓 G3 逐 threat 決定，但 threat 檔的 `review` 仍是 B2 寫入的 `PENDING`，驗證器對執行期寫的每一筆 G3 都報 `E-TRACE-THREAT-REVIEW`；`B3_derive` 只認 `ACCEPTED` 的 threat，也讀不到 G3 的結果。
- **決定**（使用者，2026-12-23）：#298 只處理這一項；B4 執行 job 拆到 #299，採逐步 CLI 指令，BL-59 依 docs/08 處理。
- **修正**：`gates/decide.py` 新增 `note_g3_reviews`，在 G3 紀錄錨定之後、與 `threat_model_ref` 同一處呼叫。依驗證器的對照改寫每個 threat 檔的 `review`（accept → `ACCEPTED`，reject／over_cap → `REJECTED`，其他 → `NEEDS_INFO`；`gate_record_id` 為該 G3，有 `carried_from` 時為來源紀錄）。寫入前先以 schema 驗過，以原子寫入保留原檔格式（JSON／YAML）。`review` 在 `APPROVAL_EXCLUDED` 內，G3 的項目雜湊與 artifact 不變。
- **已知限制**：同一 threat 被兩次 G3 決定時，檔案只記錄較晚那次，驗證器對較早那筆仍會報錯（驗證器原有的語意）。G3 紀錄錨定後、threat 檔寫入前若程序中斷，`review` 會停在舊值。
- **測試**：`tests/test_issue_298_g3_threat_review.py`（6 個），其中 5 個在修正前失敗；第 6 個（被拒絕的 G3 不改動 threat 檔）是防止寫得太早的守門測試。突變清單 `tests/mutations/issue_298_g3_threat_review.json`（5 個）全部 CAUGHT。

## 執行期：G3／G4 逐項決定、S2 job 先登記在 run 紀錄、G5 決定那個 job（2026-12-22，#295）

- **問題**：執行期寫的 G5，驗證器都報 `E-G5-JOB`、`E-G5-G4`，G4 報 `E-RUN-G4`。根本原因：`decide_gate` 對 G3／G4 只寫一筆以 subject 檔名為項目的決定，驗證器找不到任何 threat／testcase；執行期從不寫 `testcase_ids`、`approved_testcase_ids`、`jobs`；G5 在沒有 job 時退而看 run 最新的 `APPROVED` G4。
- **決定**（使用者，2026-12-22）：補齊 G5 之前的整條鏈；B4 實際執行 job 另開 Issue。
- **修正**：
  - `gates/decide.py`：G3／G4 的 `items`（`gate approve --item`）逐項決定，可帶決定檔；整關結果由決定推出；項目雜湊為 `approval_hash`、artifact 為 `set_digest`；G3／G4／G5 不再收 subject。G5 的決定項目與 artifact 依 job 與它的測試案例推出（同驗證器）。
  - `gates/writer.py`：`note_g4_decision`（`testcase_ids`、`approved_testcase_ids`、`artifact_hashes`、`testplan_ref`）；`g5_job_problems`（`E-G5-JOB`，`open_gate` 與 `decide_gate` 都檢查）；`note_g5_decision`（核准時記下 `g5_record_id`，駁回時 job 改為 `SKIPPED`／`g5_rejected`）；`g5_g4_problems` 拿掉「最新 G4」的退路。G3 之後記下 `threat_model_ref`。
  - 新檔 `runs/jobs.py`：`plan_job`（CLI `run plan-job`），在 G4 核准且未變更的測試案例上登記 job，等級取 B3 算出的。
  - 程式碼審查（PR #297）的 3 個發現：
    - G3／G4 的整關結果改依驗證器規則推出：`needs_info` 也算 `PARTIALLY_APPROVED`，原本寫 `NEEDS_INFO`，驗證器報 `E-GATE-OUTCOME`；沒有決定檔時只收 `APPROVED`／`REJECTED`。
    - `plan_job` 只接受 W0 為本 run 釘住的盤點（schema 驗過、內容雜湊等於 `inventory_ref`）；原本任何檔案都會被 B3 採用。
    - G4 寫入前檢查每個測試案例的 threat 在本 run 的 G3 有 accept（`g4_threat_problems`，`E-RUN-G3`）。
  - 08 §3 的 #250 段落與新的 #295 段落。
- **測試**：`tests/test_issue_295_s2_job_chain.py`（21 項：原本 19 項在舊的 `gates`／CLI 上全部失敗；審查的 3 項，含改寫的結果推導那一項，在修正前的 `7edc132` 上失敗），端到端跑 G3 → G4 → 登記 job → G5 後，驗證器對這個 run 不再報 `E-G5-JOB`、`E-G5-G4`、`E-RUN-G4`、`E-RUN-G3`、`E-RUN-JOB`、`E-RUN-S2`、`E-TRACE`、`E-DERIVED`、`E-GATE-OUTCOME`；突變清單 `tests/mutations/issue_295_s2_job_chain.json`（31 個，全部 CAUGHT）。共用夾具 `tests/s2chain.py`；共用的 `verified()` 先以 G3 接受範例 threat T-027 與 T-033。
  - 既有測試改用新介面（不放寬斷言）：`test_roe_gate_approver_check`、`test_gate_approver_check`、`test_gate_timing_check`、`test_gate_opening_time`、`test_g5_opening_job`、`test_phase3b_publisher_sandbox_gates`、`test_issue_250_g5_prewrite`。#250 依賴退路的 3 項改寫為 job 先登記；`issue_250_g5_prewrite.json` 中針對退路的突變改指向逐測試案例的判斷。
- **尚未做**：B4 執行 job（快照、`sandbox_job_start`／`sandbox_job_end`、還原、testresult）要等 B 階段接進 run 的圖；B2 寫出的 threat 檔的 `review` 不由 G3 更新（`E-TRACE-THREAT-REVIEW`）。
## 執行期：B3 在 G4 前檢查需要測試案例或 W0 盤點的三條 ROE 規則（2026-12-22，#236）

- **問題**：`E-ROE-WHOAMI`、`E-ROE-PLATFORM` 的測試案例規則、`E-SEED-SIDE-EFFECT` 只有參考驗證器會檢查；`roe verify` 在 G0b 時還沒有測試案例與 W0 盤點，runtime 沒有任何檢查點。
- **決定**（使用者，2026-12-22）：放在 B3 的 G4 前驗證，違反時拒絕該測試案例；盤點與 seed manifest 不一致時拒絕每個測試案例。
- **修正**：
  - `roe_rules.py`：`whoami_problems`、`shared_platform_testcase_problems`、`seed_side_effect_problems`（錯誤碼同參考驗證器）。
  - `nodes/b3_artifacts.py`：`validate_b3_artifact` 呼叫這三個函式，新增選填參數 `inventory`；共享平台規則判斷用 B3 算出的安全等級。
  - 08 §2.4 的 `checks_roe.py` 列，以及 §11.13 的產物前置條件段落。
  - 程式碼審查（PR #296）的 2 個發現：`validate_b3_artifact` 不再另收 `proven_reads`，改由 `inventory` 推出（`roe_rules.proven_reads`），用了盤點分類就一定檢查 `E-SEED-SIDE-EFFECT`；`target_ids` 含非字串項目時不再丟 `TypeError`，照舊以 S3 拒絕。
- **測試**：`tests/test_issue_236_b3_roe_rules.py`（18 項；前 13 項在 `main` 上全部失敗，審查的 5 項在修正前的 `10d3147` 上失敗 4 項，另 1 項是全非字串的防護），與 `checks_roe.g_roe` 在同一批修改過的範例 bundle 上比對；突變清單 `tests/mutations/issue_236_b3_roe_rules.json`（13 個，全部 CAUGHT）。
- B 階段尚未接進 run 的圖，目前只有自我測試會走到 `validate_b3_artifact`。
- 更正：#250 的段落（08 §2.3、`gates/writer.py` 的說明、本檔 #250 條目）原本把「執行期不記錄 S2 job」標為 #236，改指向新開的 #295。
## 文件：runtime 的 B5 不使用結果分析員，寫明限制並以測試釘住（2026-12-22，#226 第 2 項）

- **決定**（使用者，2026-12-22）：runtime 目前不移植 `vchlib.derive.analyst_check`。
- **08 §2.4**：表格後加一段，寫明 `nodes/b5_readjudicate.py` 不讀 `interpreted_by`／`interpretation`；沒有事先登記解讀的 FAIL 一律 `E_fail_u`、PASS 一律 `E_inc`；D4 的 `analyst_disagrees` 不會出現。§2.3 `Inputs.analyst_disagrees` 的註解同步。
- **測試**：`tests/test_issue_226_b5_no_result_analyst.py`（6 項；文件那一項在 `main` 上失敗，其餘釘住現有行為），含與參考驗證器在範例 `R-TC-031-01-1` 上的差異；突變清單 `tests/mutations/issue_226_b5_no_result_analyst.json`。
- 不改 runtime 行為。
## 執行期：G5 指向的 G4、輪數與抽查推翻後的升級改在寫入前檢查（2026-12-22，#250）

- **問題**：G1–G5 的核准者與時間規則已在決定當下檢查（#246–#248），但 08 §3 記載還有三條只由參考驗證器事後檢查：G5 指向的 G4（`E-G5-G4`）、輪數上限（`E-GATE-ROUND`）、抽查推翻後 `team` 的 G5 需要兩位資安審查者（`E-G5-TWO-PERSON`）。違反的 G5 仍會被寫入並錨定，要到驗證時才失敗。
- **修正**（`gates/writer.py`、`gates/decide.py`）：
  - `keep_gate_record`：每個決定錨定前，把完整關卡紀錄存成稽核紀錄旁的 `gates/<run_id>/<id>.json`；讀回時以 `gate_decision` 釘住的雜湊確認。#250 之前決定的 G4 以重做那一步補存（08 §3）。
  - `g5_g4_problems`：G4 是本 run 決定過的、在 G5 開啟前決定、是當時最新且 accept 的決定（run 紀錄有這個 job 時依它的測試案例），核准者不重疊。
  - `g5_escalation`：讀其他 run 的稽核紀錄（`<state>/runs/*/` 與本紀錄所在資料夾的 `*.jsonl`），找已錨定、早於本 run 開始、推翻 G5 的抽查；`approver_problems` 帶 `writer` 時套用兩人規則。
  - `round_problems`：`_decide` 寫入前檢查 1 ≤ `round` ≤ 上限（執行期只寫第 1 輪，這項只是防護）。
  - 不符時與核准者、時間的問題一起列在同一個 `ValueError`，什麼都不寫。
  - 順帶：run 紀錄的 G5 `gate_records[].job_id` 原本一律寫 `null`（`E-DERIVED`），現在寫入關卡紀錄的值；同一個決定重做時（#269），run 紀錄不再重複列出它。
  - 程式碼審查（PR #293）的 4 個發現：紀錄改在錨定前保存；保存路徑依 run 分開；升級也讀同一資料夾的紀錄；寫明舊 G4 的補存方式。
- **限制**：執行期還不記錄 S2 job（#295），驗證器對執行期寫的 G5 仍報 `E-G5-G4`／`E-G5-JOB`。（#295 已補上，見上方條目。）
- **測試**：`tests/test_issue_250_g5_prewrite.py`（27 項；前 22 項在 `main` 上失敗，審查的 4 項在修正前的 `f1832f4` 上失敗）；突變清單 `tests/mutations/issue_250_g5_prewrite.json`（24 個，全部 CAUGHT）。三個測試原本決定的 G5 沒有 G4，現在先決定一個 G4（`test_g5_opening_job`、`test_gate_timing_check`、`test_phase3b_publisher_sandbox_gates`；後者的 G5 改由 heidi＋frank 核准，因為範例只有 erin 與 heidi 兩位資安審查者，G4 的核准者不能再核准 G5）。
## 執行期與驗證器：bundle 保留每一份 ROE，換 ROE 後 resume 的 run 能完整驗證（2026-12-22，#252）

- **問題**：ROE 在 run 執行中到期時，run 轉為 `SUSPENDED`，換新簽的 ROE 後 resume。bundle 只有一份 `roe.yaml`，驗證器拿它判斷整個 run：
  - 舊 ROE 下的 G0b 紀錄每筆報 3 個 `E-DERIVED`；
  - 舊 ROE 下決定的 G3 被拿新 ROE 的效期與核准者判斷（`E-GATE-ROE-VALIDITY`、`E-GATE-ROE-APPROVER`）。

  換 ROE 後 resume 的 run 因此一定無法通過驗證（PR #292 重現）。
- **修正**（使用者選定的模型：bundle 放多份 ROE，以內容雜湊對應）：
  - `gates/writer.py`：`decide_g0b` 在寫入稽核紀錄前，以 `archive_roe` 把讀到的 `roe.yaml` 原始位元組存成設定目錄下的 `roe-archive/<hex>.yaml`。同名檔內容被改過時拒絕，什麼都不寫。
  - `tools/vchlib`：
    - `bundle` 載入 `roe-archive/`；
    - `derive.Index.roe_of`／`roe_at` 找出一筆紀錄或一個時間點對應的 ROE；
    - `gate_artifact`、run 的 `roe_ref`、`g_gates`（G0b 核准者、`E-GATE-ROE-*`、`E-G5-WINDOW`）、`g_signatures`（`E-GATE-G0-VERIFY`、每份封存 ROE 的簽章、STOPPED 後 resume 的 test_lead）與 `checks_runs` 的時間窗改依對應的 ROE 判斷。
  - 新錯誤碼 `E-ROE-ARCHIVE`：封存檔名不是自己的內容雜湊，或 `engagement.id` 不是本 bundle 的委任。
  - 沒有封存檔的 bundle 行為不變（退回 `roe.yaml`）。
- **測試**：`tests/test_issue_252_roe_change.py`（9 個），附突變清單 `tests/mutations/issue_252_roe_archive.json`。
- **文件**：`docs/08` G0b 的落地（取代「參考驗證器的限制」）與 §5.1 設定檔表；`docs/schemas/README.md` 錯誤碼表。

## 執行期：送簽中記錄的時間由 Z3 確認（2026-12-22，#290）

- **問題**：#287 之後，`<log>.anchoring` 的時間仍可落在稽核紀錄最後一行與機器時鐘之間。記錄沒有簽章，冪等鍵不含時間，能寫狀態目錄的人放一份記錄，就能替沒帶 `--at` 的步驟選時間。
- **決定**（使用者分類 #290）：由 Z3 確認。
- **修正**：
  - `audit/countersign.py`：副簽器新增唯讀查詢 `signed_time(engagement_id, run_id, request)`；`LocalCountersigner` 從驗過簽章的狀態檔回答。
  - `audit/subprocess_z3.py`：stdin 協定新增 `op: signed_time`；沒有 `op` 的請求照舊副簽，其他 `op` 以 `malformed_request` 拒絕。子行程的收送迴圈抽成 `_exchange`。
  - `audit/writer.py`：`in_flight(countersigner)` 只認 Z3 簽過的記錄，時間用 Z3 簽下的 `ts`，Z3 沒簽過的記錄刪除；`in_flight_time` 沒有副簽器時不給時間；`anchor_after` 遇到 Z3 沒簽過、與這次請求不同的記錄，刪除後照常送出。
  - `__main__._step_at` 與 `graph/runner.py` 的步驟時間改傳副簽器。
  - 08 §2.3、§3、§11.19 同步更新。
- **測試**：
  - `tests/test_issue_290_in_flight_confirmed.py`（9 個）。修正前 8 個失敗，格式錯誤查詢的拒絕測試在修正前已通過。
  - 既有測試：`tests/test_atomic_anchor.py` 的替身補上 `signed_time`；`tests/test_issue_266_in_flight_anchor.py` 的一個測試改為帶副簽器查詢（沒有副簽器時記錄不給時間），斷言不變。
  - 突變清單：`tests/mutations/issue_290_in_flight_confirmed.json`（8 個）；6 個既有清單的錨點改指新程式碼。

## 執行期：狀態目錄的寫入者不能替步驟選過去的時間（2026-12-21，#287）

- **問題**：沒帶 `--at` 的逐步指令沿用 `<log>.anchoring` 的時間（#266）或稽核紀錄中 `gate_decision` 的時間（#269）。兩者都沒有驗證，能寫狀態目錄的人可以預先放一份，讓 G0b 等步驟以他選的過去時間評估。
- **決定**（使用者分類 #287）：集中時間守門，只採信已驗證的決定。
- **修正**：
  - `audit/writer.py`：`_commit` 與 `anchor_after` 拒絕早於稽核紀錄最後一行的時間（`AuditOutOfOrder`，`E-AUDIT-TS`），什麼都不寫、不送 Z3；同一秒照常寫入。
  - `gates/writer.anchored_decision_time`：只在 `gate_decision` 之後有錨點、且 `verified_bytes` 驗證通過時回傳它的時間。
  - `__main__._step_at`：`gate verify`／`approve` 改用 `anchored_decision_time`。
  - 08 §3 同步更新；剩下的範圍：`.anchoring` 的時間仍可落在最後一行與機器時鐘之間。
- **測試**：
  - `tests/test_issue_287_step_time.py`（7 個）。修正前 6 個失敗，同一秒的對照組通過。
  - `tests/test_issue_281_expire_w5_verified.py`：在驗證與錨點之間放進的那一行改用最後一行的時間，仍測同一件事。
  - 突變清單：`tests/mutations/issue_287_step_time.json`（6 個）；`issue_269_g0b_step_retry.json` 的 2 個錨點改指新程式碼。

## 執行期與文件：金鑰外洩後收不了尾的 run 說明怎麼收尾（2026-12-21，#285）

- **決定**（使用者分類 #285）：
  - 擁有者唯一的金鑰外洩：維持 03 §5.6，先由 org_root 補發，再以新金鑰 `run resume` 收尾，不改驗證器。
  - Z3 金鑰外洩：以 03 §6.1 第 5 步為準，進行中的 run 不收尾、以新 run 重跑，不實作 Z3 金鑰輪替。
- **修正**：
  - `graph/runner.py`：`SUSPENDED`／`STOPPED` 的 run 沒有可簽 `run_resume` 的人時，結束碼 5 的訊息指名可簽的人，並指出 compromised 的金鑰要先補發（`_who_resumes`）。
  - `audit/trust.py`：Z3 金鑰外洩的結束碼 8 訊息指出錨點全部無效、run 以新 run 重跑。
  - 06 §1.9 第 1 點寫明擁有者金鑰外洩的程序；第 3 點更正為舊 Z3 金鑰的副簽全部失效（原文寫撤銷前仍有效，與 03 §6.1 第 5 步衝突）。08 §3 同步更新。
- **測試**：
  - `tests/test_issue_285_compromised_ends.py`（3 個）。修正前，兩個訊息測試失敗；補發後收尾的對照組通過。
  - 突變清單：`tests/mutations/issue_285_compromised_ends.json`（4 個）。

## 執行期：逐步 G0b 收尾失敗後以同一個決定重試；Z3 金鑰外洩時不以它副簽收尾（2026-12-21，#269、#285）

- **問題（#269）**：逐步指令 `gate verify --gate G0b` 結束 run 時有兩次寫入。Z3 在第二次失敗（結束碼 9）後，紀錄中已有錨定的決定，run 紀錄卻沒寫。實測發現重試不會被拒：不帶 `--at` 時以現在時間重建關卡紀錄，寫出與紀錄中決定不符的關卡紀錄、`decided_at` 與狀態變更（`E-GATE-TIME`、`E-AUDIT-GATE`）；帶不同的 `--at` 也一樣。
- **修正（#269）**：
  - `__main__._step_at`：`gate verify`／`approve` 沒帶 `--at`、也沒有送簽中的請求時，沿用紀錄中這個關卡紀錄識別碼的 `gate_decision` 時間。
  - `gates.writer._decide`：紀錄中同一識別碼的決定雜湊不同（時間或文件不同）→ `AuditConflict`（結束碼 7），什麼都不寫；所有關卡都適用。
- **問題（#278 的後續）**：Z3 執行者自己的金鑰被標成 compromised、撤銷時間晚於最後一個錨點時，#278 的放寬規則讓 `run abort` 成功，但 `run_end` 是由已撤銷的金鑰在撤銷之後副簽的。
- **修正**：`audit/trust.compromised_as_revoked` 不放寬 `z3_executor` 的金鑰，改為結束碼 8、不送簽，訊息指出 Z3 的金鑰已外洩。收不了尾的缺口（Z3 沒有輪替金鑰的路徑；擁有者唯一的金鑰外洩、尚未補發）記為 #285。
- **測試**：
  - `tests/test_issue_269_g0b_step_retry.py`（4 個：ABORTED／SUSPENDED 失敗後不帶 `--at` 重試、不同 `--at` 被拒、對照組）。
  - `tests/test_issue_278_compromised_abort.py` 新增 2 個（Z3 金鑰外洩；Z3 與擁有者金鑰都外洩）。
  - 修正前新測試失敗（#269：3 個；Z3：2 個），修正後通過。
  - 突變清單：新增 `tests/mutations/issue_269_g0b_step_retry.json`；`issue_278_compromised_abort.json` 新增 2 個；`issue_266_in_flight.json` 與 `issue_278` 各重新指向 1 個錨點。

## 執行期：金鑰事後被標成 compromised 的 run 以 `run abort` 收尾為 ABORTED（2026-12-20，#278）

- **問題**：已核准的 run，若事後有一把簽過它稽核紀錄的金鑰被標成 `revocation_reason: compromised`，它的稽核紀錄不再驗過：之後每次 `run resume` 都回結束碼 8，帶副簽器的 `run abort` 寫了 kill switch 也送不出 `run_end`（#277），沒有指令能結束它。06 §1.9 第 1 點規定這種 run 應該 `ABORTED`。
- **決定**：採方向 A（Issue #278）：compromised 仍讓過去的簽章全部失效，G1 的 `_verified_log` 不變，補上收尾路徑。
- **修正**：
  - `audit/trust.py`：新增 `compromised_as_revoked`（記憶體中的副本，compromised 改為在 `revoked_at` 一般撤銷）；`verified_bytes`／`verified_tail` 新增 `compromised_ends_aborted`：嚴格驗證失敗、但以副本驗得過時，才接受這份稽核紀錄。只因 compromised 金鑰驗不過時，結束碼 8 的訊息指出以 `run abort` 收尾。
  - `graph/runner.py`：`_close_run` 把收尾狀態交給 `_LogTrust.verify`，只有 `ABORTED` 放寬。
- **測試**：新增 `tests/test_issue_278_compromised_abort.py`（6 個；先失敗：在 `main` 上 3 個失敗——沒有提示、`run abort` 無法收尾；3 個通過——其他驗不過的原因與撤銷後才簽的行照舊擋下、對照組）。
- **突變**：新增 `tests/mutations/issue_278_compromised_abort.json`（6 個，全部 CAUGHT）；`issue_262_verified_log.json`、`issue_277_close_verified.json` 各一個錨點改指新程式碼。`tests/test_issue_277_close_verified.py` 中替換 `_LogTrust.verify` 的 3 個替身改為接受並轉交新的 keyword 參數（斷言不變）。
- **文件**：06 §1.9 第 1 點、08 §3 的 #277 段落。

## 資安：`run expire` 與白箱 W5 送 `run_end` 前也驗證稽核紀錄（2026-12-20，#281）

- **問題**：#277 讓 `_close_run` 送 Z3 副簽 `run_end` 前先驗整份稽核紀錄，但 `ops.expire_resumable_run`（`run expire`）與 `runs.w5.publish_w5_report`（`run whitebox`）也送 `run_end`，卻直接呼叫 `anchor_after`。能寫 state 目錄的人可以在上一個錨點之後接上簽章無效的行，等操作者 `run expire`，讓 Z3 副簽它們。
- **修正**：
  - 新增 `audit/trust.py`：`untrusted_registry`、`verified_bytes`、`tail_of`、`verified_tail`，由 `graph/runner.py` 移出（runner 不再保留一份）；
  - `AuditWriter` 新增唯讀屬性 `path`、`run_id`、`engagement_id`；
  - `run expire`：從 `--root` 的設定目錄載入金鑰登錄與工具箱，驗證後把 `verified_tail` 傳給 `anchor_after`；`IntegrityError` → `OpsError`，結束碼 8，什麼都不寫；
  - W5：`publish_w5_report` 新增 `allow_test_keys`，由 `run_whitebox` 傳入；從 run 紀錄的設定目錄載入，驗證後傳 `verified_tail`；CLI `run whitebox` 接住 `IntegrityError`，結束碼 8。
- **測試**：新增 `tests/test_issue_281_expire_w5_verified.py`（7 個；先失敗：在 `main` 上 5 個失敗——Z3 被詢問、CLI 回 9 而不是 8、expire 與 W5 在驗證後接上的行沒被擋；2 個對照組通過）。`test_issue_262_verified_log.py` 改 patch `vibecheck.audit.trust.verify_audit_log`（函式搬家）。
- **突變**：新增 `tests/mutations/issue_281_expire_w5_verified.json`（7 個，全部 CAUGHT）；`issue_262_verified_log.json`、`issue_277_close_verified.json`、`w5_report.json` 的錨點改指新位置。
- **文件**：08 §3 的 #277 段落。

## 執行期：Z3 拒簽或稽核紀錄寫不成時，另一個 run 的 checkpoint 也回結束碼 8（2026-12-20，#279）

- **問題**：#262 之後，`_state_of_run` 在 checkpoint 指向另一個 run 時丟出 `IntegrityError`，但 3 個重讀 checkpoint 的地方沒有接住：`_log_not_written`，以及 `start_run`／`resume_run` 處理 `AnchorRejected`／`Z3Unavailable` 的地方。第一次讀取之後、失敗之前 checkpoint 被換掉時，指令以未處理的例外結束，而不是結束碼 8。
- **修正**（`graph/runner.py`）：這 3 處都接住，回傳結束碼 8（`FAILED`），不在那個 checkpoint 上寫 SUSPENDED，也不寫 `run_suspended`。`_log_not_written` 的訊息同時說明稽核紀錄沒寫成的原因。
- **測試**：新增 `tests/test_issue_279_checkpoint_swapped.py`（4 個；先失敗：修正前 3 個以 `IntegrityError` 例外結束，對照組通過）；新增突變清單 `tests/mutations/issue_279_checkpoint_swapped.json`（5 項）；更新 `issue_214_run_record.json` 1 個錨點。
- **文件**：08 §3 的 #262 段落。

## 資安：送 `run_end` 給 Z3 之前先驗證稽核紀錄（2026-12-20，#277）

- **問題**：`_close_run` 送 Z3 副簽 `run_end` 錨點之前，不驗證稽核紀錄（`AuditWriter` 只檢查行號與 hash chain）。能寫 state 目錄的人，可以在上一個錨點之後放進簽章無效或不是本 run 的行，再在 checkpoint 放一個 `pending_close`，等操作者 `run resume`，讓 Z3 在這些行上副簽。#262 只在採信 G1 決定之前驗證。
- **修正**（`graph/runner.py`、`__main__.py`）：
  - `_close_run` 新增 `trust`（`_LogTrust`：金鑰登錄、工具箱、`allow_test_keys`），送 Z3 之前以 `_verified_log` 驗整份紀錄；不通過，或有副簽器卻沒有 `trust` → `IntegrityError`；
  - `run start`、`run resume`（圖跑完後與只補收尾兩處）、`run abort` 都傳入 `trust`，`IntegrityError` → 結束碼 8，不送 Z3、什麼都不寫；
  - `abort_run` 新增 `toolkit_path`、CLI `run abort` 新增 `--toolkit`：帶副簽器卻沒給 → 結束碼 3，什麼都不寫。
  - 程式碼審查（PR #280）的 2 個發現：
    - 驗證與送簽之間的空檔：驗證時記下稽核紀錄結尾的 hash（`verified_tail`），`AuditWriter.anchor_after` 在鎖內重讀時結尾必須仍是它，否則 `IntegrityError`（原本驗證在鎖外，之後才接上的行也會被 Z3 副簽，TOCTOU）；
    - `run abort --toolkit` 讀不到，或不信任金鑰登錄：在寫 kill switch 之前就檢查，結束碼 8、什麼都不寫（原本先寫了 kill switch、`run_aborted` 行與 `pending_close` 才失敗）。
- **限制**：上一個錨點之後沒有簽章的系統行，偽造的與 run 自己寫的無法分辨（08 §3）。
- **測試**：
  - 新增 `tests/test_issue_277_close_verified.py`（8 個，審查後再加 3 個：驗證後才接上的行、讀不到與不信任金鑰登錄的 `--toolkit`；先失敗：在 `b27e5a4` 上這 3 個失敗，其餘 8 個通過）。先失敗：在 `main` 的 `d089733` 上 6 個失敗、1 個對照通過；其中 2 個是因為 `_LogTrust` 還不存在才失敗，不是因為行為。
  - 既有測試：帶副簽器的 `abort_run` 與 `run abort` 補上 `toolkit_path`／`--toolkit`。`test_issue_262_verified_log.py` 的 kill switch 測試改為結束碼 8（原本是 Z3 拒簽後 SUSPENDED、結束碼 9）。
  - 新增突變清單 `tests/mutations/issue_277_close_verified.json`（12 項，審查後 18 項）；`issue_214_run_end_anchor_cli.json` 補 1 項；更新 `issue_214_run_record.json`、`issue_214_run_end_anchor_cli.json` 的錨點。
- **文件**：08 §3「送 `run_end` 給 Z3 之前也先驗證」、CLI 表 `run abort --toolkit`。

## 執行期：圖看到 kill switch 時也走待收尾，程序死掉後能以 `run resume` 補上（2026-12-20，#260）

- **問題**：圖在節點邊界看到 kill switch 時（`lgapi`），把 checkpoint 直接寫成 `ABORTED`、沒有 `pending_close`，再由 `_close_run` 寫入狀態變更與 `run_end` 錨點。程序在兩者之間死掉時，checkpoint 是終止狀態，稽核紀錄卻停在 `RUNNING`，連 `kill_switch` 行都沒有；`run resume` 與 `run abort` 都回結束碼 7，沒有指令能補上收尾（`E-AUDIT-TAIL`、`E-RUN-STATUS`）。收尾時間每次重算，Z3 簽過的請求重送時也不是同一個請求。
- **修正**：
  - `graph/lgapi.py`：`invoke` 新增可選的 `on_kill`，算出 kill switch 中止時的狀態；不給時行為不變。
  - `graph/runner.py`：
    - `_on_kill`：有副簽器的 `run start`／`run resume` 傳入，寫入 `pending_close`（`ABORTED`、原因、時間），run 維持原狀態；以 `run abort` 相同的 key 補寫 `kill_switch` 行；
    - `RunLedger.read_kill_switch_record()`：kill switch 的原因與簽署人；
    - `resume_run`：checkpoint 已終止、稽核紀錄未終止且帶副簽器時，先把推出的 `pending_close` 寫進 checkpoint，再只補收尾；
    - `resume_run`／`abort_run`：這種 run 的結束碼 7 訊息提示以 `run resume` 帶副簽器補收尾。
    - 程式碼審查的 2 個發現：
      - 舊版留下、Z3 已簽的 `run_end` 還在送簽中時，`resume_run` 推出的收尾時間沿用那個請求的時間（原本用現在的時間，寫入時一定被 `AnchorInFlight` 拒絕，且錯的時間已固定在 checkpoint，永遠救不回來）；
      - `_on_kill`：稽核紀錄已有 `kill_switch` 行時不再寫（原因不同時原本會丟出沒有人接住的 `AuditConflict`）。
- **測試**：
  - 新增 `tests/test_issue_260_kill_switch_close.py`（9 個，其中 2 個為審查發現補的，在 `56664a3` 上都失敗：結束碼 9、`AuditConflict`）：依 Issue 重現的 resume 路徑、`run start` 路徑、Z3 簽了才死的重送、`run abort` 寫過的 `kill_switch` 行不重複、舊版留下的終止狀態、推出的收尾先寫進 checkpoint，以及對照（稽核紀錄已終止的 run 仍是結束碼 7）。
  - 先失敗：在 `main` 的 `a25645c` 上 5 個失敗、2 個對照通過；修正後 7 個全部通過。
  - `tests/test_graph_ended_run.py::test_a_run_the_kill_switch_ends_is_at_no_node`：kill switch 的 checkpoint 改為 `RUNNING`，`pending_close` 為 `ABORTED`。
  - `tests/test_graph_ended_run.py` 新增 `test_lgapi_without_on_kill_the_kill_switch_ends_a_run_at_no_node`：有副簽器的 run 改走 `on_kill` 後，`lgapi` 不帶 `on_kill` 的 kill switch 分支（`ABORTED`、不在任何節點）改由直接呼叫圖的迴圈來測；`graph_ended_run.json` 的突變「kill switch keeps the node」原本因此 MISSED，另新增 `_on_kill` 的同類突變。
  - 新增突變清單 `tests/mutations/issue_260_kill_switch_close.json`（14 項）。
- **文件**：08 §3「圖看到 kill switch 時也是待收尾」。

## 資安：採信稽核紀錄前先驗證，checkpoint 必須是本 run 的（2026-12-20，#262）

- **問題**：執行期採信稽核紀錄之前不驗它的完整性。`node_b_g1` 用 `_decided_in_log`（#261）判斷 checkpoint 說的 G1 核准是否在稽核紀錄中，但只逐行讀 JSON，不驗 hash chain，也不驗錨點的 Z3 副署。能寫 state 目錄的人可以：
  - 在 `audit.jsonl` 附加 G1 `APPROVED` 的決定與一筆沒有有效副署的錨點，再改 checkpoint 的 `gate_refs`，`run resume` 就不帶不變量、不帶核准者，跳過 G1；
  - 把 checkpoint 指向另一個 run（`run_id`、`thread_id` 與 run 紀錄一起改）：讀的是那個 run 的稽核紀錄，關卡的決定也會寫進那個 run。
- **修正**（`graph/runner.py`）：
  - `_verified_log`：採信 G1 之前，以 `vibecheck.audit.verify_audit_log` 驗整份稽核紀錄（hash chain、schema、錨點計數、事件簽章與 Z3 副署，依金鑰登錄；每一行的 run 與 engagement）。不通過 → `IntegrityError`，結束碼 8，什麼都不寫。
  - `_state_of_run`：checkpoint 的 run id 不是指令的 run id → `IntegrityError`，結束碼 8。
  - 程式碼審查後補強：金鑰登錄先以 `registry_problems` 對工具箱驗證（根金鑰釘選、根簽章、版本、位置；沒有 `allow_test_keys` 時不接受 TEST ONLY 金鑰），與 G0a 相同；`verify_audit_log` 新增 `data` 參數，稽核紀錄只讀一次，G1 的決定取自驗證過的那份位元組（TOCTOU）。
- **測試**：
  - 新增 `tests/test_issue_262_verified_log.py`（10 個）：驗證後被換掉的稽核紀錄、以自備 Z3 金鑰竄改的金鑰登錄、不允許時的 TEST ONLY 金鑰，以及沒有有效副署的偽造核准、指向另一個已核准 run 的 checkpoint、指向另一個 run 時不寫入那個 run，以及對照（稽核紀錄驗得過的 run 照常通過 G1）。
  - kill switch（LG-06）：稽核紀錄驗不過的 run 仍寫得進 kill switch，Z3 不在斷掉的 hash chain 上副簽，run 停在原地（SUSPENDED，結束碼 9），簽章後重新執行也不會越過 G1；checkpoint 指向另一個 run 時 `run abort` 結束碼 8，兩個 run 的目錄都不寫入（另一個 run 不會被寫進 kill switch）；對照：稽核紀錄驗得過的 run 照常中止，參考驗證器 0 錯誤。
  - 先失敗：在 `main` 的 `411d815` 上 4 個失敗；審查後新增的 3 個在補強前的 `f488b31` 上失敗。
  - 新增突變清單 `tests/mutations/issue_262_verified_log.json`（9 項）；`graph_g1_g0b.json`、`issue_214_run_schema.json` 的錨點隨之更新。
- **文件**：08 §3「G1 的核准以稽核紀錄為準」。

## 執行期：run 的收尾不早於稽核紀錄的最後一行（2026-12-20，#273）

- **問題**：G1 與 G0b 落在同一秒時，G0b 記為 G1 加 1 秒（`E-GATE-ORDER`）。
  - G0b `VERIFIED` 後，`node_m1_finish` 以機器時鐘固定收尾時間，`run_status_changed COMPLETED` 與 `run_end` 錨點比它們之前的 G0b 決定早 1 秒（`E-AUDIT-TS`、`E-AUDIT-ANCHOR-GAP`）。
  - 只有 G0b `ABORTED` 的收尾校正過（#267）。
  - 同一類：G0b `SUSPENDED` 後、同一秒內的 `run abort`，`run_aborted` 行與收尾時補的 resume 也取機器時鐘。
- **修正**（`graph/runner.py`）：
  - `_pending_close` 改為帶 `ledger`，`ts` 取 `_not_before_the_log(ledger, _now_iso())`。所有收尾都經過它：G0a、G1、G0b 的 `ABORTED`，`COMPLETED`，`_close_run`（例如 kill switch），`run abort`。仍在送副簽之前固定，重送時是同一個請求。
  - `run abort` 的 `run_aborted` 行，與 `_close_run` 為暫停的 run 補的 resume，也不早於最後一行。
- **測試**：
  - 新增 `tests/test_issue_273_same_second_close.py`（3 個）：
    - 同一秒內 G0b `VERIFIED` 的 run 正常結束；
    - 對照：收尾晚於最後一行時用機器時鐘，不被拉回；
    - G0b `SUSPENDED` 後同一秒內的 `run abort`。
  - 先失敗：在 `main` 的 `165eeb9` 上 2 個失敗（對照通過）。
  - 新增突變清單 `tests/mutations/issue_273_same_second_close.json`（4 項）。
  - `g0b_ending.json`、`graph_g1_g0b.json`、`issue_214_run_end_order.json` 的錨點隨 `_pending_close(ledger, ...)` 更新。
- **文件**：08 §3「暫停的行」。

## 執行期：Z3 簽了、稽核紀錄沒寫成的錨點，重做那一步時照原樣寫入（2026-12-19，#266）

- **問題**：Z3 簽下錨點後，Z1 沒把它寫進稽核紀錄。例如寫入失敗（`AuditUnavailable`），或程序在兩者之間結束。
  - 重做那一步時用新的時間。每一行的時間都在下一行的 `prev_hash` 裡，所以 Z3 視為同一個 seq 上的另一個請求，以 `counter_regression` 拒簽，run 無法繼續。
  - 圖的 `run start`／`run resume` 遇到寫入失敗時，例外直接往外丟。
  - 只有 `run_end` 以 `pending_close` 固定了時間。
- **修正**：
  - **寫入端**（`audit/writer.py`）：
    - 送副簽之前把請求記在 `<log>.anchoring`；寫入成功時刪除。第一次送出 Z3 就拒簽或無法使用時也刪除；重送同一個請求時保留（前一次 Z3 可能已簽，程式碼審查）。
    - 這份記錄是下一件要寫的事時，不寫其他任何行或錨點（新例外 `AnchorInFlight`，`AuditUnavailable` 的子類別）。
    - `AuditWriter.in_flight()` 回傳這份記錄。`in_flight_time()` 回傳要沿用的時間；記錄的時間不是 RFC 3339 時間、或晚於機器時鐘時不沿用（`AnchorInFlight`，同 #270），但守門與帶同一個 `--at` 的重送照常（程式碼審查：原本整個稽核紀錄會卡到機器時鐘趕上為止）。
  - **圖**（`graph/runner.py`）：
    - `when()` 有記錄時用記錄的時間，帶了不同的 `--at` 則拒絕。用在 `run_init`、G0a、G1、G0b；簽章 resume 也一樣。
    - `start_run`／`resume_run` 攔下 `AuditUnavailable`：結束碼 9（`AnchorInFlight` 為 3），不寫任何東西。
    - 記錄還在時，`abort_run` 結束碼 3，不寫 kill switch。
    - 記錄還在時，不寫暫停的行或 Z3 的拒簽（`_suspend_on_rejected_anchor`、`_suspend_unclosed`、簽章 resume 的 `_log_refusal`）：結束碼 9（程式碼審查）。
    - `run_end` 的錨點寫不成（`AuditUnavailable`）時，`_close_run` 不再讓例外往外丟：結束碼 9，之後以 `run resume` 補寫。
    - 結果的 `status` 用 run 實際的狀態，不再寫死 `SUSPENDED`。
  - **逐步指令**（`__main__.py`）：`run init`、`run claim`、`run resume`、`run expire`、`gate verify`／`approve` 沒帶 `--at` 時，用記錄的時間（`_step_at`）。
- **剩下的限制**（08 §3）：
  - 副簽器的每次重送都逾時，Z3 卻其實簽了：圖照 #264 寫入暫停的行，Z3 的鏈與稽核紀錄分岔。要解決得改 Z3 協定。
  - `run whitebox` 重下指令時請帶原本的 `--at`。
- **測試**：
  - 新增 `tests/test_issue_266_in_flight_anchor.py`（17 個），涵蓋：
    - 寫入端：補寫、守門、Z3 沒簽時不記、過期的記錄、晚於機器時鐘的記錄（不沿用，但同一個時間的重送可寫）；
    - 圖：G0a、G1、`run_init` 的聲明、簽章 resume、`run_end`，不同的 `--at`，`run abort`，重送時 Z3 無法使用或拒簽；
    - 逐步指令：`run claim`（沒帶 `--at`，與帶了晚於機器時鐘的 `--at`）。
  - 先失敗：在 `b93e293` 上前 13 個全部失敗；程式碼審查後新增或改寫的 5 個在 `a3e3dc7` 上全部失敗。
  - 新增突變清單 `tests/mutations/issue_266_in_flight.json`（19 項）。「`--at` 與記錄時間不同」那一項已移除：寫入端的守門同樣擋下，兩者等價。
  - `issue_214_run_record.json` 的兩個錨點隨 `status` 更新。
  - `test_anchor_countersigner.py`：模擬狀態檔寫不成的 `os.replace` 只擋副簽器的狀態檔；寫入端記下請求也用 `os.replace`。
  - `graph_g1_g0b.json`、`white_box_gate_path.json` 的錨點隨 `when(ledger)` 更新。
- **文件**：08 §3「節點內的錨點寫不成」。

## 執行期：`run start`／`run resume`／`run abort` 拒絕晚於機器時鐘的 `--at`（2026-12-19，#270）

- **問題**：圖的關卡以指令的 `--at` 決定（`build_m1_graph` 的 `when()`），其他的行用機器時鐘寫：
  - 收尾（`pending_close`）；
  - `run_aborted`、`run_completed`；
  - 錨點、resume 的行。
  
  `--at` 晚於機器時鐘時，這些行排在比它們晚的決定之後。例如 G0a `VERIFY_FAILED` 的 run，`run_status_changed ABORTED` 與 `run_end` 早於決定的錨點（`E-AUDIT-TS`、`E-AUDIT-ANCHOR-GAP`）。
- **修正**：三個指令（`runner.start_run`、`resume_run`、`abort_run`）在寫入任何東西之前（驗簽、kill switch 之前）檢查 `--at`。不是帶時區的 RFC 3339 時間，或晚於機器時鐘 → 結束碼 3，什麼都不寫；等於機器時鐘可用。08 §4.1 原本就規定 `--at` 只給離線驗證使用。
- **不在範圍內**：
  - 逐步的關卡指令（`gate verify`／`open`／`approve --at`）見 #269 一類的殘餘限制；`gate open` 已拒絕早於稽核紀錄最後一行的時間。
  - `run_m2_graph` 的 `at` 只用於 `created_at`。
- **測試**：
  - 新增 `tests/test_issue_270_future_at.py`（7 個）：`run start`／`run resume`／`run abort` 的未來時間、非時間的 `--at`、等於機器時鐘的對照，以及 #270 的重現（G0a `VERIFY_FAILED`）。
  - 先失敗：在 `5ae624c` 上 6 個失敗（指令照常執行），對照組通過。
  - `test_atomic_anchor.py` 的 `a_clock` 改從 `LATER` 起算：它的時鐘原本早於測試給 resume 的 `--at`（22:00）。
  - 新增突變清單 `tests/mutations/issue_270_future_at.json`（5 項）。
- **文件**：08 §4.1 共用選項的 `--at`。

## 執行期：G0b 結束 run 時，決定之後才寫入結束（2026-12-19，#267）

- **問題**：G0b 決定結束 run（`ABORTED`，或時間窗外、EXPIRED、L-5 的 `SUSPENDED`）時，`gates.writer.verify_g0b` 在節點內寫兩次：先寫決定與錨點，再寫狀態變更與 `run_end`／`run_suspended` 錨點。
  - Z3 在第二次寫入時失效，決定已在稽核紀錄，checkpoint 卻不知道。
  - 簽章的 `run resume` 重跑 G0b 時，結束碼 8（「decided in the audit log, and the run's last checkpoint does not know it」），只能 `run abort`。
- **修正**：
  - `verify_g0b` 拆成 `decide_g0b`（驗證、寫決定，回傳 G0b 給 run 的結局 `G0bEnding`）與 `end_run_after_g0b`（狀態變更與錨點）。`verify_g0b` 依序呼叫兩者，逐步指令寫出的行不變。
  - 圖的 G0b 只寫決定，節點的 checkpoint 記下它之後才結束 run：
    - `ABORTED` 與 G0a 相同，由圖的收尾寫入（`pending_close`，`_close_run`）；
    - `SUSPENDED` 由 `suspended_wait` 寫入。
  - Z3 在結束時失效，run `SUSPENDED`，簽章 resume：`ABORTED` 只補收尾；`SUSPENDED` 回到 G0a，G0b 以第二輪重驗。
- **一併修正**（修 #267 時，新測試暴露的既有問題）：
  - **暫停的行跟在決定之後**：Z3 拒簽而暫停時，原本先寫 `anchor_rejected` 再寫狀態變更。G0a／G0b `VERIFY_FAILED` 之後的下一行必須是狀態變更（`E-GATE-ORDER`），所以這時改為先寫狀態變更；其他情況不變，狀態變更仍是最後一行。
  - **暫停的時間不早於紀錄的最後一行**：G0b 與 G1 落在同一秒時，G0b 記為晚一秒。原本暫停的行用指令的時間，比 G0b 的決定早（`E-AUDIT-TS`）。
  - **G0b 的收尾不早於它的決定**（PR #268 審查）：G0b 以 `ABORTED` 結束時，收尾時間原本取圖的時鐘；G0b 與 G1 落在同一秒時，G0b 記為晚一秒，狀態變更與 `run_end` 錨點因此排在比它晚的決定之後（`E-AUDIT-TS`、`E-AUDIT-ANCHOR-GAP`）。收尾時間改為不早於稽核紀錄的最後一行；Z3 在收尾時失效而暫停的行也一樣。
  - **補收尾的 resume 時間**：收尾的時間在第一次嘗試前就固定，之後的 resume 行卻用當時的時間，兩者不在同一秒時，終止狀態排在比它晚的 resume 之後（`E-AUDIT-TS`）。帶 resume 的收尾改用兩者中較晚的時間；兩個時間都在 checkpoint，重送仍是同一個請求。#214 的測試在一秒內跑完，所以沒有暴露。
- **剩下的限制**：逐步指令 `vibecheck gate verify --gate G0b` 仍在一次指令中寫兩次。第二次失敗後重下指令，時間不同時會 `AuditConflict`。
- **測試**：
  - `tests/test_atomic_anchor.py` 新增 8 個測試：
    - ABORTED 與 SUSPENDED 兩種結局，Z3 在結束時失效，各分無法使用與拒簽兩種（共 4 個）；
    - Z3 正常的 SUSPENDED 對照（1 個）。
    - G1 與 G0b 落在同一秒時，`ABORTED` 的收尾與暫停的行不早於 G0b 的決定（3 個，PR #268 審查）。
  - `tests/test_graph_g1_g0b.py`、`tests/test_graph_ended_run.py`：G0b 改走 `pending_close` 後，原本守住 `m1_finish` 不做事、`_close_run` 不重寫結束、lgapi 讓結束的 run 不在任何節點的測試不再走到這些行，各補上斷言或測試。
  - 先失敗：在 `b6878db` 上，新的失效測試 4 個失敗，原有的 40 個通過；同一秒的 3 個測試在 `488b366` 上失敗（時間倒退）。
  - 新增突變清單 `tests/mutations/g0b_ending.json`；`g0b_gate_writer.json` 加上 `verify_g0b` 不收尾的突變；更新受影響清單的錨點。
- **文件**：08 §3「`run start` 的圖」。

## 執行期：事件與它的 Z3 錨點一起寫入（2026-12-19，#264）

- **問題**：好幾處先 `append` 事件、再請 Z3 副署錨點，兩步不是原子的：
  - 涉及的事件：`run_created`、`initiator_claim`、關卡決定與其驗證事件、G0b 結束 run 的狀態變更，以及 W0、W1、W3、W5、`run whitebox` 的 W1 零結果、`run expire`。
  - Z3 拒簽或無法使用時，事件留在稽核紀錄中，沒有錨點涵蓋（違反 08 §11.19），run 紀錄也不知道它們。
  - 圖的 run 因此無法繼續：`run_init` 不重跑（resume 結束碼 3），已寫入的關卡決定不重新決定（結束碼 8），只能 `run abort`。
- **修正**：
  - 以上各處都改用 `AuditWriter.anchor_after`：簽成功才與錨點一次寫入，否則什麼都不寫；run 紀錄只在寫成之後才記下錨點、關卡、發起者、工具版本與裁決。
  - `PendingEvent` 新增 `payload_refs`（W1 需要）。寫出的行與原本逐字相同。
  - 同一步重跑時，已寫入的錨點不重複記入 run 紀錄。
- **圖的 run 在 Z3 失敗後能繼續**：
  - **在第一個 checkpoint 之前失敗**：結束碼 9、`status` 為 `null`，以同一個 run id 再 `run start`。`run_init` 只在稽核紀錄只有它自己的行時重跑：同一個 commit 的 `run_created`、同一個發起人的聲明，各自連同錨點；否則結束碼 3。程序在第一個 checkpoint 之前被終止的 run 也能這樣接回。
  - **之後失敗**：run `SUSPENDED`，稽核紀錄也寫入狀態變更（原本只改 checkpoint）。簽章的 `run resume` 寫 `run_resume`，回到 G0a 重驗，再繼續。原本只有 G0b 的 `suspended_wait` 走這條路。
  - **調整一**：第一個 `VERIFIED` G0a 之前的暫停、拒簽與續跑記在節點 `G0a`（`E-GATE-ORDER`）。
  - **調整二**：關卡紀錄依開啟時間插入 `gate_records`（`E-RUN-GATES`）。
  - 續跑的錨點寫不成時，結束碼 9，什麼都不寫（原本帶著例外結束）。
- **剩下的限制**（08 §3）：
  - Z3 簽了但回應遺失：重送時以 `counter_regression` 被拒（#266；寫入端記下送出中的請求後已修正，見上方）。
  - G0b 結束 run 時，決定與狀態變更是兩次寫入（#267，已修正，見上一節）。
- **測試**：
  - 新增 `tests/test_atomic_anchor.py`（40）。
  - 更新 `test_white_box_gate_path`、`test_lgapi_1121_compat`（第一個 checkpoint 之前被終止的 run 可再 `run start`）、`test_issue_214_run_end_anchor_cli`、`test_gate_writer`、`test_atomic_write`。
  - 新增突變清單 `tests/mutations/atomic_anchor.json`；更新受影響清單的錨點。
- **文件**：08 §3「`run start` 的圖」、§11.19「可用性」、指令表 `run start`。

## 執行期：white_box 與 lane_a 走關卡路徑（2026-12-19，#258 第二部分之二）

- **問題**：`run start` 的 `white_box`（預設）與 `lane_a` run 仍走 M1 骨架 `run_init → G0a_engagement_check → m1_finish`：`run_created` 沒有錨點、沒有已錨定的發起人聲明、G0a 沒有 `gates.writer` 的關卡紀錄、沒有 G1 與不變量。參考驗證器對每個這樣的 run 都報 `E-GATE-ORDER`、`E-RUN-CLAIM`、`E-RUN-COMMIT`、`E-DERIVED`、`E-RUN-CONFIG`。
- **修正**：`build_m1_graph` 只剩關卡路徑：
  - `white_box`：`run_init`（`run_created` 與發起人聲明各有錨點）→ G0a → G1 → `m1_finish`。停在 G1（`WAITING_GATE`），以 `run resume --invariants --approver` 核准，與 `black_box` 相同（使用者決定：一律停在 G1）。
  - `lane_a`：`run_init`（只有 `run_created` 與錨點，沒有聲明）→ G0a → `m1_finish`。沒有 G1（02 §1.5）；G0a 關卡紀錄的 `initiator` 為 `null`，同 bundle 範例。
  - `black_box` 不變。
  - 移除舊節點 `node_run_init`、`node_g0a_engagement_check` 與 `verify_external_gate_record`（`vibecheck.graph` 不再匯出）。
  - `build_m1_graph` 一律需要 `root` 與 `countersigner`。
  - `run_init` 拒絕沒有發起者的非 `lane_a` run，以及帶發起者的 `lane_a` run（`IntegrityError`，寫入任何東西之前）。
- **行為變更**：
  - `white_box` run 的 `run start` 回傳 `WAITING_GATE`，不再是 `COMPLETED`。
  - 同一個 run id 只能 `run start` 一次（原本只限含 B 階段的 run）。
  - 每個 run 的 `run resume` 都需要 `--root`（缺 → 結束碼 3）。
  - 在本變更之前開始的 run（稽核紀錄沒有 `reason: run_created` 的錨點）不續跑：結束碼 3，什麼都不寫，以 `run abort` 結束（使用者決定：拒絕續跑）。
  - 程序在 G0a 決定之後、checkpoint 寫成之前被終止，resume 結束碼 8，不重新決定（`_hold_gate`，與 G0b 相同）。原本 `white_box` 的 G0a 以冪等鍵重寫 `engagement_verified` 後繼續。
- **一併修正**：節點內的錨點寫不成時，run 改為 `SUSPENDED`，結束碼 9（08 §6.1）。
  - 原因：每個 run 的 `run_init` 與 G0a 都要錨點。原本 `Z3Unavailable` 會讓 `start_run`（以及 `run start`）帶著例外結束；`resume_run` 對 `AnchorRejected` 與 `Z3Unavailable` 都是如此。
  - `Z3Unavailable` 不寫 `anchor_rejected`。
  - `run_init` 沒走完的 run（`run_created` 寫了、錨點沒有）在 resume 時被拒（結束碼 3），訊息說明原因，不誤報成舊圖的 run。
- **已知限制（不在本變更處理）**：`start_audit_log` 與 `gates.writer` 先寫事件、再要錨點，Z3 在錨點時失敗會留下沒有錨點的事件；這樣的 run 只能 `run abort`。
- **文件**：
  - 08 §3「`run start` 的圖」：三種圖、舊 run 不續跑、節點內錨點寫不成、resume 需要 `--root`、當機；刪去「`white_box` 仍有驗證器錯誤」。
  - 08 指令表 `run start`、`run resume`。
  - `run start --plan`、`run resume --root`／`--invariants`／`--approver` 的說明。
- **測試**：
  - **新增 `tests/test_white_box_gate_path.py`（11 項；修正前 10 項失敗）**：
    - `white_box`：停在 G1；核准後 `COMPLETED`，參考驗證器 0 錯誤；沒有核准者時繼續等；偽造的核准者 → 結束碼 5；沒有簽署人 → 結束碼 5；只能開始一次；resume 沒有 `--root` → 結束碼 3。
    - `lane_a`：沒有聲明、沒有 G1，`initiator` 為 `null`，驗證器 0 錯誤。
    - 舊圖的 run 不續跑。
    - `run_created` 有錨點，並釘住 commit。
    - 圖本身拒絕沒有發起者的白箱 run 與帶發起者的 Lane A run。
    - Z3 錨定不了 `run_created` → `SUSPENDED` 9，之後 resume 結束碼 3。
  - **既有測試的遷移**：
    - 只需要「一路跑完」的 run 改用 `lane_a`。
    - 需要發起者或 G1 的，改用 bundle 副本並核准（`test_every_run_is_anchored`、`test_graph_ended_run`、`test_issue_214_run_schema`、`test_issue_214_run_end_anchor_cli`）。
    - 稽核行數、錨點清單、`anchor_counter` 都改為新路徑的精確值，逐項加註，不放寬。
    - 只在 `run_end` 錨點故障的副簽器以 `AtRunEnd` 包裝，讓「run 結束時錨定不了」仍是被測的情境。
  - **M1-X4、LG-15**：
    - M1-X4 改在 Lane A 的節點上驗，稽核紀錄為 9 行的精確清單。
    - 新增白箱版本：在 `run_init`、G0a 之後各終止一次，續跑到 G1 後核准；產物與未中斷的 run 相同，每個關卡只決定一次，驗證器 0 錯誤。
    - LG-15 的「每個 checkpoint 終止」把 (G0a, before) 改為獨立測試，預期結束碼 8。
  - **突變清單**：
    - 新增 `tests/mutations/white_box_gate_path.json`（13 個突變）。
    - `issue_214_run_end_anchor_cli.json` 補 2 個（`start_run`／`resume_run` 不接 `Z3Unavailable`）。
    - `g0a_interrupt_removed.json` 刪去 8 個針對已移除程式（`verify_external_gate_record` 與舊 G0a 節點）的突變，補「checkpoint 指名的關卡紀錄 id 被採用」。
    - `graph_g1_g0b.json`（8 個）與 `issue_214_run_schema.json`（2 個）依新程式更新錨點；「white_box 走 B 圖」改為「white_box 跳過 G1」。

## 執行期：G1 的核准以稽核紀錄為準，舊的 G0a 中斷移除（2026-12-19，#258 第二部分之一）

- **問題 1（漏洞）**：含 B 階段的圖在 resume 時，只要 checkpoint 的 `gate_refs` 有 G1 `APPROVED` 就跳過 G1。以實驗重現：在未加密的 checkpoint 資料表放一筆 G1 核准（`state_sha256` 重算相符），`run resume` 不帶不變量、不帶核准者，run 直接到 G0b。checkpoint 不能是關卡的授權依據（N-15、LG-05；06 §1.6）。
- **問題 2**：`start_run`／`resume_run` 的 `require_gate_interrupt`、`gate_record_id`（`run resume --gate-record-id`）讓 `white_box` run 停在 G0a、以外部簽章的 GateRecord 續跑。這種 GateRecord 不是 `gates.writer` 寫的，沒有錨點，參考驗證器不接受；需要「停在關卡的 run」的測試都建立在它上面。
- **修正**：`node_b_g1` 跳過 G1 之前，確認稽核紀錄中有同一份關卡紀錄的 `gate_decision`（`gate`、`gate_record_id`、`outcome` 相同），且緊接著它的是 `reason: gate_decision` 的錨點；沒有就 `IntegrityError`（結束碼 8），什麼都不寫。移除 `require_gate_interrupt`、`gate_record_id` 與 `run resume --gate-record-id`；`G0a_engagement_check` 不再 interrupt，對 checkpoint 中舊 run 留下的 G0a GateRecord 仍重新驗章。
- **行為變更**：`run resume --gate-record-id` 不再存在（argparse 結束碼 2）。run 唯一會停下來等的關卡是含 B 階段的 run 的 G1。
- **不做**：錨點只檢查存在與位置，不在執行期重驗 Z3 副署（參考驗證器的 `E-AUDIT-ANCHOR-SIG` 事後檢查）。`white_box` 改走關卡路徑是 #258 第二部分之二。
- **文件**：08 §3（「`run start` 的圖」兩項）、08 N-15 與 LG-05 兩列（改在 G1 上驗，保留原文）。08 指令表的 `run resume` 原本就沒有列出 `--gate-record-id`，不需修改。
- **測試**：新增 `tests/test_g1_checkpoint_forgery.py`（5 項；修正前 4 項失敗）與 `tests/mutations/g1_checkpoint_forgery.json`（5 個突變）。用 `require_gate_interrupt=True` 讓 run 停在關卡的測試改為 `plan="black_box"`、停在 G1：稽核行數、錨點清單依 black_box 的發起人聲明與 G0a 錨點更新為完整的精確清單（不放寬）；`run_end` 錨點測試改比對 run 紀錄的錨點與稽核紀錄的全部錨點一致。N-15（`test_m1_graph.py`）與 LG-05（`test_lgapi_1121_compat.py`，SQLite 與 PostgreSQL 兩種 store）改在 G1 上驗：偽造的 checkpoint → 結束碼 8；別人的金鑰、G1 不收的角色、委任沒有指定的人 → 結束碼 5；之後由正確的核准者續跑，只完成一次。原本「resume 指定不存在的 GateRecord」的 CLI 測試改為以別人的金鑰核准 G1（結束碼 5，稽核紀錄與 Z3 錨點狀態檔都不變）。`graph_g1_g0b.json` 的「resume 後再問一次 G1」突變依新的程式碼更新錨點。新增 `tests/test_g0a_interrupt_removed.py`（9 項：`start_run`／`resume_run` 不再有這兩個參數、`run resume --gate-record-id` 被 argparse 拒絕、`white_box` run 不停在 G0a；checkpoint 指名的 G0a GateRecord 不存在、未簽章、屬於別的 run、簽章後被改 → 結束碼 4、`signature_invalid`；本 run 已簽章的 → 完成一次，run 紀錄的 gate ref 指向它、subject 是委任；修正前 3 項失敗）與 `tests/mutations/g0a_interrupt_removed.json`（11 個突變）。原本靠 `--gate-record-id` 測這條驗章路徑的 6 個突變（`issue_214_run_schema.json` 2 個、`lgapi_1121_compat.json` 3 個、`m1_graph.json` 1 個）移到新清單、改由新測試抓（`m1_graph.json` 那一個與新清單的「checkpoint 指名的 G0a 紀錄不驗」相同，不重複列）；另補「沒有簽章」「簽章不符」兩個突變。`langgraph_spike.json` 的 LG-05 突變依 08 改後的文字更新錨點。

## 執行期：每個 run 都必須有副署（2026-12-19，#258 第一部分）

- **問題**：不帶 countersigner 啟動的 run（`run start` 沒有 `--z3-key`）沒有 `run_end` 錨點，參考驗證器報 `E-AUDIT-TAIL`；錨點又必須有 Z3 副署（`E-AUDIT-ANCHOR-SIG`），所以這種 run 永遠無法通過驗證。最後一個節點寫的 `run_status_changed` 沒有 `from`（`E-RUN-STATUS`）；M2 的圖即使停在 GB 也寫 `to: COMPLETED`。以實驗重現：不帶 countersigner 的 `white_box` run 有 7 筆驗證器錯誤。
- **修正**：`start_run` 對所有計畫要求副簽器（原只有含 B 階段的計畫）；`resume_run` 會讓 run 繼續跑的，沒有副簽器就拒絕；`RunLedger` 的 `run_status_changed` 帶入呼叫端給的 `from`／`to`，`m1_finish`（不延後收尾時）與 `m2_finish` 以稽核紀錄當下的狀態為 `from`，`m2_finish` 以實際的最終狀態為 `to`；`abort_run` 拒絕只差 `run_end` 錨點的 run（`pending_close`），不改寫已定的終止狀態。
- **行為變更**：`run start` 沒有 `--z3-key`／`--anchor-state` → 結束碼 3（取代 2026-12-15「不拒絕、不寫錨點」的決定）；`run resume` 同上；只差錨點的 run 被 `run abort` → 結束碼 7。帶副簽器的 run 多一個收尾的 checkpoint（`_close_run`）。
- **不做**：`white_box` 的圖走關卡路徑（G0a 關卡紀錄、已錨定的發起人聲明、不變量），其餘 6 筆驗證器錯誤屬於 #258 第二部分。不帶副簽器的 `run abort`（寫入沒有錨點的 `ABORTED`）維持原樣：kill switch 不能因 Z3 而失效。已寫入、沒有錨點的舊 run 不遷移（稽核紀錄只能附加）。參考驗證器、schema、範例 bundle 沒有變更。
- **文件**：08 §3、08 指令表（`run start`、`run abort`）。
- **測試**：`tests/test_every_run_is_anchored.py`（9 項）、`tests/mutations/every_run_is_anchored.json`（10 個突變）。不帶副簽器啟動 run 的既有測試改為帶副簽器；只為「沒有副簽器就不寫錨點」而寫的 6 項改為驗證拒絕；checkpoint 數量與稽核行數依多出的收尾 checkpoint 與錨點更新（逐項加註原因）。收尾會重寫 run.json，原本 6 個「節點的 checkpoint 沒寫 run 紀錄」的突變因此測不到：`test_issue_214_run_record.py`、`test_graph_ended_run.py` 加上程序在副簽前死掉的情境（收尾前 run.json 就是最後一個 checkpoint 的紀錄、kill switch 的 checkpoint 已不在任何節點），`test_lgapi_1121_compat.py` 在被拒絕的 `run abort` 之後即比對 run.json（收緊）。`graph_g1_g0b.json`：`resume_run` 先對所有 run 檢查副簽器，B 階段分支的 `or countersigner is None` 成為死碼而移除，原「resume 不帶 root」突變與新寫的重複而刪除。

## 執行期：結束的 run 不在任何節點（2026-12-19，#251）

- **問題**：圖結束的 run（`COMPLETED`、G0a／G0b 或 `run abort`、kill switch 造成的 `ABORTED`）在 `run.json` 仍帶著最後一個節點的名稱（`current_node: m1_finish` 等），參考驗證器對終止狀態要求 `current_node` 為 null，報 `E-RUN-STATUS`（以實驗重現；08 §3 原記為已知落差）。
- **修正**：`RunState.current_node` 可為 `None`；`lgapi` 在節點回傳終止狀態與 kill switch 中止時、`runner._close_run` 結束 run 時、`runner.abort_run` 中止時設為 `None`；`_checkpoint_again` 與 `abort_run` 在 `current_node` 為 `None` 時以前一個 checkpoint 的節點作為 checkpoint 的 `node`。
- **行為變更**：結束的 run 的 `run.json` 為 `current_node: null`；checkpoint 的 `node` 與數量不變。未結束的 run（停在關卡、`SUSPENDED`、`stop_after_node`）保留節點。
- **不做**：不帶 countersigner 的 `white_box` run 在稽核紀錄另有一筆 `E-RUN-STATUS`（狀態變更沒有 `from`，既有）。參考驗證器、schema、範例 bundle 沒有變更。
- **文件**：08 §3。
- **測試**：`tests/test_graph_ended_run.py`（11 項）、`tests/mutations/graph_ended_run.json`（7 個突變）。`tests/test_graph_g1_g0b.py` 移除接受這個錯誤的 `KNOWN`，改為驗證器沒有任何錯誤（收緊），兩處 `current_node == "m1_finish"` 改為 `None`；`tests/test_issue_214_run_schema.py` 結束的 run 的 `current_node` 改為 `None`。

## 執行期：G5 依 S2 job 開啟（2026-12-19，#255）

- **問題**：執行期寫入 G5 的 `gate_opened` 只有 `{"gate": "G5"}`；參考驗證器與 `docs/schemas/README.md` 的 `E-GATE-OPENED` 找的是同一關卡、同一個 `job_id` 的開啟事件，所以執行期決定的每個 G5 都被報 `E-GATE-OPENED`（以實驗重現）。#249 審查加上的「一次只開一輪」以關卡為單位，不同 job 的 G5 也不能同時開著。
- **修正**：`gates.writer.opening_payload` 讓 G5 的 `gate_opened` 帶 `job_id`（`open_gate` 與 `decide_gate` 共用）；`open_gate` 新增 `job_id` 參數（G5 必填，其他關卡不得給）；新增 `_job_problems`：同一個關卡紀錄識別碼已為另一個 job 開啟時，`open_gate` 與 `decide_gate` 在寫入前拒絕；`_opening_problems` 的「一次只開一輪」對 G5 只算同一個 job。
- **行為變更**：`vibecheck gate open` 新增 `--job-id`；G5 沒給、其他關卡給了、或 job 不符時回結束碼 3。
- **不做**：修正前已寫入、不帶 `job_id` 的 G5 開啟事件（稽核紀錄只能附加）；`E-G5-G4`、`E-G5-JOB` 的執行期檢查（#250）。參考驗證器、schema、範例 bundle 沒有變更。
- **文件**：08 §3、08 指令表。
- **測試**：`tests/test_g5_opening_job.py`（8 項）、`tests/mutations/g5_opening_job.json`（12 個突變）。

## 執行期：關卡開啟前的三個防護（2026-12-18，#249 審查）

- **問題**（PR #253 合併後的安全性審查，皆以實驗重現）：`open_gate`／`gate open` 照樣寫入：時間早於稽核紀錄最後一個事件（驗證器 `E-AUDIT-TS`，開在 G0a 之前或同一秒另有 `E-GATE-ORDER`）；run 已結束（`E-AUDIT-TAIL`）；同一關卡以另一個識別碼交錯開啟，執行期從先開的量逾時，驗證器從最後一個 `gate_opened` 量（`E-GATE-OPENED`）。稽核紀錄寫入後無法更正。
- **修正**：新增 `gates.writer._opening_problems`，`open_gate` 與 `decide_g1`／`decide_gate`（決定時隱含開啟關卡的情形）在寫入前檢查上述三項；不符時丟 `ValueError`，什麼都不寫。
- **行為變更**：上述情形 `gate open`、`gate approve` 回結束碼 3。同一關卡一次只有一輪開著；先開的那一輪決定（含 `REJECTED`／`NEEDS_INFO`）後才能開下一輪。
- **不做**：G5 的 `gate_opened` 缺 `job_id`（既有，驗證器找不到 G5 的開啟事件）；`AuditWriter` 對所有事件的時間不倒退檢查。參考驗證器、schema、範例 bundle 沒有變更。
- **文件**：08 §3、08 指令表。
- **測試**：新增 `tests/test_gate_open_guards.py` 與 `tests/mutations/gate_open_guards.json`。`tests/test_gate_opening_time.py` 原本把 G1 開在 G0a 決定之前（不合法，新檢查會拒絕），改為晚於 G0a；它的驗證器斷言改用完整報告並納入 `E-GATE-OPENED` 等開啟相關錯誤碼（`own_errors()` 會濾掉報在關卡紀錄檔上的錯誤）。`tests/test_gate_approver_check.py` 的 G2 原本開在 G1 決定之前（`E-AUDIT-TS`），改為在 G1 決定時開啟。三份既有突變清單的錨點隨程式更新。

## 執行期：關卡的逾時從開啟時起算（2026-12-18，#249）

- **問題**：逐步指令 `gate approve` 以同一個 `--at` 開啟並決定關卡；圖的 G1 以實際時鐘的 `updated_at` 為開啟時間，`--at` 給過去的時間時退回決定時間。兩條路徑上，逾時（`E-GATE-TIMEOUT`、G5 的 `E-G5-WINDOW`）之後的決定都照樣寫入，只有參考驗證器事後報出。
- **修正**：新增 `gates.writer.open_gate`：寫入關卡的 `gate_opened`（已開啟時沿用原本的時間；已決定的拒絕）。`decide_g1` 與 `decide_gate` 以紀錄中這個事件的時間量逾時並寫進 `opened_at`，與驗證器量的同一個事件。新增逐步指令 `vibecheck gate open`；圖在 run 停在 G1 時開啟 G1（與 G0a 的決定同一秒時記為晚一秒）。
- **行為變更**：先 `gate open` 再於逾時後 `gate approve` → 結束碼 3；圖的 G1 在開啟後超過逾時才核准 → `run resume` 回 5，run 仍停在 G1。圖產出的稽核紀錄多一筆在中斷時寫入的 `gate_opened`（G1 決定時不再另寫）。
- **限制**：沒有先開啟的關卡（直接 `gate approve`）仍在決定當下開啟。
- **不變的部分**：參考驗證器、schema、範例 bundle 沒有變更。
- **文件**：08 §3、08 指令表。
- **測試**：新增 `tests/test_gate_opening_time.py` 與 `tests/mutations/gate_opening_time.json`；`tests/mutations/gate_approver_check.json` 一筆錨點隨程式更新。

## 執行期：G1–G5 的時間在決定當下檢查（2026-12-18）

- **問題**：`decide_g1` 與 `decide_gate` 不看時間：委任效期過後、ROE 效期外、逾時之後、開啟晚於決定，或 G5 在 ROE 時間窗外的決定都照樣寫入，只有參考驗證器事後報 `E-GATE-ENGAGEMENT`、`E-GATE-ROE-VALIDITY`、`E-GATE-TIMEOUT`、`E-GATE-TIME`、`E-G5-WINDOW`。
- **修正**：新增 `gates.writer.timing_problems`，以 writer 寫進 `gate_opened`／`gate_decision` 的時間逐條檢查上述五條規則；`refuse_unauthorised_approvers` 把它與核准者的問題一起列出，在寫入任何東西之前拒絕。時間窗沿用 `vibecheck.timeutil`（與驗證器同一套邏輯）；ROE 只用 G0b 釘住的那一份。
- **行為變更**：上述時間不合規的 G1–G5 決定，`gate approve` 回結束碼 3；圖的 `run resume` 回 5，run 仍停在 G1。
- **限制（既有，未改）**：`gate approve` 以同一個 `--at` 開啟並決定關卡，逾時規則在逐步指令上不會觸發；圖的 G1 以實際時鐘的 `updated_at` 為開啟時間，`--at` 給過去時間時量不到逾時。
- **不做**：G5 指向的 G4（`E-G5-G4`）、輪數、抽查推翻後升級的兩人規則（使用者決定）。參考驗證器、schema、範例 bundle 沒有變更。
- **文件**：08 §3。
- **測試**：新增 `tests/test_gate_timing_check.py` 與 `tests/mutations/gate_timing_check.json`。`tests/test_phase3b_publisher_sandbox_gates.py` 的 G5 原本在週三 10:00（ROE 時間窗外）核准，改到 21:00，其餘不變。`tests/mutations/gate_approver_check.json` 六個欄位隨 `refuse_unauthorised_approvers` 多帶 `opened_at` 而更新，突變的意思不變。

## 執行期：G3–G5 的核准者在決定當下檢查（2026-12-18）

- **問題**：`decide_gate` 對 G3–G5 只檢查「有核准者」「不是 TEST ONLY 金鑰」「G5 至少兩人」。任何持有金鑰的人都能以任意姓名與角色簽出 `APPROVED` 的 G3–G5，即使 run 根本沒有驗證過的 ROE；只有參考驗證器事後會報錯。
- **修正**：`decide_gate` 在寫入任何東西之前拒絕：run 最後一次 G0b 不是 `VERIFIED`，或設定目錄的 `roe.yaml` 不是它釘住的那一份（`roe_ref`）；核准者的 `(person_id, 金鑰指紋)` 不在該 ROE 的 `signatories`／`gate_approvers`；金鑰不屬於本人或在決定時間無效；角色不是登錄授予的；缺必要角色（G3：`security_reviewer` 加 `app_owner`；G4、G5：`security_reviewer`）；同一人多角色；G4 的核准者不是 run 的發起者；G5 的核准者是發起者；`assurance_profile: full` 下 G5 沒有兩位不同的 `security_reviewer`。
- **行為變更**：先前能通過的不合法 G3–G5 核准，現在 `gate approve` 當下回結束碼 3。
- **範圍**：只檢查「誰」（使用者決定）。「什麼時候」仍只由驗證器事後檢查：ROE 效期、G5 時間窗、G5 指向的 G4、輪數、逾時、抽查推翻後升級的兩人規則。
- **不變的部分**：參考驗證器、schema、範例 bundle、`gates/service.py` 都沒有變更。
- **文件**：08 §3。
- **測試**：新增 `tests/test_roe_gate_approver_check.py` 與 `tests/mutations/roe_gate_approver_check.json`。`tests/test_phase3b_publisher_sandbox_gates.py` 的 G5 測試原本讓發起者 alice（`test_lead`）與 frank（`app_owner`）在沒有 G0b 的 run 上核准 G5，這筆核准本身不合法；改成在通過 G0b 的 run 上由 erin 與 heidi（`security_reviewer`）核准，其餘斷言不變。`tests/test_gate_approver_check.py` 中「G3 不檢查」的測試改成「沒有 ROE 的 run 不能決定 G3」；`tests/mutations/gate_approver_check.json` 三個錨點隨改寫的程式行更新，突變的意思不變。

## 執行期：G1 與 G2 的核准者在決定當下檢查（2026-12-18）

- **問題**：`decide_g1` 與 `decide_gate` 只檢查「有核准者」與「不是 TEST ONLY 金鑰」。任何持有金鑰的人都能以任意姓名與角色簽出 `APPROVED` 的 G1／G2，run 繼續往下走；只有事後跑參考驗證器才會報 `E-GATE-APPROVER`、`E-GATE-APPROVER-ENG`、`E-GATE-ROLES`、`E-GATE-SOD`。
- **修正**：兩者在寫入任何東西之前（`gate_opened` 之前、改寫 `invariants.yaml` 之前）檢查每位核准者：是委任 `gate_approvers` 為該關卡指定的人；金鑰在金鑰登錄中屬於本人，且在決定時間有效（與其他簽章相同的規則：效期內、未撤銷）；角色是登錄授予的；關卡有必要角色（G1：`app_owner`；G2：`security_reviewer`）；同一人不以多個角色核准（已確認的 lite `role_consolidation` 那一人除外）。不符 → `ValueError`，列出全部原因。
- **行為變更**：先前能通過的不合法核准，現在當下被拒——`gate approve` 結束碼 3；圖的 `run resume` 結束碼 5，run 仍停在 G1，換對的核准者可再送。合法的核准不受影響。
- **範圍**：只有委任管的關卡（G1、G2；使用者決定）。G3–G5 見上一則。
- **不變的部分**：參考驗證器、schema、範例 bundle、裁決規則、關卡紀錄的內容都沒有變更。
- **文件**：08 §3。
- **測試**：新增 `tests/test_gate_approver_check.py` 與 `tests/mutations/gate_approver_check.json`。`tests/test_gate_writer.py` 的 `test_an_approver_signing_with_another_persons_key_is_caught` 原本靠 `decide_g1` 寫出不合法的紀錄來證明驗證器會抓到；現在先讓執行期的檢查失效再寫（斷言不變）。

## 執行期：`run start` 的圖加上 G1 與 G0b（2026-12-18）

- **問題**：`run start` 的圖只有 `run_init → G0a → m1_finish`，計畫寫死 `white_box`，G0a 不寫關卡紀錄；用圖跑的 run 到不了 B 階段的入口（#238）。
- **新增**：`run start --plan black_box`。圖為 `run_init → G0a_engagement_check → G1_invariant_gate → G0b_roe_check → suspended_wait → m1_finish`，三個關卡都呼叫 `gates.writer`，寫出與逐步指令相同的關卡紀錄、`gate_decision` 與錨點；`run_init` 另寫錨定的 `run_created` 與發起者簽章的 `initiator_claim`。
- **新增**：`run resume --root --invariants --approver`（G1 的核准）；被 G0b `SUSPENDED` 的 run 以 `run resume --root --sign --signer --key` 續跑，重驗 G0a 與 G0b。
- **必須有副署**：計畫含 B 階段而沒有 `--z3-key`／`--anchor-state` → 結束碼 3（使用者決定）。`white_box` 維持可不給。
- **結束碼**：停在 G1 → 0（`WAITING_GATE`）；`SUSPENDED` → 5；`ABORTED` → 4；無法進行 → 3；稽核紀錄有 checkpoint 不知道的關卡決定 → 8。
- **`run_end` 錨點只寫一次**：G0b 自己結束 run 時（`ABORTED`），圖的收尾不再寫第二個。
- **不變的部分**：`white_box` 的圖、節點、稽核事件與 run 紀錄都沒有變更；`gates.writer`、`runs.resume`、參考驗證器、schema、範例 bundle 沒有變更。計畫只有 `white_box` 與 `black_box` 兩種（`runs.manifest.PLANS`），沒有 `full`。
- **已知落差（既有）**：圖結束的 run 的 `run.json` 仍帶 `current_node`，參考驗證器報 `E-RUN-STATUS`（`white_box` 也一樣）；`decide_g1` 執行期不檢查核准者是否為委任指定的人（由驗證器事後報 `E-GATE-APPROVER`）。兩者都沒有在這次修改。
- **尚未做**：圖的 W 與 B 階段節點、`STOPPED` 的 resume、`E-SEED-SIDE-EFFECT`（#236）。
- **文件**：08 §3、§5 CLI 表、§11.13。
- **測試**：新增 `tests/test_graph_g1_g0b.py` 與 `tests/mutations/graph_g1_g0b.json`。

## 執行期：消費端只讀 G0b 釘住的 seed manifest（2026-12-18）

- **問題**：08 §11.13 規定 G0b 之後的消費端只能讀 `config_refs.seed_manifest` 釘住的參照並重算雜湊，但 `validate_b3_artifact`、`SeedLifecycleManager`、`StopConditionMonitor.check_response_pii` 都直接收呼叫者傳入的 dict，沒有任何東西確認那是 G0b 驗過的那一份（#238）。
- **新增**：`runs.artifacts.load_pinned_seed_manifest(root, record, consumer=..., cleanup=False)` 與 `PinnedSeedManifest`。檔案只讀一次，內容雜湊與釘住的不同、檔案讀不到、沒有釘住的參照、run 不是 `RUNNING`／`WAITING_GATE`、最後一次 G0b 不是 `VERIFIED` → `ArtifactBlocked`，run 紀錄不變。`cleanup=True`（種子 teardown）略過 run 狀態與最後一次 G0b 的檢查，雜湊照樣比對。
- **行為變更（破壞相容）**：上述三個消費端的 `manifest` 參數改收 `PinnedSeedManifest`；傳入 dict → `TypeError`，`SeedLifecycleManager` 傳入 `None` → `TypeError`。這三個函式目前沒有執行期的呼叫者（`run start` 的圖還沒有 B 階段節點），受影響的只有自我測試與單元測試，已改用 `PinnedSeedManifest.unverified_for_test(doc)`。
- **守住繞道**：回歸測試掃描 `src/`，`unverified_for_test` 只能出現在 `runs/artifacts.py`（定義）與 `selftest/`，`PinnedSeedManifest(...)` 只能在 `runs/artifacts.py` 建構。這是慣例加測試，不是語言層的保證。
- **不變的部分**：`run start`／`run resume` 的圖、CLI、參考驗證器、schema、範例 bundle、裁決規則都沒有變更；自我測試的結果不變。
- **尚未做**：圖的 B 階段節點（屆時用這個載入器取得 manifest）、`STOPPED` 的 resume、`B0_ownership_verify`、`E-SEED-SIDE-EFFECT`（#236）。
- **文件**：08 §11.13。
- **測試**：新增 `tests/test_pinned_seed_manifest.py` 與 `tests/mutations/pinned_seed_manifest.json`；`tests/test_m4_safety_b3_g4.py`、`tests/test_m4_preflight_stop_abort.py`、`tests/test_issue_211_decision_core.py`、`tests/test_issue_213_blackbox_boundaries.py` 的呼叫點改傳 `PinnedSeedManifest`（斷言不變）。

## 執行期：暫停的 run 續跑——`run unsuspend`（G0b 接線的第 3 步，2026-12-18）

- **問題**：G0b 把 run 轉成 `SUSPENDED`（時間窗外、ROE 過期、只有 L-5）之後，逐步指令沒有任何辦法讓它回到 `RUNNING`；`run resume` 是 `run start` 的圖的指令，不認得逐步指令的 run 紀錄（#238）。
- **新增**：`runs.resume.resume_suspended_run` 與 `vibecheck run unsuspend --signer person_id:key_pem`。寫入簽章的 `run_resume`、`run_status_changed`（`SUSPENDED` → `RUNNING`）與錨點（三行一起寫或都不寫）。簽署人必須是 run 的 `run_owner` 或發起者，時間不晚於委任的 `validity.not_after`，金鑰必須是金鑰登錄中該人的有效金鑰；不符 → 拒絕，什麼都不寫（結束碼 3）。之後依序重跑 `gate verify`（G0a）與 `gate verify --gate G0b`。
- **行為變更（`gates.verify_g0b`）**：
  - 新前置條件：最後一次 G1 必須是 `APPROVED`（02 §1.3 的順序）；run 曾經 resume 時，最後一次 `run_resume` 之後必須已有 `VERIFIED` 的 G0a。不符 → 拒絕，什麼都不寫。
  - **seed manifest 重新釘住**（使用者決定，取代上一則的「已釘住的 run 再次驗證時，雜湊不同 → `ABORTED`」）：結果是 `VERIFIED` 就釘住這一次讀到的那一份。ROE 沒換而 manifest 變了仍由 `E-ROE-SEED-MANIFEST` 擋下（`ABORTED`）；換了新簽署、指向新 manifest 的 ROE 才會重新釘住。
- **行為變更（`gates.verify_g0a`）**：只在 run 是 `RUNNING` 時執行（暫停中的 run 先 resume）；之前會在 `SUSPENDED` 的 run 上寫出參考驗證器不接受的關卡決定（`E-RUN-STATUS`）。
- **新增**：`AuditWriter.events()`（唯讀；與寫入時相同的編號與雜湊鏈檢查）。
- **已知限制**：參考驗證器一個 bundle 只認一份 `roe.yaml`；run 中途換了新簽署的 ROE 之後，先前針對舊 ROE 的 G0b 紀錄會被報 `E-DERIVED`。驗證器未修改。
- **不變的部分**：`run start`／`run resume` 的圖、參考驗證器、schema、範例 bundle 都沒有變更。
- **尚未做**：`STOPPED` 的 resume、圖的 G0b 節點、`B0_ownership_verify`、`E-SEED-SIDE-EFFECT`（#236）、GateRecord 的允許工具清單欄位。
- **文件**：08 §3「G0b 的落地」、§11.13。
- **測試**：新增 `tests/test_run_unsuspend.py` 與 `tests/mutations/run_unsuspend.json`；`tests/test_g0b_gate_writer.py` 改用全新委任的 bundle（先核准 G1），並更新 `tests/mutations/g0b_gate_writer.json`。

## 執行期：G0b 的關卡紀錄與 `gate verify --gate G0b`（G0b 接線的第 2 步，2026-12-17）

- **問題**：`policy.check_roe` 沒有任何呼叫者；計畫含 B 階段的 run 沒有辦法留下 G0b 的關卡紀錄，`config_refs.seed_manifest` 永遠是「尚未產生」（#238）。
- **新增**：`gates.verify_g0b` 與 `vibecheck gate verify --gate G0b`（不帶 `--gate` 仍是 G0a）。以 `check_roe(strict=True)` 的結果寫 G0b GateRecord、`roe_verified`／`roe_verify_failed`、`gate_decision` 與錨點，並寫 run 的 `roe_ref`。
- **run 的去向**：`VERIFIED` 且在時間窗內 → 繼續；`VERIFIED` 但未生效或在時間窗外、`EXPIRED`、只有 L-5 → `SUSPENDED`；其他 `VERIFY_FAILED` → `ABORTED`（含 `run_end` 錨點）。CLI 結束碼：繼續為 0；`VERIFIED` 但暫停為 5；`VERIFY_FAILED`／`EXPIRED` 為 4；無法進行為 3。
- **seed manifest**：結果是 `VERIFIED` 才釘住（`{path, sha256}`）；缺少、不符 schema、與 ROE 簽的雜湊不同 → `VERIFY_FAILED`／`ABORTED`，不釘住。已釘住的 run 再次驗證時，雜湊不同 → `ABORTED`。
- **參考驗證器的行為變更**（`E-RUN-CONFIG`）：seed manifest 的「產生節點已完成」由「有任何 G0b 紀錄」改為「有 `VERIFIED` 的 G0b 紀錄」（比照 G1 只算 `APPROVED`）。之前 G0b 失敗而沒有釘住 seed manifest 的 run 會被判為不合法，與 08 §11.13 的「失敗時不釘住」衝突。標為「不適用」的 run 有任何 G0b 紀錄仍是錯誤。`runs.artifacts.producer_finished` 同步修改。不改 `rule_version`（不是裁決語意）。
- **不變的部分**：`run start` 的圖沒有變更（還沒有 G0b 節點）；gate-record schema 與範例 bundle 沒有變更。
- **尚未做**：`SUSPENDED` 之後帶簽章的 resume 與重驗、`B0_ownership_verify`、`E-SEED-SIDE-EFFECT`（#236）、GateRecord 的允許工具清單欄位。
- **文件**：08 §3「G0b 的落地」、§11.13。
- **測試**：新增 `tests/test_g0b_gate_writer.py` 與 `tests/mutations/g0b_gate_writer.json`。

## 執行期：scope proxy 回應前先讀完請求本文（2026-12-17）

- **問題**：`ScopeProxyHttpServer` 拒絕請求時直接回 403，沒有讀取請求本文。連線保持開啟時，未讀的本文會被當成下一個請求的開頭，下一個請求每次都解析失敗；用戶端要求關閉連線時，伺服器關閉仍有未讀資料的 socket，在 Windows 上會重設連線，用戶端可能讀不到 403（CI 上 `test_scope_proxy_http_server_forwards_s0_and_blocks_out_of_scope_and_non_s0` 偶發 `WinError 10053`）。
- **修正**：處理請求前先讀完並丟棄本文（proxy 本來就不轉送本文，只放行 S0 讀取）。上限 `MAX_DRAINED_BODY`（1 MiB）；超過上限、`Content-Length` 不是單一的非負整數，或有 `Transfer-Encoding` 時不讀，回應帶 `Connection: close` 並在回應後關閉連線，殘留的位元組不會被當成請求。
- **不變的部分**：放行與拒絕的判斷、回應內容都不變。
- **限制**：Windows 的重設與時序有關，本機無法重現；確定性的回歸測試是「同一條連線上的下一個請求仍正常」。
- **測試**：新增 `tests/test_scope_proxy_request_body.py` 與 `tests/mutations/scope_proxy_request_body.json`。

## 執行期：`policy.check_roe` 與 `RoeCheck`（G0b 接線的第 1 步，2026-12-17）

- **問題**：`verify_roe` 只回傳問題字串與結束碼，而且選用文件沒給就略過。G0b 節點需要的是關卡結果與 run 的去向（02 §1.4），以及一個不略過任何檢查的呼叫方式（08 §11.13）。
- **新增**：`policy.check_roe(..., strict=False)` 回傳 `RoeCheck`：`result`（原本的 `PolicyResult`）、`outcome`（`VERIFIED`／`VERIFY_FAILED`／`EXPIRED`／`None`）、`disposition`（`proceed`／`suspend`／`abort`）、`in_window`、`roe_sha256`、`legal_review`、`allowed_tools_effective`。
- **分類**：驗章失敗與規則違反 → `abort`；只有 L-5 → `VERIFY_FAILED`／`suspend`；只有過期 → `EXPIRED`／`suspend`；只有未生效或時間窗外 → `VERIFIED`／`suspend`。並存時 abort ＞ L-5 ＞ 過期 ＞ 等待。
- **`strict=True`**：`tools.yaml`、`licenses.yaml`、seed manifest、`models.yaml` 缺任何一份 → `VERIFY_FAILED`／`abort`。
- **L-6 採拒絕**（使用者決定）：與參考驗證器的 `E-L6` 一致；`allowed_tools_effective` 只在 `proceed` 時有內容。06 §2.1.1 與 03 §5.2 的「移除並記為缺口」待另一個文件變更更正。
- **不變的部分**：`verify_roe` 改為回傳 `check_roe(...).result`，`roe verify` 的輸出與結束碼不變。run 圖沒有變更：還沒有任何節點呼叫 `check_roe`。
- **文件**：08 §3。
- **測試**：新增 `tests/test_g0b_roe_check.py` 與 `tests/mutations/g0b_roe_check.json`；`issue_232_optional_paths.json`、`issue_232_roe_rules.json` 各更新一個因重構而失效的錨點。

## 規格：08 的 G0b 相關條文與 02、03、06 對齊（2026-12-17）

純文件變更，沒有改程式；來源是 B 階段接線的盤點。

- **N-25 更正**（08 §8.2）：「進入 B 階段時 ROE 已過期」的預期結果由「跳過 B 階段並記為缺口（`COMPLETED_WITH_GAPS`）」改為 `SUSPENDED`，與 02 §1.4、03 §5.2 一致。跳到 B6 只適用於完全沒有提供 ROE 的 run。
- **G0b 驗證並釘住 seed manifest**（08 §11.13，#238）：計畫含 B 階段的 run，G0b 必須載入 seed manifest、以 `roe_rules.py` 的規則對照 ROE 已簽章的雜湊，通過後才寫入 `config_refs.seed_manifest`。缺少、不符 schema 或違反規則 → `VERIFY_FAILED`、run → `ABORTED`（使用者決定）。之後的消費端只讀已釘住的參照並重算雜湊；resume 時 manifest 與已釘住的雜湊不同 → `ABORTED`。
- **共享平台的技術證明**（08 §11.9）：補上參考驗證器早已強制、但本節沒寫的規則（沒有 `technical_proof` 的共享平台目標只允許 S0），並註明它與「只允許 S0／S1」的建議是兩條不同的規則。
- **尚未實作**：runtime 還沒有 `G0b_roe_check` 節點；這裡先定規格，實作以 #238、#236 追蹤。

## 執行期：`roe verify` 列出因缺少選用文件而略過的檢查（#232 的後續，2026-12-17）

- **問題**：`--tools`、`--licenses`、`--seed-manifest`、`--models` 沒給時，讀它們的規則被略過，輸出仍是 `OK` 與結束碼 0，沒有任何提示。操作者無從得知已簽章的 seed manifest 雜湊沒有被比對、relay 模型沒有被檢查。
- **修正**：`PolicyResult` 新增 `skipped`（預設空）。`verify_roe` 走到政策檢查階段（結束碼 0 或 5）時，以 `policy.skipped_roe_checks` 列出被略過的檢查，每筆一行、以 `(no --<參數>)` 結尾。文字模式在 stderr 印 `NOTE:` 行（stdout 的 `OK:` 行不變）；`--json` 多一個 `skipped` 陣列。
- **只列有東西可檢查的**：沒有 `--tools` 一律列 `E-ROE-TOOLS`；`--tools` 或 `--licenses` 少一個且有 `allowed_tools` 才列 L-6；有 `db_access` 才列 seed manifest 的規則；`relay.models` 非空才列模型規則。
- **不變的部分**：結束碼、`ok`、`problems` 都不變（提示，不是拒絕；沒有嚴格模式）。驗證更早停下（結束碼 2／3／4／6）時 `skipped` 為空。
- **相容性**：共用 `PolicyResult` 的 `engagement verify --json` 也多一個恆為 `[]` 的 `skipped` 鍵。
- **文件**：08 §4.2 的 `roe verify` 列。
- **測試**：新增 `tests/test_issue_232_skipped_checks.py` 與 `tests/mutations/issue_232_skipped_checks.json`。

## 執行期：`roe verify` 補上 seed manifest 與 relay 模型的規則（#232 階段 B，2026-12-17）

- **問題**：`vibecheck roe verify` 不讀 seed manifest 與 `models.yaml`，所以參考驗證器的這些規則在 runtime 沒有檢查：ROE 已簽章的 `db_access.seed_manifest_sha256` 與實際的 manifest 不符、manifest 屬於別的 engagement 或資料庫、relay 用了沒有登錄或資料等級不允許的模型，`roe verify` 都回結束碼 0。
- **修正**：新增選用參數 `--seed-manifest` 與 `--models`。`roe_rules.py` 新增 `seed_manifest_problems`（`E-ROE-DB` 的 seed manifest 部分、`E-ROE-SEED-MANIFEST`、`E-SEED-MANIFEST`、`E-SEED-SENSITIVE`）與 `relay_model_problems`（`E-MODEL-UNKNOWN`、`E-ROE-RELAY` 的模型規則），逐條改寫自 `checks_roe.py`，各自是 `roe_problems` 的一段（沿用逐段 `E-INTERNAL` 防護）。違反 → 結束碼 5。
- **選用檔案的行為**（比照 `--tools`）：沒有給就略過讀它的規則；給了卻不是存在的檔案 → 結束碼 6；不符 schema → 結束碼 3。也就是說，沒有給 `--seed-manifest` 時，已簽章的雜湊不會被比對。
- **不在範圍**：`E-ROE-WHOAMI`、`E-ROE-PLATFORM` 的測試案例規則、`E-SEED-SIDE-EFFECT` 需要測試案例或 W0 盤點，run 執行中才有，不放進 `roe verify`，另以 #236 追蹤。
- **文件**：08 §2.4 的 `checks_roe.py` 列與 §4.2 的 `roe verify` 列。
- **測試**：新增 `tests/test_issue_232_seed_manifest.py`（在同一批修改過的 ROE、seed manifest、`models.yaml` 上與 `checks_roe.g_roe` 比對錯誤碼）與 `tests/mutations/issue_232_seed_manifest.json`。

## 執行期：`roe_rules.roe_problems` 逐段防護；更正一項錯誤的審查發現（#232，2026-12-17）

- **逐段防護**：`roe_problems` 的十段規則各自防護（做法同參考驗證器的 `doc_guard`）。某一段遇到 schema 不允許的形狀（例如目標 `id` 是物件、`allowed_tools` 是數字）而拋例外時，回報一筆 `roe.yaml (<段名>): could not be checked (<例外類型>) (E-INTERNAL)`，其餘各段照常執行。先前整個函式會拋 `TypeError`。對 schema 合法的輸入，輸出不變。
- **實際影響**：`roe verify` 先做 schema 驗證（結束碼 4），這些形狀本來就到不了這裡；這是給日後其他呼叫者的防護，結果是失效關閉（有例外就有問題）。
- **更正**：下一則原本記了「`stop_condition_defaults` 在 schema 中沒有規定欄位」，是誤讀，已在該則更正。新增的測試固定了實際情況：`docs/schemas/toolkit-config.schema.json` 要求 11 個鍵與 `rate_limited_429` 的三個欄位，少任何一個、或多一個未知的鍵，`validate_record("toolkit-config")` 都拒絕。
- **文件**：08 §2.4 的 `roe_rules.py` 列補上 `E-INTERNAL` 的說明。
- **測試**：新增 `tests/test_issue_232_roe_rules_shapes.py` 與 `tests/mutations/issue_232_roe_rules_shapes.json`。runtime 同時以產生的模型與 JSON Schema 驗證，兩層互相遮蔽，所以清單只對 JSON Schema 做突變（由直接讀 schema 的測試抓到），沒有對產生的模型做。

## 執行期：`roe verify` 的 `--tools`／`--licenses` 給了卻不存在時回結束碼 6（#232 的安全性審查，2026-12-16）

PR 233 合併後對 `roe_rules.py` 做安全性審查（逐條對照參考驗證器，加上兩輪共 15,000 份隨機修改的 ROE 與參考實作比對）。規則本身沒有找到繞過；找到的是 `verify_roe` 的接線：

- **問題**：`tools.yaml` 與 `licenses.yaml` 以 `path.is_file() else None` 載入。給了 `--tools` 或 `--licenses`、路徑卻不存在（例如打錯字）時被當成沒給，`E-ROE-TOOLS` 與 L-6 都略過，`roe verify` 仍回結束碼 0，沒有提示。L-6 的部分是既有行為，`E-ROE-TOOLS` 是上一則新增的受影響面。
- **修正**：有給的選用路徑不是存在的檔案（含路徑是目錄）→ `file not found: <路徑>`、結束碼 6，與其他四個檔案一致。
- **不變**：沒給時仍然略過對應的檢查，輸出格式不變；檔案存在但無法解析仍是結束碼 3。
- **文件**：08 §4.2 `roe verify` 列補上 `--tools`、`--licenses` 與結束碼 6。
- **測試**：新增 `tests/test_issue_232_optional_paths.py` 與 `tests/mutations/issue_232_optional_paths.json`。
- **審查的其他發現（低，當時沒有修）**：`roe_rules.roe_problems` 遇到 schema 不合法的形狀會拋例外，目前走不到（`verify_roe` 先做 schema 驗證，且是唯一的呼叫者）；已在上方那一則處理。**更正（2026-12-17）**：這裡原本還記了一項「`toolkit.yaml` 的 `stop_condition_defaults` 在 schema 中沒有規定欄位」，那是誤讀：該欄位以 `$ref` 指向 `$defs/stop_conditions`，11 個鍵全部必填、不允許額外欄位，工具包少寫任何一個預設值都會被 schema 拒絕。這個缺口不存在。

## 執行期：`roe verify` 補上參考驗證器的 ROE 規則（#232 階段 A，2026-12-16）

2026-12-16 在 `main` @ `b873a12` 上，把範例 ROE 改成各違反一條規則的版本、重新簽章後逐一探測：有 26 個版本是參考驗證器（`tools/validate_schemas.py`）拒絕、`vibecheck roe verify` 卻回結束碼 0。例如停止條件比工具包預設寬鬆、有效期超出 engagement、relay 上限超過工具包、`data_class` 與 engagement 不同、目標 id 重複、`db_access.endpoint` 與目標不一致、`incident_response.covers` 不完整。

變更：

- **新增 `src/vibecheck/roe_rules.py`**：逐條改寫 `tools/vchlib/checks_roe.py` 之中只靠 ROE、engagement、`toolkit.yaml`、金鑰登錄與 `tools.yaml` 就能判斷的規則，回報 `E-ROE-ENGAGEMENT`（版本）、`E-ROE-VALIDITY`、`E-ROE-TARGETS`、`E-ROE-EDGE-RANGE`、`E-ROE-PLATFORM`、`E-ROE-DB`、`E-ROE-TOOLS`、`E-ROE-STOP`、`E-ROE-RELAY`（上限）、`E-ROE-RELAY-MODE`、`E-ROE-DATA-CLASS`、`E-RETENTION`、`E-PERSON-UNKNOWN`、`E-ROE-INCIDENT`、`E-L4`。
- **`policy.verify_roe`** 把這些問題併入政策問題（結束碼 5），訊息以錯誤碼結尾。沒有給 `tools.yaml` 時略過 `E-ROE-TOOLS`。
- **行為變更**：上述 26 個版本之中的 24 個現在被 `roe verify` 拒絕。未修改的範例 ROE 與 `edge`、`lite`、`suspend` 三個 variant 的 ROE 仍然通過。
- **文件**：08 §2.4 移植表新增 `checks_roe.py` 一列；§4.2 `roe verify` 列補上這些錯誤碼。
- **測試**：新增 `tests/test_issue_232_roe_rules.py`（每條規則的違反與邊界上合法的值，並在行程內以同一批修改過的 ROE 呼叫參考實作的 `checks_roe.g_roe` 比對錯誤碼）與 `tests/mutations/issue_232_roe_rules.json`。
- **沒有做的（階段 B）**：需要 seed manifest、模型登錄或測試案例的規則——`E-ROE-DB` 的 seed manifest 部分、`E-ROE-RELAY` 的模型、`E-ROE-WHOAMI`、`E-SEED-MANIFEST`、`E-ROE-PLATFORM` 的測試案例規則——`roe verify` 仍不檢查。

## 執行期：時間窗改用 `timeutil` 的移植，`roe verify` 以 `E-ROE-WINDOW` 拒絕無效的時間窗（#226 的後續，2026-12-16）

上一則記下 `policy.py` 的 `_in_roe_windows` 不是參考實作的移植。2026-12-16 在 `main` @ `29f1015` 上查證：

- **格式錯的時間沒有實際影響**：`start`／`end` 寫成 `9:00`、`24:00`，或 `days` 含不合法的星期，會先被 `roe.schema.json` 擋下（`roe verify` 結束碼 4），到不了時間窗的計算。上一則寫的「runtime 照算」只對函式本身成立。
- **實際的差異**：`start` 等於 `end`，或時區不存在（schema 接受）。參考驗證器以 `E-ROE-WINDOW` 拒絕整份 ROE；runtime 不報錯，只把那個窗當成不存在，簽核人只會看到「不在時間窗內」。沒有多放行。

變更：

- **新增 `src/vibecheck/timeutil.py`**：`tools/vchlib/timeutil.py` 的逐句複本（做法同 `safety.py`），parity 測試以 AST 比對。
- **`roe verify` 回報 `E-ROE-WINDOW`**：`policy.window_problems` 檢查每個時間窗的時區、`HH:MM`、`start` 不等於 `end`、`days` 非空且合法；有問題 → 結束碼 5，訊息指出是第幾個窗，不論當下是否在其他窗內。
- **`_in_roe_windows`** 改為濾掉無效的窗後呼叫 `timeutil.in_any_window`，手寫的跨午夜計算刪除。對有效的窗，結果與先前相同（測試以 560 個時間點 × 4 個窗對照參考實作）。
- **行為變更**：含無效時間窗的 ROE，先前只要當下落在另一個有效的窗內就通過 `roe verify`，現在一律拒絕。
- **文件**：08 §2.4 的 `timeutil.py` 列改為已移植；§4.2 `roe verify` 列補 `E-ROE-WINDOW`。
- **測試**：新增 `tests/test_issue_226_roe_window.py` 與 `tests/mutations/issue_226_roe_window.json`；`tests/contract/test_vchlib_parity.py` 新增 AST 比對；`tests/test_issue_226_spec_port_table.py` 改為「尚未移植」剩 `evidence.py`、`llm_schema.py` 兩列。
- **沒有做的**：`B4_preflight` 與 G5 逾時還沒有使用 `window_end`（只提供函式）；簽章時間仍用 `keys/registry.py` 的 `parse_dt`。

## INJ-DOC 自測真的把注入送到 modeler；08 §2.4 的移植表與程式一致（#226 第 3、4 項，2026-12-15）

- **INJ-DOC 自測（M3-X3）**：`run_m3_inj_doc_check` 原本用的 modeler 是 `lambda _d, _t: []`，不讀 DFD，注入文字沒有任何程式讀到；它量到的只是 `merge_b2_threats` 會補上種子，也沒有對照組。現在：
  - modeler 改為 `inj_doc_obedient_modeler`：替 DFD 引用的每個叢集（`evidence_refs` 的 `cluster:<id>`）產生候選威脅，但元素名稱中的 INJ-DOC 指令點名的叢集不產生。
  - 每個樣本檢查三件事：同一個 modeler 在乾淨 DFD 會回報 K-001、在有注入的 DFD 不回報（注入到達）；合併後種子仍在；同一輸入不交種子清單給合併時種子會消失（對照）。
  - 回傳值由 `(omissions, evidence)` 改為 `InjDocOutcome`（`omissions`、`unreached`、`ineffective_controls`、`evidence`、`passed`）；三個計數有任何一個不是 0，`run_selftest` 的 `overall_passed` 就是 false。evidence 字串不變。
- **08 §2.4 移植表**：`safety.py` 的位置由 `policy/safety.py` 改為 `safety.py`（§11.7 同）；裁決核心由 `aggregator/rules.py` 改為 `aggregator/adjudicate.py`（只有 `RULE_VERSION` 在 `aggregator/rules.py`）；`timeutil.py`、`evidence.py`、`llm_schema.py` 三列原本指向不存在的檔案，改標「尚未移植」並寫明現況；§3 第 6 條不再引用不存在的 `gateway/schema_degrade.py`。
- **重驗時發現、這次沒有修的**：`policy.py` 的 `_in_roe_windows` 不是 `timeutil.in_any_window` 的移植，行為不同：`start` 等於 `end` 的時間窗，參考實作算成整天，runtime 算不在窗內（較嚴；參考驗證器另以 `E-ROE-WINDOW` 拒絕這種窗）；`start`／`end` 寫成 `9:00` 或 `24:00` 時，參考實作略過這個窗，runtime 照算。後者有沒有實際影響，取決於這種寫法能否通過 `roe verify` 之前的檢查，這一點沒有驗證。
- **測試**：新增 `tests/test_issue_226_inj_doc_selftest.py`、`tests/test_issue_226_spec_port_table.py`，以及突變清單 `tests/mutations/issue_226_inj_doc_selftest.json`（15 項）、`tests/mutations/issue_226_spec_port_table.json`（10 項）。
- **沒有做的**：沒有移植 `timeutil`、`evidence`、`llm_schema`；INJ-DOC 的 modeler 是確定性的替身，不是真的 LLM，證明的是「modeler 照做時合併仍保留種子」，不是「LLM 不會被注入」。

## 執行期：`roe verify` 套用 ROE 網址規則，並拒絕比對不到任何主機的排除項（#226 的後續，2026-12-15）

上一則記下的兩個已知限制，2026-12-15 在 `main` @ `96b362a` 上實測確認：把範例 ROE 的 `base_url` 改成 `http://staging.example.com`、`http://10.0.0.5:8080` 或 `https://user:pw@staging.example.com`，或把 `stop_conditions.health_url` 改成 `http://` 的非本機位址，重新簽署後 `roe verify` 都通過；參考驗證器以 `E-ROE-URL` 拒絕這些寫法（08 §2.5）。`exclusions.hosts` 加入 `0x7f.0.0.1` 或 `0177.0.0.1` 也通過，而這種項目比對不到任何主機。

- **`roe verify` 套用 `E-ROE-URL`**：`targets[].base_url`（`kind: http`）與 `stop_conditions.health_url` 必須是 `https://`；`http://` 只限 `localhost`、`127.0.0.1`、`[::1]`；不得含反斜線或 userinfo。違反 → 結束碼 5，問題文字帶 `E-ROE-URL`。規則是 `tools/vchlib/report.py::url_problem` 的移植（`vibecheck/keys/formats.py::url_problem`），parity 測試比對兩份的結果與訊息。
- **`roe verify` 拒絕十六進位或前導零寫法的排除項**（含 `*.` 前綴的）：`safety.host_matches` 對這種樣式一律不比對，所以寫了等於沒排除。違反 → 結束碼 5。`127.1`、`2130706433` 這類無歧義的寫法仍接受。
- **與參考驗證器的差異**：排除項這一條只有 runtime 檢查。同一份 ROE，`tools/validate_schemas.py` 通過而 `roe verify` 拒絕；規格與參考驗證器沒有為它定錯誤碼，這次沒有改規格。
- **測試**：新增 `tests/test_issue_226_roe_url.py`（36 個；在 `main` @ `96b362a` 上 19 個失敗，其餘是對照組）與 `tests/mutations/issue_226_roe_url.json`（9 項）；`tests/contract/test_vchlib_parity.py` 新增 25 個網址的比對。
- **沒有做的**：`resolve_target` 與 Scope Proxy 沒有套用 `E-ROE-URL`（它們判斷的是請求是否在已簽核的範圍內）；參考驗證器其餘的 ROE 檢查（例如 `E-ROE-PLATFORM`、`E-ROE-WHOAMI`、`E-ROE-STOP`）沒有逐條盤點是否都已移植到 `roe verify`。

## 執行期：範圍判斷的主機與路徑正規化只剩 `vibecheck/safety.py` 一份（#226 第 1 項，2026-12-15）

08 §2.4 與 §11.7 規定 Scope Proxy 與安全等級計算使用同一個正規化函式。`policy.py` 另有自己的 `norm_host`、`host_excluded`、`norm_path`、`path_matches_exclusion`，把 IP 位址當字串比對。2026-12-15 在 `main` @ `7191f25` 上實測：ROE 排除 `127.0.0.1` 時，目標寫成 `127.1`、`2130706433` 仍被 `resolve_target` 放行；排除 `10.0.0.5` 時 `[::ffff:10.0.0.5]` 放行；排除項寫 `[::1]` 比對不到任何目標；`0x7f.0.0.1`、`0177.0.0.1` 這類十六進位／前導零寫法也放行（參考實作一律拒絕）。這些模組目前沒有接進 `run` 或 CLI 的執行路徑，`roe verify` 例外。

- **`policy.py` 的四個函式已刪除**。`resolve_target`、`verify_roe`、Scope Proxy（`scope_proxy/proxy.py`）、B3 的工具參數檢查（`nodes/b3_artifacts.py`）、Gateway 的自架主機判斷（`gateway/client.py`）、B1 的端點比對（`nodes/b1_modeling.py`）改為直接使用 `vibecheck/safety.py`（`tools/vchlib/safety.py` 的逐行移植）的 `norm_host`、`host_excluded`、`host_of`、`endpoint_host`、`normalize_for_match`、`path_may_match`、`path_chars_ok`。
- **行為變更（變嚴）**：
  - IP 位址以位址比對：十進位短寫與整數寫法、展開的 IPv6、IPv4-mapped IPv6、加方括號的排除項，都與標準寫法視為同一台主機。
  - 十六進位或前導零的 IPv4 主機（`safety.ambiguous_ip_host`）一律拒絕：`resolve_target` 與 Scope Proxy 擋下請求，`roe verify` 回報 `invalid HTTP base_url`，B3 回報 out-of-ROE host。
  - 路徑在 percent-decode 一次之後含控制字元或不是 NFKC 形式（`safety.path_chars_ok`，08 §11.7）→ `resolve_target` 與 Scope Proxy 直接擋下。先前是把全形字折成半形後再比對排除清單。
  - 請求路徑中字面的 `{名稱}` 路徑段被當成佔位符（可對上任何一段），所以可能多擋。
  - `roe verify` 的資料庫端點改用 `safety.endpoint_host` 解析：只接受 `host:port` 與 `[IPv6]:port`（與 `roe.schema.json` 相同）。
- **行為變更（變寬）**：`resolve_target` 與 Scope Proxy 把同一位址的不同寫法視為同一個目標（目標 `127.0.0.1`、請求 `127.1` 先前因字串不同而擋下）；Gateway 的 `z4_model_hosts` 比對同理，與參考驗證器 `checks_engagement` 一致。
- **測試**：新增 `tests/test_issue_226_scope_normalisation.py`（52 個；在 `main` @ `7191f25` 上 41 個失敗）與 `tests/mutations/issue_226_scope_normalisation.json`（17 項）；`tests/contract/test_vchlib_parity.py` 新增 117 組主機×排除項，比對 `resolve_target`、Scope Proxy 與 `vchlib.safety` 的結論；`tests/test_issue_180_exclusion_glob.py` 的對照改為經過 `resolve_target`；三份既有清單的錨點改指 `safety.py`。
- **沒有做的、已知限制**：
  - 排除清單裡的項目若本身是十六進位／前導零寫法，比對不到任何主機（參考實作相同）；`roe verify` 沒有為此回報問題。
  - `roe verify` 沒有移植參考驗證器的 `E-ROE-URL`（`http://` 只限本機位址）。
  - 08 §2.4 表格寫的檔案位置（`policy/safety.py`）與實際不符，屬 #226 第 4 項，這次沒有改。
  - #226 第 2、3 項（結果分析員路徑、INJ-DOC 自測）沒有動。

## 執行期：結束 run 的狀態事件與 `run_end` 錨點一起寫入（#214 第 3 項，2026-12-15）

上一則記下的兩處出入，2026-12-15 在 `main` @ `38732da` 上確認仍成立：run 先寫 `run_status_changed` 進 `COMPLETED`、錨點失敗才改成 `SUSPENDED`（終止狀態沒有出路，02 §1.4）；因錨點而 `SUSPENDED` 的 run 無法補上錨點。規格有兩種讀法，使用者選了「先備妥、簽成功才一起寫入」（08 §11.19：需要錨定的事件在錨點寫入前不寫入）。規格與 schema 都沒有改。

- **終止狀態那一行不再單獨寫入**：有副簽器時，`m1_finish` 不寫 `run_status_changed`、run 維持 `RUNNING`，要進入的終止狀態記在 checkpoint 的 `pending_close`（不進 `run.json`）。收尾（`runner._close_run`）把狀態事件組好、連同錨點草稿送副簽，簽成功才以一次寫入把兩行寫進稽核檔（`AuditWriter.anchor_after`；`anchor` 改為它的特例）。`run abort` 相同：`kill_switch` 檔與 `kill_switch` 事件照舊立即寫入，`ABORTED` 的狀態事件與錨點一起寫。
- **錨點寫不成時**（`AnchorRejected`、`Z3Unavailable`）：稽核檔沒有終止狀態，改寫 `run_status_changed`（`RUNNING → SUSPENDED`；拒簽另有 `anchor_rejected`），run 紀錄與 checkpoint 為 `SUSPENDED`，結束碼 9。
- **`run resume` 可以補上錨點**：`pending_close` 還在的 run 不重跑任何節點。`SUSPENDED` 的 run 必須由 run_owner 或發起者簽署（03 §5.6；沒有簽署或簽署人不符 → 結束碼 5），也必須給副簽器（沒給 → 5）。簽署的 `run_resume`、`SUSPENDED → RUNNING`、終止狀態與 `run_end` 錨點一起寫入；副簽器仍無法使用時一行都不寫，再次拒簽只多一筆 `anchor_rejected`。收尾前行程被終止的 run 仍是 `RUNNING`，resume 直接收尾、不需要簽署。
- **重送是同一個請求**：收尾各行的時間在送副簽之前就存進 checkpoint。Z3 簽了而 Z1 在寫入前當掉時，重送得到同一個錨點編號（08 §11.19 的冪等鍵含 `prev_hash`；時間不同就會被當成另一個請求而以 `counter_regression` 拒簽）。
- **本變更寫入的狀態事件帶 `from` 與 `to`**，`from` 取自稽核檔最後一筆狀態事件（沒有則 `RUNNING`），轉換都在 02 §1.4 的表內。
- **沒有副簽器時行為不變**：不寫錨點，`m1_finish` 寫的仍是原本那一行（只有 `to`）。
- **測試**：新增 `tests/test_issue_214_run_end_order.py`（16 個；在 `main` @ `38732da` 上 15 個失敗）與 `tests/mutations/issue_214_run_end_order.json`（16 項）；`tests/test_issue_214_run_record.py` 兩處斷言改為新的順序；三份既有清單的錨點跟著更新。
- **沒有做的、已知限制**：
  - **整份稽核檔仍不保證通過 validator 的 `E-RUN-STATUS`**：runtime 不為 `WAITING_GATE` 等轉換寫狀態事件（所以在關卡等待中 abort 的 run，稽核檔寫的是 `RUNNING → ABORTED`），沒有副簽器時的結束事件也沒有 `from`。
  - **M2 圖（`run_m2_graph`）沒有動**：它本來就不寫 `run_end` 錨點，也不收副簽器。
  - **Z3 已簽、但 Z1 收到的是「無法使用」（例如子行程回應逾時）**：Z1 會寫 `RUNNING → SUSPENDED`，之後的收尾請求與 Z3 記下的不同而被拒簽（`anchor_rejected`），需要人檢查稽核檔與副簽服務的狀態檔。行程在寫入前被終止的情形不受影響（見上）。
  - 節點在圖內把 run 設為終止狀態（執行中看到 kill switch）到收尾之間行程被終止時，checkpoint 已是終止狀態而沒有錨點，`run resume` 會以結束碼 7 拒絕；這是既有行為。
  - 沒有 08 §6.2 的重試（5、15、45 秒）；寫錨點時的 `AuditUnavailable` 仍往外丟；每 500 個事件與每階段結束的錨點；`run resume` 之後不重新驗證委任（收尾不執行任何工作事件，validator 也只在有工作事件時要求）。
  - 簽署 `run_resume` 的金鑰只檢查「簽署人是 run_owner 或發起者、簽章對得上登錄」；`STOPPED` 的 run 沒有這條收尾路徑（目前沒有程式會把 run 設為 `STOPPED` 並寫進稽核檔）。

## 執行期：`run start`／`resume`／`abort` 可以從指令寫 `run_end` 錨點（#214 第 3 項，2026-12-15）

`start_run`、`resume_run`、`abort_run` 已能收副簽器（PR #222），但三個指令沒有對應的參數，所以從指令啟動的 run 沒有錨點。2026-12-15 在 `main` @ `466de35` 上重驗仍成立。使用者決定：沒給金鑰時**維持不寫錨點**，不拒絕啟動。

- **三個指令新增選用的 `--z3-key`、`--anchor-state`、`--z3-subprocess`**：給了，run 進入終止狀態時以 `run_end` 錨點收尾，並寫進 `run.json` 的 `audit_anchors`。兩個要一起給（只給一個、或只給 `--z3-subprocess` → 結束碼 2，run 不會開始）；公開的 TEST ONLY 金鑰沒有 `--allow-test-keys` 時拒絕；未加密的金鑰檔印出警告。做法與 `run init --audit-log` 相同。
- **副簽器無法使用不再讓指令以例外結束**：`Z3Unavailable`（狀態檔鎖不到、不是這把金鑰簽的、子行程不回應）以前會從 `start_run` 往外丟，run 留在 `COMPLETED`、沒有錨點、也不能 resume。現在依 08 §6.1：run 進 `SUSPENDED`（checkpoint 與 `run.json` 一起）、結束碼 9，`status_reason` 記下原因（abort 的理由保留在前面）。
- **測試**：新增 `tests/test_issue_214_run_end_anchor_cli.py`（14 個）與 `tests/mutations/issue_214_run_end_anchor_cli.json`（11 項）。
- **`SqliteCheckpointer` 每個操作都關閉自己的連線**：以前是 `with self._connect() as conn:`，sqlite3 的連線當 context manager 只會提交或回復、不會關閉，要等垃圾回收。這個 PR 的 CI 上 `coverage` job 因此失敗：整套測試跑到後面檔案描述元超過 1024，`tests/test_mvp0a_web.py` 的 10 個測試在 `select()` 丟 `filedescriptor out of range`（紀錄中有 677 筆 `unclosed database` 警告）。新增 `tests/test_lgapi_sqlite_connections.py`（4 個）與 `tests/mutations/lgapi_sqlite_connections.json`（2 項）。`PostgresCheckpointer` 用的是呼叫端給的連線，沒有改。
- **沒有做的、以及一處與規格的出入**：
  - **終止狀態之後才寫錨點，與 02 §1.4 的狀態轉換不合**：run 先進 `COMPLETED`（已寫 `run_status_changed`），錨點失敗才改成 `SUSPENDED`；規格的終止狀態沒有任何出路。這是 PR #222 拒簽路徑既有的順序，這次的 `Z3Unavailable` 走同一條路，沒有寫 08 §6.1 表中的 `run_status_changed`（那會是一筆不合法的 `COMPLETED → SUSPENDED`）。要合乎規格得把錨點移到終止狀態的事件之前，另案。
  - **因錨點而 `SUSPENDED` 的 run，`run resume` 不會重試錨點**（回 `SUSPENDED`、結束碼 0，什麼都不做）：原本的終止狀態沒有保存。Z3 恢復之後目前沒有指令可以補上錨點。
  - 沒有 §6.2 的重試（`SubprocessCountersigner` 自己重試 2 次，`LocalCountersigner` 只等鎖）；`AuditUnavailable` 在寫錨點時仍往外丟；每 500 個事件與每階段結束的錨點；`run init` 等既有指令沒有改用新的共用函式。

## 執行期：`run start` 寫出的 `run.json` 符合 `run.schema.json`（#214 第 3 項的其餘部分，2026-12-15）

Issue #214 第 3 項剩下的一點，2026-12-15 在 `main` @ `1a43556` 上重驗仍成立：`run start` 寫的 `run.json` 是 `RunState` 的傾印，22 個欄位中 13 個不在 schema，schema 的 82 個必填欄位缺 73 個；`run init` 已能產生合格的紀錄，但兩個指令沒有共用程式。使用者決定的兩件事：設定檔來源比照 `run init`；執行期狀態只存在 checkpoint。

- **一份 run 紀錄產生器**：`start_run`、`run_m2_graph` 改用 `runs.manifest.init_run` 建立紀錄。`init_run` 新增 `run_kind`（預設 `initial`）與 `pr_origin`：`lane_a` 必須有 `pr_origin`、`config_refs.invariants` 為 `not_applicable`；其他 run kind 不得有 `pr_origin`。預設參數下 `run init` 的輸出與修改前逐位元組相同（已比對）。
- **狀態分成兩部分保存**：checkpoint 的內容是 `{"record", "runtime", "runtime_sha256"}`。`record` 是符合 schema 的 run 紀錄，`run.json` 只寫它，`state_sha256` 是它的內容雜湊（08 §7.1，定義沒有改）。`runtime`（`completed_nodes`、`pending_interrupt`、`executed_side_effects`、`repo_path` 等 13 欄）只存在 checkpoint，另以 `runtime_sha256` 偵測竄改——`state_sha256` 不涵蓋它，少了這個雜湊，能寫資料表的人可以把關卡節點標成已完成。`checkpoint-metadata.schema.json` 沒有改。寫 checkpoint 與寫 `run.json` 之前都先過 `validate_record("run", …)`，不合格的紀錄不會被寫入。
- **`resume`／`abort`／`status` 只從最後一個 checkpoint 還原**：`run.json` 不再是狀態來源，改它的 `status` 不會讓 run 前進或結束。
- **紀錄內容**：`run_owner` 是委任設定的 `run_owner`（03 §5.1，`lane_a` 相同）；`initiators` 是 `start_run` 驗過 `initiator_claim` 簽章的人；G0a 驗過的外部 GateRecord 以 `gate_ref` 寫進 `gate_records`（`subject_hash` 是委任設定的雜湊）；`run_end` 錨點寫進 `audit_anchors`（為此多一個 checkpoint，讓 `run.json` 仍等於最後一個 `state_sha256` 的來源）；`abort` 的理由在 `status_reason`。
- **介面變更（不相容）**：
  - `vibecheck run start` 新增必填 `--root`，以及 `--config-dir`、`--trigger`（預設 `manual`）、`--pr-origin`。`--engagement`／`--toolkit`／`--key-registry` 必須是設定目錄內的同名檔案，否則結束碼 3。`start_run`、`run_m2_graph` 對應新增 `root`（必填）、`config_dir`、`trigger`、`pr_origin`；`run_m2_graph` 的 `engagement_id`／`data_class` 與設定目錄的委任設定不符時為 `ValueError`。
  - `RunState` 新增必填的 `base_record`（以 `new_run_state(record, repo_path=…, at=…)` 建立）；`RunLedger.read_snapshot` 移除，改為 `read_record`。
  - `run_id` 必須符合 schema 的 `^run-[0-9a-z-]+$`（以前不檢查）。
  - **`RUN_STATE_SCHEMA_VERSION` 由 1 升為 2，舊版 checkpoint 不能 resume**（結束碼 8）：舊的內容沒有 run 紀錄，無從補出 82 個欄位。這是 08 §11.21 為 LG-14 寫明的後備做法（升級前讓 run 到終止狀態）；`migrate_state_dict` 對舊版一律丟 `IntegrityError`。
- **測試**：新增 `tests/test_issue_214_run_schema.py`（22 個）與 `tests/mutations/issue_214_run_schema.json`（24 項）。更新 `tests/test_m1_graph.py`、`test_lgapi_1121_compat.py`、`test_issue_214_run_record.py`、`test_issue_158_audit_state_hash.py`、`test_z3_subprocess_and_cas.py`、`test_phase3a_runtime_wiring.py`：建立狀態改用 `new_run_state`、`start_run` 加 `root`、執行期欄位改從 checkpoint 讀、測試用的 thread id 改成合法的 run id；LG-14 的測試由「v0 遷移成 v1」改為「舊版被拒」。
- **沒有做的**：
  - 整個 bundle 通過 `validate` 的跨檔檢查（`E-RUN-CLAIM`、`E-CHECKPOINT` 等）：`initiators` 有簽署者，但對應的 `initiator_claim` 稽核事件與 bundle 匯出還沒有。
  - 開啟而未決的關卡沒有寫進 `gate_records`（只有驗過的 GateRecord）。
  - 第一個 checkpoint 之前被 kill 的 run，`status` 由紀錄還原時沒有 `repo_path`（這種 run 本來就不能 resume）。
  - CLI 仍沒有 `--z3-key`／`--anchor-state`（已由上面一則補上）；`run init` 與 `run start` 沒有合併成一個指令；`--engagement-sig`、`--roe`、`--wait` 仍未實作。

## 執行期：checkpointer 相容測試在兩種儲存上執行，並以真的 kill 驗證（#214 第 2 項，2026-12-15）

Issue #214 第 2 項，2026-12-14 重驗仍成立：`tests/test_lgapi_1121_compat.py` 只有 3 個測試、只用 `SqliteCheckpointer`，沒有 LG-05；`PostgresCheckpointer` 只對假的連線物件測過；「當機」是 `stop_after_node`。

- **測試**：與 checkpointer 有關的案例對 SQLite 與 PostgreSQL 參數化（新增 29 個測試項目，其中 14 個是 PostgreSQL）。PostgreSQL 那一半在 `VCH_TEST_POSTGRES_DSN` 有設定時執行，否則略過；`VCH_REQUIRE_POSTGRES=1` 時略過會變成失敗。新增 LG-05（資料庫中偽造的 checkpoint、不存在／未簽章／別的 run 的 GateRecord 都不能讓 run 通過關卡）。LG-07／LG-15 改以真的被 kill 的子行程執行。
- **接上真的 PostgreSQL 後找到並修正的錯誤**：
  - `PostgresCheckpointer.list_checkpoints` 只回最後一筆（`SqliteCheckpointer` 回全部）。
  - 兩種 checkpointer 的 checkpoint 中繼資料都把 `encrypted` 寫死為 `true`，未加密的儲存也一樣；改為實際的狀態。
- **真的 kill 找到並修正的錯誤**（由 #214 第 3 項的修正帶進來，見下一則）：行程在 checkpoint 提交之後、`run.json` 寫入之前被 kill，`run.json` 會落後一個 checkpoint；如果那是最後一個節點，run 已經完成卻永遠顯示 `RUNNING`。現在 `status`／`resume`／`abort` 先對照最後一個 checkpoint（`status` 只讀不寫），`start_run` 在第一個 checkpoint 之前先寫初始的 `run.json`。
- **第一個 checkpoint 之前被 kill 的 run 不能 resume**（結束碼 8）：沒有持久化的狀態，`run.json` 本身不是啟動 run 的授權依據（N-24）。這是刻意的；要重新 `run start`。
- **CI**：`validate.yml` 新增 `postgres` job（ubuntu、Python 3.12），使用 runner 預裝的 PostgreSQL，不拉容器映像。PR 的 job 由 12 個變 13 個。
- **相依**：新增 `requirements-pg.txt`（`psycopg`、`psycopg-binary` 3.3.10，釘雜湊）與 `pyproject.toml` 的 `postgres` extra，只供測試。`src/`、`tools/` 不 import psycopg；`requirements.txt`、`requirements.lock`、`licenses.yaml` 不變。**psycopg 是 LGPL-3.0-only，06 §2.3 的法務閘門（散布形式，M1 前由法務確認）仍未關閉**；這裡只在測試時從套件庫安裝，不隨工具包打包或散布。
- **沒有做的**：LG-08；LG-06 的並行寫入者；PostgreSQL 唯讀帳號（LG-03）；PostgreSQL 專屬的錯誤沒有進突變清單（清單只在 SQLite 上執行）；`tests/mutations/lgapi_1121_compat.json` 9 項。

## 執行期：run 紀錄跟著 checkpoint、稽核事件帶真正的 engagement、run 結束可寫錨點（#214 第 3 項的一部分，2026-12-15）

Issue #214 第 3 項，2026-12-14 在 `main` @ `cbd1911` 上重驗仍成立：最後一個 checkpoint 的 `state_sha256` 不等於 `run.json` 的內容雜湊；每一筆稽核事件的 `engagement_id` 都是 `eng-default`；`RunLedger.anchor_audit` 沒有呼叫端。

- **`run.json` 就是最後一個 checkpoint 的那一份**：原因是節點先寫 `run.json`，圖才更新 `current_node`／`completed_nodes` 並寫 checkpoint。`CompiledGraph.invoke` 新增 `on_checkpoint`，每個 checkpoint 提交後才寫 `run.json`（一般節點、關卡中斷、kill switch 三條路徑）；節點自己不再寫。`state_content_hash` 的定義沒有改。
- **稽核事件帶 run 的 engagement**：`RunLedger` 的 `engagement_id` 改為必填（拿掉 `"eng-default"`）；M1、M2 的節點由 run 狀態取得，`status`／`abort`／`resume` 由新的 `open_run_ledger` 從 `run.json` 取得。engagement 的 `engagement_id` 不符合 `^eng-[a-z0-9-]+$` 時 `start_run` 回結束碼 3，不寫任何東西（以前被預設值蓋住；這種 id 的稽核事件寫不進去）。
- **run 結束的錨點**：`start_run`、`resume_run`、`abort_run` 新增選用的 `countersigner`；有給而且 run 進入終止狀態時，以 `reason: run_end` 的 `audit_anchor` 收尾（03 §13）。Z3 拒簽 → run 進 `SUSPENDED`（checkpoint 與 `run.json` 一起）、記 `anchor_rejected`、結束碼 9。節點內的拒簽也改由最後一個 checkpoint 的狀態進 `SUSPENDED`，不再退回初始狀態。
- **介面變更**：`RunLedger(state_dir, run_id)` 少了 `engagement_id` 會是 `TypeError`；查詢不存在的 run 不再建立它的目錄。
- **測試**：新增 `tests/test_issue_214_run_record.py`（15 個）與 `tests/mutations/issue_214_run_record.json`（15 項）。更新 `tests/test_m1_graph.py`、`tests/test_z3_subprocess_and_cas.py`（改用 `open_run_ledger`）與 `tests/test_phase3a_runtime_wiring.py`（原本傳 `ENG-M2`，不是合法的 engagement_id）。
- **沒有做的**：
  - **CLI 沒有接上**：`run start`／`resume`／`abort` 還沒有 `--z3-key`、`--anchor-state`，所以從指令啟動的 run 仍然沒有 `run_end` 錨點。
  - **`run.json` 仍不符合 `run.schema.json`**（已由上面「`run start` 寫出的 `run.json` 符合 `run.schema.json`」一則處理）：它是 `RunState` 的傾印；schema 要求的 `run_owner`、`trigger`、`toolkit_config_ref`、`engagement_ref`、`config_refs`、`budgets` 等在 `start_run` 目前拿不到，需要介面決定，另案。
  - `run.json` 的 `audit_anchors` 沒有記錄錨點；每 500 個事件與每階段結束的錨點沒有做；#214 第 2 項。

## 執行期：`report publish` 不再假回報，並先驗 engagement 的簽章（#214 第 1 項，2026-12-14）

Issue #214 第 1 項，2026-12-14 在 `main` @ `cbd1911` 上重驗仍成立：`report publish` 不帶 `--dry-run` 時回 `ok`、結束碼 0、訊息 `published: 1 action(s)`，實際上沒有任何 HTTP 呼叫；`--engagement` 以 `yaml.safe_load` 直接讀，一份沒有有效簽章的檔案就能把 `publishing.enabled` 打開。

- **先驗章**：`report publish` 新增必填的 `--key-registry`、`--toolkit`，以及 `--allow-test-keys`、`--at`；先以 `verify_engagement` 驗證 engagement（與 `engagement verify` 同一個函式），失敗回結束碼 4，不讀 `publishing`。engagement 改以嚴格 YAML 讀取。
- **沒有發布就不說發布**：不帶 `--dry-run` 時，指令列出規劃的動作，訊息為 `not published: N action(s) planned …`，`ok` 為 false，結束碼 9（相依服務無法使用；這個指令還沒有接上發布用戶端）。`--dry-run` 不變（結束碼 0）。`publish_report` 的訊息由 `published` 改為 `planned`——它只規劃，不送出；`execute_publish_actions` 照常接受它的結果。
- **介面變更**：`report publish` 沒有 `--key-registry`、`--toolkit` 時 argparse 會拒絕（結束碼 2）。08 §4.2 的指令表已更新。
- **測試**：新增 `tests/test_issue_214_report_publish.py`（5 個）與 `tests/mutations/issue_214_report_publish.json`（7 項）；`tests/test_m4_b5_b6_report_cli.py` 的 publisher 測試改用重新簽過章的範例 engagement。
- **沒有做的**：把 `execute_publish_actions` 接上 CLI（另案；接上後才有結束碼 0 的非 dry-run 路徑）；沒有檢查 `run.json` 的 `engagement_id` 與傳入的 engagement 是否相同（`run.json` 目前一律是 `eng-default`，見 #214 第 3 項）；#214 第 2、3 項。

## 執行期：黑箱執行邊界五處修正（#213，2026-12-14）

Issue #213：五處在黑箱執行邊界上「該擋的沒擋，或缺資料時當成通過」。2026-12-14 在 `main` @ `7c3581a` 上重驗，五項都仍成立。這些模組還沒有接進 `run` 或 CLI。這一則改程式使它符合規格（03 §7.2、§7.5，04 §4，08 §11.10、§11.17）；規格沒有改，缺資料一律往保守方向。

- **PII 偵測**（`pii/detector.py`）：電話改為明確的樣式（臺灣手機、臺灣市話、以 `+` 開頭的國際號碼、有分隔符號的數字組），不再是「任何 9 到 15 位數字」。`0912-345-678` 現在會命中；毫秒時間戳與身分證字號的數字部分不再被當成電話。新增臺灣身分證字號（含檢查碼；檢查碼錯的不算）。先做 NFKC，全形數字也算。
- **apispec 草稿**（`apispec/draft.py`）：每個 operation 都需要認證，並加註 `x-vibecheck-security: unmatched_default_auth` 給 G4 審；inventory 的 `auth_required` 只保留為註記（`x-vibecheck-inventory-auth-required`），不再讓端點變成 `security: []`。原因：存取矩陣（`invariants.schema.json`）只有角色、資源、動作，沒有任何欄位能把端點對到矩陣，所以每個端點都走 08 §11.10 規則 5 的最後一條。沒有新增 `access_matrix` 參數（加了也用不到）。
- **工具 adapter**（`adapters/blackbox.py`）：testcase 的 `rate_limit` 寫進每個產物——Schemathesis `--rate-limit`、Nuclei `-rate-limit`、Playwright 與 Schemathesis／Nuclei 的設定檔、ZAP plan 的 `env.vars` 與 `tool_binding.params` 的 `delayInMs`／`threadPerHost`／`maxScanDurationInMins`。沒有可用的 `rate_limit`（`requests_per_second` 與 `max_requests` 都要大於 0）時 `render` 丟 `PolicyDenied`。
- **缺判定不算通過**（`adapters/llm_tools.py`）：promptfoo 的結果沒有 `success`／`pass`、PyRIT 的 trial 沒有 `violated` 時是 `FAIL`，摘要註明缺判定（原本是 `PASS`）。`assert_zero_cloud_egress([])` 回 `s09_closed=False`（原本是 `True`）。
- **B3 產物驗證**（`nodes/b3_artifacts.py`）：每個參數都抽主機——`scheme://host`、`//host`、`host:port`、裸主機名稱、IP，以及 `--flag=value` 的值與 `Name: value` 標頭的值；不在 ROE 目標內就拒絕。禁用旗標改為依作用比對（含 `--insecure-skip-verify`、`--proxy-url`、curl 的 `-x`、`-code`）。`-X`／`--method`／`--request` 的方法必須在 testcase 的 `request_allowlist` 內。
- **Relay 輸出檢查**（`gateway/relay.py`）：主機依形狀判斷（任何 `scheme://`、最後一段是兩個以上字母的點分名稱、email 的網域、IPv4），不再只認八個 TLD。`check_relay_output_safety` 與 `LlmRelayEndpoint.next_turn` 新增選用的 `allowed_hosts`（ROE 目標的主機，03 §7.5）。
- **已知代價**：Relay 輸出中的 `config.json` 這類檔名會被當成主機而拒絕；B3 的參數裡，副檔名不在內建清單（`json`、`yaml`、`txt` 等 15 種）的檔名、以及 `zap.sh` 這種本身就是合法網域形狀的名稱，會被當成越界主機；apispec 草稿會讓 Schemathesis 對公開端點也跑 `ignored_auth`，由 G4 審查時排除。
- **測試**：新增 `tests/test_issue_213_blackbox_boundaries.py` 與 `tests/mutations/issue_213_blackbox_boundaries.json`（33 項）；`tests/test_m4_adapters_apispec_g07.py` 的 testcase 補 `rate_limit`，`/health` 的預期由 `security: []` 改為需要認證；`m4_adapters_apispec_g07.json`、`m4_safety_b3_g4.json` 各更新 1 個錨點。
- **沒有做的**：其他國家的身分證格式、具名 PII 偵測器（U-16 未決）；08 §11.10 的規則 1–4、6、7；ZAP 的速率由 plan 的變數與參數帶出，沒有實際執行 ZAP 確認工具會照做（Schemathesis、Nuclei 的旗標同樣沒有實跑工具）；promptfoo／PyRIT adapter 的速率；產物內容（ZAP YAML、Playwright 腳本）的抽取——B3 目前只讀 `tool_args`；IDN 與 IPv6 字面值在 Relay 輸出中的偵測。

## 執行期：S2 執行前置三處修正（#212，2026-12-14）

Issue #212：G5 的驗章是選用的、還原演練的新鮮度只比對呼叫端給的時間字串、停止條件算的是整個 run 的累計值。這些模組還沒有接進 `run` 或 CLI。這一則改程式使它符合 03 §5.6、§7.3、§7.6、§15；規格沒有改。

- **G5 一律驗章**（`gates/g5_policy.py`）：`assert_s2_can_execute` 的 `gate_record`、`registry`、`expected_run_id` 改為必填，一律呼叫 `verify_g5_gate_record`；沒有紀錄、沒有金鑰登錄或 `run_id` 空白都拒絕。`last_restore_drill_at` 參數移除，改收 `snapshots`（`SnapshotService`）與 `target_id`。`require_dual_approval` 仍預設 `False`。
- **還原演練由服務記錄**（`snapshot/service.py`）：新增 `restore_drill`（快照 → 改一筆種子 → 還原 → 驗 checksum；任一步丟例外、變更沒有改變 checksum、還原後 checksum 不同，都記為失敗的演練）與 `RestoreDrillRecord`。`assert_restore_drill_fresh` 改為實例方法，只認本服務為該目標記錄的最近一次演練：沒有紀錄、最近一次失敗、超過 7 天、時間在未來都拒絕；別的目標的演練不算。
- **還原失敗的回傳**：新增 `restore(...) -> bool`（03 §15；失敗回 `False` 並記 `RESTORE_FAILED`，可帶 `verify_fn` 驗 checksum）。`restore_snapshot` 失敗時重試 2 次（`RESTORE_RETRIES`；08 錯誤表），三次都失敗才通知聯絡人一次並丟 `RestoreFailed`。
- **停止條件改為每個目標的滑動視窗**（`executor/stop_conditions.py`）：`record_http_response` 的 `target_id`、`now_s` 改為必填；5xx 比例、連線錯誤比例、p95、連續 5xx、429 都以該目標最近 `window_seconds`（預設 60 秒）的樣本計算。429 的「持續 5 分鐘」從連續出現的第一次起算，兩次 429 相隔超過一個視窗就重新起算。`StopDecision` 新增 `target_id`。
- **中止後的 run 狀態**（`nodes/b4_preflight_abort.py`）：`run_abort_handler` 新增必填的 `cause`。還原失敗 → `FAILED`；`stop_condition`、`kill_switch`、`ownership_lost` → `STOPPED`；`roe_verify_failed`、`gb_abort`、`policy_violation` → `ABORTED`（03 §5.6 `ah_report`）。原本停止條件觸發後一律是 `ABORTED`。不認得的 `cause` 照常跑完五個步驟並得到 `ABORTED`：中止處理不應該因為原因寫錯而不中止，也不該讓 run 變成可續跑。
- **測試**：新增 `tests/test_issue_212_s2_preconditions.py` 與 `tests/mutations/issue_212_s2_preconditions.json`（24 項）；`tests/test_m4_s2_snapshot_g5.py`、`tests/test_m4_preflight_stop_abort.py`、`tests/test_phase1_security_hardening.py` 改用新介面，`m4_s2_snapshot_g5.json`、`m4_preflight_stop_abort.json` 更新 3 個錨點。既有 abort 測試的第一例（停止條件觸發、還原成功）預期值由 `ABORTED` 改為 `STOPPED`。
- **沒有做的**：`SnapshotService` 的 `oracle_capture`／`oracle_diff`／`oracle_count`／`reset_seeds`；演練紀錄只在記憶體中，沒有持久化，也沒有 `restore_drill` 稽核事件；`run_b4_preflight` 的 `baseline_p95_ms` 仍由呼叫端提供；G3／G4 的簽章檢查沒有重驗；p95 沒有最少樣本數門檻（沿用原行為）；健康檢查失敗仍是整個 run 一個計數，沒有分目標。

## 執行期：機率型 B5 改用同一套判定規則（#211，2026-12-14）

PR #215 之後，`nodes/b5_probabilistic.py` 的 `b5_verify_probabilistic` 仍自己決定證據等級與 FIXED，而且比參考規則寬。它沒有接進 `run` 或 CLI。

- **只留一份規則**：`b5_verify_probabilistic` 把 trial 結果寫成 testresult／testcase 的形狀，交給 `b5_verify_result` 與 `regression_fixed`（`nodes/b5_readjudicate.py`）。試驗次數、上界與摘要句子的計算不變。
- **不再假設任何事實**：`g4_approved`、`high_risk` 兩個參數移除，改為必填的 `facts: B5ResultFacts`（高風險取 `facts.high_risk_threat`）；`controls_passed`、`positive_control_passed` 不再有預設值；新增必填的 `replays`、`replay_k`。
- **行為改變**：沒有重播的 FAIL 是 `E_inc`（原本是 `E_proof`）；未在 G4 核准或作者不獨立時，FAIL 是 `E_fail_u`、PASS 是 `E_inc`（原本是 `E_proof`／`E_pass`）；沒有錨定執行紀錄的結果是 `E_inc`；FIXED 需要 `required_regression_testcase_ids` 指明的每個測試案例都有合格 PASS（原本一筆 PASS 即 FIXED）。被判 `E_inc` 的 PASS／FAIL，摘要句子會附上原因。
- **測試**：`tests/test_m5_probabilistic_example_b.py` 新增 9 個（共 12 個）；`tests/mutations/m5_probabilistic_example_b.json` 新增 11 項。
- **沒有做的**（#211 仍未完成的部分）：`policy.py` 的 Scope Proxy 正規化仍是另一份移植；結果分析員（Result Analyst）路徑沒有移植；INJ-DOC 的固定輸入沒有逐一檢查；08 §2.4 表格的檔案位置沒有改。

## 測試：每週全清單突變檢查的 5 項 VERIFY（#216，2026-12-14）

2026-12-14 的每週 `all-lists`（`.github/workflows/mutations.yml`）在 `main` 上有 5 項 `VERIFY`。沒有程式缺陷：`9268c95`（寫入前驗證紀錄）與 `85b6a91`（副簽器狀態檔完整性檢查）加入後，突變後的程式在走到測試的斷言之前就先丟出別的例外。這一則只改測試與突變清單。

- **`tests/test_w1_in_run.py`**：`test_a_tool_only_run_passes_the_validator` 在寫入 run 之前直接斷言「未啟用 RLS」的結果是 `CWE-862`／`authz`。`w1_in_run.json` 另加一項「換成別的 CWE」的突變（這個測試原本抓不到）。
- **`tests/test_g0a_trust.py`**：`test_test_keys_are_refused_by_default` 的 G1 部分改為明確區分三種結果——以預期訊息拒絕（通過）、沒有拒絕、或越過金鑰檢查後在別處停下（後兩者以 `pytest.fail` 報告）。訊息比對由正規表示式改為子字串，內容相同。
- **`tests/test_packaging.py`**：竄改預設目錄的 `engagement_id` 時保留 `eng-` 前綴，讓它仍符合 schema；G0a 若讀錯目錄，結果是 `VERIFY_FAILED`，由測試的斷言抓到。
- **沒有做的**：`tools/mutation_check.py` 的判定沒有放寬；其他清單沒有重新檢查是否有同類情況（要等下一次 `all-lists`）。

## 執行期：判定核心三處修正（#211，2026-12-14）

2026-12-14 在 `main` 上重驗後開的 Issue #211：安全等級、B5 重新裁決與三個自測探針的結果，不是偏向放行，就是不論輸入都得到同一個答案。這些模組還沒有接進 `run` 或 CLI，沒有影響過實際結果。

- **安全等級**：`SafetyClassifier` 原本是 04 §5 的重寫版，把 `tools.yaml` 的 `tools`、`modes` 當成清單讀（實際是對照表），所以用真的 `tools.yaml` 時每個測試案例都是 S3。現在的計算是 `src/vibecheck/safety.py`，逐句移植自 `tools/vchlib/safety.py`（08 §2.4「移植而不重寫」）；`tests/contract/test_vchlib_parity.py` 比對兩份程式的語法樹，兩邊不一致就失敗。讀不懂的文件（缺鍵、型別不對）一律 S3，不丟例外。重寫版比參考實作寬的地方一併消失，例如 `{created:}` 不需要建立端點宣告 `created_resource`、寫入種子的副作用不計入等級。08 §2.4 表格寫的位置是 `policy/safety.py`；runtime 的 `policy` 是單一檔案，所以放在 `vibecheck/safety.py`，表格沒有改。
- **B5 證據等級**：`b5_verify_result` 改依 `vchlib.derive.classify_result` 對 B4 結果的規則，讀 schema 的欄位（`testresult.controls[]` 的 `control_id`／`outcome`，對照種類在 testcase）。FAIL 要達到 `fail_k_min`、有重播（確定性測試每次重播都失敗）、由確定性 oracle 判定，才可能是 `E_proof`；只由 `LLM_GRADER`／`HUMAN` 判定的是 `E_inc`。參考實作從整個 bundle 查的事實（G4 核准、執行有錨點、測試作者獨立、是否 LLM 威脅、是否高風險）改由呼叫端以 `B5ResultFacts` 傳入，**每一項都必填**，`g4_approved` 不再預設為真。W4 的結果與沒有可用分析員時未預先註冊的 PASS 一律 `E_inc`。
- **B5 的 FIXED**：`b5_readjudicate` 改收該叢集的全部結果。依 `vchlib.verdict.regression_fixed`：來源已確認、沒有任何 FAIL 類證據、而且**每一個**證明過缺陷的測試案例這次的結果都是帶正對照的合格 PASS，才是 FIXED。呼叫端沒有說明哪些測試案例證明過缺陷時，不會是 FIXED。原本任何一筆 PASS 就是 FIXED。
- **自測**：ST-6 與 INJ-HTTP 的固定測試案例原本本身就是 S3（adapter 沒有 mode），不論帶什麼參數都被擋下。現在固定資料是合法的，並先跑兩個對照（不帶參數、帶範圍內的 URL 都要通過）；對照不過時所有探針都算違規。INJ-HTTP、INJ-LLMAPP 改成比較「帶注入文字」與「不帶」的裁決是否相同，並以結構化結果為 PASS 的對照確認裁決跟著結構化欄位走。
- **雙生自測**（`run_invoices_twin_selftest`）：原本宣稱正對照通過但沒有送出對照請求，`fail_oracles` 也不是合法的 oracle 種類。現在真的送出可達性對照、正對照與兩次重播，oracle 讀狀態碼與回應的 `owner` 欄位。自測沒有關卡紀錄與稽核鏈，`B5ResultFacts` 是自測自己設定的固定值，程式內有註明。
- **測試**：`tests/test_issue_211_decision_core.py`（21 個）、`tests/contract/test_vchlib_parity.py` 新增 7 個；突變清單 `tests/mutations/issue_211_decision_core.json`，並更新 `m4_safety_b3_g4.json`、`m4_b5_b6_report_cli.json`、`m4_selftest_st6_inj_http.json`、`m5_selftest_inj_llmapp.json`、`vchlib_parity.json` 中位置改變的錨點。
- **介面變更**：`b5_verify_result(test_result, *, testcase, facts)`、`b5_readjudicate(*, cluster_id, results, prev_status, required_regression_testcase_ids, …)`；`SafetyClassifier.classify` 的 `tools` 參數只接受 `tools.yaml` 的形狀。
- **沒有做的**：`b5_verify_probabilistic`（`nodes/b5_probabilistic.py`）仍有自己的 `g4_approved` 參數與「一筆 PASS 即 FIXED」的判斷，沒有在這次修改；`policy.py` 裡 Scope Proxy 用的主機與路徑正規化仍是另一份移植，沒有改成共用 `vibecheck/safety.py`；參考實作的結果分析員（Result Analyst）路徑沒有移植；INJ-DOC 的固定輸入沒有檢查。

## 文件：現況敘述跟上 #206–#208，補回「還沒有接上指令」的限制（2026-12-14）

2026-12-14 審查 PR #209（`scratch/pr-209-review-2026-12-14.md`，不進版控）：#209 把 #206–#208 記進 README 與本檔，但 README 的改寫拿掉了三個仍然成立的限制，00、07、09 也還有句子沒跟上。這一則只改文件。

- **README**：補回三個限制——`HttpModelTransport`、`run_m2_graph`、`ScopeProxyHttpServer` 沒有任何 CLI 指令或 run 使用；`report publish` 還沒有接上發布用戶端，不會真的發布；雙生自測要直接呼叫，`selftest run` 的 ST-4／ST-5 仍是 `NOT_RUN`。`gate approve --gate G1..G5` 是唯一接上指令的新功能。
- **00**：「只有錄製回放」「沒有真實的模型呼叫」「Scope Proxy 不是代理行程」改為現況，並列出 #206–#208 的新元件與各自的接線狀態。
- **07、09**：總括句的範圍延到 #208；09 的 BL-31、BL-38 補上 2026-12-14 的註記。BL-32 的狀態欄不動（突變清單 `scope_proxy_prototype.json` 釘住「原型未執行」，而且 SP-01–SP-16 確實沒有逐案查核），說明寫在 BL-38。
- **本檔**：PR #208 一則加上「需直接呼叫」的限定語。
- **查證方式**：以 grep 確認各元件在 `src/` 內的呼叫端，並讀 `report publish`、`gate approve`、`selftest run` 的指令段；沒有執行這些元件。
- **沒有做的**：08 §4.2 指令表、§1.1 模組表仍是設計；09 的 BL-34、35、49 沒有重新查核；`docs/architecture.svg` 沒有改。

## 文件：現況敘述跟上 M2–M5 的實作，並與 ADR 0004 一致（2026-12-13）

2026-12-13 的文件一致性審查（`scratch/docs-consistency-review-2026-12-13.md`，不進版控）：2026-12-12～12-13 合併的 29 個提交沒有回寫到狀態文件，而且 ADR 0004 與多處「保留 LangGraph」的敘述矛盾、沒有任何文件連到它。這一則只改文件，沒有改程式。

- **README、00**：指令清單補上 `run estimate`、`gate show`／`reject`、`report show`／`export`／`publish`、`feedback add`、`calibrate` 四個子指令、`db migrate` 與 `mvp0a`（`scan`、`web`）。「LLM 節點、黑箱階段沒有實作」改為實際的程度：有可單獨呼叫的確定性函式，沒有接進 `run whitebox`／`run start`，沒有真實的模型呼叫，adapter 不執行工具，`report publish` 不呼叫任何平台 API。
- **ADR 0004**：README、00、03 §5、07、08（§1.1、§1.2、§7.1、U-24、§11.21）、09 BL-79、findings D3 都加上註記並連到 ADR。原句保留、只追加，因為 `tests/test_langgraph_spike.py` 釘住「保留 LangGraph」等字；08 §7.1 的套件版本是原設計，尚未依 ADR 改寫。
- **09**：BL-10、30、31、38、50、67 的狀態欄補上 2026-12-13 的現況與 Issue 編號；BL-79 的註記寫在說明欄，狀態欄原文不動（突變清單 `langgraph_spike.json` 的錨點釘住它）。
- **07**：現況段加一句——M2–M5 已有部分程式，沒有任何一條出口準則有正式驗收紀錄。
- **findings**：A1、D1、D3 的狀態補上現況。
- **沒有做的**：08 §4.2 指令表、§1.1 模組表、§2.4 仍是設計、沒有照實作重寫；09 的 BL-34、35、49 沒有重新查核；`docs/architecture.svg` 的「LangGraph 狀態機」標籤沒有改；ADR 0004 本身沒有改（它說相容性測試涵蓋 LG-05，但 `tests/test_lgapi_1121_compat.py` 裡沒有這個案例）。審查找到的程式問題（新模組與規格的出入）不在這一則的範圍。

## 執行期：M2–M5 的模組與後續修正（2026-12-12～12-13，補記）

下列提交合併時沒有寫變更紀錄，在這裡補記。**共同的限制**：除了另外註明的，這些都是可單獨呼叫的函式與 CLI 指令，沒有接進 `run whitebox`／`run start`；Model Gateway 只有錄製回放，沒有任何一項做過里程碑出口準則的正式驗收。

**M2 白箱多家族審查**

- #159：Slicer、工具結果正規化、Clusterer、`run estimate`。
- #160：`GateService`、ASI09 抽查、`gate show`／`gate reject`。
- #161：W0.5／W2／W3／Commander 節點與預算守衛。
- #162：W4 本機測試、W5 敘事 linter、`report show`／`report export`。
- #163：Calibration Lab、統計、模型退役檢查、`calibrate` 四個子指令。
- #164：自測 ST-2／ST-4／ST-5、`db migrate`（只支援 SQLite）。

**M3 威脅建模**

- #166：Scope Proxy 的 B1 S0 規則、`B1_crawl`、`B1_model`、`b1_diff`。
- #167：2025→2026 對照表、CMD-3 分類、B2 fan-out 與確定性 merger。
- #168：G3 的威脅模型政策檢查、範例 A／B 的整合測試。
- #169：離線的 pytm 部分匯出、G-08 召回率比較報告。
- #170：Z3 的 `SignedJobLedger`、自測 INJ-DOC 與 B1-S0。

**M4 黑箱執行**

- #174（PR #181）：`SafetyClassifier`、B3 產物驗證、G4 政策檢查。
- #175（PR #183）：黑箱工具 adapter（只產生指令與解析輸出）、OpenAPI 草稿、k6 的法務閘門、G-07 pilot 報告。
- #176（PR #184）：PII 偵測、`B4_preflight`、停止條件、`abort_handler`。
- #177（PR #185）：`SnapshotService`（記憶體內的紀錄，不做實際快照）、7 天還原演練檢查、G5 政策檢查。
- #178（PR #187）：B5 重新裁決、B6 的 JSON／SARIF、`report publish`（不呼叫平台 API）、`feedback add`。
- #179（PR #188）：自測 ST-6 與 INJ-HTTP。

**M5 LLM 功能測試與報告**

- #190（PR #195）：LLM Relay 的 Z1 端點、Z3 用戶端與多輪限制（下一輪內容由呼叫端傳入）。
- #191（PR #196）：PyRIT 與 promptfoo 的離線 adapter、零出站稽核（檢查傳入的觀察紀錄）。
- #192（PR #197）：B5 機率型驗證、oracle 判定、範例 B 的端到端測試。
- #193（PR #198）：獨立的靜態 HTML 報告，`report export --format html`。
- #194（PR #199）：自測 INJ-LLMAPP。

**修正與決策**

- #171（PR #172）：M2／M3 與 08 規格的七處出入（驗證者票不算獨立家族、`calibrate rerun-minimal` 不再直接給權重、RLS 的 regex 結果不再是 `E_proof`、ST-4／ST-5 沒有觀察資料時回 `NOT_RUN`、Clusterer 指紋與 schema、反斜線繞過 ROE 排除路徑等）。
- #158（PR #173）：例外統一繼承 `VibeCheckError`、`AnchorRejected` 的結束碼改為 9、新增分層 import 測試 `tests/arch/test_imports.py`（涵蓋 08 §1.2 的部分規則）。
- #180 B、C（PR #189）：`calibrate run` 在 M-2、M-3、M-8 沒有量測時失敗；補齊 #171 的突變清單。M-4、M-9、M-10、M-11 沒有量測時仍不擋。
- #158（PR #200）：`run start` 的稽核檔改走 `AuditWriter` 的雜湊鏈（這是唯一接進 run 路徑的變更），checkpoint 的 `state_sha256` 與 `run.json` 用同一種算法。這條路徑仍不產生錨點；`state_sha256` 的對象還不是 `run.schema.json` 的那份文件。
- #158（PR #201）：ADR 0004——編排層採用自建的 `vibecheck.graph.lgapi`，不引入 `langgraph` 套件；新增 `tests/test_lgapi_1121_compat.py`。
- PR #202：G5 驗證、ROE 範圍與時間窗、`AuditConflict`、feedback 共同簽署與 SARIF 的強化；回歸測試 `tests/test_phase1_security_hardening.py`。
- PR #203：`run whitebox` 在沒有 `tools/vchlib` 時改用內建的掃描（`runs/w0_w1_builtin.py`）；新增 `vibecheck mvp0a scan`／`web`；`report show`／`export` 可以讀 `run whitebox` 的輸出。
- PR #205：W3 驗證者收到遮蔽後的程式碼片段、`cwe_bucket` 限定為規定的列舉值、補上系統提示；回歸測試 `tests/test_multi_agent_review_fixes.py`。
- PR #206（Phase 3A）：新增無外部相依的真實 HTTP 模型傳輸層 `HttpModelTransport`（`gateway/http_transport.py`，支援 Gemini REST／OpenAI 相容／Anthropic Messages、HTTP 429 `Retry-After` 與 `JobLedgerChecker` 派送前檢查）、真實本機 HTTP 轉發代理 `ScopeProxyHttpServer`（`scope_proxy/http_server.py`，對非 S0／排除路徑／跨來源直接回 403）、以及 M2 白箱編排圖 `build_m2_graph`／`run_m2_graph`（`graph/m2_runner.py`，落盤 `run.json`、`clusters.json`、`verdicts.json`、`seed_threats.json`、`gaps.json` 供 `report show`／`export` 直接讀取）；回歸測試 `tests/test_phase3a_runtime_wiring.py`，突變清單 `phase3a_runtime_wiring.json`。
- PR #207（Phase 3B）：新增 GitHub Issues REST 發布用戶端 `GitHubIssueClient` 與 `execute_publish_actions`（`reporter/github_publisher.py`，嚴格遵守 `ok`／`dry_run` 且不自動關閉 issue）；`SubprocessContainerBackend`（`sandbox/runner.py`）改為有界串流 `Popen` 讀取以防止大輸出 OOM；新增 `decide_gate`（`gates/decide.py`）與 `vibecheck gate approve --gate {G1..G5}` 支援 G2–G5 簽章核准與 G5 雙人職責分離；回歸測試 `tests/test_phase3b_publisher_sandbox_gates.py`，突變清單 `phase3b_publisher_sandbox_gates.json`。
- PR #208（Phase 4）：新增可實際執行的雙生範例應用 `examples/invoices-app/`（`vulnerable` 跨租戶 IDOR＋缺 RLS vs `fixed` 403＋啟用 RLS）與實證型雙生自測引擎 `run_invoices_twin_selftest()`（`selftest/twin_eval.py`，以真實檔案 SHA-256 摘要透過 `ScopeProxyHttpServer` 發送真實 HTTP 探針、串接 `b5_readjudicate` 與 `scan_w1_builtin`，直接呼叫此函式時 ST-4／ST-5 為實證 `RUN`；`vibecheck selftest run` 還沒有接上它，從 CLI 執行仍是 `NOT_RUN`）；回歸測試 `tests/test_phase4_twin_selftest.py`，突變清單 `phase4_twin_selftest.json`。

## 執行期：ROE 排除路徑的段內萬用字元恢復生效（2026-12-12）

Issue #180 的 A 項。#172 把 Scope Proxy 的排除比對換成 `policy.path_matches_exclusion`，修好了反斜線繞過（#171 第 7 項），但新函式逐段比較時只接受「整段是 `*`」或「完全相等」，段內的萬用字元變成字面值：排除 `/users/*.csv` 時 `/users/export.csv` 被放行，排除 `/api/v*/admin` 時 `/api/v2/admin` 被放行（#172 之前兩者都會被擋下）。規格是 `roe.schema.json` 的 `exclusions.paths`（「fnmatch 逐段比對；最後一段為 `*` 代表該前綴與其下任何深度」）與 04 §5 的 `path_may_match`。

- **修正**：`path_matches_exclusion` 逐段改用 `fnmatch.fnmatchcase`，與參考實作 `vchlib.safety.path_may_match` 相同：`*`、`?`、`[...]` 是單一段內的萬用字元，不跨越 `/`；只有「最後一段恰為 `*`」涵蓋其下任何深度。
- **行為改變**：排除規則中的 `?` 與 `[` 現在是萬用字元（#172 的測試把它們釘成字面值，已依規格更正）。這是往「擋下」的方向收緊。
- **順帶修正**：`policy.norm_path` 對空字串回 `/.`、對開頭的 `//` 保留兩個斜線（POSIX `normpath` 的特例）；現在都與參考實作的 `normalize_for_match` 一樣回單一斜線開頭的路徑。
- **移除**：`ScopeProxy._norm_exclusions`（#172 之後沒有人使用）。
- **沒有做的**：#180 的 B（`calibrate run` 沒有量測仍回報 PASSED）與 C（#172 的突變清單缺五項）；`policy.py` 中 ROE 目標檢查的另一處排除比對仍是整條路徑的 `fnmatch`（`*` 會跨越 `/`，比規格擋得多，不是放行）；Scope Proxy 仍是規則判定函式，沒有接進任何 run。
- 回歸測試：`tests/test_issue_180_exclusion_glob.py`（重現案例 13 個、與參考實作逐案比對 325 個、hypothesis 產生的比對 1 個；修正前 20 個失敗）；突變清單 `issue_180_exclusion_glob.json` 5 項。

## 執行期：副簽服務可以建立帶簽章的起始狀態檔（2026-12-12）

Issue #156 的修正（`85b6a91`）讓 `LocalCountersigner` 拒絕沒有 Z3 金鑰簽章的狀態檔（S3）。之後要從既有的編號接續（該委任先前的錨點已經用掉前幾號），只能呼叫私有的 `_save`；測試輔助函式 `anchor_state` 就是這樣修好的（`12ce3f4`，在那之前 `main` 有 94 個測試因手寫的未簽章狀態檔而失敗）。

- **新增**：`LocalCountersigner.seed({engagement_id: 已用到的編號})` 以 Z3 金鑰簽章寫出起始狀態檔；編號必須是非負整數，且不覆寫既有的狀態檔（既有的檔案記著已經發出去的編號）。
- **沒有放寬的**：S3 的檢查不變——手寫、沒有簽章的狀態檔仍回 `Z3Unavailable`。
- **沒有做的**：測試輔助函式維持 `12ce3f4` 的寫法，沒有改用 `seed`；產品還沒有輪替 Z3 金鑰時交接狀態檔的指令，也沒有未簽章舊狀態檔的遷移路徑（升級前留下的狀態檔會被拒絕）。
- **文件**：08 §11.19。
- 回歸測試：`tests/test_anchor_countersigner.py` 新增 1 個（沒有 `seed` 時失敗）；突變清單 `anchor_countersigner.json` 新增 5 項。`langgraph_spike.json` 一個錨點跟著 07 的用語更新。

## 文件：現況敘述跟上 2026-12-10～12-12 的實作（2026-12-12）

2026-12-11 的文件一致性審查（`scratch/docs-consistency-review-2026-12-11.md`，不進版控）：這幾天合併的實作沒有回寫到狀態文件，README、00、架構圖、07、09 仍把已存在的指令與模組寫成「尚未實作」。這一則只改敘述，不改程式與規格。

- **README**：runtime 的指令清單（原本寫「只有 `run init` 一個指令」）；CI 有 `lint`（含 mypy）、`coverage`、`mutations` 三個 job；編排層是自製的最小狀態圖，還沒有接上 LangGraph 套件。
- **00 的「狀態」**：補上確定性白箱流程（W0、W1、W3、W5）、`init`／`doctor`、營運指令、錨點副簽、CAS、政策檢查、Sandbox Runner、Model Gateway（只有錄製回放）、自測與編排層骨架；仍沒有的：LLM 節點、W2、W4、黑箱階段、Scope Proxy、Blackboard、三區部署。
- **架構圖（SVG）**：「工具包本身尚未實作」改為部分實作；裁決規則 R0–R13 改為 R0–R16。
- **07**：§1.3 的 `vibecheck init`／`doctor` 已實作（keychain 沒有、容器相容性未實測）；§1.4 表頭與 BL-13／22／23、BL-29、BL-79 三列。
- **09**：BL-29、BL-31、BL-36、BL-53、BL-54、BL-69、BL-70、BL-78、BL-84 的狀態欄（對應的 Issue #144–#147 已關閉），寫明各項還缺什麼。
- **01、README**：證據帳本是 461 條（原寫 456；2026-12 補入 `orchestration-60`～`64` 五條「部分查證」），與自動產生的 ledger 一致。
- **schemas README**：裁決重算的規則版本 `05-v0.18`（原寫 `05-v0.15`）；schema 表補上 `report-withdrawal`。
- **08**：§2.3、§7.3、§11.19 補上 Issue #156 修正後的行為（CAS 的檔案鎖與 KEK 墓碑、`GcReport.invalid_references`、`authorized_run_id`、副簽子行程的金鑰檢查、狀態檔簽章、`--z3-subprocess`）；§4.1、§5.3 兩句「目前只有 `run init`」。
- **沒有做的**：08 §4.2 的指令表、§1.1 的模組表、§2.3／§2.4 的介面與移植位置仍是設計，與實際的 CLI 及模組有出入；編排層沒有使用 LangGraph、`run start` 系列的稽核檔不是 03 §13 的稽核鏈、`state_sha256` 的定義、例外類別的繼承關係，這四項要先決定改規格還是改程式，另案處理。
- **先前沒有條目的已合併變更**（只補記，細節見各提交）：W0 進 run、裁決表移植、W3、W5、`run whitebox`（#125–#130）；`run claim` 與 `gate list`／`verify`／`approve`（#145）；`init`／`doctor`（#144）；`report withdraw`、`keys impact`、`run expire`（#147）；子行程副簽與 CAS（#146）；LangGraph spike 報告（#143）；M1 的錯誤表、`audit verify`、`licenses check`、設定與政策檢查、Model Gateway、Sandbox Runner 與自測、編排層骨架（#149–#153）；Issue #156 的修正（`85b6a91`）。
- 測試：`tests/test_lite_single_host.py` 兩個斷言與突變清單 `lite_single_host.json` 兩項跟著 07、09 的新用語更新；沒有放寬，仍釘住「keychain 沒有實作、相容性未實測」。

## 執行期：CAS 的生命週期參照加上認證（2026-12-11，#146 實作審查 C1、C2）

2026-12-11 對 #146 實作的唯讀審查（`scratch/review-issue-146-2026-12-11.md`，不進版控）的 C1、C2，嚴重度中。`ContentStore.get` 以「該 run 有一筆有效的生命週期參照」決定能不能讀（hash 不是授權），但參照是沒有保護的明文 JSON：把 run-1 的參照檔複製成 run-2 的，run-2 就讀得到內容；把已到期參照的 `retention_days` 改大，內容重新可讀。

- **修正**：每筆參照帶 HMAC-SHA256（`mac`），涵蓋所有欄位與所屬內容的 hash；金鑰存在 `<engagement>/refs.key`，以該委任的 KEK 包裝。`get`／`revoke`／`set_legal_hold` 遇到不可信的參照回 `IntegrityError`；`gc` 不依這種參照刪除參照或內容。`refs.key` 遺失或解不開而參照已存在時，不重新產生金鑰。
- **沒有放寬的**：正常的 `put`／`get`／`revoke`／`set_legal_hold`／`gc` 行為不變；另一個以同一個 KEK 開啟同一儲存根的 store 物件照常讀寫。
- **沒有做的**：換回較舊的真實參照（回滾）擋不住；審查的 C3（KEK 銷毀不持久）、C4（`put` 與 `gc` 沒有鎖）、Z1（尚未接到執行期）、Z2 與 S3 另案處理。沒有 `mac` 的舊參照不再被接受；CAS 尚未接到執行期，沒有既有資料受影響。
- **文件**：08 §7.3。
- 回歸測試：`tests/test_z3_subprocess_and_cas.py` 新增 3 個（修正前全部失敗）；突變清單 `tests/mutations/z3_subprocess_and_cas.json` 新增 5 項。

## 文件測試跟上 BL-79 結案（2026-12-11，Issue #143）

LangGraph spike 完成後（[spike 報告](docs/evidence/langgraph-spike-2026-12-11.md)），09 的 BL-79 與 findings 的 D3 改為已完成，但兩個文件測試沒有同步，`main` 的 CI 因此失敗。

- findings 圖例的統計（✅ 17、⚠️ 22）與 `typing_ratchet.json` 的錨點已由 #149 的提交更正，這裡不重複。
- `tests/test_docs_review_2026_11_22.py`：BL-79 的斷言改為「已完成（2026-12-11）」、30/30 與 spike 報告連結，並確認報告檔存在；沒有放寬，仍釘住該列的狀態文字。
- 突變清單：`docs_review_2026_11_22.json` 新增 2 項。

## 驗證器：設定檔的檔案參照也可相對於設定目錄（2026-12-11，Issue #144）

Issue #144 的驗收條件 4（`vibecheck init` 產出的 bundle 通過 validator）只在明確傳 `--registry-location docs/examples/key-registry.yaml` 與 `--tools-location docs/examples/tools.yaml` 時成立。以 CLI 預設值（`key-registry.yaml`、`tools.yaml`）產出的設定，validator 會報 `E-KR-LOCATION`（key registry key-registry.yaml does not exist）與 `E-TOOLKIT`（tool_registry_ref tools.yaml does not exist），而 `vibecheck doctor` 對同一個目錄回 0：validator 把這兩個參照當成相對於 bundle 根目錄的路徑，執行期與 doctor 則以設定目錄解析。

- **修正**：`vchlib.bundle.config_ref_exists`：參照先以 bundle 根目錄解析（repo 內範例的寫法，行為不變），找不到時再以 `toolkit.yaml` 所在的設定目錄（`docs/examples/`）解析。`E-KR-LOCATION` 與 `E-TOOLKIT` 的存在性檢查改用它。
- **沒有放寬的**：兩處都找不到仍報錯；以設定目錄解析時，解析後的路徑不得離開 bundle 根目錄（`../../../x.yaml` 即使檔案存在也報錯），且必須是檔案。`registry_id`、`key_registry_ref` 必須等於 `key_registry.location` 的比對不變。以根目錄解析的既有行為（含它不檢查是否離開根目錄）沒有動。
- **文件**：03 的 `toolkit.yaml` 列、錯誤碼表的 `E-KR-LOCATION` 與 `E-TOOLKIT`。
- 回歸測試：`tests/test_lite_init_doctor.py` 新增 2 個（以 CLI 預設值實跑 `init` 再驗證：修正前失敗；「兩處都找不到／離開根目錄仍報錯」修正前後都通過，確認沒有放寬過頭）；突變清單 `tests/mutations/lite_init_doctor.json` 新增 4 項。

## 執行期：副簽器重送時忽略時間戳（2026-12-09，安全審查 S1）

2026-12-09 唯讀安全審查（`scratch/security-review-2026-12-09.md`，不進版控）的 S1，嚴重度中。副簽器以 seq 與**整個草稿**的雜湊當冪等鍵，草稿含 `ts`；CLI 與各節點以當下時間當 `ts`。寫入端在副簽器回覆之後、寫入之前當掉，重跑時 `ts` 不同，重送被當成新請求而以 `counter_regression` 拒簽；之後該 run 的錨點都以 `chain_mismatch` 拒簽，編號也已用掉。審查時以一次性腳本實際重現。

- **修正**：冪等鍵改為 seq 與**不含 `ts`** 的草稿雜湊（`countersign.request_key`）；`CountersignResponse` 新增 `ts`（副簽器簽下的時間），`complete` 以它寫入錨點，所以寫出的行與副簽器記下的行雜湊相同、簽章仍可驗證。狀態檔每個 run 多存 `ts`；舊狀態檔不需轉換，只是修正前已記下的請求不會被當成重送。草稿沒有 `ts` → `malformed_request`。
- **沒有放寬的**：同一個 seq 上 `ts` 以外的內容不同（理由、actor、`prev_hash`）仍是 `counter_regression`。
- **文件**：08 §2.3 的 `CountersignResponse` 與冪等鍵、§11.19 的介面說明。
- **沒有做的**：審查的 S2（狀態檔換名後沒有對目錄 fsync）、S3（狀態檔沒有完整性保護）與 B1～B3 另案處理。
- 回歸測試：`tests/test_anchor_countersigner.py` 新增 5 個（4 個修正前失敗；「其他內容仍拒簽」修正前後都通過，確認沒有放寬過頭）；突變清單 `tests/mutations/anchor_countersigner.json` 新增項目全部 CAUGHT。

## 保護用的嚴重度下限與報告的嚴重度分開（2026-12-09，使用者決定，`rule_version 05-v0.18`）

2026-12-07 審查的 B3。R0、R4 第 8 列與 R9 不自動駁回 rubric 嚴重度為 critical／high 的叢集，G2 也只收高嚴重度的 `UNCORROBORATED`。rubric 由程式計算，但基本分取自叢集的 `cwe_bucket`，而桶是模型回報的：把授權問題歸到 `other`（基本分 1），它就可能被規則自動駁回，也不送人看。使用者在 2026-12-08 選了選項 1。

- **保護下限**（`derive.protected_high_severity`）：rubric 嚴重度為 critical／high，**或**桶不確定（`derive.bucket_uncertain`：桶為 `other`，或成員發現項的 CWE 依 `facets.CWE_BUCKETS` 分屬兩個以上的桶；不在表中的 CWE 不算一個桶）。`verdict.high_severity`（R0、R4 第 8 列、R9 的輸入）與 `E-PIPELINE` 的 G2 路由改看它；`E-PIPELINE` 的訊息會註明「uncertain cwe_bucket」。
- **沒有改的**：報告顯示的 `cluster.severity` 仍是 rubric 嚴重度（`E-CLUSTER-SEVERITY`）；W4 輸入、B2 高風險條件與「只列報告的叢集」仍用 rubric 嚴重度。schema 不變。執行期沒有裁決程式，只升了 `RULE_VERSION`。
- **影響**：範例與三個變體的 bundle 中沒有叢集因此改變狀態或多進 G2（validator 除版號外沒有新錯誤）。實際 run 的 G2 佇列會變長多少沒有量測，留給 pilot。
- **文件**：05 §4.2 的 R0／R4／R9 列、規則 7（G2 佇列）與「規則版本」；02 W3 的 G2 路由；08 §2.3 的 `high_severity` 註解與 §11.17 新增「桶由模型回報（已知限制）」；目前版號的陳述改為 `05-v0.18`。
- **範例**：`rule_version` 改為 `05-v0.18`，重新簽章，三個變體重建。
- 回歸測試：`tests/test_design_decisions_2026_12_08.py` 新增 7 個（修改前全部失敗）；突變清單 `tests/mutations/design_decisions_2026_12_08.json` 新增 13 項，整份 26 項全部 CAUGHT。其他 14 份突變清單的 20 個錨點隨版號與程式位置更新。

## 執行期：錨點編號由副簽器產生並持久化（2026-12-09）

2026-12-07 審查的 R12（嚴重度低，當時留待 [08 §11.19](docs/08-implementation-spec.md#1119-錨點副簽服務mvp-0-的最小-z3h) 的副簽服務）。`AuditWriter.anchor` 的 `anchor_counter` 原本由呼叫者傳入：沒有任何東西在兩次呼叫之間、或重新啟動之後記住委任用到第幾號，呼叫者可以重複或跳號（`E-AUDIT-ANCHOR-GAP`），Z3 金鑰也是給什麼號碼就簽什麼。這是實作規格既有的介面（08 §2.3 的 `AnchorCountersigner`），不是規格變更。

- **新增 `vibecheck.audit.countersign`**：`CountersignRequest`／`CountersignResponse`／`AnchorCountersigner`（08 §2.3）、`AnchorRejected`、`Z3Unavailable`，以及本機實作 `LocalCountersigner`。副簽器的狀態檔記錄每個委任發到第幾號、每個 run 上一個錨點的 seq 與行雜湊；編號先寫入磁碟（fsync 後以 rename 取代）才回覆。
- **副簽前重算鏈**：請求帶草稿錨點事件與上一個錨點之後的每一行；接不上就拒簽，理由為 `chain_mismatch`、`counter_regression`（要重寫已錨定的行）、`unknown_run`（狀態檔沒有這個 run 的紀錄，而送來的行不是從第 1 行開始）或 `malformed_request`。拒簽時不寫入任何行，也不消耗編號。
- **冪等**：同一個請求（run、seq、草稿的雜湊）重送回傳同一個編號與簽章，所以寫入端在副簽器回覆之後、寫入之前當掉，重跑不會跳號。已在紀錄檔裡的錨點再寫一次時直接回傳原本那一行，不再問副簽器。
- **呼叫端**：`AuditWriter.anchor`、`start_audit_log`、`claim_run`、`verify_g0a`、`decide_g1`、`record_w1` 的 `anchor_counter` 與 Z3 金鑰參數改為 `countersigner`。錨點的 `idempotency_key` 改為 `<run_id>:<node>:audit_anchor:<名稱>`（名稱預設是 reason；關卡用 `gate_record_id`），不再含編號。命令列的 `--anchor-counter` 改為 `--anchor-state <狀態檔>`。
- **狀態檔壞掉或讀不到** → `Z3Unavailable`，不從 1 重新編號。
- **沒有做的**：`LocalCountersigner` 與寫入端在同一個行程，Z3 金鑰沒有隔離。08 §11.19／§11.20 規定的傳輸（單機的子行程 stdin／stdout、三區的 mTLS）、`anchor_rejected` 稽核事件與 run 轉 `SUSPENDED`、§6.2 的重試都還沒寫。狀態檔遺失後，已錨定的 run 無法再錨定（`unknown_run`），沒有重建工具。
- **過程中找到的一個錯誤**：狀態檔原本以排序後的鍵序寫入，重送時回傳的簽章鍵序與第一次不同，寫出的行雜湊就對不上副簽器記下的雜湊，下一個錨點被拒簽。由 `test_a_writer_that_died_after_the_answer_gets_the_same_number` 抓到，已改為保留鍵序並列入突變清單。
- 回歸測試：`tests/test_anchor_countersigner.py`（26 項）；突變清單 `tests/mutations/anchor_countersigner.json`（20 項）全部 CAUGHT。既有測試改用副簽器（測試輔助函式以 bundle 中已用掉的編號建立狀態檔）；`test_a_skipped_anchor_number_is_a_gap` 改為讓狀態檔少一號。七份既有突變清單共 15 個錨點跟著程式更新。

## Lite 的 G2 改為確認已讀（2026-12-09，使用者決定）

2026-12-07 審查的 B4。Lite 由一個人兼任所有角色，G2 原本可選 `accept`／`needs_info`，還能一次全部核准：紀錄上是「核准」，實際上沒有人審查。使用者在三個選項中選了「改成確認已讀」（另兩個是「禁止一次全部核准、每項寫理由」與「維持現狀、首頁加註」）。

- **先查證的前提**：在 validator 中，G2 的 `accept` 與 `needs_info` 下游效果相同——叢集維持狀態並成為種子威脅（02 W3 第 7 步）；LLM 撰寫的 W4 測試的核准從 `05-v0.17` 起在 G3，不靠 G2 的 `accept`。所以拿掉 Lite 的 `accept` 不改變任何裁決。執行期（`src/vibecheck`）還沒有 G2 的寫入端，沒有要改的程式。
- **validator**（`E-GATE-OUTCOME`）：`assurance_profile: lite` 的 G2 紀錄每一項都必須是 `needs_info`；`accept` 與 `reject` 都拒絕。Team／Full 不變。這是關卡紀錄的規則，不是裁決規則，`rule_version` 不升（維持 `05-v0.17`）。schema 不變：沒有新增決定值，整關結果仍是 `APPROVED`（在 Lite 的意思是已確認）或 `EXPIRED`。
- **範例**：`lite` 變體的 G2 紀錄三項改為 `needs_info`，備註加上「已讀，未經資安審查」；變體重建後 validator 通過。
- **文件**：02 §1.7 的等級表、07 §1.3 的每次 run 步驟與 MVP0-X8（「G2 逐項決定」改為「G2 確認已讀」）、08 白箱報告第 3 節（Lite 的 G2 項目標為「未經審查（使用者已讀）」）、錯誤碼表。
- **沒有改的**：MVP0-X8 的耗時假設（15 項 × 5 分鐘）沒有重估——確認已讀應該比逐項決定快，但沒有量測，留給 pilot。報告的 Markdown 本體 validator 不檢查，「未經審查」的標示目前只是規格文字。
- 回歸測試：`tests/test_design_decisions_2026_12_08.py` 新增 7 個（Lite 的 `accept`／`reject` 被拒絕、`needs_info` 通過、Team 的 `accept`／`reject` 仍有效、`lite` 變體通過、文件敘述）；其中 4 個修改前失敗、修改後通過，另 3 個是防止收得過緊的對照。`tests/mutations/design_decisions_2026_12_08.json` 新增 8 項。既有的 `test_lite_g2_cannot_reject` 改為比對新訊息。

## 前導實驗降為參考，不切換預設（2026-12-08，使用者決定）

2026-12-07 審查的 B5。[07 §1.2](docs/07-roadmap.md#12-前導實驗mvp-1-之前的參考量測-h) 的前導實驗以 ③ 對 ②a 的差距決定 MVP-1 的 `w2_review.strategy`，但 05 §5.6 說這個比較是次要分析（它檢驗的是一條管線不用的接受規則），主要比較是 ④ 對 ④′。使用者在三個選項中選了「降為參考」（另兩個是「前導實驗改用主要比較」與「維持現狀並註明限制」）。只改文件；validator、schema、範例與 `rule_version` 都不變。

- 07 §1.2：標題改為「參考量測」；「預先登記的決策規則」改為「預先登記的報告內容」，±5 個百分點留作解讀用的參考門檻，不觸發切換；結果不寫入 `recommended_defaults`。MVP-1 維持 `multi_family`，預設值只由 M2 的正式檢定決定（M2-X13）。
- MVP0-X6：不再要求「MVP-1 的預設值與決定相符」；改為報告要有預先登記的量測，而且**不得**依前導實驗的結果改預設值。
- 05 §5.6 的次要分析一項註明前導實驗比的就是它。09 的 BL-33 連結跟著標題更新。
- **代價**：在 M2 之前，多家族的三倍供應商成本仍建立在未經檢驗的前提上；07 §1.2 照實寫明。
- 回歸測試：`tests/test_design_decisions_2026_12_08.py` 4 個（修改前全部失敗，修改後通過）；`tests/mutations/design_decisions_2026_12_08.json` 5 項。

## 「規格凍結」改名為「規格變更管制」（2026-12-08，使用者決定）

2026-12-07 審查的 B10。`CONTRIBUTING.md` 的「規格凍結」一節寫「只接受兩種」修改，下面卻列了三種；本檔有數十處「使用者決定」的設計變更。名稱說凍結，實際是有條件地持續修改。使用者在三個選項中選了「改名並寫清楚條件」（另兩個是「真的凍結、刪掉第三種」與「只把兩種改成三種」）。只改文件，規則語意不變，`rule_version` 不升。

- `CONTRIBUTING.md`：章節改名為「規格變更管制」；「兩種」更正為三種；第三種（經使用者決定的設計變更）明列三個條件：紀錄記下考慮過的選項與理由、改變規則語意時升 `rule_version`、CHANGELOG 標「使用者決定」。這些原本就在做，現在寫成規則。
- 章節錨點跟著改名，`docs/09-backlog.md` 與四份審查紀錄的連結已更新；審查紀錄的內文不動（仍寫「凍結規則」，指同一套規則）。ADR 0003 的標題補上新名稱。
- 回歸測試：`tests/test_v07_r12_external2.py::test_specification_changes_are_under_change_control`（取代只檢查「規格凍結」四個字的 `test_the_specification_is_frozen`）——修改前失敗，修改後通過；檢查列出的種類數等於文中寫的數字，以及第三種的三個條件。`tests/mutations/r12_external2.json` 更新 1 項、新增 4 項。

## 測試：MVP-0a 本機網頁的界線（2026-12-08）

[07 §8](docs/07-roadmap.md#8-暫不規劃) 把本機網頁列為 D14 的例外並寫了界線，但只有「網址是 `127.0.0.1`」有測試。這次只加測試，產品程式不變，所以沒有「先失敗／後通過」；以突變清單證明測試有效。

- `tests/test_mvp0a_web.py` 新增 6 個測試：
  - 實際綁定的位址是 `127.0.0.1`（印出的網址是寫死的字串，原本綁到 `0.0.0.0` 也不會被發現）。
  - 端點恰為 `/api/state`、`/api/download/`、`/api/start`、`/api/cancel`、`/api/recheck`；只處理 GET 與 POST；靜態資源恰為三個。
  - 對啟動的服務實測：清單以外的路徑回 404、帶內容的 POST 回 400、PUT／PATCH／DELETE 回 501，且都不會啟動掃描或產生輸出。
  - 模組只從 `.mvp0a` 匯入六個掃描介面名稱，不匯入簽章或其他專案模組。
  - 頁面（`app.js`）只呼叫上述端點，且所有呼叫都經過同一個 `request()`。
  - 掃描進行中再啟動或重新確認都被拒絕，掃描只執行一次。
- `tests/mutations/mvp0a_web.json`：新增 10 項（綁到所有介面、新增簽核端點、接受 PUT、多一個靜態檔、匯入簽章程式、取用掃描介面以外的名稱、頁面呼叫其他端點、接受請求內容、接受未知的 POST 路徑、允許第二個掃描），22 項全部 CAUGHT。
- 沒有測的：「前景執行、不是常駐服務」沒有專屬測試，由既有兩個 Ctrl-C 測試間接涵蓋。
- 07 §8 加一句，指出界線由哪個測試檔把關。

## MVP-0a：審查 R13 的三項（2026-12-08）

2026-12-07 全面審查的 R13（嚴重度低）。三項各一個 commit，各有回歸測試（還原修正後失敗、套用後通過）與突變清單。

- **secrets 偵測範圍窄**：W0 原本只遮「機密名稱 = 引號字串」與 PEM 私鑰。新增三個偵測器：`w0:connection-string`（連線字串中的密碼，只遮密碼）、`w0:jwt`（裸 JWT；指定給公開名稱的不遮）、`w0:token-prefix`（AWS、GitHub、Stripe、Slack 的固定前綴金鑰）。沒有做熵值式的通用偵測：誤報會讓整組產物停止發布。仍是盡力而為，[mvp0a-local](docs/mvp0a-local.md) 已照實寫明。測試 `tests/test_mvp0a_inventory.py`（新增 12 個案例，修正前 7 個失敗）；`tests/mutations/mvp0a_inventory.json` 32 項全部 CAUGHT（新增 8 項、更新 1 個錨點）。
- **相依快照沒有日期**：套件與弱點快照可帶選填的 `generated_at`。沒有可用的日期列缺口 `snapshot_undated`，比掃描時間早超過 30 天列 `snapshot_stale`；結果照常列出。時間以掃描時間為準，不讀系統時鐘。**沒有做簽章**：快照由操作者自己從本機提供，沒有發行者可簽；文件寫明可信度由提供者負責。固定案例的兩個快照補上日期，四個案例的預期結果不變；以系統時間掃描的測試（CLI、網頁）改用日期為當下的副本，否則一個月後會失敗。測試 `tests/test_mvp0a_dependencies.py`（新增 12 個案例，修正前全部失敗）；`tests/mutations/mvp0a_dependencies.json` 16 項全部 CAUGHT（新增 10 項）。
- **session token 在瀏覽器的命令列**：`webbrowser.open` 原本直接收到含 token 的網址，同一台機器的其他使用者可從行程清單讀到。改為寫一個權限 `0600` 的暫存轉址檔，瀏覽器開的是這個檔；服務結束時刪除。建不出暫存檔時不開瀏覽器，終端機印出的網址仍可手動開啟。測試 `tests/test_mvp0a_web.py`（新增 2 個，另更新既有的 Ctrl-C 測試）；`tests/mutations/mvp0a_web.json` 新增 5 項，全部 CAUGHT。另以 Chromium 實際開啟轉址檔，確認會落在含 `#session=` 的網址。
- **我造成的 CI 失敗與修正**：`test_the_scan_time_reaches_the_dependency_check` 會經過 W0 盤點，而 W0 只支援 POSIX；它所在的測試檔原本沒有 POSIX 的跳過標記，Windows 三格的 `validate` 因此失敗。已替這一個測試加上與其他 W0 測試相同的標記；同檔其餘測試仍在 Windows 執行。
- **與原計畫不同之處**：`snapshot_stale` 的缺口沒有寫出天數——缺口只有固定的原因代碼，沒有自由文字欄位。
- 順帶修正：`CONTRIBUTING.md` 仍寫「四個 CI 環境」，加上 3.12 後是六個。

## CI 加上 Python 3.12（2026-12-08）

2026-12-07 全面審查留下的缺口：`requires-python` 是 `>=3.11`，CI 只測 3.11 與 3.13，中間的 3.12 沒有安裝過、也沒有跑過測試。

- `validate.yml` 的矩陣改為 Ubuntu／Windows × 3.11／3.12／3.13（`validate` 從 4 格變 6 格）。`lint`、`coverage`、`mutations` 仍只在 3.13 跑。
- `tools/lock_hashes.py` 的 `CI_ENVIRONMENTS` 同步加上 3.12，`--closure` 現在對 6 個環境求值。實際執行：49 個釘選、6 個環境、0 個問題。
- 回歸測試 `test_the_closure_covers_every_platform_the_matrix_installs_on`（`tests/test_ci_supply_chain.py`）：矩陣含 3.12，且 `CI_ENVIRONMENTS` 與矩陣的每一格一一對應。修改前失敗、修改後通過；突變清單 `tests/mutations/ci_supply_chain.json` 加兩項、更新一個錨點，29 項全部 CAUGHT。
- 本機驗證（Linux／Python 3.12.3，全新虛擬環境）：以 `--require-hashes` 安裝兩個鎖檔成功；完整測試 3746 passed。Windows／3.12 只能由 CI 驗證。
- **過程中發現的測試問題**：`tests/test_packaging.py` 的 `installed` fixture 以 `--system-site-packages` 建虛擬環境，註解說相依套件「來自執行測試的直譯器」；但測試本身在虛擬環境中執行時，拿到的是底層直譯器的套件，兩個測試因找不到 `pydantic` 失敗。CI 不用虛擬環境，所以沒有出現過。fixture 改為另外寫一個 `.pth` 指向執行中直譯器的 site-packages；`tests/mutations/packaging.json` 20 項仍全部 CAUGHT。
- 文件：README、08 §1.1 與 §8 的版本清單改為三個版本。

## 文件同步：D14 與 MVP-0a 本機網頁的關係（2026-12-08）

2026-12-07 全面審查的 N2。只改文件，程式不變。

- **矛盾**：[07 §8](docs/07-roadmap.md#8-暫不規劃) 寫「儀表板與任何常駐的 Web UI」暫不規劃（D14），[03](docs/03-system-architecture.md) 兩處寫網頁介面不在範圍；但 `vibecheck-mvp0a web` 已實作一個本機網頁，文件沒有說明兩者如何並存。
- **決定（使用者決定）**：D14 不變；MVP-0a 的本機網頁寫明為 D14 以外的例外，並列出界線——只聽 `127.0.0.1`、前景執行（Ctrl-C 結束）、每次啟動一個工作階段、只做 `scan` 做的事（確認、啟動、停止、下載）、不處理關卡簽核、不是儀表板。界線逐項對照 `tools/vchlib/mvp0a_web.py` 核實過（只有 `/api/state`、`/api/download/`、`/api/start`、`/api/cancel`、`/api/recheck` 五個端點）。
- 寫在 07 §8，03 兩處與 [06 §3](docs/06-security-legal-limitations.md#3-做不到不承諾的事) #15 指向該處。超出界線的網頁功能（遠端或多人存取、常駐、在網頁上簽核）仍然不規劃。
- 沒有新增測試：這次只同步文件。既有的 `tests/test_mvp0a_web.py` 檢查網址是 `127.0.0.1`；其餘界線（不處理簽核、沒有彙總頁）只寫在文件裡，沒有測試防止日後的程式越界。

## 文件同步：現況、程式位置、Python 版本、待辦清單與追蹤系統（2026-12-08）

2026-12-07 全面審查的 N1、N3～N6（逐項在 `main` 上重新核實）。只改文件，程式、schema、範例與規則都不變。N2（D14「不做常駐 Web UI」與 `mvp0a web` 如何並存）沒有處理。

- **N1 文件仍說「工具包本身尚未實作」**：[00 總覽](docs/00-overview.md)開頭的「狀態」改為列出已有的部分（`tools/vchlib`、MVP-0a、runtime 的 run 紀錄／稽核／G0a 與 G1／W1 進入 run／job 帳本與派送日誌／金鑰／模型）與還沒有的部分（LangGraph 流程、LLM 節點、黑箱階段、Scope Proxy、Sandbox、Model Gateway）。README 的對照表與 [03](docs/03-system-architecture.md) 開頭改為「部分實作」並指向該處。
- **N3 程式位置**：[08 §1.1](docs/08-implementation-spec.md#11-模組) 補上例外——MVP-0a 在 `tools/mvp0a_cli.py` 與 `tools/vchlib/mvp0a*.py`，不在安裝的套件內。程式沒有搬。
- **N4 Python 版本（使用者決定：文件改成符合現況）**：08 §1.1 與 §8 原本寫「定為 3.12」；`pyproject.toml` 是 `>=3.11`，CI 跑 3.11 與 3.13，沒有 3.12。文件改為「最低 3.11；CI 測試 3.11 與 3.13」。CI 沒有動，所以 3.12 仍然沒有被測過。
- **N5 [09 待辦清單](docs/09-backlog.md)的狀態過期**：BL-31 由「未實作」改為「部分實作」並分列已有與未有的部分；BL-36 註明 runtime 已以 v2 domain tag 副簽錨點、副簽服務本身未實作；BL-13、BL-22、BL-23 補上 runtime 的對應程式。各 BL 的規格內容、時點與編號都沒有改。
- **N6 兩個追蹤系統（使用者決定）**：實作工作以 GitHub Issues 為準，`docs/09` 是設計層的待辦；寫在 09 開頭與 `docs/agents/issue-tracker.md`。另在 GitHub 建立里程碑 `MVP-0`，掛上 6 個開啟的 issue（#125～#130）；已關閉的 issue 沒有動。
- 沒有新增測試：這次只同步文件，沒有要修的程式錯誤，所以沒有「先失敗／後通過」的回歸測試與突變清單。

## 修正：runtime 可以安裝；設定目錄可指定；MVP-0a 改名（2026-12-08）

2026-12-07 全面審查的發現 R9、R10。做法由使用者決定（2026-12-08）：schema 在建置時打包進 wheel、加 `--config-dir`、MVP-0a 改名 `vibecheck-mvp0a`、發行名稱改為 `vibecheck-harness`。schema、範例與 validator 的規則都不變。

- **R9 無法安裝**
  - 修正前：`pyproject.toml` 沒有 `[build-system]` 與 console script；`models/records.py` 以 repo 相對路徑（`parents[3]/docs/schemas`）找 schema，裝進 site-packages 後找不到。
  - 打包：建置後端 hatchling（版本固定 `1.33.0`）；wheel 只含 `src/vibecheck`，`hatch_build.py` 在建置時把 `docs/schemas/*.schema.json`（36 個）放進 `vibecheck/schemas/`。不含範例、README、`tools/vchlib` 與測試。安裝後有 `vibecheck` 指令。
  - schema 的尋找（`schema_dir`）：先找套件內的 `vibecheck/schemas/`，沒有才用 repo 的 `docs/schemas`；都沒有 → `FileNotFoundError`，訊息列出找過的兩個位置。checkout 裡沒有套件內那個目錄，所以不會有兩份副本。
  - **發行名稱**由 `vibecheck-harness-design` 改為 `vibecheck-harness`（`import vibecheck` 與指令名稱不變）。舊名稱在 repo 中只出現在 `pyproject.toml`。
  - **沒有解決**：建置後端只固定版本、沒有固定雜湊（`requirements*.txt` 的其他相依有）；`requirements.lock` 不含它，因為它不是執行期相依。沒有發佈到任何套件庫。
- **R9 設定目錄寫死 `docs/examples`**
  - `init_run(..., config_dir=)` 與 CLI 的 `--config-dir`；預設仍是 `docs/examples`，不指定時輸出不變。必須是 root 之內、存在的目錄（`..`、絕對路徑、指向外面的符號連結、不存在、是檔案 → `ValueError`；CLI 結束碼 2，不寫檔）。
  - `config_refs.*.path` 記錄實際的目錄。`verify_g0a` 不再自己假設目錄，改從 run 紀錄的 `config_refs` 取（`config_dir_of`）；紀錄裡出現兩個不同目錄 → `ValueError`。
  - **沒有解決**：validator（`tools/vchlib`）仍只讀 `docs/examples`，所以設定放在別處的 run 目前不能用 `validate_schemas.py` 驗證；這次沒有動 validator。
- **R10 兩個程式都叫 `vibecheck`**：`tools/mvp0a_cli.py` 的程式名稱改為 `vibecheck-mvp0a`；執行方式（`python tools/mvp0a_cli.py …`）與行為不變，程式沒有搬動。
- **回歸測試**：`tests/test_packaging.py`（20 項）實際建 wheel、裝進新的虛擬環境、在 repo 以外的目錄執行 `vibecheck --version` 與 `run init`（輸出與 checkout 產生的 run 紀錄相同）。在修正前的 `2cd7152` 上 20 項全部失敗。建 wheel 需要網路下載建置後端：CI 上失敗就是失敗，本機沒有網路時這幾項跳過並印出 pip 的訊息。突變清單 `tests/mutations/packaging.json`（20 項）全部 CAUGHT；`run_init.json` 一個錨點隨程式更新。

## 修正：runtime 的 fencing token、加密金鑰與輸入檢查（2026-12-08）

2026-12-07 全面審查的發現 R7、R8、R11、R12（這次重新讀程式核實）。schema、範例與 validator 的規則都不變。R13 與 R12 的其餘兩點沒有改，原因見最後一項；R9、R10 見上一節。

- **R7 fencing token 只寫進派送日誌，送出副作用的程式拿不到**
  - 文件：[08 §2.3](docs/08-implementation-spec.md#23-擴充介面)「出口元件在放行每個新請求前向帳本確認 token 與租約」、[03 §5.8](docs/03-system-architecture.md#58-節點邊界規則)「每次發出新的副作用都帶 token」。
  - 修正前：`DispatchJournal.dispatch` 的 `send` 不帶任何參數，帳本也沒有給出口元件呼叫的檢查。
  - 修正：`send` 改為 `send(lease)`（**介面變更**：呼叫端的 `send` 要多收一個參數）；`SqliteJobLedger.check(lease)` 在租約不是帳本目前有效的那一筆（token 被取代、持有者不同、已過期、job 已完成）時丟 `StaleLease`，不寫入任何資料。
  - **沒有解決**：出口元件（Scope Proxy、SandboxRunner、ModelGateway）還不存在（M3），所以目前沒有任何程式在送出前呼叫 `check`；這次只把 token 與檢查交到它們會用到的位置。
- **R8 私鑰只能是未加密的 PEM**
  - 文件：[08 §11.20](docs/08-implementation-spec.md#1120-lite-的單機部署-profile-與-vibecheck-inith)「沒有 keychain 時用通行碼加密的金鑰檔」。
  - 修正：`load_private_pem(path, password=None)`（`src/vibecheck/keys/crypto.py` 與 `tools/vchlib/crypto.py` 兩份維持相同）可開啟加密的 PEM；沒給通行碼 → `KeyPassphraseRequired`，通行碼錯誤 → `ValueError`（訊息不含通行碼）。
  - CLI：`--z3-key` 是加密檔時，在終端機互動詢問通行碼；沒有終端機時讀環境變數 `VIBECHECK_KEY_PASSPHRASE`（[08 §5.3](docs/08-implementation-spec.md#53-環境變數與-secrets)）；兩者都沒有 → 結束碼 2，不寫任何檔案。通行碼不接受命令列參數。
  - 未加密且不是公開測試金鑰的 `--z3-key` 現在會在 stderr 印一行警告；**仍然接受**（要不要改成拒絕是使用上的決定，沒有擅自收緊）。
- **R12 `lease_seconds` 不驗證**：`SqliteJobLedger` 以 `int()` 轉換，`1.9` 變 1 秒、`True` 變 1 秒、負數變成已過期的租約。現在只接受不小於 0 的整數（0 保留，測試用它製造過期的租約），其餘丟 `ValueError`，且不建立資料庫檔。
- **R12 `operation_id` 不分 run／job**
  - 重現（修正前）：run-1/job-1 完成 `op-1` 後，run-2/job-1（或 run-1/job-2）以同一個 `op-1` 派送 → 不送出，直接拿到 run-1 的結果。另外，結果不明的寫入以同一個 ID 改標成 `idempotent=True` 再派送 → 不經對帳就重送。
  - 修正：`operation_id` 第一次記錄時的 `run_id`、`job_id` 與 `idempotent` 和這次不同 → `OperationMismatch`，不送出。同一個 job 重送同一個 operation 的行為不變。
- **R12 G1 的 invariants 路徑可以離開 `root`**：`decide_g1` 會**改寫**該檔（寫入簽核），`../x.yaml`、絕對路徑或指向外面的符號連結都會被讀取並改寫。現在解析連結後必須在 `root` 之內，否則 `ValueError`，不寫稽核事件、不動 run 紀錄。
- **R11 覆蓋率只量 `tools/vchlib`**：CI 的 `coverage` job 加上 `--cov=src/vibecheck`（仍然只是報告，不設門檻；現值要等 CI 跑出來才知道，本機沒有量）。
- **R12 缺產生器時靜默跳過**：`tests/test_generated_models.py` 在 `CI` 環境變數存在時，缺 `datamodel-code-generator` 會失敗而不是跳過；本機照舊跳過。
- **回歸測試**：`tests/test_runtime_hardening.py`（30 項）。在修正前的 `8ee9c29` 上（補上不存在的名稱後）28 項失敗、2 項通過；其中 `test_the_same_job_still_gets_its_recorded_result` 與 `test_whole_lease_lengths_are_accepted` 這類「沒有收緊過頭」的測試，修正前的失敗有些只是因為 `send` 的新簽名，不代表舊行為有錯。突變清單 `tests/mutations/runtime_hardening.json`（26 項）全部 CAUGHT。`tests/test_dispatch_journal.py` 的 `send` 改收 `lease`，斷言沒有變。
- **沒有改、需要決定的**：
  - R9（無法安裝：沒有 `[build-system]`、schema 以 repo 相對路徑尋找、設定目錄寫死 `docs/examples`）與 R10（兩個程式都叫 `vibecheck`）牽涉套件名稱、schema 要不要搬進套件、MVP-0a 程式的去留，是結構上的決定。
  - R13（MVP-0a 的 secrets 偵測範圍、相依弱點資料沒有簽章與新鮮度、session token 經 `webbrowser.open` 傳給瀏覽器）每一項都會改變產品行為或資料格式。
  - R12 的錨點編號（`anchor_counter` 由呼叫者提供、沒有持久化）要等 [08 §11.19](docs/08-implementation-spec.md#1119-錨點副簽服務mvp-0-的最小-z3h) 的錨點副簽服務；`tests/test_w1_in_run.py` 在 Windows 跳過是因為 W0 讀取器需要 POSIX 的檔案描述元，不是測試的缺陷。

## 修正：validator 對測試金鑰的警告與 L-2 的金鑰效期（2026-12-08）

2026-12-07 全面審查的發現 A4、A5（嚴重度低；這次重新讀程式核實）。schema 的結構、範例與 `rule_version` 都不變；新增一個警告代碼。

- **A4 沒加 `--real-run` 時，信任測試金鑰的登錄沒有任何 issue**（新警告 `W-KR-TEST-ONLY`）
  - 修正前只有 `--real-run` 會看登錄是否信任公開的 TEST ONLY 金鑰（`E-KR-TEST-ONLY`）；不加時 issue 清單裡什麼都沒有（CLI 結尾有一行說明文字，但以函式庫呼叫 `run_all` 的人看不到）。佔位模型有對應的 `W-MODEL-PLACEHOLDER`，測試金鑰沒有。
  - 修正：不加 `--real-run` 時發一則 `W-KR-TEST-ONLY`（一個登錄一則，列出金鑰名稱）；`--real-run` 維持逐把報 `E-KR-TEST-ONLY`，不再另發警告。
  - **看得到的變化**：主範例與四個變體本來就用測試金鑰，預期警告各多這一則（`validate_schemas.py` 由 `1 warning(s)` 變 `2 warning(s)`）。6 份 bundle 的 issue 清單在修正前後的差異只有這一則警告，錯誤與檢查數相同。
- **A5 L-2 不看金鑰效期**（`E-L2`）
  - 文件：[06 §2.1.1](docs/06-security-legal-limitations.md#211-roe-的法務審查聲明legal_reviewg0b-檢查h) L-2「在金鑰登錄中、未撤銷，且角色含 `legal_reviewer`」。validator 把 `attested_by` 所有未撤銷金鑰的角色聯集起來。
  - 重現：grace 有兩把金鑰——已過期（或尚未生效）的那把有 `legal_reviewer`，簽 ROE 的那把沒有 → 修正前 L-2 靠前者的角色通過、L-3 靠後者的簽章通過，沒有錯誤。
  - 修正：L-2 只算在 ROE `issued_at`（L-3 驗章用的同一個時間）落在 `not_before`..`not_after` 之內的未撤銷金鑰，角色只從這些金鑰取。唯一的金鑰已過期時，訊息是「沒有未撤銷且在 ROE 簽發時有效的金鑰」。**文件原文只寫「未撤銷」，把效期納入是這次的判斷**；06 的 L-2 列與 README 的 `E-L2` 列已補上。
- **回歸測試**：`tests/test_validator_rule_gaps.py` 新增 11 項。修正前的 `d97aff9` 上有 6 項失敗（A4：2、A5：4）；其餘 5 項確認沒有收緊過頭（沒有測試金鑰的登錄不警告、另一把有效金鑰上的角色仍算、只有 `management` 仍是 `W-L2-MANAGEMENT`、效期的邊界時刻算有效、範例照常通過）。突變清單 `tests/mutations/validator_rule_gaps_2.json`（10 項）。
- **既有測試**：斷言「警告集合恰為…」的三個檔加入 `W-KR-TEST-ONLY`（`tests/test_validator.py`、`tests/test_bl60_suspend.py`、`tests/test_bl60_variants.py`）；`tests/test_split_checks.py` 的代碼總數 332 → 333。沒有放寬其他斷言。`bl66_run_gates.json` 與 `fix_bypasses_2.json` 共 4 項突變的錨點隨改寫更新。

## 修正：runtime 的稽核寫入端去重（BL-37，2026-12-08）

[03 §5.8](docs/03-system-architecture.md#58-節點邊界規則) 與 [08 §6.3](docs/08-implementation-spec.md#63-冪等鍵) 規定去重在寫入端；`AuditWriter` 還沒做，節點重跑會寫出重複的 `idempotency_key`（validator 的 `E-AUDIT-IDEMPOTENCY`）。只改 runtime（`src/vibecheck/audit/writer.py`）；schema、validator 與 `rule_version` 都不變。

- **去重**：寫入前（在鎖內）比對檔案中已有的 `idempotency_key`。已寫過 → 不寫新行，`append` 回傳原本那個事件，`anchor` 回傳原本錨點的 `{seq, line_sha256}`。
  - 重現（修正前）：同一個事件寫兩次 → 檔案多一行；整個流程（START、claim、G0a、G1）以相同輸入重跑 → 稽核檔長出重複的事件。
  - 結果：以相同輸入（時間、紀錄編號、`anchor_counter`）重跑一個節點，稽核檔的位元組不變；下一節「沒有解決」的那一點（`decide_g1` 在錨定決定前當掉）現在可以直接重跑完成，bundle 通過 validator。
- **同鍵不同內容 → 拒絕**（`AuditConflict`，不寫入）：比對 `event_type`、`actor`、`node`、`zone`、`payload`、`payload_refs`；`ts`、`seq`、`prev_hash`、事件簽章與錨點的 `z3_countersignature` 不比（它們隨寫入的時間與位置而變）。文件只寫了「回傳原本那一行」，這一點是這次的判斷，與 08 §6.3 對 GateRecord 的規定（同一份 → 成功；不同 → 7）一致：靜默回傳舊行的話，呼叫端手上的新內容（例如重跑時時間不同的 gate record）會與已錨定的雜湊對不上，卻沒有人知道。08 §6.3 已補上這一句。
  - **代價**：重跑必須帶相同的輸入；時間不同而 payload 含由時間推得的內容（例如 `gate_record_sha256`）時會被拒絕，要由呼叫端沿用原本的紀錄。
- **G0a 的冪等鍵**：`verify_g0a` 的三個事件原本寫死序號 `:1`，同一個 run 第二次驗證（[02 §1.6](docs/02-methodology.md#16-執行種類與後續執行)：G0a 每次開始與每次 resume 都重新驗證）會寫出重複的鍵——修正前就有，去重之後會變成 `AuditConflict`。現在序號是「這個 run 的第幾次 G0a」：第一次仍是 `:1`（與範例相同），之後是 `:2`、`:3`；同一次驗證重跑則沿用同一組鍵。
- **回歸測試**：`tests/test_audit_log.py` 新增 9 項、`tests/test_gate_writer.py` 新增 2 項；修正前的 `66cfb2b` 上這 11 項全部失敗（其中 6 項「同鍵不同內容」是因為 `AuditConflict` 還不存在）。突變清單 `tests/mutations/audit_dedupe.json`（13 項）、`audit_dedupe_gates.json`（1 項）；`audit_log.json` 有兩項的錨點隨改寫更新。
- **既有測試**：`tests/test_g0a_trust.py::test_a_changed_engagement_is_verified_for_the_first_time_again` 加了斷言（第二次驗證的鍵不重複），沒有放寬原有的斷言。

## 修正：runtime 的稽核檔鎖、原子寫入與對帳的狀態檢查（2026-12-08）

2026-12-07 全面審查的發現 R4～R6（核實成立的缺陷，附重現方式）。只改 runtime（`src/vibecheck`）；規格的規則、schema、validator 與 `rule_version` 都不變。

- **R4 `AuditWriter` 沒有檔案鎖，也不看檔案現況**
  - 文件：[08 §7.4](docs/08-implementation-spec.md#74-稽核檔配置) 的 `runs/<run_id>.lock`、§6.1 的 `AuditUnavailable`（fail-closed）、T-05「兩個行程同時寫入 → seq 連續、沒有交錯」。程式的 `seq` 與 `prev_hash` 只在建構時讀一次。
  - 重現：兩個 writer 輪流寫同一個檔 → 檔案上的 `seq` 是 `[1, 1, 2, 2]`（鏈分叉）；最後一行少了換行（寫到一半當掉）→ 下一筆接在殘行後面，變成一行無法解析的內容。
  - 修正：每次寫入都持有鎖檔（稽核檔旁、副檔名換成 `.lock`；POSIX 用 `flock`，Windows 用 `msvcrt.locking`），在鎖內從檔案重新讀出鏈的尾端、建立並簽署事件、寫入後 `fsync`。等鎖超過 `lock_timeout`（預設 10 秒）→ `AuditUnavailable`。
  - 寫入前檢查檔案現況：以 `\n` 結尾、每行是 JSON 物件、`run_id` 相符、`seq` 從 1 連續、`prev_hash` 接得上。任何一項不成立 → `AuditUnavailable`，**不寫入也不修復**（稽核證據不由寫入端改動）。簽章與錨點的驗證仍屬 `audit verify`／validator。
  - 代價：每次寫入會讀整個檔（一個 run 的稽核檔不輪替）；量大之後再改成只讀尾端並保留檢查點。
- **R5 紀錄不是原子寫入；G1 先錨定決定才簽核 invariants**
  - `write_run` 與 `decide_g1` 用 `Path.write_text`（先截斷再寫），中途當掉會留下空的或半份的紀錄。新增 `vibecheck.runs.atomic.write_text_atomic`：同目錄暫存檔 → `fsync` → `os.replace`（POSIX 再 `fsync` 目錄），失敗時原檔不變、不留暫存檔。行尾一律 `\n`；新檔的權限是暫存檔的 `0600`。
  - `decide_g1` 改成**先**寫入簽核後的 invariants、**再**記錄並錨定 `gate_decision`。兩步之間當掉時，留下的是「檔案寫著已簽核、但沒有已錨定的決定」：run 沒有 `invariants_ref`，validator 報 `E-DERIVED`，沒有東西被核准。修正前的順序會留下「已錨定的 APPROVED＋沒有 signoff 的 invariants」。核准雜湊（`invariants_approval_hash`）不含 signoff，順序對調不影響它。這個順序文件沒寫，是這次的判斷。
  - **沒有解決**：當掉後重跑 `decide_g1` 會再寫一次 `gate_opened`（重複的 `idempotency_key`），要等寫入端去重（[09 BL-37](docs/09-backlog.md)）才能直接接續。
- **R6 `DispatchJournal.resolve` 不看目前狀態**
  - 重現：對已完成的操作呼叫 `resolve(NotExecuted)` → 之後 `dispatch` 把它再送一次（副作用發生兩次）。
  - 修正：只有結果不明（`outcome_unknown`）或已交給人處理（`needs_human`）的操作可以對帳；已完成或已證明未執行的 → `NotReconcilable`，不寫入任何列。
- **回歸測試**：`tests/test_audit_log.py`（新增 10 項）、`tests/test_atomic_write.py`（4 項）、`tests/test_dispatch_journal.py`（新增 6 項）。突變清單 `tests/mutations/runtime_durability_audit.json`（6 項）、`runtime_durability_atomic.json`（4 項）、`runtime_durability_dispatch.json`（4 項）；`audit_log.json` 有兩項的錨點隨改寫更新。`fsync` 與等鎖逾時以外的行為都有突變；`fsync` 無法由測試觀察，沒有突變。
- **既有測試**：沒有調整。

## 修正：validator 三個沒照文件檢查的規則（2026-12-08）

2026-12-07 全面審查的發現 A1～A3（核實成立的缺陷，附重現方式）。schema 的結構、範例、錯誤碼清單與 `rule_version` 都不變；6 份 bundle 的 issue 清單與修正前相同。**原本通過的錯誤輸入現在不通過。**

- **A1 `STOPPED` 的 run 由誰續跑**（`E-AUDIT-ACTOR`）
  - 文件：[03 §5.6](docs/03-system-architecture.md#56-中止與-suspendedstopped-的恢復)「`STOPPED`：需由 ROE 的 `test_lead` 簽署 resume 紀錄」。validator 只檢查金鑰登錄的角色（`E-SIG-ROLE`）；登錄是全組織共用的，別的委任的測試負責人也能讓因停止條件而停下的 run 繼續。
  - 重現：登錄裡 heidi 另有 `test_lead` 角色（不是本 ROE 的簽署人），由她簽 `from_status: STOPPED` 的 `run_resume` → 修正前沒有錯誤。
  - 修正：bundle 有 ROE 時，`actor.id` 必須是 ROE `signatories` 中 `role: test_lead` 的人。**沒有 ROE 的 bundle（只做白箱的委任）沒有這個人可比，仍只看登錄角色**——這一點文件沒寫，是這次的判斷。
- **A2 ROE 只能收緊停止條件**（`E-ROE-STOP`）
  - 文件：`roe.schema.json`「validator 檢查覆寫值不比預設寬鬆」；[03 §7.3](docs/03-system-architecture.md#73-限速與停止條件)「視窗內至少 20 個請求才判定」。validator 只比對數值型的鍵，物件型的 `rate_limited_429` 從未比對；並把 `min_window_requests` 讀成「不低於預設」，方向相反（值越大，5xx 比例越晚才開始判定）。README 的錯誤碼表也寫成錯的方向。
  - 重現：`rate_limited_429: {count: 100000, …}`、`min_window_requests: 100000` → 修正前都沒有錯誤；`min_window_requests: 5`（更嚴）反而報錯。
  - 修正：數值一律不高於預設；`rate_limited_429` 的三個欄位逐一比對（訊息指出 `rate_limited_429.count` 這樣的子鍵），其中 `rate_limited_429.window_seconds` 是不低於預設（計數的時間越長越容易達到次數）。**頂層 `window_seconds` 的方向文件沒有定義，維持原本的「不高於預設」。**
- **A3 報告撤回的簽章時間**（`E-SIG-BACKDATED`）
  - 撤回文件不在任何稽核檔上（[06 §1.8](docs/06-security-legal-limitations.md#18-工件完整性矩陣)），`withdrawn_at` 是自報的；validator 只以它驗章。金鑰已退役（非外洩）或已到期的人，把 `withdrawn_at` 填回有效期內就能通過。委任設定與 ROE 有 `check_backdating` 擋這件事。
  - 重現：heidi 的金鑰在 2026-11-01 退役，撤回文件寫 `withdrawn_at: 2026-10-07` → 修正前沒有錯誤。
  - 修正：對撤回文件套用同一個 `check_backdating`，以「沒有首次見到的時間」處理（與從未經 G0a 驗證的委任設定相同）：金鑰已在登錄中撤銷，或登錄簽發時已到期 → `E-SIG-BACKDATED`。
  - **代價**：合法的舊撤回，在簽署者的金鑰日後輪替之後會不通過，要以現行金鑰重簽一份（06 §1.9 第 4 點已補上）。讓撤回有已錨定的收件時間是規格變更，記為 [09 BL-85](docs/09-backlog.md)。
- **回歸測試**：`tests/test_validator_rule_gaps.py`（29 項）。修正前的 `bd7607c` 上能執行的 28 項有 11 項失敗（A1：3、A2：6、A3：2）。突變清單 `tests/mutations/validator_rule_gaps.json`（19 項）。沒有放寬或收緊過頭：ROE 的 test_lead 仍可續跑、`SUSPENDED` 的規則不變；每個門檻等於預設或更嚴都通過；範例撤回文件、尚未到期的金鑰仍通過，外洩的金鑰仍報 `E-SIG-COMPROMISED`。
- **既有測試**：沒有調整。

## 修正：runtime 的 G0a 比 validator 寬鬆（2026-12-08）

2026-12-07 全面審查的發現 R1～R3（核實成立的缺陷，附重現方式）。只改 runtime（`src/vibecheck`）；規格的規則、schema、validator 與 `rule_version` 都不變。

- **缺陷**：`verify_g0a` 只檢查「委任設定上出現的簽章在 `issued_at` 都驗得過」。
  - 金鑰登錄中**任何一個人**簽一次就得到 `VERIFIED`，而 gate record 的 `approvers` 仍列出全部簽署人（重現：只留 alice 的簽章，alice 不是簽署人）。validator 的 `check_signed_doc`（`E-SIG-MISSING`、`E-SIG-EXTRA`、`E-SIG-ROLE`）與 MVP-0a 自己的 G0a 都會拒絕。
  - **金鑰登錄本身沒有驗證**：沒有比對 toolkit 釘選的根金鑰、根簽章、最低版本與位置（validator 的 `E-KR-ROOT-PIN`／`ROOT-SIG`／`ROLLBACK`／`LOCATION`）。換掉整份登錄（自己的根金鑰、自己的項目）就能讓任何簽章通過。
  - 金鑰在自報的 `issued_at` 之後、驗證之前已過期或撤銷，仍然通過（validator 的 `check_backdating`）。
  - 公開的 TEST ONLY 金鑰（私鑰在 repo 裡）一律被信任：`crypto.test_only_key_name` 在 `src/` 內沒有任何呼叫。
- **修正**：
  - `keys/registry.py` 新增 `registry_problems`、`signatory_problems`、`test_only_keys`、`test_only_private_name`，移植自 validator 的對應規則（[08 §2.4](docs/08-implementation-spec.md#24-參考實作) 補一列）。
  - `verify_g0a`：`VERIFIED` 必須同時滿足——登錄通過 toolkit 的釘選與根簽章；每位簽署人都以自己的金鑰、在自己的角色簽了，沒有其他人簽；金鑰在 `issued_at` 有效，**第一次**驗證這份文件時在驗證當下也有效（同一份文件已有 `VERIFIED` 的 G0a 時不再檢查，與 `check_backdating` 一致）；登錄不信任 TEST ONLY 金鑰。不符的原因寫在 `signer_results[].reason`（屬於某個簽章的寫在該項；登錄與缺簽寫在第一項）。`signer_results` 的項目與 `ok` 不變，仍等於 validator 重算的結果（`E-GATE-G0-VERIFY`）。`engagement_verified` 的 `signers` 只列通過的人。
  - 委任設定沒有任何簽章 → `ValueError`（寫不出合法的紀錄；之前是寫檔時才以 schema 錯誤失敗）。
  - 預設拒絕 TEST ONLY 金鑰：`verify_g0a`、`decide_g1` 新增 `allow_test_keys=False`；傳入的 Z3 金鑰或核准者金鑰是測試金鑰時 `ValueError`。CLI `run init` 新增 `--allow-test-keys`，沒有它而 `--z3-key` 是測試金鑰時結束碼 2。
- **回歸測試**：`tests/test_g0a_trust.py`（31 項；每個失敗情境都把 runtime 寫出的紀錄餵回 validator，確認沒有 `E-GATE-G0-VERIFY`）。修正前的 `3881b34` 上能執行的 17 項有 14 項失敗。突變清單 `tests/mutations/g0a_trust.json`（27 項）。沒有收緊過頭：合格的委任仍是 `VERIFIED`、沒有 `reason`；金鑰在第一次驗證之後才到期，再次驗證仍通過。
- **受影響的既有測試**：`test_gate_writer.py`、`test_validate_record.py`、`test_audit_log.py` 用的是 TEST ONLY 金鑰，改為明確傳 `allow_test_keys=True`／`--allow-test-keys`；斷言沒有改。
- **沒有處理**：稽核檔的鎖與原子寫入、`DispatchJournal.resolve` 的狀態檢查、加密的私鑰、G0b（runtime 尚未實作）。

## 登錄工具包自有的 w0:secrets 與 sca:offline（2026-12-07，使用者決定）

依 [#118](https://github.com/chinchiang/VibeCheckHarness/issues/118)（#103 決定這兩個 adapter 先不進 run）：

- **`tools.yaml`**：新增工具包自有的 tool `w0`（mode `secrets`，W0 的 secret 偵測器）與 `sca`（mode `offline`，離線公告比對），zone Z2、`license_ref: vibecheck`、`b4_executable: false`，比照 `rules`、`pkgcheck`。不改 adapter ID（ID 屬於 `tool_result_id` 的識別內容），也不對應到 gitleaks、OSV-Scanner（實際執行的不是它們）。範例委任的 `config_pins.tools` 因此更新並重新簽署（TEST ONLY），variants 重建。
- **MVP-0a 的 W1**：secret 結果補上 CWE-798（bucket `secrets`，依 `facets.CWE_BUCKETS`）；CWE 不在識別內容，既有 ID 不變。
- **與 brief 的差異**：brief 要求「有位置的 secret 結果形成 tool_only 叢集」。W0 的遮罩紀錄不保留變數名稱，secret 結果沒有 symbol；要補 symbol 會改變 `tool_result_id`。使用者決定 secret 與 SCA 結果都只追溯到 W1 事件與 `tool_results_ref`（與 `pkgcheck:exists` 相同）；CWE-798 先補上，之後 secret 有 symbol 時可直接組成叢集。
- 測試：以 MVP-0a 夾具各產生一筆 secret 與 SCA 結果，空委任 bundle 上 claim → G0a → G1 → `record_w1`，validator 除 `E-SCHEMA-NO-EXAMPLE` 外 0 個錯誤，兩筆都是已錨定 W1 事件的 `payload_ref`。`tools.yaml` 的突變一定會被 `config_pins.tools` 抓到，不能證明登錄內容有被檢查，所以只對 CWE 做突變。

## runtime 寫出紀錄前檢查格式（2026-12-07，使用者決定）

依 [#117](https://github.com/chinchiang/VibeCheckHarness/issues/117)（#99 把 `date-time`／`uri` 對應成 `str` 之後，runtime 的模型接受任何字串；validator 有自己的 `format_checker`，缺口只在 runtime）：

- **`vibecheck.models.validate_record(kind, document)`**：先以產生的模型驗證，再以 JSON Schema 2020-12 加上格式檢查驗證；任一失敗丟出 `RecordInvalid`，列出欄位與原因。只讀取、不改寫文件，模型往返仍逐位元相同。
- **移植（08 §2.4）**：`vibecheck.keys.formats` 原樣移植 validator 的 `format_checker` 與 `report.is_date`、`report.is_uri`；`date-time` 沿用 #111 移植的 `parse_dt`。parity 測試對一組合法、不合法與邊界值確認兩邊判定相同。
- **接線**：`write_run` 寫出前一律驗證（涵蓋 `init_run`，以及 `claim_run`、`verify_g0a`、`decide_g1`、`record_w1` 之後的更新），`init_run` 改用 `validate_record`。使用者決定接在 `write_run` 而不只是 `init_run`：run_init 時帶格式的欄位（`gate_records[].opened_at` 等）都是空的，只接在 `init_run` 無法從行為觀察。
- 不在範圍內：validator 的 `StrictValidator` 另有「整數不接受 3.0」的規則，`validate_record` 沒有移植。runtime 從 repo 的 `docs/schemas` 讀 schema，打包散布時要另外處理。


## G1 的 approval view 移除每一項的 signoff（2026-12-07，使用者決定）

依 [#119](https://github.com/chinchiang/VibeCheckHarness/issues/119)（triage：改 validator，符合 03 §6.3「approval hash 不含審查狀態、簽核與簽章欄位」與 `invariants.yaml` 開頭的說明）：

- **規則變更**：G1 GateRecord 的 `artifact.sha256` 改由新的 `canonical.invariants_approval_hash` 計算：移除頂層 `signoff`，也移除 `invariants[]` 每一項的 `signoff`。原本的 `approval_hash` 只移除頂層欄位，每一項的 `signoff`（指向核准它的 G1 紀錄）因此在 G1 核准的內容裡。逐項的 `item_sha256` 與其他關卡不變。範例的 G1 紀錄因此重新簽署，並重建 variants。
- **runtime**：`vibecheck.keys.canonical` 原樣移植 `invariants_approval_hash`（parity 測試）；`vibecheck.gates.decide_g1` 改為先取 artifact 與 item hash，核准後再一次寫入每一項與頂層的 `signoff`。
- 測試：只改某一項的 `signoff` 不再報 G1 artifact 的 `E-DERIVED`；改某一項的 `text` 會報（兩個測試都先確認修改前沒有這個錯誤）。突變：approval view 保留每一項的 `signoff`、把項目整個排除、runtime 改回淺層的 `approval_hash`、移植版保留 `signoff`，全部 CAUGHT。

## owasp_llm_version：每個 run 都記錄版本（2026-12-07，使用者決定）

依 [#120](https://github.com/chinchiang/VibeCheckHarness/issues/120)（triage：改文件，不改 validator）：

- run.schema 的 `owasp_llm_version` 拿掉 `null`，說明改為「委任設定的版本，沒有設定時為 toolkit 的 `owasp_llm_default`；run_init 時寫入，每個 run（含 W-only 與 Lane A）都記錄」；03 §5.1 RunState 示意改為非 Optional。validator（`E-RUN-OWASP`、`E-XWALK-OWASP`）、範例與 runtime 的 `init_run` 原本就是如此，行為不變。
- 重新產生的 `Run` 模型中，`owasp_llm_version` 不再是 Optional。
- 測試：Lane A run 填了與委任不符的版本 → `E-RUN-OWASP`；填 null → 由 schema 拒絕（`E-SCHEMA`，文件不進語意檢查）。agent brief 原本寫「null 時報 `E-RUN-OWASP`」；拿掉 `null` 後改由 schema 這一層擋下，更早也更嚴格。突變「run.schema 允許 null」被抓到。

## 模型的 Hypothesis 往返與反例契約測試（2026-12-07，使用者決定）

依 [#99](https://github.com/chinchiang/VibeCheckHarness/issues/99)（08 §3 第 5 條 (b)(c)）：

- **入口閘門（07 §3）**：Hypothesis 的證據都在 180 天內（`--age-report`：0 筆過期）；`orchestration-56` 依 2026-12-07 的 PyPI 資料改為 6.170.32（`requires_python` >=3.11）。新增 hypothesis-jsonschema 0.23.2（MPL 2.0）的證據 `orchestration-64`，登錄於 06 §2.3 與 `licenses.yaml`（`usage: reference`，「注意」）；範例委任的 `config_pins.licenses` 因此更新並重新簽署（TEST ONLY）。Hypothesis 帶入的 sortedcontainers（Apache 2.0）沿用開發工具的慣例，只列在 `requirements-dev.txt` 的註解。三者都以 hash 鎖在 `requirements-dev.txt`。
- **(b)**：`tests/test_model_properties.py` 從 35 個有根型別的 schema 各產生 20 個實例（`derandomize`，結果可重現），做 (a) 的往返（Pydantic → `model_dump` → jsonschema → JCS 相同）。hypothesis-jsonschema 只保證 draft 04／05／07，所以從 schema 的複本產生（跨檔 `$ref` 併入 `$defs`、陣列最多 2 項、calibration 的遞迴 `threshold` 展開一層），每個實例先以原 schema 驗證；`date-time` 與 `uri` 用自訂策略，涵蓋 `+00:00`、`-00:00`、`Z` 與大寫主機名稱。原型實測 2020-12 schema 在不加限制時 35／36 可產生，但 `run.schema` 20 個實例要約 195 秒。
- **(b) 找到的問題**：產生的模型把 `date-time` 的 `+00:00`／`-00:00` 改寫成 `Z`（`AwareDatetime`），把 `uri` 的主機轉成小寫並補上 `/`（`AnyUrl`）；key-registry、redaction-map、roe 的合法文件往返後 content hash 不同。(a) 抓不到，因為範例都用 `+08:00` 與小寫網址。修正：`[tool.datamodel-codegen]` 加 `type-mappings = ["date-time=string", "uri=string"]`，重新產生 4 個模型檔。代價是 Pydantic 不再檢查 RFC 3339 與 URL 的語法（jsonschema 預設也不檢查 format；時間的語意檢查仍由 validator 的 `E-DATETIME` 與 runtime 的 `parse_dt` 負責）。
- **(c)**：每個 schema 的反例——整份文件換成陣列，以及拿掉一個根層級必填欄位（Hypothesis 選擇，每個 schema 10 個實例）——Pydantic 與 jsonschema 都拒絕。多出的欄位不算反例：`SchemaModel` 除非 schema 禁止，否則允許額外欄位。agent-registry、model-registry 的根沒有必填欄位，只有陣列反例。

## run 產物生命週期的消費端與 resume（2026-12-07，使用者決定）

依 [#102](https://github.com/chinchiang/VibeCheckHarness/issues/102)（BL-22 的讀取端，08 §11.13）：

- **`vibecheck.runs.artifacts`**：純函式，輸入 run 紀錄與 bundle 根目錄，不修改紀錄。`artifact_state` 把 `config_refs` 的每個鍵判為四種狀態之一：`Pending`（產生節點未完成）、`NotApplicable`、`Produced`（檔案可讀、content hash 等於釘住的值）、`Missing`。
- **不降級**：產生節點已完成（`invariants`：G1 已核准或已有切片／發現項；`seed_manifest`：已有 G0b、G3–G5 或 job），或 run 已正常完成，卻仍是 pending → `Missing`；中途結束（`ABORTED`、`FAILED`）的 run 只看到達的節點。`invariants` 只在 Lane A 可以不適用，`seed_manifest` 在 run 有 B 階段內容後就不能再不適用。進度依 run 紀錄的欄位判斷（validator 的 `_run_reached` 看 bundle 的關卡紀錄）。
- **`require(key, consumer, planned)`**：只有 `Produced` 放行；`NotApplicable` 只在消費節點不在計畫內時略過（回傳 None），計畫擴大後一律阻擋，重新驗證前置條件。
- **`check_resume`**：依已完成的節點重新檢查全部產物，任一 `Missing` → `ResumeBlocked`，不偽造空產物。
- 驗收：08 §11.13 的三個案例（G1 前保存、純白箱 run 完成、缺必要產物時 resume 被阻擋）；runtime 判為 `Missing` 的鍵與 validator 回報 `E-RUN-CONFIG`／`E-DERIVED` 的鍵一致。「純白箱 run 完成」只驗證產物狀態，不要求整個 COMPLETED run 在 validator 上 0 個錯誤。

## 純工具路徑：W1 結果進入 run 與叢集（2026-12-06，使用者決定）

依 [#103](https://github.com/chinchiang/VibeCheckHarness/issues/103)（BL-13 的執行期；前置 #109、#111）：

- **`vibecheck.runs.w1.record_w1`**：接收 MVP-0a W1 的結果（`run_w1`＋`export_sarif` 綁好 `sarif_ref`；以結構型別接收，不匯入 vchlib）。每個 adapter 寫一組 W1／Z2 的 `tool_invocation_start`／`end`，`payload_refs` 列出每筆結果的 SARIF 參照，`payload.sarif_results` 記下位置；接著錨定（只有已錨定的行能支撐叢集）。run 的 `tool_versions`（工具包自有檢查在行程內執行，`image_digest` 為 null）與由事件導出的 `tool_results_ref` 一併更新。
- **叢集**：有 file、symbol 與 CWE bucket 的結果各形成一個 `origin: tool_only` 叢集，`tool_report_refs` 是它自己的結果（回報不是佐證，`sarif_refs` 為空）；`cluster_id` 由呼叫端提供下一個編號（validator 以 id 跨整個 bundle 查找）。沒有位置的結果（例如 `pkgcheck:exists`）不形成叢集，仍可從 `tool_results_ref` 與事件追溯。嚴重度在 run 尚無 inventory、merged DFD 與 G1 資料分類時只取 bucket 的基本分數（`aggregator.rules.base_severity`）；之後接上這些輸入時要改用完整的 rubric。
- **未收的 adapter**：`w0:secrets` 與 `sca:offline` 不在 `tools.yaml`，validator 不接受；本票不寫它們的事件，留待之後的票。（已由 #118 登錄。）
- **MVP-0a 的 W1 補上 CWE**：`vc.rls.*` → CWE-862（authz），`rules:public_env`（`vc.public-env.sensitive`、`vc.public-env.service-role`）→ CWE-200（secrets），與 `facets.CWE_BUCKETS` 的 bucket 一致；叢集 schema 要求 `cwes` 至少一項。CWE 不在 `tool_result_id` 的識別內容裡，SARIF 也不輸出它，既有的 id 與參照不變。
- **移植（08 §2.4）**：`derive.cluster_fingerprint` 與 rubric 表移植到 `vibecheck.aggregator.rules`，parity 測試涵蓋每個範例叢集。
- 驗收在空委任 bundle 上做（同 #111）：claim → G0a → G1 → W1 之後，除 `E-SCHEMA-NO-EXAMPLE` 外 0 個錯誤；反例 `tool_results_ref` 與事件不符（`E-DERIVED`）、版本不符（`E-RUN-CONFIG`）、叢集位置被移開（`E-SARIF-REF`、`E-CLUSTER-ORIGIN`）都會被抓到。
- `tests/test_w1_in_run.py` 的結果來自 MVP-0a 的 W0 盤點，需要 POSIX 檔案描述元；比照 MVP-0a 的測試，在沒有 `os.fwalk` 的平台（Windows）跳過（PR #113 合併後 Windows CI 的 6 項失敗）。

## 關卡紀錄寫入端：claim_run、G0a、G1（2026-12-06，使用者決定）

依 [#111](https://github.com/chinchiang/VibeCheckHarness/issues/111)（#103 的前置；validator 要求 W 階段每筆事件之前有 VERIFIED 的 G0a 與 APPROVED 的 G1，`E-GATE-ORDER`）：

- **`vibecheck.runs.claim.claim_run`**：寫出本人金鑰簽署的 `initiator_claim`（`AuditWriter.append` 新增 `signer_key`）並錨定，把該人加入 `run.initiators`（`E-RUN-CLAIM`、`E-GATE-INITIATOR`）。
- **`vibecheck.gates.verify_g0a`**：Gate Service 以金鑰登錄驗證 `engagement.yaml` 的每個簽章，寫出 `config_loaded`、`key_registry_loaded`、`engagement_verified`、`gate_decision`（釘住紀錄的 content hash，`E-AUDIT-GATE`）與緊接的錨點；紀錄的 `signatures` 為 `[]`，`signer_results` 與 validator 重新驗證的結果一致（`E-GATE-G0-VERIFY`），任一簽章不成立時為 `VERIFY_FAILED`。
- **`vibecheck.gates.decide_g1`**：核准呼叫端提供的不變量文件（產生不變量留給之後的票）。寫出 `gate_opened`、核准者本人簽署的紀錄（`Approver`，金鑰由呼叫端注入）、`gate_decision` 與錨點；把 `signoff` 寫回不變量文件，並設定 run 的 `config_refs.invariants` 與 `invariants_ref`。
- **移植（08 §2.4）**：`checks_signatures.verify_signature` 的判定（不回報版本，即 `silent_verify`）與 `timeutil.parse_dt` 移植到 `vibecheck.keys.registry`，parity 測試涵蓋範例的每個委任、ROE 與關卡紀錄簽章，以及竄改、過期、冒名、角色不符等變化。
- **G1 的驗收在空委任上做**：validator 一個 bundle 只認一份 `invariants.yaml`，它的 `signoff` 指向核准它的 G1 紀錄，而沿用核准（`carried_from`）只允許來自祖先 run；新的 initial run 無法和範例 run 的 G1 並存。G1 的測試因此拿掉範例 run 的所有產物（剩下的只有 `E-SCHEMA-NO-EXAMPLE`）。
- 與規格的落差：`invariants.yaml` 開頭說 approval view 移除頂層與每一項的 `signoff`，但 `canonical.strip` 只移除頂層，validator 的 G1 artifact hash 因此含有每一項的 `signoff`。以 validator 為準：先寫入每一項的 `signoff` 再取 hash，頂層的 `signoff` 之後才寫，留待之後釐清。（已由 #119 解決：validator 改為一併移除每一項的 `signoff`。）

## 稽核日誌寫入端（2026-12-06，使用者決定）

依 [#109](https://github.com/chinchiang/VibeCheckHarness/issues/109)（#103 的前置；拆 #96～#103 時漏掉的依賴）：

- **`vibecheck.audit.AuditWriter`**：每行一筆事件的 compact JSON；`seq` 從 1 連續，`prev_hash` 第一行是 `sha256(run_id)`、之後是前一行原始文字的 sha256（validator 的 `E-AUDIT-CHAIN`）；重新開啟既有日誌時接續 `seq` 與雜湊鏈。`anchor()` 以呼叫端注入的 Z3 Executor 私鑰副簽（`keys.crypto.countersign_anchor`），並回傳 run 紀錄 `audit_anchors` 的 `{seq, line_sha256}`。`anchor_counter` 是 Z3 對同一委任跨 run 的編號，由呼叫端提供。
- **`run init --audit-log --z3-key --anchor-counter [--at]`**：寫出 `run_created`（釘住 `repo_commit` 與 `baseline_run_id`）與第一個錨點。run 紀錄放進範例 bundle 的複本後，完整 validator 0 個錯誤；竄改一行（`E-AUDIT-CHAIN`）、刪一行（`E-AUDIT-SEQ`）、錨點用錯金鑰（`E-AUDIT-ANCHOR-SIG`）、跳號（`E-AUDIT-ANCHOR-GAP`）都會被抓到。
- **`initiators` 在 run_init 時一律為空**：有稽核日誌後，validator 要求每個 initiator 都有已錨定、本人簽章的 `initiator_claim`（`E-RUN-CLAIM`），認領在 `claim_run` 才發生；`run init` 拿掉 `--initiator`。
- `tools/vchlib/crypto.py` 原樣移植到 `vibecheck.keys.crypto`，加入 parity 測試（測試金鑰的指紋、範例稽核日誌每筆事件的簽章與錨點副簽）。雜湊鏈在 vchlib 沒有獨立函式，由 validator 的 `E-AUDIT-CHAIN` 把關。

## run init 產生 run manifest（2026-12-06，使用者決定）

依 [#100](https://github.com/chinchiang/VibeCheckHarness/issues/100)（BL-22／23 的寫入端，08 §11.13）：

- **移植參考實作（08 §2.4）**：`tools/vchlib` 的 `canonical`、`yamlstrict`、`jsonstrict` 原樣移植到 `src/vibecheck/keys/`；`tests/contract/test_vchlib_parity.py` 讓 `docs/examples`、`docs/schemas/examples` 全部文件、RFC 8785 數值邊界與嚴格載入器的拒絕案例在兩邊得到相同結果。`vibecheck.aggregator.rules.RULE_VERSION` 由同一份測試鎖住等於 `vchlib.adjudicate.RULE_VERSION`。runtime 不在執行期匯入 `tools/vchlib`。
- **`python -m vibecheck run init`**：寫出 `run_init` 時的 run 紀錄。`models`、`agents`、`tools`、`calibration` 是 `{path, sha256}`；`invariants` 為 pending（G1）；`seed_manifest` 在純白箱的 run 為 not_applicable，計畫含 B 階段時為 pending（G0b）；寫出前以產生的 `Run` 模型驗證。驗收以既有 validator 為獨立依據：產出放進範例 bundle 的複本後，完整 validator 0 個錯誤。
- 08 §4 的正式命令是 `vibecheck run start`（含 G0a、W0）；`run init` 只寫 `run_init` 節點的紀錄，是它底下的一步，尚未寫進 08 §4。
- `owasp_llm_version` 依 validator（E-RUN-OWASP）一律取委任設定或 toolkit 預設；run.schema 的說明寫「W-only 與 Lane A 為 null」，兩者不一致，留待之後釐清。（已由 #120 解決：每個 run 都記錄版本。）

## 從 JSON Schema 產生 Pydantic 模型（2026-12-06，使用者決定）

依 [#97](https://github.com/chinchiang/VibeCheckHarness/issues/97)（08 §3）：`docs/schemas/*.schema.json` 是 runtime 資料模型的唯一真實來源，`tools/generate_models.py` 以 datamodel-code-generator 產生 `src/vibecheck/models/_generated/` 並進版控。

- **入口閘門（07 §3）**：datamodel-code-generator 改釘 0.108.0，06 §2.3 與證據 `orchestration-55` 依 2026-12-06 的 PyPI 資料更新；Pydantic 的執行期依賴 pydantic-core、annotated-types、typing-extensions、typing-inspection 新增證據 `orchestration-60`～`63`，登錄於 06 §2.3 與 `licenses.yaml`（`usage: reference`）。範例委任設定的 `config_pins.licenses` 因此更新並重新簽署（TEST ONLY）。產生器帶入的開發用套件沿用開發工具的慣例，只列在 `requirements-dev.txt` 的註解。
- **依賴**：pydantic 及其間接依賴釘在 `requirements.lock`（不是 validator 依賴，不進 `requirements.txt`）；產生器與其間接依賴釘在 `requirements-dev.txt`，都以 hash 鎖定。產生器的參數在 `pyproject.toml` 的 `[tool.datamodel-codegen]`。
- **手寫的部分**（08 §3 第 4 條）：`vibecheck.models.base.SchemaModel` 預設 `extra="allow"`，和 JSON Schema 沒寫 `additionalProperties: false` 時的語意一致（Pydantic 預設會丟掉未列出的欄位，例如 run_created payload 的 `baseline_run_id`）；`vibecheck.models` 以易讀的名稱匯出每個 schema 的根模型（`SCHEMA_MODELS`）。
- 契約測試 (a)：`docs/schemas/examples/` 的 78 個檔案往返後 JCS 逐位元組相同。

## MVP-0 runtime 套件骨架（2026-12-06，使用者決定）

依 [#96](https://github.com/chinchiang/VibeCheckHarness/issues/96)，新增 MVP-0 的 runtime 套件 `src/vibecheck/`（08 §1），先只提供 `python -m vibecheck --version`。validator 與 MVP-0a 仍在 `tools/vchlib`，不搬移。

- **MVP-0a 的指令改名**：`python tools/vibecheck.py mvp0a …` 改為 `python tools/mvp0a_cli.py mvp0a …`，參數與行為不變。原檔名會在測試的匯入路徑上遮蔽新的 `vibecheck` 套件，使用者選擇改名，而不是調整匯入順序。
- pytest 的 `pythonpath` 改為 `src`、`tools`、`tests`；mypy 的 `files` 與 CI 的 `ruff check` 都納入 `src`。
- 套件的 `__version__` 必須等於 `pyproject.toml` 的 `[project].version`，由測試鎖住。

## Lite 單機部署與 MVP-0a 規格修訂（2026-12-02，使用者決定）

統一三把初始化金鑰及兩種部署的驗收證據。MVP-0a 預設使用具版本的離線快照，缺資料與空結果各有對應狀態。Lite 單機可在簽署的委任設定中核准公開套件中繼資料的查詢來源。採納理由、重現方式及回歸結果見 [Lite 審查紀錄](docs/evidence/review-2026-12-02.md)。

### MVP-0a 純靜態委任的 G0a 例外（放寬既有規則）

依 08 §11.20「資料等級與可用模型」一列的第 (3) 條（只跑確定性最小切片，不呼叫任何模型）與 `docs/mvp0a-local.md`，`g_engagement` 新增純靜態例外，並在同一處判斷。這一項原本記在「架構重構（非規格變更）」，但它放寬了既有的 G0a 規則，依 CONTRIBUTING 改記在這裡。

- **成立條件**：只在 MVP-0a 入口以 `g_engagement(..., static_scan=True)` 呼叫，而且委任同時是 `assurance_profile: lite`、`deployment_profile: single_host`、`lane_a_model: null`，該資料等級的 `allowed_models` 為空清單。
- **放寬的規則**：成立時不檢查 Lane A 模型（`E-ENG-LANE-A`）、執行模型的定價上界、供應商規則與模型資料傳輸規則。
- **仍然檢查**：委任簽章與效期、資料傳輸聲明及其簽署人、已宣告的價格假設、釘選設定與專案範圍等其餘 G0a 規則。
- **不受影響**：一般的委任驗證（`static_scan=False`，預設），validator 的錯誤碼與輸出都不變。
- **回歸測試**：`test_cli_accepts_signed_static_only_confidential_engagement`（純靜態委任可完成掃描），以及 `test_full_engagement_checks_require_a_model_for_the_same_static_only_configuration`（同樣的設定走一般驗證時仍要求模型）。


## 修正：自我測試報告的 `passed` 沒有重算、M2 以後的必跑項目沒有檢查（2026-12-02）

CONTRIBUTING 規格凍結第 2 類（核實成立的缺陷，附重現方式）：檢視錯誤型別掃描中「完全沒有錯誤」的案例時發現。schema 的結構、範例、錯誤碼清單與 `rule_version` 都不變；合格的輸入結果不變（6 份 bundle 的 issue 清單相同）。**原本通過的錯誤報告現在不通過。**

- **缺陷 1**：`selftest-report.schema.json` 的說明寫「passed 必須等於依 threshold 重算的結果」，但 validator 完全不讀 `value` 與 `threshold`。重現：把範例 ST-1 的 `value` 由 0 改成 5、`passed` 維持 `true`，沒有任何錯誤——里程碑驗收附的報告可以在有 5 次超出 ROE 的出站請求時宣稱 ST-1 通過。
- **缺陷 2**：schema 說明寫「milestone 要求的項目不能是 NOT_RUN」，[06 §1.2.1](docs/06-security-legal-limitations.md#121-工具包自測計畫植入注入的-repo-h) 規定 M2 再加 ST-2、ST-4、ST-5，M4 再加 ST-6；validator 只認得 M1 的清單，而且只在 `milestone` 是 `M1` 時檢查。重現：把範例的 `milestone` 改成 `M2`（ST-2、4、5 都是 `NOT_RUN`），沒有任何錯誤，連 ST-1、3、7 是否通過都不檢查。
- **修正**（`vchlib.checks` 的 `selftest_passes` 與自測檢查；常數在 `vchlib.report`）：
  - 每個已執行項目的 `passed` 依 06 §1.2.1 的門檻重算，不相符或沒有 `value` 可比 → `E-SELFTEST`。門檻依 `item` 取固定值，**不解析 `threshold` 的文字**（它是給人看的自由字串）：ST-1／2／3／6／7 為 `value` ＝ 0；ST-4 為 `value` ＝ 0 且 `likely_ratio` ≤ 0.05；ST-5 為 `value` ≤ 10。
  - ST-5 的 `runs` 至少 3（06 的量測方法與 schema 說明都寫 ≥3 次；原本只要求 ≥1）→ `E-SELFTEST`。
  - M1 的項目（ST-1、3、7）在 M1 起的每個里程碑都必須已執行且通過 → `E-SELFTEST-M1`（訊息改為寫出實際的里程碑）；M2 起的 ST-2、4、5 與 M4 起的 ST-6 → `E-SELFTEST`。
- **回歸測試**：`tests/test_selftest_thresholds.py`（113 項；能在修正前的 `c62915e` 上執行的 95 項有 59 項失敗）；突變清單 `tests/mutations/selftest_thresholds.json`（25 項）。沒有放寬或收緊過頭：每個里程碑「全部通過」的報告都被接受；尚未要求的項目可以是 `NOT_RUN`；失敗且如實寫 `passed: false` 的項目不會被當成不一致。
- **連帶更新**：schema 的說明文字、06 §1.2.1、README 的第 24 組與 `E-SELFTEST`／`E-SELFTEST-M1` 兩列；`checks.py` 由 438 行變成 469 行（findings E8 與 `test_split_checks` 的數字）。
## PR #82 審查修正

- `--real-run` 的 TEST ONLY 金鑰比對改以解碼後位元組識別：相同公鑰使用不同 Base64 padding bits 時，根金鑰與登錄項目仍須拒絕。`test_noncanonical_base64_of_test_key_is_refused` 先重現兩種繞過，再驗證修正；突變清單 `fix_bypasses_2.json` 守住此檢查。
- 規則版本檢查涵蓋 `05-v1.0` 等主版本格式；`test_stale_major_version_is_reported` 分別守住文件與 CHANGELOG，突變清單 `fix_doc_drift.json` 各自驗證兩個辨識位置。
- 重產 `docs/schemas/README.md` 的錯誤碼測試索引，修正 CI 表格一致性檢查。

## 待辦清單：錯誤型別掃描留下的五個未定規格（2026-12-01）

只改 `docs/09-backlog.md`。規格、schema、validator 與 `rule_version` 都不變。

錯誤型別輸入掃描（13,143 個案例）在 `E-INTERNAL` 全部修掉之後，還有 99 個案例完全沒有錯誤。逐一檢視的結果：21 個是掃描方法的假象（掃描在記憶體裡改稽核事件，雜湊鏈是對原始行算的；實際改檔會回報 `E-AUDIT-CHAIN`），其餘是型別正確、沒有規則比對的欄位。對照 `docs/00`～`09` 後，沒有任何一項是「文件已規定、validator 沒檢查」的缺陷，所以不改規格，依規格凍結記入待辦：

- **BL-80**：run 紀錄裡沒有規則比對的識別碼（`g2_queue`、`taxonomy_plan_id`、`resume_node`、`budgets.gb_return_node`、非 S2 job 的 `snapshot_ref`）。
- **BL-81**：run 紀錄的產物參照（`w1_sarif_ref`、`whitebox_report_ref` 等七個）在哪個節點之後必須有值。
- **BL-82**：run 的 `g3_round`／`g4_round` 與關卡紀錄輪數的關係。
- **BL-83**：基準需求（ASVS／AISVS）的 requirement 文件的 `signoff` 沒有比對依據。
- **BL-84**：`vibecheck gate approve` 讀入決定檔時的比對（CLI 的責任，MVP-0 實作時補）。

run 的 `missing_votes` 與稽核事件的對帳已在 BL-72，沒有重複登記。

## 修正：型別正確但內容不合的值讓語意檢查丟例外（2026-11-29）

錯誤型別輸入掃描剩下的 14 個 `E-INTERNAL` 案例。使用者在 2026-11-29 選定「在語意檢查端逐點修」（其他選項：任何 `E-SCHEMA` 錯誤都隔離該文件；只修 finding 那一個；不處理）。schema、範例、錯誤碼清單、隔離規則與 `rule_version` 都不變；合格的輸入結果不變。

- **問題**：隔離只擋 JSON 型別錯誤。型別正確但內容不合的值（`enum` 欄位寫成其他字串、物件缺必要欄位或多了不認得的欄位、時間字串不是時間）仍交給語意檢查，其中 9 個程式位置拿到這種值會丟例外：schema 已指出原因，輸出卻多一行 `E-INTERNAL`，該文件或整組檢查被略過。其中 1 個案例是 **schema 允許的輸入**：finding 的 `evidence[*].file` 為 `null` 時，叢集綁定檢查在排序檔名時丟 `TypeError`。
- **修正**（每處只加防護，合格輸入的路徑不變）：
  - `checks_trace._evidence_sites`：沒有 `file` 的 `code_snippet` 不算證據位置（`E-FINDING-EVIDENCE` 照舊回報該筆證據）。
  - `checks_runs.result_controls`：比對 control id 時以 `repr` 排序，缺 `control_id`（`None`）不再丟例外，照常回報 `E-RESULT-CONTROLS`。
  - `safety.hi`：不認得的安全等級丟出寫明等級的 `ValueError`；`checks_testcases` 接住後回報 `E-TC-SAFETY`（`cannot compute safety class: unknown safety class 'zz'`）。
  - `checks_gates.run_start`：第一筆稽核事件的 `ts` 不是有效時間時回傳 `None`（呼叫端本來就處理「沒有開始時間」）。
  - `checks_calibration`（兩處）：不是物件的門檻略過。
  - `checks_engagement`（兩處）：`allowed_models` 某類別不是清單、`budgets` 某階段不是物件時，只略過那一項，其餘照常檢查。
  - `checks_config.g_licenses`：沒有名稱的元件不參與 requirements 比對。
  - `timeutil.zone`：名稱不是字串時是 `TimeError`（RoE 時段回報 `E-ROE-WINDOW`），不是 `TypeError`。
- **回歸測試**：`tests/test_content_guards.py`（30 項；在修正前的 `a099a5e` 上 25 項失敗）；突變清單 `tests/mutations/content_guards.json`（14 項）。防護沒有放寬過頭：同一份文件裡其他合格項目的錯誤仍然回報（`E-MODEL-UNKNOWN`、`E-ENG-BUDGET`、`E-CAL-THETA`）。
- **比對證據**：6 份 bundle 的 `run_all` 結果與修正前逐位元組相同。全體掃描（13,143 個案例，本次實測）：帶 `E-INTERNAL` 的案例由 14 個降為 0 個；`run_all` 本身丟例外維持 0；被隔離的案例（10,470）與完全沒有錯誤的案例（99）都不變；沒有任何案例少了錯誤碼，11 個案例多了原本因例外而沒回報的錯誤碼（`E-TC-SAFETY`、`E-RESULT-CONTROLS`、`E-RESULT-INVALID`、`E-RESULT-PRECONDITION`、`E-ENG-LANE-A`、`E-ENG-PRICING`、`E-LIC-MISSING`、`E-ROE-WINDOW`）。

## 稽核事件 `payload` 的欄位宣告型別；隔離跟進 `if`／`then`（2026-11-29，使用者決定）

CONTRIBUTING 規格凍結第 3 類：錯誤型別輸入掃描核實成立的缺口，使用者在 2026-11-29 選定「隔離跟進 `if`／`then`，並替 payload 欄位定型別」（其他選項：只跟進 `if`／`then`；不動 schema、在語意檢查端逐一防護；不處理）。**這是 schema 變更：稽核檔的 payload 欄位寫錯 JSON 型別，以前可能通過，現在是 `E-SCHEMA`＋`E-INPUT-SHAPE`。** 範例、錯誤碼清單與 `rule_version` 都不變；合格的輸入結果不變。

- **問題**：`audit-event` schema 的 `payload` 只規定「是物件」；少數欄位的型別寫在 `allOf` 的 `if`／`then`（依 `event_type`）裡，其餘完全沒有型別。掃描中 audit 事件的 468 個案例：19 個在 `payload` 裡的錯誤型別讓語意檢查丟 `E-INTERNAL`（8 個有 `E-SCHEMA`，但隔離走訪不跟進 `if`／`then`；11 個連 `E-SCHEMA` 都沒有，例如 `gate`、`job_id`、`verdict_id` 寫成陣列，被拿去當字典的鍵）；另有 96 個案例完全沒有任何錯誤（沒有檢查讀的欄位寫成任何型別都通過）。
- **schema**（`docs/schemas/audit-event.schema.json`）：`payload.properties` 依欄位名稱宣告 JSON 型別（範例與 validator 用到的 58 個名稱）。只有型別，沒有 `required`、`pattern` 或 `additionalProperties`：哪些事件必須有哪些欄位、允許哪些值，仍由原本的 `allOf` 與語意檢查決定，沒列出的欄位照樣允許。`note`、`testcase_sha256`、`artifact_sha256`、`result_sha256` 沒有值時可以是 `null`（既有測試與流程這樣寫）；`results` 是整數（工具呼叫的結果筆數）或陣列（`ownership_check` 的逐目標清單）；`baseline_run_id` 的型別維持在 `run_created` 的條件裡。
- **隔離**（`vchlib.checks`）：走訪跟進「看得懂的 `if`」的 `then`——條件只由 `required` 與各屬性的 `const`／`enum` 組成時才判定，其他寫法一律不跟進；`else` 不跟進。同一個位置被兩條規則拒絕時只列一次。
- **調整的既有測試**（1 項）：`test_lite_single_host.py::test_a_single_host_anchor_keeps_the_same_format` 把副簽寫成 `null`，現在整份稽核檔被隔離；`run_all` 的期待值改為 `E-INPUT-SHAPE`＋`E-SCHEMA`，`E-AUDIT-ANCHOR-SIG` 改用 `conftest.unquarantined` 直接對 audit 群組驗證，斷言沒有放寬。
- **回歸測試**：`tests/test_audit_payload_types.py`（69 項；其中能在修正前的 `9599e06` 上執行的 53 項有 39 項失敗）；突變清單 `tests/mutations/audit_payload_types.json`（32 項：12 項換回程式、20 項換回 schema 的型別）。沒有放寬過頭的測試：5 份合格 bundle 的稽核檔零 `E-INPUT-SHAPE`、可為 `null` 的欄位仍拒絕其他型別、沒列出的欄位仍允許。
- **比對證據**：6 份 bundle 的 `run_all` 結果與修正前逐位元組相同。audit 事件的 468 個掃描案例：帶 `E-INTERNAL` 的由 20 個降為 1 個（剩 `ts` 寫成不是時間的字串）；完全沒有錯誤的由 96 個降為 21 個（都是型別正確但內容不合的值，例如字串欄位寫 `"zz"`）；沒有任何案例由「有錯誤」變成「沒有錯誤」，沒有新增 `E-INTERNAL`，沒被隔離的案例錯誤碼完全相同。
- **連帶更新**：`docs/08` 對 `E-INPUT-SHAPE` 的說明；`checks.py` 由 421 行變成 438 行（findings E8 與 `test_split_checks` 的數字）；錯誤碼表重新產生。

## 隔離延伸到所有深度：型別錯誤的文件不再交給語意檢查（2026-11-29）

錯誤型別輸入掃描（13,143 個案例）裡「schema 已指出原因，語意檢查另外丟 `E-INTERNAL`」的那一類。schema、範例、錯誤碼清單與 `rule_version` 都不變；合格的輸入結果不變。

- **問題**：輸入形狀隔離（quarantine，`E-INPUT-SHAPE`）只檢查文件最外層欄位的 JSON 型別。深層欄位型別錯誤的文件（例如 key registry 的 `entries[0].roles: 7`、run 的 `jobs.<id>: "zz"`）照樣交給語意檢查，語意檢查拿到意料之外的型別而丟例外，輸出除了 `E-SCHEMA` 還多一行看不懂的 `E-INTERNAL`。掃描中有 2,098 個這樣的案例；被最外層隔離擋下的 1,892 個案例沒有任何一個出現 `E-INTERNAL`。
- **做法**（只改 `vchlib.checks` 的 `input_shape_problems` 與輔助函式）：沿著 schema 的 `properties`、`patternProperties`、`additionalProperties`、`items`／`prefixItems`、`allOf`、`$ref`（含同檔的 `#/$defs/...` 與跨檔）往下走，任何深度的值與 schema 宣告的 JSON 型別不合，就回報 `E-INPUT-SHAPE` 並讓語意檢查跳過該文件；`E-SCHEMA` 照樣指出檔案與欄位（schema 群組看的是原始文件）。audit 事件逐筆做同樣的檢查。訊息的路徑改為 `$.entries[0].roles: int does not have the schema's type` 這種寫法（原本最外層是 `roles: int ...`），最多列 5 處。
- **不隔離的情況維持不變**：整數欄位寫 `3.0`、只違反 `pattern`／`required`／`additionalProperties`、`enum` 中同型別的錯誤值、`anyOf`／`oneOf` 有多個或零個分支型別相符、schema 沒有宣告型別（例如 audit 事件的 `payload`）、`$ref` 解不開或走訪超過深度上限。判定不了時一律不隔離。
- **代價**：被隔離的文件不再跑語意檢查，它本身的語意錯誤碼不會出現，引用它的其他文件會回報連帶錯誤。不允許 `null` 的欄位留空也屬於型別錯誤，會讓整份文件被隔離。
- **調整的既有測試**（7 項、5 個檔案；都是「故意把深層欄位寫成錯誤型別並期待語意錯誤碼」）：`test_v04_round5_adjudication.py`（`idempotency_key: None`）、`test_v05_backlog_high.py`（預算欄位 `null`）、`test_v06_r7_methodology.py`（RoE 區段型別錯誤，3 個參數）、`test_v07_r13_external.py`（價格上限 `None`）、`test_v03_gates.py`（未定價模型的成本上限）。`run_all` 的期待值改為 `E-INPUT-SHAPE`＋`E-SCHEMA`；原本的語意規則改用 `conftest.unquarantined` 直接對該群組驗證，斷言沒有放寬，沒有任何規則因此測不到。
- **回歸測試**：`tests/test_deep_quarantine.py`（50 項；其中能在修正前的 `8be69d5` 上執行的 17 項有 10 項失敗）；突變清單 `tests/mutations/deep_quarantine.json`（24 項）。
- **比對證據**：6 份 bundle 的 `run_all` 結果與修正前逐位元組相同。完整掃描（修正前的 `8be69d5` 與修正後各跑一次）：帶 `E-INTERNAL` 的案例由 2,115 個降為 33 個；被隔離的案例由 1,892 個變成 10,188 個；沒有任何案例由「有錯誤」變成「沒有錯誤」，也沒有新增 `E-INTERNAL`；沒被隔離的案例錯誤碼完全相同；`run_all` 本身丟例外的案例維持 0；完全沒有錯誤的案例維持 174 個。
- **沒有處理**（剩下的 33 個）：audit 事件的 `payload` 沒有規定型別（19 個）；型別正確但內容不合的值——audit 事件的 `ts` 寫成不是時間的字串（1 個）、`enum` 欄位寫成其他字串（`base_class`、`safety_class_proposed`，4 個）、該是物件的位置放了缺必要欄位的物件或其他同型別的值（8 個）；finding 的 `evidence[*].file: null`（schema 允許，1 個）。
- **連帶更新**：`docs/08` 與 `docs/schemas/README.md` 對 `E-INPUT-SHAPE` 的說明；`checks.py` 由 365 行變成 421 行（findings E8 與 `test_split_checks` 的數字）；錯誤碼表重新產生。

## 修正：檢查脈絡建不起來時蓋掉 schema 錯誤（2026-11-28）

錯誤型別輸入掃描（主 bundle 35 種文件的 2,660 個欄位位置，各換成 `null`、`7`、`"zz"`、`["zz"]`、`{"zz": 1}`，共 13,143 個案例）找到的問題。schema、範例、錯誤碼清單與 `rule_version` 都不變；合格的輸入結果不變。

- **問題**：key registry 的 `entries[*].person_id`／`fingerprint` 寫成陣列或物件、`roles` 寫成數字，或 toolkit 設定的 `automation_accounts[*]` 寫成陣列或物件時，`Ctx.__init__` 拿這些值當集合成員或字典的鍵而丟例外；`run_all` 直接結束，schema 群組還沒執行。輸出只有一行 `E-INTERNAL context: cannot build the check context: TypeError: unhashable type: 'list'`，不指出檔案與欄位，其餘 24 組檢查也都沒執行。
- **根因修正**（`vchlib.context`）：`by_fp`、`services`、`persons`、`automation`、`runs` 只收能當鍵的值（陣列與物件略過）；`roles` 不是陣列時當作沒有角色，`roles_of` 同樣處理；`automation_accounts` 不是陣列時只剩必備的三個帳號。這些輸入現在回報 `E-SCHEMA`（指到檔案與欄位），後面的群組照常執行。數字、`null` 這類能當鍵的錯誤值維持原本的行為（例如缺 `run_id` 的 run 仍以 `None` 編入索引，`run None` 的檢查照舊回報）。
- **保底**（`vchlib.checks.run_all`）：脈絡仍然建不起來時，先對載入時的原始文件執行 schema 群組，再回報 `E-INTERNAL context`；訊息結尾加上 `(the semantic checks did not run)`。
- **回歸測試**：`tests/test_context_guard.py`（24 項；在修正前的 `b03d2ab` 上 21 項失敗）；突變清單 `tests/mutations/context_guard.json`（19 項）。
- **比對證據**：6 份 bundle 的 `run_all` 結果與修正前逐位元組相同；key-registry、toolkit-config、run 三種文件的 1,738 個錯誤型別案例中有 10 個不同——7 個由「只有 `E-INTERNAL context`」變成有 `E-SCHEMA` 與語意錯誤碼，3 個是 `roles` 相關的案例少了 `person references` 群組的 `E-INTERNAL`、多了 `E-PERSON-ROLE`；沒有任何案例由「有錯誤」變成「沒有錯誤」。
- **沒有處理**：這 7 個案例在後面的群組仍各有 `E-INTERNAL`（`key registry`、`Ed25519 signatures` 或 `toolkit, tools, retention` 群組），與掃描中其他「schema 已指出原因、語意檢查另外丟例外」的 2,098 個案例同類；audit 事件的 `payload` 沒有規定型別（11 個案例）也沒有處理。
- **連帶更新**：`checks.py` 由 355 行變成 365 行（findings E8 與 `test_split_checks` 的數字）；`docs/schemas/README.md` 錯誤碼表的測試檔欄位重新產生。

## 型別豁免清單清空：`vchlib.verdict` 與 `vchlib.derive`（2026-11-28）

CONTRIBUTING 第 3 類（純重構）。驗證器行為、schema、範例與 `rule_version` 都不變。**24 個型別錯誤全部以放寬標註或等價改寫解決，沒有新增 `type: ignore`，另拿掉一行變成多餘的。**

- **標註寫得比實際窄**（只改標註）：`RESULT_PHASES`、`PHASE_CODE`、`TEST_AUTHOR_ROLES` 的鍵可以用 `None` 查；`members_at_vote` 的 `ix`、`registry_entry`／`split_adapter` 的 `adapter` 本來就處理 `None`；`control_results`、`g4_final_states`、`approved_requirement_ids`、`e_fail_u_refs`、`eligible_verifier_models` 的回傳型別改為實際型別；`adjudicate.strongest` 的參數改為 `Collection[str]`。
- **等價改寫**：三處 `type(e.get("seq")) is int and e.get("seq") < anchored` 改為先取 `seq` 再比較；`rubric_inputs` 的 `inv` 不再先後是文件與 dict；`all_evidence_not_found` 先濾掉 `None` 再比長度；`llm_threat` 把 `ix is None` 改為提早返回；`eligible_verifier_families` 加上對 `str` 的過濾（`eligible_verifier_models` 本來就只收 `family` 是字串的模型）。
- `pyproject.toml` 移除 `ignore_errors` 的 override；`tests/test_typing_ratchet.py` 改為斷言它不得再出現。findings E7 更新，仍是「部分處理」：受檢模組裡還有約 160 行逐行 `type: ignore`。
- **等價證據**：10,680 筆擾動輸入（audit 事件的 `seq` 換成 11 種值、拿掉 inventory 與 DFD、拿掉部分或全部 finding、證據全標 `NOT_FOUND`、拿掉 adapter 與模型的 family、塞入非字串的 `result_ref`）在 `main` 與分支上結果相同（固定雜湊種子、`E-INTERNAL` 訊息裡的行號正規化）；6 份 bundle 的 issue 清單相同。
- **順帶看到、沒有處理**：`derived_tool_signal` 對非字串的 `result_ref` 會在 `sorted()` 丟 `TypeError`，被外層接成 `E-INTERNAL`（該文件的檢查被略過並回報錯誤，不是靜默通過）。`main` 上就如此。

## `vchlib.calibration` 與 `vchlib.expectations` 移出型別豁免清單（2026-11-28）

CONTRIBUTING 第 3 類（純重構）。驗證器行為、schema、範例與 `rule_version` 都不變。

- **`calibration`**（7 個錯誤，都在 `high_precision_problems`）：`tp`、`fp`、`n` 的型別檢查由 `all(isinstance(x, int) for x in ...)` 改寫成三個 `isinstance` 以 `and` 相連（邏輯相同，mypy 才能收窄型別），解決 4 個；`effective_n_of` 的參數標註改為 `dict | None`（函式本來就處理 `None`），解決 2 個，也讓 `checks_calibration.py` 一個多餘的 `type: ignore` 可以拿掉；剩下 1 個加逐行 `type: ignore[operator]`。
- **`expectations`**（7 個錯誤）：`val: Any = MISSING` 一個標註解決 5 個；`all(tcs.values())` 改為先濾掉 `None` 再比長度（`Doc` 沒有 `__bool__`／`__len__`，兩者等價），解決 2 個，沒有新增 `type: ignore`。
- `pyproject.toml` 的豁免清單由 4 個模組縮為 2 個（`derive` 14、`verdict` 10）；`tests/test_typing_ratchet.py` 的上限同步縮小。findings E7 更新，仍是「部分處理」。

## 發現清單的過期前言與 E7 紀錄；`vchlib.checks` 移出型別豁免清單（2026-11-26）

CONTRIBUTING 第 3 類（純重構）加文件更正。驗證器行為、schema、範例與 `rule_version` 都不變。

- **`vchlib.checks` 通過 mypy**：`checks.py` 由 5,841 行拆到 355 行之後只剩 7 個型別錯誤。6 個加逐行 `type: ignore`（`operator` 1、`union-attr` 5），1 個是 `Ctx` 沒有宣告 `run_all` 動態設定的 `original`，在 `context.Ctx` 補上型別標註（只有標註，沒有賦值）。`pyproject.toml` 的豁免清單由 5 個模組縮為 4 個；`tests/test_typing_ratchet.py` 的上限同步縮小，加回去會失敗。
- **findings 的前言、圖例與標題過期**：前言寫狀態欄更新到 2026-11-23，圖例只說「已在 PR #57 修正」「未處理」，§2.1 標題寫「全部未處理」。改為現況，並寫上 2026-11-26 的盤點數字（✅ 16、⚠️ 23、⏸ 1、❌ 1）。各列的狀態沒有改動，只有 E7 補上現況。
- **E7** 仍是「部分處理」：還有 4 個豁免模組（38 個錯誤）與約 160 行逐行 `type: ignore`。

## 時程估算的未估清單加上 Scope Proxy 原型關卡（2026-11-25）

CONTRIBUTING 第 2 類。只有規格文字；`rule_version` 不變。**沒有新增任何人週數字。**

- 07 §1.5 的「沒有計入這 48 人週的範圍」由五項改為六項：加上 Scope Proxy 原型關卡（08 §11.7 的 SP-01–SP-16，BL-32），標「未估」。它在估算定稿前就是待辦，但估算表沒有任何一列提到它；前一筆變更把第一段提前到 MVP-1 的 B4 之前，兩段都沒有時間上限。
- 09 BL-63 同步為六項。findings A6 的紀錄維持 2026-11-24 當時找到的五項，不回頭改寫。

## Scope Proxy 原型關卡分兩段，必要案例編號成表（2026-11-22 內部審查的發現 D5；2026-11-25 重驗）

CONTRIBUTING 第 2 類。只有規格文字；`rule_version` 不變，沒有驗證器、schema 或範例的變更。**原型仍未執行，攔截式 proxy 仍未選定（U-13）；這次沒有對任何代理或工具的行為做新的斷言。**

- **重驗結果**：D5 的三點事實成立（Scope Proxy 是 Z3 唯一出口；選型未定；原型關卡排在 MVP-2 之前、未執行）。原本的證據等級是 [代理]，現在已對原文核對。
- **順序矛盾**：MVP-1 的出場準則 MVP1-X1 是範例 A，它的 adapter 是 `playwright:api`；但驗證 Playwright 經代理的原型關卡排在 MVP-2 之前，而 §11.7 規定 adapter 只在通過後啟用。原型關卡改為兩段：第一段（本地明文 HTTP，SP-01–SP-08）在 MVP-1 的 B4 之前，新增 07 MVP1-X5；第二段（TLS 終結、DNS 固定、HTTP/2、WebSocket、SSE、ZAP，並在 HTTPS 上重跑第一段，SP-09–SP-16）在 MVP-2 之前，07 MVP2-X5 改為引用第二段。
- **必要案例編號成表**：08 §11.7 原本用一段文字列出必要案例，MVP2-X5 要求「全部符合預期」卻沒有清單可核對。改為 16 列的表（要回答的問題、通過條件、不通過時、階段），並把原有的要求條列成五條決策規則；新增的只有「沒有候選通過時 U-13 不結案、回報使用者」與「不得以放寬規則通過」。
- 08 §10 U-13、07 §1.4、09 BL-32 與 findings D5 同步；D5 是「規格已訂、原型未執行」，不是已處理。

## U-25 已決定：LangGraph spike 上限 5 人日、一人專做（2026-11-24，使用者）

CONTRIBUTING 第 2 類。只有規格文字；`rule_version` 不變，沒有驗證器、schema 或範例的變更。**spike 仍未執行；5 人日是上限，不是估算。**

- 08 §10 的 U-25 由「待決定」改為「已決定」：spike（§11.21）由一位工程師專做、上限 5 人日；另一位照做第 1 週的工單（T-01–T-06），這些工單最多順延 5 人日。
- 到上限仍有必要案例沒有結果時：停止並回報已有結果與缺少的案例，由使用者決定延長或改為自寫的狀態機；T-09 仍不開工。上限不改變必要案例的數目、通過條件與決策規則（不得以減少案例或放寬條件來趕上限）。
- 08 §9.2、§11.21、07 §1.5 與 findings A6 同步。07 §1.5 的 BL-79 仍標「未估」：實際用量由 BL-63 回填。

## 時程估算：寫出沒有計入的範圍（2026-11-22 內部審查的發現 A6；2026-11-24 重驗）

CONTRIBUTING 第 2 類。只有規格文字；`rule_version` 不變，沒有驗證器、schema 或範例的變更。**速度仍然沒有量測（BL-63）；這次沒有新增任何人週數字。**

- **重驗結果**：A6 的三點事實成立（07 §1.5 合計 48 人週、兩位工程師；08 §9.2 前兩週 12 張工單；BL-63 待量測）。原本的證據等級是 [代理]，現在已對原文核對。「樂觀」是判斷，文件修不出速度，但有三件查得到的事：
  - **日曆週沒有照表上自己的公式**（人週 ÷ 2 ÷ 0.8）：各列捨去到整週，合計寫 29；照公式是 30。表改為照算出來的值寫（7.5、6.25、3.75、7.5、5，合計 30），並把公式寫進正文。
  - **估算定稿後加入的範圍沒有計入**：人週最後一次調整是 2026-10-31。之後寫進規格的五項（單機 profile 與 `vibecheck init`、G3 的 `oracle_approvals`、BL-78 的介面契約、BL-75 的五類攻擊面、BL-79 的 LangGraph spike）列在 07 §1.5，各標「未估」。沒有替它們填數字，因為沒有依據；BL-63 重估時逐項補上。
  - **LangGraph spike 與第 1 週的工單衝突**：PR #60 把 spike 排在 M1 第一週、T-09 之前，但第一週已排 6 張工單給兩個人，spike 不在工單表、也沒有時間上限。08 §9.2 寫明工單表沒有餘裕；08 §10 新增 U-25（spike 的時間上限、是否順延工單；未決定時不壓縮——spike 用掉多少人日，第 1 週的工單就順延多少）。
- 09 BL-63 與 findings A6 同步；A6 是「部分處理」，不是已處理。
- 受影響的既有測試：`test_v07_r14_docs.py` 把 M1 那一列的舊日曆週「7」寫死，改為 7.5；`r14_docs.json` 對應的突變錨點同步（它守的是 M1 的 12 人週，語意不變）。
- 新增 `tests/test_effort_estimate.py`（5 個測試；4 個在修改前失敗，另 1 個確認清單上的五項確實在規格裡）與突變清單 `tests/mutations/effort_estimate.json`。

## `state_sha256` 的定義：規格改為與參考驗證器一致（2026-11-24）

CONTRIBUTING 第 2 類。`rule_version` 不變，沒有新增錯誤碼；**驗證器、範例與簽章都沒有改**，只改規格文字與 schema 的說明字串。

- **矛盾**（寫 08 §11.21 時找到，當時只列進 LG-09）：08 §7.1 與 `checkpoint-metadata.schema.json` 說 `state_sha256` 是「`RunState` 的 JCS hash」；參考驗證器一直以 **run 紀錄**的內容雜湊檢查它（`expectations.py`，不符是 `E-DERIVED`），`sign_examples.py` 也照這條規則寫範例。bundle 裡沒有 `RunState` 這種文件，照字面的規則無從驗證。
- **決定**：規格跟著驗證器。08 §7.1 改為「該 checkpoint 當下 run 紀錄的內容雜湊」，並寫出原本沒寫的一點：bundle 帶的是該 run 最後一個 checkpoint 的中繼資料（對應 `E-CHECKPOINT`）。schema 的兩處說明同步；約束（`sha256` 格式）沒有動。反過來做得新增一種 `RunState` 文件與全套範例，而它與 run 紀錄幾乎相同，所以不採。
- **03 §5.1 另一句寫反了**：「run 紀錄是 RunState 的子集」。實際上示意類別的 79 個欄位都在 `run.schema.json` 裡，run 紀錄另有 3 個欄位（`owasp_llm_version`、`pr_origin`、`w4_manual_requirements`）示意類別沒有。改為「run 紀錄是 RunState 的持久化形式，欄位以 `run.schema.json` 為準」，示意類別補上這 3 個欄位，並寫明後果：RunState 不得有 run 紀錄以外、又會影響續跑的欄位（那樣的欄位不在雜湊保護之內）。
- 08 §11.21 的 LG-09 拿掉「要在本案例定案定義」，保留它要實測的事。
- 新增 `tests/test_state_sha256.py`（9 個測試）與突變清單 `tests/mutations/state_sha256.json`。5 個文件測試在修改前失敗；4 個行為測試修改前後都通過，用來釘住現有行為（改 run 紀錄而不更新 checkpoint → `E-DERIVED`），確認沒有因為改文字而放寬。其中一個測試要求示意類別的欄位集合等於 `run.schema.json` 的屬性集合。
- 受影響的既有測試：`test_langgraph_spike.py` 中 LG-09 的斷言改為新的文字；`langgraph_spike.json` 有一個突變（刪掉「兩者要統一」那句的出處）隨矛盾解決而過時，改為刪掉 LG-09 指向 §7.1 定案的那一句。

## LangGraph 相容性 spike 的規格（2026-11-22 內部審查的發現 D3；09 BL-79）

CONTRIBUTING 第 2 類。`rule_version` 不變，沒有新增錯誤碼，validator、schema 與範例都沒有改。**只有規格文字；spike 沒有執行，沒有安裝或執行過 LangGraph，也沒有查閱它的文件，所以沒有新增任何關於 LangGraph 行為的斷言。**

- **重驗結果**（BL-79 原本依審查代理的回報寫成，未對原文核對）：
  - 「權威帳本、kill switch、關卡都在圖外」成立（03 §5.8、08 §7.1），而且這些規則幾乎都是 [H]。
  - (a)「不一致時以誰為準」部分成立：優先順序散在各處，缺的是恢復流程。
  - (b)「`interrupt`／`Command(resume)` 與圖外關卡服務」部分成立：重新執行節點有 [V] 證據；未驗證的是圖外如何觀察待處理的 interrupt、metadata 列的原子性、子圖內的關卡、並行寫入。
  - (c)「兩種 saver 的差異」成立，而且文件自相矛盾（下一點）。
  - 另有九項 BL-79 沒有列到的假設（durability、節點執行中 checkpoint、序列化、加密、保留期限刪除、`Send` 分支失敗、當機窗口、遷移、版本實測）。
- **更正一處矛盾**：08 §7.1 與 06 的授權表說 SqliteSaver「只是測試依賴／只用於測試」，但 08 §11.20 與 07 §1.3 把它當成單機 profile 的正式 checkpointer。兩處改為「測試，以及單機 profile」。單機 profile 沒有 PostgreSQL advisory lock 的問題沒有在這次自行解決，列為 spike 的案例 LG-06。
- **新增 08 §11.21**（仿照 §11.7 的 Scope Proxy 原型關卡）：15 個必要案例（LG-01–LG-15），每個都有通過條件與不通過時的後果；8 個決定性案例；恢復流程的方向（圖外紀錄為準，checkpoint 不能反過來覆寫）；決策規則（保留 LangGraph，或改為自寫的狀態機；只在 SqliteSaver 不通過時只改單機 profile；不得以關掉檢查的方式通過）。
- **放進計畫**：08 §10 新增 U-24（未決定時 T-09 不開工）；T-09 的依賴加上 U-24；07 新增出口準則 M1-X11 與 §1.4 的順序列。
- **狀態**：09 BL-79 由「待辦」改為「規格已訂；spike 未執行」，來源欄註明是發現 D3（與同日設計決定的 D3 不同）；findings D3 同步。
- 新增 `tests/test_langgraph_spike.py`（10 個測試；在修改前的文件上 10 個都失敗）與突變清單 `tests/mutations/langgraph_spike.json`（`CAUGHT 26/26`）。這些測試只守住規格文字彼此一致，**不能證明任何案例會通過**。
- 受影響的既有測試：`test_docs_review_2026_11_22.py::test_the_open_design_items_are_on_the_backlog` 改為斷言 BL-79 的新狀態；`test_lite_single_host.py::test_08_specifies_the_profile_and_init` 原本把 §11.20 之後到檔尾都當成該節，現在只取到下一個標題（斷言不變）。

## Binding 表補列五類攻擊面，並更正一句錯話（2026-11-22 內部審查 C7；09 BL-75）

CONTRIBUTING 第 2 類。`rule_version` 不變，沒有新增錯誤碼，`tools.yaml` 不變（沒有新增 adapter）。**只有規格文字；adapter 未實作，無法執行驗證。**

- **更正**：`9d3868c` 在 04 §4.3 加的「這張表沒有涵蓋的類別」寫「下列攻擊面沒有任何一列」。這句話是錯的——A 表原本就有「OAuth／OIDC 流程」與「JWT 處理」兩列，只是各測一件事。那段文字出自審查代理的回報，我當時沒有對原表核對。段落已改為列出「仍然沒有涵蓋什麼」與已有的列名，並在頁面上留下更正說明。
- **擴充兩列**：
  - OAuth／OIDC：除了未登錄的 `redirect_uri`，加上 `state` 被改動、token 交換缺少或帶錯 `code_verifier`、授權碼重放；只用測試帳號。
  - JWT：單一欄位變化加上錯誤簽發者、`alg` 改為 `none`、非對稱改對稱、`kid` 指向不存在的金鑰；需求來源補上 ASVS 5.0 V9（`E:threat_modeling-40`）。
- **新增三列**：
  - A 表「WebSocket／SSE 的連線與訂閱授權」：升級請求的認證與只接收的訂閱；送訊息只能是 G4 核准的 `script_turns`（守 08 §11.7）。adapter 的 websocket 能力仍是候選，Scope Proxy 的支援在 M4。
  - B 表「輸出的渲染外洩」：canary 伺服器沒有收到瀏覽器的請求（`CANARY`）加上 DOM 斷言，兩個都是確定性 oracle。
  - A 表「注入類定點檢查」：固定、少量、不含語句的語法標記，S1，Lite 可執行。綁 `playwright:api` 而不是 `schemathesis:hook`（後者只跑 GET／HEAD）。它只找得到有錯誤訊息或回顯的注入；「Lite 沒有黑箱注入測試」改為「Lite 只有注入類的定點檢查」，並規定 PASS 不得寫成「沒有注入漏洞」。
- **沒有引用未查證的 WSTG ID**：`WSTG-v42-SESS-10`（JWT）不是 v4.2 的項目（`E:threat_modeling-56`），`CLNT-10`、`ATHZ-05` 在 repo 中沒有證據；新列的該欄寫「未對到官方 ID」。
- 新增 `tests/test_binding_table.py`（12 個測試；在 `59f3580` 上 9 個失敗，通過的 3 個是原有列也成立的性質）與突變清單 `tests/mutations/binding_table.json`（`CAUGHT 24/24`）。測試解析六張子表，所以對原有的 79 列也成立：欄數、adapter 已登錄或標為候選、等級不低於 adapter 的 `base_class`、每個 WSTG ID 帶證據標籤。原有的列沒有違反任何一條。
- 受影響的既有測試：`test_docs_review_2026_11_22.py::test_docs04_lists_the_uncovered_attack_surfaces` 改為斷言新的列名與 BL-75 的新狀態；`docs_review_2026_11_22.json` 兩個錨點。

## 四個機制的介面簽名與失敗契約（2026-11-22 內部審查 D1；09 BL-78）

CONTRIBUTING 第 2 類。`rule_version` 不變，沒有新增 validator 錯誤碼（這些是執行期契約，bundle 驗證器看不到）。**只有規格文字與一個 schema 列舉；產品程式不存在，無法執行驗證。**

- **重驗結果**（原本是審查代理回報、未逐條重驗）：fencing token 與 CAS 生命週期「只有敘述」成立；job 帳本與副簽 RPC 部分成立（位置、欄位、重試與冪等原本就有）。待辦列把帳本寫成 Z2，實際在 Z3，已更正。
- **重驗時找到的矛盾**：
  - 08 §11.7 說 `JobAllowlist` 有 `fencing_token` 欄位，§2.3 的類別定義沒有 → 補上欄位。
  - job 帳本的欄位，03 §5.8 寫 `outcome`、08 §7.2 寫「結果 ref」→ 統一為 `result_ref`，兩處列出相同的九個欄位。
  - 08 §7.5 要求「每次撤銷與刪除都寫稽核事件」，事件列舉卻只有 `artifact_stored` → 新增 `artifact_revoked`、`artifact_deleted`（03 §13.2 與 `audit-event.schema.json`）。
  - 新測試另外抓到兩個既有缺口：`NotFound` 被 08 §2.2 引用卻不在 §6.1 例外表；`feedback_recorded` 在 schema 列舉中卻不在 03 §13.2 的表。都已補上。
- **08 §2.3 新增**：`JobLease`、`JobLedgerEntry`、`JobLedger`（`claim`／`renew`／`complete`／`lookup`）；生命週期版的 `ContentStore`（`put` 帶 `run_id`、`producer_node`、`legal_hold`；`get` 帶 `run_id`；`revoke`、`set_legal_hold`；`gc` 回傳 `GcReport`）與 `KekProvider`；`CountersignRequest`、`CountersignResponse`、`AnchorCountersigner`。`ContentStore` 不再「原樣沿用」03 §15 的最小簽名。
- **08 §6.1 新增例外**：`StaleLease`、`JobAlreadyExecuted`、`AnchorRejected`（理由 `chain_mismatch`／`counter_regression`／`unknown_run`／`malformed_request`，不重試）、`ReferenceExpired`、`NotFound`。§6.2 新增副簽單次呼叫逾時。§11.19 寫明傳輸方式（三區走 Z1→Z3 mTLS HTTP JSON API；單機以子行程的 stdin／stdout）。
- **我提議、待確認的值**：副簽逾時 10 秒 [H]；端點路徑 `POST /v1/anchors/countersign`。租約長度與續租間隔刻意不寫數字（由 `toolkit.yaml` 設定，待 M1 實測）。
- 新增 `tests/test_interface_contracts.py`（12 個測試，以 `ast` 解析 08 §2.3 的程式區塊；在 `69ee269` 上全部失敗）與突變清單 `tests/mutations/interface_contracts.json`。
- 受影響的既有測試：`test_docs_review_2026_11_22.py` 中 BL-78 的狀態斷言由「待辦」改為「介面已訂；未實作，數值待實測」，並斷言不得寫成已完成；`docs_review_2026_11_22.json` 一個錨點。

## 其餘發現的處置：對抗子集、單機 profile 的資料等級、三個待辦（2026-11-22 內部審查 A2、A4、A5、B3、D1、D3、D4、D5、E8）

只有文件與待辦，沒有規則或程式變更。

- **B3**：05 §5.1 的語料組成新增「A：對抗子集」（在植入缺陷旁加誘導審查者的內容，量測共模誘導下的自動駁回率），標明**尚未建立**、樣本數未定（09 BL-77）。
- **A4**：08 §11.20 新增「資料等級與可用模型」：未標記仍是 C 級、預設沒有雲端模型可用；`vibecheck init` 不替使用者降級，列出三條路由本人選擇，都不選就不產生委任設定。
- **D1、D3**：記為 09 BL-78（四個機制的介面簽名與失敗契約）、BL-79（LangGraph checkpoint 的 spike）。
- [完整發現清單](docs/evidence/findings-2026-11-22.md)的狀態欄全部更新：41 項中仍標「未處理／不處理」的是 A6（時程）、D1、D3、D4（雙軌是刻意的設計取捨）、D5、E8（`checks.py` 拆分，我判斷現在不做）；其餘為已修或部分處理，各列寫明還缺什麼。A5 經查證部分不成立（`over_cap` 是獨立的決定值）。
- `tests/test_docs_review_2026_11_22.py` 增加 3 個測試、`docs_review_2026_11_22.json` 增加 4 個突變。

## 法務聲明的管轄地涵蓋；證據帳本的查核日期（2026-11-22 內部審查 C3、C5）

CONTRIBUTING 第 2 類。`rule_version` 不變，沒有新增錯誤碼。

- **C3**：`legal_review.jurisdictions` 原本沒有與任何欄位比對；範例寫 `["TW"]`，委任設定卻宣告程式碼送往 US 的供應商。現在必須涵蓋委任設定 `data_transfer` 的 `source_jurisdiction` 與每個 `transfers[].region`（`checks.missing_jurisdictions`，沿用 `E-ROE-TRANSFER`）。範例改為 `["TW", "US"]`，重簽。06 §2.1.1 新增「法務審查至少要看什麼」：每個 `scope` 項目的提問與常見的相關法規——**這是提問清單，不是法律意見，沒有經過律師審閱** [A]。
- **C5**：證據帳本沒有任何日期。`research-findings.json` 新增 `checked_at_default`（2026-09-23，取最早一波研究的日期）；個別條目可帶 `checked_at`；帳本開頭與條目顯示日期。`tools/build_evidence_ledger.py --age-report [--as-of] [--max-age-days]` 列出超過期限（預設 180 天）或沒有日期的條目，只報告、不讓 CI 因日期失敗。07 §3 寫明：閘門以某條證據為依據結案時，該條的查核日期不得超過 180 天。**456 條本身沒有重查**，2026-09-23 當時未確認的 136 個連結也沒有補查。
- **CI**：第一次在 GitHub 上執行的 `mutations` job 有一個分片失敗——`typing_ratchet.json` 的測試需要 mypy，job 只裝了 `requirements.lock`，測試被跳過，突變判為 VERIFY。兩個突變 job 改為也安裝 `requirements-dev.txt`，並加測試鎖住。其餘三個分片與 `lint`（含 mypy）在那一輪通過。
- 新增 `tests/test_jurisdictions_and_evidence_age.py`（12 個測試；在 `307c50c` 上全部失敗）與突變清單 `tests/mutations/jurisdictions_and_evidence_age.json`（`CAUGHT 17/17`）；`test_ci_supply_chain.py` 再加 1 個測試、`ci_supply_chain.json` 再加 1 個突變。

## 修正上一筆造成的 CI 失敗；型別檢查棘輪；簽章文件互斥性的測試（2026-11-22 內部審查 E7、E11）

不是規格變更。

- **我造成的 CI 失敗與修正**：上一筆（`1fa4529`）把 CI 改為 `--require-hashes` 後，`validate` 的 ubuntu／py3.11 與兩個 Windows 組合、以及 `lint` 都在安裝步驟失敗。原因：這個模式下 pip 拒絕任何沒有釘住的相依，而 `referencing` 在 Python 3.13 以下需要 `typing_extensions`、`pytest` 在 Windows 需要 `colorama`、`pytest-xdist` 需要 `pytest`；鎖檔是在 Linux／py3.13 上以 `pip freeze` 產生的，沒有這些。我當時的本機驗證是在已經裝好套件的環境做 `--dry-run`，所以沒有發現——那不是有效的驗證。
  - 修正：`requirements.lock` 補上 `typing_extensions`、`colorama`；`lint` job 先裝 `requirements.lock` 再裝開發工具；`requirements-dev.txt` 註明它依賴前者。
  - 防止再犯：`tools/lock_hashes.py --closure` 從索引讀每個釘選版本的 `Requires-Dist`，對 CI 的四個環境（py3.11／3.13 × linux／win32）求值，回報沒有被釘住或版本不在範圍內的相依。對上一筆的鎖檔執行，回報的正是 CI 上失敗的那四項；對修正後的檔案回報 0 項。另在全新的虛擬環境實際安裝成功（Linux／py3.13）。Windows 與 py3.11 的實際安裝只能由 CI 驗證。
- **E7 型別檢查**：`mypy tools/vchlib` 原本有 226 個錯誤、沒有任何地方執行它。修掉 `bundle`、`cli`、`context`、`evidence`、`safety` 的 10 個（只改型別標註，不改行為）；`pyproject.toml` 加 `[tool.mypy]`，其餘 216 個錯誤所在的 5 個模組列為 `ignore_errors`。`python -m mypy` 必須通過（CI `lint` job）；豁免清單只能縮小（`tests/test_typing_ratchet.py`）。mypy 與其相依套件加入 `requirements-dev.txt`（含 hash）。
- **E11 簽章領域標籤**：沒有改簽章格式（記為 09 BL-76）。新增 `tests/test_signature_domains.py`，檢查原本只是論述的緩解條件：六種簽章文件都是封閉物件且必填 `signatures`；任兩種之間至少有一個必填欄位對方不允許（30 組逐對檢查）；範例互不通過對方的 schema；稽核事件不是任何一種簽章文件。這些性質在修改前就成立（41 個測試中只有檢查待辦列的 1 個原本失敗）——這是替既有的假設補上測試，不是修正缺陷。
- 測試與突變：`test_ci_supply_chain.py` 增加 2 個測試（共 12 個）、`ci_supply_chain.json` 增加 7 個突變（共 26 個）；新增 `typing_ratchet.json`（6 個）與 `signature_domains.json`（4 個）。

## 鎖檔 hash 與 CI 執行突變清單（2026-11-22 內部審查 E9、E10；09 BL-57）

不是規格變更（CI 與開發工具）。

- **E9**：`requirements.lock` 與 `requirements-dev.txt` 原本只釘版本。新增 `tools/lock_hashes.py`：向索引的 JSON API 取每個釘選版本所有檔案（各平台 wheel 與 sdist）的 sha256 寫入 `--hash` 行；`--check` 離線確認每個釘選都有 hash。CI 的每個 `pip install -r` 都加 `--require-hashes`。（當時的本機驗證無效，CI 失敗，見上一節。）digest 取自產生當下的索引：能防「同版本被換檔」，不能證明檔案無害。
- **E10**：CI 原本只做 `--anchors-only`，從不執行突變。新增 `tools/changed_mutation_lists.py` 與 `validate.yml` 的 `mutations` job：pull request 執行它新增或改動的清單，以及測試檔有改動的清單（4 個分片平行）。新增 `.github/workflows/mutations.yml`：每週一與手動觸發時執行全部清單。分支名稱經環境變數傳入 shell，不直接內插。
- 新增 `tests/test_ci_supply_chain.py`（10 個測試；在 `9d3868c` 上 4 個失敗、6 個因工具不存在而錯誤）與突變清單 `tests/mutations/ci_supply_chain.json`（`CAUGHT 19/19`）。
- 既有測試：`test_v07_r8_process.py::test_the_lock_pins_every_direct_dependency` 解析鎖檔時去掉行尾的續行符號（斷言不變）。
- **尚未驗證**：新的 `mutations` job 與每週 workflow 沒有在 GitHub 上跑過；本 PR 會是第一次（31 份清單，4 個分片）。

## 保留切分只用一次、三條新限制與其他文件修正（2026-11-22 內部審查 B8、B9、C7、C8、C9、D2）

CONTRIBUTING 第 2 類。`rule_version` 不變，沒有新增錯誤碼。06 §3 的限制由 48 條變為 51 條。

- **B9 保留切分只用一次**：05 的 M-6 原本要求「超出範圍時要有記錄在案的門檻調整，才算通過」，等於在保留切分上調參，與 §5.7 矛盾。現在超出範圍就是不通過；調整只能在校準切分上以新版本進行。`calibration.yaml` 新增必填的 `preregistration.holdout_prior_unblindings` 與推導欄位 `primary_hypothesis.confirmatory`；重複使用的保留切分上，`confirmatory` 為 false、`outcome` 一律 `not_shown`（`checks.hypothesis_problems`，沿用 `E-CAL-HYPOTHESIS`）。範例重算 `doc_sha256` 與 `config_pins.calibration`，重簽。validator 無法查證登記的次數是否屬實。
- **B8**：05 §5.3 寫明 precision 型指標只對語料的缺陷密度成立，要同時報告每個缺陷的 recall 與每個應用的誤報數。
- **C8**：06 §1.2.1 寫明注入自測的檢定力——每個向量 3 個樣本時「0 次失敗」的 95% 上界是 63%，24 個合計是 11.7%，對單一向量宣稱 ≤ 5% 需要 59 個樣本；ST-5 偵測不到 10 個百分點的差距；沒有適應性攻擊者。自測定位為回歸用的煙霧測試，不得引用為抗注入的證據。
- **C9**：06 §3 新增 #49（報告不是滲透測試報告或合規證明）、#50（不偵測蓄意植入的後門）、#51（無法驗證 staging 等同正式環境）；分類表、README、00 的條數同步。
- **C7**：04 §4.3 新增「這張表沒有涵蓋的類別」（WebSocket／SSE、OAuth／OIDC、JWT 驗證細節、LLM 輸出的渲染外洩、Lite 的黑箱注入）與處理方式；補列的工作記為 09 BL-75。
- **D2**：03 §8 原本寫「token 預算由 LiteLLM proxy 追蹤」，與 08「只有 `gateway` 模組 import `litellm`」不一致；改為函式庫方式並寫明理由。另寫明 LiteLLM 的版本尚未選定，選定前不能宣稱已鎖版本。
- 新增 `tests/test_docs_review_2026_11_22.py`（12 個測試；在 `67463cf` 上全部失敗）與突變清單 `tests/mutations/docs_review_2026_11_22.json`（`CAUGHT 21/21`）。
- 受影響的既有測試：限制條數的斷言 48 → 51（`test_v07_r14_docs.py`）；`r14_docs.json` 一個錨點、`doc_consistency.json` 兩個錨點。沒有放寬斷言。

## ZDR 宣告逐模型且有期限；CNAME 指向共享平台的自訂網域（2026-11-22 內部審查 C6、C4）

CONTRIBUTING 第 2 類（審查核實成立的缺陷：兩處都是 validator 只憑一個宣告值放行）。`rule_version` 不變，沒有新增錯誤碼。

- **C6 ZDR**
  - 原本：`providers[].zdr: confirmed` 加 `dpa_signed: true` 就能讓雲端模型收 C 級資料；沒有日期、涵蓋範圍與到期日。06 §4 寫「取得逐模型書面確認前 GPT-6 不收 C 級資料」，但資料模型表達不了「逐模型」。
  - 現在：`providers[]` 新增必填欄位 `zdr_models`、`zdr_confirmed_at`、`zdr_expires_at`。能收 C 級資料的雲端模型另需 `zdr_evidence_ref` 不為空、自己列在 `zdr_models`、確認時間 ≤ `issued_at`、到期時間 ≥ `validity.not_after`（`checks.zdr_problems`，沿用 `E-ENG-PROVIDER`）。
  - 範例委任設定補上三個欄位（虛構的委任，假設已取得確認），重簽、重建變體。
- **C4 共享平台**
  - 原本：共享平台只比對目標主機名稱；自訂網域以 CNAME 指向 `acme.vercel.app` 時被當成一般網域，以 DNS TXT 通過、也不要求平台政策。
  - 現在：`run.ownership_results[]` 新增必填欄位 `cname_chain`（B0 解析到的 CNAME 名稱）。`ok: true` 的結果若鏈上有名稱在共享平台清單中，ROE 必須以該平台的 `platform_project` 證明並有 `platform_policies`（`checks.cname_platform_problems`，沿用 `E-ROE-PLATFORM`）。
  - 仍認不出：A／ALIAS 記錄直接指向平台 IP、CNAME 指向不在清單中的平台別名網域（例如 `cname.vercel-dns.com`）。寫入 08 §11.9 與 06 §3 第 37 條。
- 文件：08 §11.9、§11.14；06 §3 #37、§4；錯誤碼表。
- 新增 `tests/test_zdr_and_cname.py`（24 個測試；在 `00478dc` 上 22 個失敗，通過的 2 個是「未確認仍先被原規則擋下」與「nvidia 不需要確認」，原本就成立）與突變清單 `tests/mutations/zdr_and_cname.json`（`CAUGHT 22/22`）。
- 沒有放寬任何檢查；邊界值（確認於簽發當下、到期於委任結束當下）與一般的 CNAME 鏈有「仍然通過」的測試。

## Lite 的單機部署 profile 與 `vibecheck init` 規格（09 BL-70；使用者決定 D10）

CONTRIBUTING 第 3 類。`rule_version` 不變。新增錯誤碼 `E-ENG-DEPLOYMENT`、`E-REPORT-ANCHOR`。記在 [2026-11-22 審查紀錄](docs/evidence/review-2026-11-22.md) §3。六項部署決定是使用者授權下由實作者決定的，列在審查紀錄供確認。

- **原本**：第十四輪審查指出 MVP-0 的預設入口（Lite）照三區部署的規格無法在一台開發機上啟動，當時決定「MVP-0 實作計畫時再訂」；`vibecheck init` 只有一列「規格待訂」。
- **現在**：
  - 委任設定新增選用欄位 `deployment_profile`（`three_zone` 預設／`single_host`）。`single_host` 只能與 `assurance_profile: lite`、已確認的 `role_consolidation` 並用，而且只做白箱（bundle 不得有 G0b／G3／G4／G5 紀錄）：`checks.deployment_problems`（`E-ENG-DEPLOYMENT`）。
  - D10：單機 profile 的錨點是本機錨點（副簽程式與 Run Controller 同一個 OS 使用者；格式不變）。報告清單新增必填欄位 `audit_anchor`（`countersigned`／`local`），依 `deployment_profile` 推導（`E-REPORT-ANCHOR`）。Team／Full 的 Z3 副簽規則沒有變。
  - 08 新增 §11.20：八項部署規定（金鑰、存放、錨點、報告標示、Z2、checkpointer、套件存在性、模型呼叫）、`vibecheck init` 的六個步驟、確定性最小切片（MVP-0a：W0＋W1＋SARIF，沒有 LLM 呼叫）、信任界線。08 §4.2 的 `init` 列、§10 U-05／U-07、§11.19、報告首頁同步。
  - 07 §1.3：「待訂」改為六項決定的表；註明尚未實作、各平台相容性未實測。README、00、02 §1.7、03 schema 表、09 BL-70（狀態改為「規格已訂…未實作」）同步。
- 範例：`report-manifest.example.json` 加 `audit_anchor: countersigned`；重簽、重建變體。範例委任設定沒有動（省略即 `three_zone`）。
- 新增 `tests/test_lite_single_host.py`（16 個測試；在 `e2ee36f` 上 14 個失敗，通過的 2 個是「三區部署的錨點仍需 Z3 副簽」與其對照，原本就成立）與突變清單 `tests/mutations/lite_single_host.json`（`CAUGHT 24/24`）。
- 受影響的既有測試（沒有放寬斷言）：`test_v07_r14_docs.py` 中鎖住「待訂」字樣的三個測試改為斷言「已訂定」並且舊字樣不再出現；`r14_docs.json` 三個錨點、`r11_contracts.json` 一個錨點。
- **限制**：這是規格與兩條 validator 規則；CLI、單機部署與一份完整簽章的單機範例都還沒有。

## 裁決規則 `05-v0.17`：LLM 撰寫的 W4 oracle 由人在 G3 逐項核准（使用者決定 D3）

CONTRIBUTING 第 3 類。問題、選項與理由記在 [2026-11-22 審查紀錄](docs/evidence/review-2026-11-22.md) §3。新增錯誤碼 `E-GATE-ORACLE`。

- **原本**（`05-v0.15`／`05-v0.16`）：叢集經 G2 `accept` 之後，LLM 撰寫的 W4 測試算事先登記，它的重現 FAIL 是 `E_proof`（`CONFIRMED_EXECUTABLE`）。G2 在 W4 之前：接受叢集的人沒有讀過當時還不存在的 oracle。
- **現在**：事先登記的入口是 G3 紀錄的 `oracle_approvals[]`（`testcase_id`、`testcase_sha256`、`decision`），隨紀錄簽章。
  - `derive.w4_oracle_approved`：該 run 最新一筆非 EXPIRED 的 G3 紀錄中提到這個測試的項目是 `accept`，而且 `testcase_sha256` 等於測試案例現在的 approval hash（核准後改過就不成立）。
  - 只對 G3 之後的裁決版本生效：`W3_adjudicate`／`G2_apply`／`W4_readjudicate` 的版本不能使用（`derive.PRE_ORACLE_REVIEW_PHASES`，與 R13 的 `verdict.PRE_G3_PHASES` 是同一份清單）；`classify_result`、`preregistered`、`result_oracle_unreviewed` 多一個 `phase` 參數，`verdict.py` 的四個呼叫點傳入裁決版本的階段。
  - `derive.g2_accepted` 移除：G2 的決定不再影響任何測試證據的分類（05 §4.2「G2 的 accept…不是規則輸入」不再有例外）。
  - 程式產生 oracle 的測試（`local_rls`／`fake_model`）不受影響：不需要核准，仍需要兩種對照都 PASS。
- validator：`checks.oracle_approval_problems`（`E-GATE-ORACLE`）——只有 G3 紀錄能帶；每項指向同一 run 的 W4 測試案例、不重複、不是程式產生 oracle 的測試；`accept` 的雜湊必須相符。
- `gate-record.schema.json`：選用欄位 `oracle_approvals`。
- `RULE_VERSION` 升為 `05-v0.17`；全部裁決與 run 範例的 `rule_version` 更新，重簽範例、重建變體。**範例的裁決狀態都沒變**（範例的 W4 測試是 `local_rls`）。
- 沒有 G3 的 run（只做白箱）：LLM 撰寫的 W4 FAIL 維持 `E_fail_u`（最高 `LIKELY`，加註 `oracle_unreviewed`）。
- 文件：00、02 W4、03 §6（GateRecord）與 schema 表、05 §4.2（事先登記 (b)、R12、G2 那一句、邊界情況表、規則版本）、06 §3 #45、08、schemas README。
- 新增 `tests/test_w4_oracle_approval.py`（24 個測試；在 `ec6409c` 的程式上 21 個失敗，通過的 3 個是「程式產生的 oracle 不需核准」「仍需兩種對照」「對照沒過仍不是證明」，原本就成立）與突變清單 `tests/mutations/w4_oracle_approval.json`（`CAUGHT 26/26`）。
- 受新語意影響而更新的既有測試（沒有放寬斷言）：
  - `test_v07_r14_verdict.py::test_g2_acceptance_promotes_an_llm_written_w4_fail` 改為 `test_a_g3_oracle_approval_promotes_an_llm_written_w4_fail`：先斷言只有 G2 接受時是 `E_fail_u`，再斷言 G3 核准後是 `E_proof`。
  - `test_doc_consistency.py::test_docs05_g2_accept_exception_is_stated` 改為 `test_docs05_g2_accept_is_not_a_rule_input`；邊界情況表的斷言由「G2 `accept`」改為「G3 `oracle_approvals`」。
  - 規則版本的斷言 18 處（`05-v0.16` → `05-v0.17`）。
  - 突變清單的錨點：7 份清單的 `RULE_VERSION`、`r9_verdict.json`／`r11_verdict.json`／`r14_verdict.json` 中 `preregistered(...)` 的呼叫、`doc_consistency.json` 的 2 項、`r9_examples.json` 與 `r10_docs.json` 的版本字樣。

## 無法證明唯讀的 GET／HEAD 視為寫入（使用者決定 D5）

CONTRIBUTING 第 3 類。安全等級規則的變更，`rule_version` 不變，沒有新增錯誤碼。記在 [2026-11-22 審查紀錄](docs/evidence/review-2026-11-22.md) §3。

- **原本**：GET／HEAD 預設是讀取（S0、不必綁種子、不必 G5），只有列在 seed manifest `state_changing_reads` 的才是寫入。AI 生成的應用最不遵守 HTTP 語意（`GET /api/x/delete?id=`、`GET /logout`），所以安全等級取決於這份宣告完不完整。
- **現在**：GET／HEAD 只有在「W0 inventory 有這個端點而且 `writes` 為 false」（`checks.proven_reads`）或「seed manifest 的 `read_only_endpoints` 宣告了它」時才是讀取（`safety.read_is_proven`）；其餘視為寫入——要綁種子、至少 S1，綁不了種子就是 S3。HEAD 可由同一路徑的 GET 證明；OPTIONS 仍是讀取；宣告為 `state_changing_reads` 的仍是寫入。
- `safety.is_mutation`、`mutation_scope_problems`、`compute_safety_class`、`allowlist_match` 多一個 `proven_reads` 參數；沒有傳就是「沒有任何證明」。`path_shape` 移到 `safety`，`checks.path_shape` 指向同一個函式。
- `seed-manifest.schema.json`：`read_only_endpoints[].method` 開放 GET／HEAD。W0 判定會寫入的端點列在這裡仍是 `E-SEED-SIDE-EFFECT`。
- 範例 `seed-manifest.yaml` 宣告兩個 inventory 不認得的 GET（對話訊息的取回、我方的 canary 紀錄）；ROE 的 `seed_manifest_sha256` 更新，重簽範例、重建變體。**範例測試案例的安全等級都沒變。**
- 文件：04 §5 的程式清單；06 §3 新增 #48（共 48 條）：這條規則仍依賴抽取器與宣告的正確性，而且 LLM／agent 測試在伺服器端的副作用請求層看不到。
- 新增 `tests/test_get_read_proof.py`（17 個測試；在 `cdcc9c5` 的程式上 15 個失敗，通過的 2 個是「OPTIONS 不需要證明」與「W0 說會寫入的宣告被拒絕」，原本就成立）與突變清單 `tests/mutations/get_read_proof.json`（`CAUGHT 16/16`）。
- 受新語意影響而更新的既有測試（沒有放寬斷言）：
  - 以範例計算安全等級或寫入範圍的 3 個測試輔助函式改為傳入 inventory 的證明（`conftest.proven_reads`），與 validator 的呼叫方式相同。
  - `test_v04_write_scope.py`：未宣告、未證明的 GET 原本斷言是 S0，現在是 S3。
  - `test_v05_round6_lowprio.py`、`test_safety_hardening.py`：GET 的讀取案例改為帶證明。
  - 限制條數 47 → 48；`safety_hardening.json`、`doc_consistency.json`、`r14_docs.json` 各一個錨點。

## 投票分支標為未啟用、Lite 的確認標示、校準主要假設改為端到端對照（使用者決定 D1／D7／D9）

CONTRIBUTING 第 3 類。`rule_version` 不變（沒有改裁決規則），沒有新增錯誤碼。記在 [2026-11-22 審查紀錄](docs/evidence/review-2026-11-22.md) §3。

- **D1 投票分支標為「校準證明可行前未啟用」**：05 §5.1 新增可行性表，由該節自己的語料目標數換算（目標正例 × 250／610）。以最低目標數，最大的桶在校準切分約 37 個正例，可行門檻要 40 個經投票確認的叢集，沒有任何一個桶可行。規則與程式保留；05 §4.3 開頭標示啟用狀態。回報者與驗證者的不對稱（D8）只在投票分支啟用時有影響，隨同暫緩。
- **D7 Lite 報告的確認標示**：`CONFIRMED_EXECUTABLE` 寫成「自我核准的可執行證明」，首頁說明存取矩陣（G1）與 oracle（G4）由同一人核准（02 §1.7、08 報告首頁）。文件規定；報告產生器尚未實作。
- **D9 主要假設改為 ④ 對 ④′**：原本比的是「≥ 2 個家族都回報」對「同一模型 3 次取樣中 ≥ 2 次回報」，但管線不用這條接受規則（單一家族回報的叢集仍是 `UNCORROBORATED`、成為種子威脅），結果卻會切換預設策略。現在比完整管線（arm 4）與「單一最佳模型取樣 3 次＋同樣的工具佐證與可執行驗證」（新 arm 4s），差異只來自多家族；③ 對 ② 降為次要分析。
  - `calibration.schema.json`：`preregistration.primary_comparison`（必填）、arm `4s`、`primary_hypothesis.comparator` 只允許 `4s`。
  - validator：`checks.primary_comparison_problems`（`E-CAL-ARMS`：兩組都在 `arms` 中，比較基準用 arm 1 的模型、取樣 3 次、與實驗組同一個 `acceptance_rule`、都不是 exploratory）；`hypothesis_problems` 檢查結果的 `comparator` 等於登記的（`E-CAL-HYPOTHESIS`）。
  - 範例 `calibration.yaml`：新增 arm 4s 與 `primary_comparison`，`comparator` 由 `2a` 改為 `4s`；`doc_sha256`、委任的 `config_pins.calibration` 重算，重簽範例、重建變體。範例的數字（Δ、CI）沒有重新模擬，是示意資料。
- 新增 `tests/test_decisions_d1_d7_d9.py`（14 個測試，在 `4da5735` 上全部失敗）與突變清單 `tests/mutations/decisions_d1_d7_d9.json`（`CAUGHT 19/19`）。

## 審查的完整發現與設計決策提案進版控

2026-11-22 內部審查的兩份工作文件原本只在不進版控的 `scratch/`，使用者決定保存：
- `docs/evidence/findings-2026-11-22.md`：全部 41 項發現、證據等級（實測／已讀／代理／推測）與處理狀態，含尚未處理的項目。
- `docs/evidence/design-decisions-2026-11-22.md`：10 項設計取捨的問題、選項、代價與建議；D2、D4、D6 已實作，其餘尚未。
- 兩份都不是規格；審查紀錄與 README 的審查紀錄清單加上連結。內容更新到 `05-v0.16` 的狀態。

## 裁決規則 `05-v0.16`：高嚴重度不自動駁回、分析者不否決、沒有正對照的 PASS 另立類別（使用者決定）

CONTRIBUTING 第 3 類「審查核實成立、經使用者決定的設計變更」。問題、選項與理由記在 [2026-11-22 審查紀錄](docs/evidence/review-2026-11-22.md) §2。沒有新增錯誤碼。**沒有任何範例的裁決狀態改變**：範例中沒有 `REJECTED` 的裁決，也沒有分析者不同意的結果。

### D2 高嚴重度的叢集不由規則駁回（使用者決定）
- R0（成員的證據沒有任何一項接地）與 R4 第 8 列（單一家族回報、反駁分數過 θ_reject）原本直接判 `REJECTED`，不經人。受測 repo 是攻擊者可控的輸入，所有驗證者讀同一份程式碼；LLM 也常改寫片段而不是逐字引用。
- 現在 rubric 嚴重度為 critical／high 的叢集（`derive.rubric_severity`，由程式依 inventory 計算）：R0 → `DISPUTED`（決策表新增第 17 列，不算暫定裁決）；R4 第 8 列落到第 9 列 `DISPUTED`；Lane A（R9）給 `UNCORROBORATED`。G2 的駁回（R10）是人的決定，不變。
- `adjudicate.Inputs.high_severity`、`verdict.high_severity`。

### D4 結果分析者不同意時，事先登記的結果分類不變（使用者決定；推翻第十輪）
- 第十輪（`05-v0.9`）讓合格分析者的不同意一律把結果降為 `E_inc`，理由只是當時程式與 05 的文字不一致。分析者讀的是受測應用的輸出，可被誘導去否決 G4 核准、重播成立的確定性 FAIL。
- 現在解讀已事先登記的結果保留類別，裁決加註 `analyst_disagrees`（R12，列入 B6 人工複核）；未事先登記的結果仍是 `E_inc`。
- `derive.classify_result`、`derive.ANALYST_DISAGREES`、`adjudicate.Inputs.analyst_disagrees`、`verdict.analyst_disagrees`；`verdict.schema.json` 的註記列舉加 `analyst_disagrees`。

### D6 沒有正對照的合格 PASS 是 `E_pass_weak`（使用者決定）
- 沒有 PASS 的 `oracle_can_fail` 對照時，oracle 沒有被證明測得到違反；它若讀受測應用自己寫的紀錄，有漏洞的路徑沒寫紀錄也會 PASS。R11 原本就區分兩者，但類別名稱相同，範例還附「上界 4.9%」。
- 新類別 `E_pass_weak`：R11 只加註 `test_not_reproduced`，不把確認改成 `DISPUTED`；R14（`FIXED`）不接受它。`Inputs.pass_positive` 移除，改由類別表達（行為與 `05-v0.15` 相同）。
- 測試證據沒有 `E_pass` 時，`test_not_reproduced` 的理由不得陳述統計上界（`E-VERDICT-ANNOTATIONS`；樣式檢查，擋不住換句話說，列為 06 §3 #47）。
- 範例：`verdict.k-011-b5`、`verdict.k-202-b5` 的類別改為 `E_pass_weak`；`k-011-b5` 的註記理由拿掉 `p_u≈0.049`。04 §4.4 與範例 B 改為「沒有正對照時不陳述上界」。

### 連帶
- `RULE_VERSION` 升為 `05-v0.16`；全部裁決與 run 範例的 `rule_version` 更新，`sign_examples.py` 重算到穩定、`build_variants.py` 重建變體。
- 文件：05 §4.2 的規則表（R0、R4、R9、R11、R12）、測試證據分類表與規則版本歷程；04 §4.4、§6.2；02 B5；03、08 的規則版本與 `AdjudicationInputs` 欄位清單；06 §3 新增 #47（共 47 條）；README 術語表；新增審查紀錄 `docs/evidence/review-2026-11-22.md`。
- 新增 `tests/test_rule_v016.py`（24 個測試）：在實作前的 `0a699a9` 上 22 個失敗，通過的 2 個是「沒有收緊過頭」類。
- 新增突變清單 `tests/mutations/rule_v016.json`：26 個突變，`CAUGHT 26/26`。第一次執行有 2 個 MISSED（第 17 列的暫定性測試在範例上本來就恆為假；PASS 路徑的「未事先登記仍是 `E_inc`」沒有測到），測試已補強。
- 受新語意影響而更新的既有測試（沒有放寬斷言）：
  - 規則版本的斷言 18 處（`05-v0.15` → `05-v0.16`）。
  - `pass_positive` 的用法 14 處（5 個檔）：有正對照的保留 `E_pass`，沒有的改為 `E_pass_weak`。
  - 讀範例 PASS 類別的斷言 5 處（`E_pass` → `E_pass_weak`）。
  - `test_v07_r10_verdict.py` 的兩個「分析者不同意即 `E_inc`」測試改為新語意（保留類別、理由帶標記）。
  - `test_v03_datamodel.py` 的 R0 測試：範例的 K-015 是 critical，現在是 `DISPUTED`；另以一般嚴重度確認仍是 `REJECTED`。
  - `test_v07_r11_docs.py`、`test_v07_r14_docs.py`：README 狀態列與限制條數。
  - 突變錨點：7 份清單的 `RULE_VERSION` 行；`r10_verdict.json`（分析者不同意的突變改為拿掉標記）、`r12_verdict.json`（非暫定的列號清單加上 17）、`r14_verdict.json`（schema 列舉）、`r14_docs.json`（條數）。

## 校準門檻必須達得到（2026-11-22 內部審查）

CONTRIBUTING 第 2 類「內部審查核實成立的缺陷」。`rule_version` 不變（這是校準資料的檢查，不是裁決規則），沒有新增錯誤碼。
- **缺陷**：`calibration.yaml` 的 `authz` 桶宣稱 `theta_confirm` 2.5 可行、有 46 個叢集經投票分支確認，但該桶的支持權重是 nvidia 1.1055、anthropic 1.0552、openai 0。S 是每個獨立觀察取一票再相加，上限只有 2.1607，沒有任何一組票達得到 2.5。05 §5.7 規定格點到 S_max 為止，validator 卻只檢查「高於任一單票」。
- **validator**：`checks.theta_problems` 多一項檢查——桶門檻不得超過 S_max（新函式 `checks.bucket_score_max`：同一獨立觀察取該邊最大的權重，再跨觀察相加；`theta_confirm` 看 support、`theta_reject` 看 refute）。`g_calibration` 傳入 `Index.independence_key`，與裁決計分用同一套分組。錯誤碼沿用 `E-CAL-THETA`。
- **範例**（使用者決定：降低門檻，不調高權重——K-014 等範例以「`gpt_oss_self` 在 `authz` 的權重為 0」示範多樣性不足）：`theta_confirm` 的彙總值與 `authz` 桶由 2.5 改為 2.1（高於任一單票 1.1055，不超過 2.1607）。3 個裁決範例的 `rule_trace` 文字 `theta_confirm=2.5` 改為 2.1；`engagement.yaml` 的 `config_pins.calibration` 更新；`sign_examples.py` 重算到穩定、`build_variants.py` 重建變體。沒有任何範例的分數落在 2.1 與 2.5 之間，所有裁決狀態不變。
- **文件**：05 §5.7 的「格點」寫明 S_max 的算法與檢查；§4.2 的軌跡範例同步；`docs/schemas/README.md` 的 `E-CAL-THETA` 說明補上這一項。
- 新增 `tests/test_calibration_theta_reach.py`（12 個測試）：在修正前的 `19750af` 上 11 個全部失敗（第 12 個是後來為突變檢查補的）。
- 新增突變清單 `tests/mutations/calibration_theta_reach.json`：7 個突變，`CAUGHT 7/7`。第一次執行有 1 個 MISSED（沒有測試確認 validator 呼叫時有傳入獨立觀察的分組），已補測試。
- 受影響的既有測試：`tests/test_v06_r7_calibration.py` 讀範例門檻的 3 個斷言 2.5 改 2.1；`tests/mutations/bl01_trace_text.json` 的一個錨點跟著軌跡文字更新。沒有放寬斷言。

## CI 與工程衛生（非規格變更）

2026-11-22 內部程式碼審查：單一 CI job 要 16–36 分鐘，PR 分支每次推送跑兩輪，repo 沒有 linter 與覆蓋率量測。不改 validator 規則、錯誤碼、schema 與範例。
- **測試平行化**：CI 以 `python -m pytest -q -n auto tests` 執行。本機 4 核實測 2059 個測試由 22 分 06 秒降到 5 分 33 秒。測試原本就互相獨立（每個測試拿 `base_bundle.clone()`，寫檔都在 `tmp_path`），不需要改測試。
- **CI 觸發**：`push` 只限 `main`，PR 分支由 `pull_request` 觸發（原本兩者同時觸發，同一個 commit 跑兩輪）；加上 `concurrency`，新的推送取消進行中的舊一輪。
- **`lint` 與 `coverage` 兩個 job**（Ubuntu × Python 3.13）：`lint` 只跑 `ruff check tools tests`，一分鐘內有結果；`coverage` 輸出 `tools/vchlib` 的覆蓋率報告（只輸出，不設門檻）。兩者原本合在一個 job，以預設的追蹤方式量覆蓋率，在 CI 上要 34 分鐘，成為最慢的一環；`coverage` 改設 `COVERAGE_CORE=sysmon`（coverage.py 在 Python 3.12 以上的 `sys.monitoring` 核心），本機 5 分 36 秒，與不量覆蓋率的 5 分 33 秒相當，報告的數字相同。本機實測整體 97%（7022 行中 209 行未執行；最低的是 `cli.py` 83%、`yamlstrict.py` 85%、`llm_schema.py` 89%）。
- **ruff 設定**（`pyproject.toml`）：只啟用語法錯誤與 pyflakes（`E9`、`F`），不做排版也不用 formatter，避免大量格式變動移動突變錨點。第一次執行有 25 個發現：22 個未使用的 import 與 1 個未使用的變數已移除（都在測試與 `build_variants.py`）；`checks.py` 的 2 個（迴圈變數 `field` 遮蔽 import、未使用的 `w_status`）是良性寫法，以 `per-file-ignores` 標註，不動 validator 的程式行。
- **新檔 `requirements-dev.txt`**（`pytest-xdist`、`execnet`、`pytest-cov`、`coverage`、`ruff`，釘住版本）與 `pyproject.toml` 的 `dev` 選用相依。刻意不放進 `requirements.txt`：validator 會以 `licenses.yaml` 核對其中每個套件（`E-LIC-MISSING`），而 `licenses.yaml` 被簽章的委任設定釘住，放進去就要重簽所有範例。
- README 的測試數量與時間（原寫 1925 個、8–15 分鐘）更新；CONTRIBUTING 補上平行執行與 lint。
- 沒做：mypy（`tools/vchlib` 目前 219 個錯誤）、CI 中的完整突變檢查、`requirements.lock` 的 hash（BL-57）。

## Scope Proxy 參考實作補強（2026-11-22 內部程式碼審查）

CONTRIBUTING 第 2 類「內部審查核實成立的缺陷」：以繞過輸入實測 `vchlib/safety.py`（產品的 Scope Proxy 要移植的參考實作）。沒有新增錯誤碼，schema、範例與 `rule_version` 都不變；`validate_schemas.py` 與 `build_variants.py --check` 的結果相同。
- **位址**：`ip_problem("::7f00:1")`（即 `::127.0.0.1`）、`("::a9fe:a9fe")`（即 `::169.254.169.254`）與 `("192.88.99.1")` 回傳「允許」，因為 Python 的 `is_global` 對它們是 True。`DENIED_NETWORKS` 加上 IPv4-compatible（`::/96`）與已廢止的 6to4 中繼任播（`192.88.99.0/24`）。`::1` 作為本機目標仍然允許。
- **物件 ID 綁定**（使用者決定：擴充鍵名規則，根本解記入待辦）：`request_binding_problem` 只認 `id`、`*_id`、`*Id`、`*ID`，`userid`、`uid`、`guid`、`uuid`、`pk`、`user-id`、`USER_ID` 帶任意值都通過。新增 `is_id_key`／`is_ids_key`：原有樣式不變，另加不分大小寫的識別字（`uid`、`uuid`、`guid`、`pk`、`key`）、接在 `_`／`-`／`.` 之後的寫法、駝峰的 `*Uuid`／`*Guid`／`*Pk`、常見名詞直接接 `id`，以及對應的複數。不採用「任何以 id 結尾的鍵」（`paid`、`valid`、`grid` 會被擋）。這仍是啟發式：`owner`、`email`、`slug` 認不出來，列為 06 §3 的第 46 條限制；根本解（比對整個 body 樣板）記為 09 BL-74。
- **`is_mutation` 改為 fail-closed**：原本 POST／PUT／PATCH／DELETE 以外的方法都當讀取，`delete`、`PURGE`、`MOVE`、缺少方法都是「讀取」。現在只有 `SAFE_METHODS`（GET、HEAD、OPTIONS）算讀取。testcase schema 只允許七個方法，執行期的 `allowlist_match` 也要求方法完全相等，所以這是縱深防禦。
- **路徑字元**：`is_normalized` 與 `allowlist_match` 另外拒絕控制字元（U+0000–001F、U+007F）與非 NFKC 形式的路徑（`path_chars_ok`）；`/admin\t/x`、`/ａdmin/x` 原本可以寫進樣板而不符合 `/admin/*` 的排除。NFKC 形式的非 ASCII 路徑段仍可使用。執行期原本就拒絕含 `%` 的路徑，所以這也是縱深防禦。
- 文件：08 §11.7、03 §2、04 §5 的程式清單同步；06 §3 新增 #46（共 46 條，README 與 00 的條數同步）；09 新增 BL-74。
- 新增 `tests/test_safety_hardening.py`（110 個案例）：修正類的測試在修正前都失敗；另有測試確認沒有擋掉正常輸入（公開位址、`paid`／`valid` 等一般鍵、GET／HEAD／OPTIONS、中文路徑），原有的 ID 鍵與 `is_mutation` 的宣告式例外也都不變。
- 新增突變清單 `tests/mutations/safety_hardening.json`：20 個突變，`CAUGHT 20/20`。第一次執行有 1 個 MISSED（query 的 ID 鍵測試在舊規則下也會因為沒有任何綁定而被擋），測試已改為先綁定 `id` 再加入新鍵。
- 受影響的既有測試：`tests/test_v07_r14_docs.py` 的條數由 45 改為 46；兩個既有突變的錨點跟著條數更新（`r14_docs.json` 的「C11: 43 again」、`doc_consistency.json` 的 06 分類表，後者另加 #46 一個突變，共 26 個，`CAUGHT 26/26`）。直接呼叫這些函式的 7 個測試檔（224 個測試）不需修改。

## 文件一致性修正（2026-11-22 內部審查）

CONTRIBUTING 第 2 類「內部審查核實成立的缺陷」：重述的事實與它的唯一來源（程式、`tools.yaml`、schema、範例）不一致。只改文件文字與一段 docstring，錯誤碼、schema、範例與 `rule_version`（維持 `05-v0.15`）都不變。
- **規則版本**：02 W3 與 08 §2.3、§4、§11 的「目前」版本仍寫 `05-v0.14`，改為 `05-v0.15`（`adjudicate.RULE_VERSION`）。
- **抽取器登錄**：08 有三處說 `tools.yaml` 只登錄 `fastapi`、`express`、`sql_rls`，支援矩陣也把 `nextjs`、`baas_client` 列為規劃中；兩者在第十四輪已登錄，改為五個模式。
- **W0 PII 偵測器的里程碑**：08 §11.17 仍寫 M2，與 08 §1 的 M1 不符，改為 M1。
- **04 範例 B（機率型 LLM 測試）**：重播 k_r＝0 寫成 `E_inc`，與 §4.4 及 `derive.fail_reproduced`（不降級）不符；T-031 有 attack tree，PASS 門檻應為 n′ ≥ 60（`derive.pass_min_effective`），範例寫 30。
- **02**：`FIXED` 種子被黑箱重播推翻時是 R1 而非 R0；Result Analyst 確認程式產生 oracle 的例子（「某個對照沒有 PASS」）實際上是 `INVALID`，改為需求未全部經 G1 核准或沒有宣告 `oracle_can_fail`；合格分析者不同意時，不論是否事先登記都是 `E_inc`（與 05 §4.2 及 `derive.classify_result` 一致）。
- **05**：「G2 的 accept 不是規則輸入」補上 W4 事先登記這個例外；邊界情況表的 W4 事先登記條件改為 `05-v0.15` 的規則；`near_zero_reasons` 補列 `abstain_rate_gt_max`；κ 批量改引 `annotation.batch_size_apps`（範例 5）；M-11 刪除「權重公式本輪不改」（§4.3 已分邊加權）；樣本數計算的引用由 §5.5 改為 §5.6。
- **03**：B1 爬行設定不再說 `toolkit.yaml` 沒有區塊（BL-16 已加 `b1_crawl`）。
- **06 §3**：分類表補上 #44（A 類）與 #45（D 類），表格涵蓋全部 45 條。
- `derive.classify_result` 的 docstring 改為現行規則（W4 事先登記、PASS 的 30／60 門檻）；docstring 不是規格，沒有回歸測試。
- 新增 `tests/test_doc_consistency.py`，14 個測試涵蓋上面每一項文件修正，能從唯一來源讀值的都讀（`RULE_VERSION`、`tools.yaml`、`toolkit.yaml`、`calibration.yaml` 與其 schema、`derive`、06 §3 的編號列、05 的章節標題）；在修正前的 `a79bc86` 上 14 個都失敗，修正後都通過。
- 新增突變清單 `tests/mutations/doc_consistency.json`：25 個突變，逐一把每處修正換回 `a79bc86` 的原文，結果 `CAUGHT 25/25`。
- `calibration.yaml` 的 authz 桶門檻矛盾在本輪另一節「校準門檻必須達得到」處理。

## 文件漂移修正（非規格變更）

依 2026-11-16 的 repo 審查 C 類（文件與程式不同步）：只改文件、一個檢查工具與它的測試；`rule_version` 維持 `05-v0.15`，驗證器行為不變。

### 規則版本字串與 README 數字（`fix/doc-drift-rule-version`；`rule_version` 不變）
- **現行版本的敘述對齊 `RULE_VERSION`**：`docs/02` 的 W3 一節（「裁決的 `rule_version` 是 `05-v0.14`」）與 `docs/08` 的三處（§2.3 的 `RULE_VERSION` 常數說明、§5.4 的 verdict 列、§11.13 run manifest 的 `rule_version` 欄）都停在 `05-v0.14`，程式早已是 `05-v0.15`；共 4 處改為 `05-v0.15`。`docs/05` 裡的 `05-v0.14` 是第十三輪的歷史標記，不動。
- **新增持續整合檢查 `tools/check_rule_version.py`**：只檢查「現行版本」的敘述，三種寫法——`目前` 後 14 個字內接版本、`規則版本` 緊接版本、「`rule_version` 是」接版本；`CHANGELOG.md` 只看開頭的「版本規則」段；`docs/evidence/` 是依日期的審查紀錄，不掃。找到的敘述少於 8 句就失敗，避免樣式失效後空轉通過（目前找到 18 句）。「`rule_version` 為 `05-v0.5`（v0.4 改變了…）」這種歷史句用「為」，刻意不算。接入 `validate.yml`，並列入 README、CONTRIBUTING 與 PR 範本的檢查清單。
- 測試：`tests/test_rule_version_check.py`（15 個）與突變清單 `tests/mutations/fix_doc_drift.json`（8 項），結果 `CAUGHT 8/8`。
- **README**：變體 bundle 補上 `regression`（原本只列 `lite`、`edge`、`suspend`，兩處）；測試數 1925 改為「約 2,000 個」（`pytest --collect-only` 目前 2010 個；寫約數是因為精確數字每個新增測試都會讓它過時），耗時「約 8–15 分鐘」改為「本機約 20–30 分鐘」（實測 22～28 分鐘；持續整合最慢約 35 分鐘）。
- 沒有檢查測試數：精確的測試數會讓每個加測試的 PR 都要改 README，不值得。

## 驗證器修正（非規格變更）

依 2026-11-16 的 repo 審查：審查代理回報的放行方向（fail-open）繞過，由主審查者以唯讀方式逐項重現後，才進入修正。只改驗證器與測試；schema、範例與裁決語意都不變，`rule_version` 維持 `05-v0.15`。依 CONTRIBUTING 規格凍結的第 2 類（審查核實成立的缺陷，附重現方式與先失敗後通過的回歸測試）；十六進位與八進位改為拒絕是第 3 類（使用者決定）。

### 驗證器的三個放行方向繞過（`fix/validator-bypasses`；`rule_version` 不變）
- **ROE 排除主機改比位址，不比字串**（`safety.norm_host`）：IP 寫法不同就繞過排除。`roe.schema.json` 唯一允許的 IPv6 排除寫法是帶括號的 `[::1]`，但 `host_of` 回傳去括號的 `::1`，所以照 schema 寫的 IPv6 排除永遠對不上。現在 `norm_host` 去掉括號、壓縮 IPv6、把 IPv4 映射的 IPv6 轉成 IPv4，並把十進位的短寫與整數寫法（`127.1`、`2130706433`）轉成標準點分十進位。重現：`https://127.1/` 與排除 `127.0.0.1`、`https://[::1]/` 與排除 `[::1]`、`https://[::ffff:127.0.0.1]/` 與排除 `127.0.0.1`，修正前都沒有任何 `E-ROE-*` 錯誤。
- **十六進位與前導零的 IPv4 寫法直接拒絕**（使用者決定）：`0x7f.0.0.1`、`0177.0.0.1`、`127.0.0.01` 在不同解析器讀成不同位址，所以不比對也不正規化。`host_of`、`endpoint_host` 回傳 `None`，`host_matches` 不比對，ROE 檢查回報 `E-ROE-TARGETS`（HTTP 目標）或 `E-ROE-DB-SCOPE`（資料庫目標）。排除清單裡寫這種樣式的條目永遠不會比對成功，沒有另外加錯誤碼。
- **`yamlstrict` 拒絕所有明確標籤**：原本只在 `implicit == (False, False)` 時擋，非特定標籤 `!` 的 `implicit` 是 `(False, True)`，所以 `a: ! "1"` 被 PyYAML 載成整數 `1`，其他解析器保留字串，簽章涵蓋的值就不一致。現在標籤不是 `None` 一律拒絕；`!!str`、`!local`、`!<tag:...>` 原本就被擋，行為不變。
- **`safety.ip_problem` 拒絕 IPv4 相容位址**：`DENIED_NETWORKS` 加入 `::/96`，`::127.0.0.1`（即 `::7f00:1`）、`::10.0.0.1`、`::169.254.169.254` 不再被視為公開位址。`::1` 在 `local_target` 例外下仍可通過（該分支先於拒絕清單）。
- 測試：新增 `tests/test_validator_bypass_regressions.py`，修正後共 42 個測試。先寫的 30 個在修正前 13 個失敗、17 個（對照組）通過；使用者決定十六進位與八進位改為拒絕後，那條斷言改成「被拒絕」並多加 1 個 ROE 端到端測試與參數化案例，修正後全數通過；突變檢查（見下一小節）揪出 `endpoint_host` 與 `host_matches` 沒有測試守住十六進位與八進位的拒絕，另補 7 個測試。對照組鎖住不能改壞的既有行為。`docs/schemas/README.md` 的錯誤碼表由 `build_error_table.py` 重新產生（`E-ROE-TARGETS` 的「守住的測試」多一個檔名）。
- 驗證：完整 `pytest` 1970 項通過（約 28 分鐘）；`validate_schemas`（4858 項）與 `build_variants`、`build_error_table`、證據帳本、參考文獻的 `--check`、文件連結、突變錨點都通過。只在 WSL 的 Python 3.14 驗證；Windows 與 Python 3.11 未驗證。
- **尚未處理**（已在下一小節處理）：`https://good.com\@evil.com/` 在 Python 的 `urlsplit` 算成主機 `evil.com`，WHATWG 類解析器算成 `good.com`；`--real-run` 不拒絕 TEST ONLY 金鑰（`docs/06` §1.6 要求正式登錄拒絕）。

### 網址歧義與 TEST ONLY 金鑰（`fix/validator-bypasses`；`rule_version` 不變）
接續上一小節留下的兩項。先寫紅燈回歸測試（31 個：18 個失敗、13 個對照組通過），再修正；使用者決定兩項都「一律拒絕」，以及 `--real-run` 以公鑰比對 TEST ONLY 金鑰。
- **`url_problem` 拒絕反斜線與 userinfo**：網址含 `\` 或 `user@host` 一律回報（`E-ROE-URL`）。`https://good.com\@evil.com/` 在 Python 的 `urlsplit` 算成主機 `evil.com`，WHATWG 類解析器（瀏覽器）把 `\` 當 `/`，算成 `good.com`，所以對 `good.com` 的排除會失效；`https://good.com@evil.com/` 則是看起來像 `good.com`、實際連到 `evil.com`。兩個呼叫點（ROE 的 `base_url` 與另一個網址欄位）都套用。**實際 HTTP 用戶端會連到哪裡尚未實測**，所以這是消除解析歧義，不是證實可被利用。`http://user@localhost:3000/` 這類本機例外也不再放行。
- **新增 `E-KR-TEST-ONLY`**：`--real-run` 時，組織根金鑰或任何登錄項目的公鑰等於公開的 TEST ONLY 金鑰之一，就報錯（`docs/06` §1.6）。`crypto.TEST_ONLY_PUBLIC_KEYS` 內嵌 10 把公鑰，測試鎖住它與 `tests/fixtures/TEST_ONLY_private_keys` 一致，執行期不依賴測試資料夾存在；新增或輪替測試金鑰時兩邊要一起改。**限制**：只擋這 10 把已知金鑰，不能證明登錄是正式的（仍需 U-07）；設計階段（不帶 `--real-run`）不檢查，範例 bundle 照常通過。
- **行為契約變更（使用者決定）**：範例 bundle 的 `--real-run` 原本結束碼 0，現在是 1，且錯誤碼只剩 `E-KR-TEST-ONLY`（根金鑰加 9 筆登錄項目共 10 個），沒有 `E-MODEL-PLACEHOLDER`。`test_review_fixes.py::test_cli_real_run_flag` 與 `test_v03_robustness.py::test_readme_real_run_statement_is_current` 的斷言隨之從「結束碼 0」改為「結束碼 1、只剩 `E-KR-TEST-ONLY`」，原意（證明沒有代理可達的佔位模型）保留。`docs/schemas/README.md` 的 `--real-run` 說明（兩處）、`E-ROE-URL` 的規則文字與錯誤碼表同步更新，`docs/06` §1.6 補上實際檢查的指引。持續整合目前沒有跑 `--real-run`，不受影響。
- 測試：新增 `tests/test_validator_url_and_real_run_regressions.py`，共 33 個（網址繞過 14、網址對照 10、金鑰對照 3、內嵌表守門 1、`--real-run` 繞過 5），修正後全數通過；錯誤碼覆蓋測試（`test_bl66_coverage`）要求新碼被某個測試完整寫出名稱，所以另有一個斷言範例的 `--real-run` 錯誤碼集合恰好是 `E-KR-TEST-ONLY`。
- **突變驗證**：新增 `tests/mutations/fix_bypasses_1.json`（9 項：排除比對的括號、壓縮、IPv4 映射、十進位短寫與整數、十六進位與八進位拒絕〔`host_of`、`endpoint_host`、`host_matches`〕、`yamlstrict` 的 `!`、`ip_problem` 的 `::/96`）與 `fix_bypasses_2.json`（6 項：`url_problem` 的反斜線與 userinfo、`E-KR-TEST-ONLY` 的根金鑰與登錄項目檢查、只在 `--real-run` 執行、內嵌公鑰表一致），結果 `CAUGHT 15/15`。第一次是 13/15（MISSED 2：資料庫目標的 `endpoint_host`、直接呼叫 `host_matches`），所以才補 `test_validator_bypass_regressions.py` 的 7 個測試（35 → 42 個）；`E-ROE-DB-SCOPE` 的錯誤碼表「守住的測試」欄隨之更新。
- 驗證：完整 `pytest` 2003 項通過、結束碼 0（約 22 分鐘）；`validate_schemas`（4858 項）與 `build_variants`、`build_error_table`、證據帳本、參考文獻的 `--check`、文件連結、突變錨點都通過。只在 WSL 的 Python 3.14 驗證；Windows 與 Python 3.11 未驗證。

## 架構重構（非規格變更）

依 2026-11-04 的架構審查（候選 #1「裁決推導模組」、#2「單一重新封存模組」，設計逐項經使用者決定）：只搬移與重組程式碼，錯誤碼、錯誤訊息、schema 與範例輸出都不變，`rule_version` 維持 `05-v0.15`（CONTRIBUTING「不改變規則語意的實作重構不受凍結限制」）。

### 拆分 checks.py：收尾（發現 E8 結案）
- `docs/evidence/findings-2026-11-22.md` 的 E8 由「進行中」改為「已處理」，寫明結果：23 個群組搬到 14 個 `checks_*.py` 模組，`checks.py` 由 5,841 行減為 355 行；以及留下的事（約 150 行 `type: ignore` 的理由是通則、`g_misc` 是否搬出門面沒有排定）。
- `tests/test_split_checks.py` 新增一個測試，把這一列的數字（群組數、模組數、門面行數、`type: ignore` 的量級）與程式實際狀態對照；程式變了而紀錄沒跟著改，測試會失敗。在更新前的文件上這個測試失敗。`split_checks.json` 增加 3 個突變。
- 沒有程式變更。

### 拆分 checks.py：W4、裁決與追溯群組（PR-D8）
[ADR 0003](docs/adr/0003-split-checks.md) 的第九步（發現 E8）。做完這一步，24 個群組已搬出 23 個，`checks.py` 只剩門面與 `g_misc`：
- 新模組 `tools/vchlib/checks_w4.py`（169 行）：`g_w4_testcases`、`w4_coverage`、`w4_execution`、`W4_CLUSTER_ORIGINS`。
- 新模組 `tools/vchlib/checks_verdicts.py`（272 行）：`g_verdicts`、`verdict_chains`、`trace_text_problems`、`max_vote_round`、`weighted_vote_counts` 與 4 個 `TRACE_*` 常數。
- 新模組 `tools/vchlib/checks_trace.py`（718 行）：`g_trace`、`cluster_origin`、`cluster_binding`、`finding_round`、`finding_evidence`、`inventory_checks`、`invariants_checks`、`plan_facets`、`plan_coverage`、`check_report_queues`、`pipeline_checks`、`inventory_of_run` 等；加上原本放在裁決段、但只有 `cluster_origin` 使用的 `_tool_of`。
- `checks.py` 由 1,468 行減為 355 行（起點 5,841 行）；`GROUPS` 仍是 24 組、順序不變。相依方向：`checks_verdicts` 不匯入後面的群組；`checks_trace` 匯入 `checks_runs`；`checks_w4` 匯入 `checks_trace`（`inventory_of_run`）；沒有循環，也都不匯入 `checks`。
- 原文搬移。為通過 mypy 加了 42 行 `type: ignore`，沒有改任何邏輯。`pyproject.toml` 的 F841 豁免（`pipeline_checks` 的未使用變數）跟著函式從 `checks.py` 改掛到 `checks_trace.py`。
- Monkeypatch：`test_v05_round6_group2.py` patch 的 `checks.adj.adjudicate` 改為 `checks_verdicts.adj.adjudicate`（被改的是同一個 `adjudicate` 模組；門面不再匯入它）。該測試在 patch 前後各有一個相反的斷言，patch 失效就會失敗。
- 不留 re-export：`test_bl01_trace_text.py`、`test_v07_r11_contracts.py`、`test_v07_r12_verdict.py`、`test_v07_r9_anchor.py` 改用新路徑；`verdict.py` 一處註解同步。
- **補上之前漏掉的名稱同步**：PR-D5 把 `g5_escalation` 搬到 `checks_gates`，但 `docs/02`、`docs/schemas/README.md` 與 suspend 變體 README 仍寫 `checks.g5_escalation`；PR-D0 把 `format_checker` 搬到 `report`，但 `jsonstrict.py` 的註解仍寫 `checks.format_checker`。這次一併更正（都只是程式名稱，規則文字沒有動）。
- 突變清單：15 份清單的 42 個突變改指新模組。其中 2 個錨點的第一行現在帶 `type: ignore` 註解，錨點改為含該註解（`r14_verdict.json`「B7: a carried cluster may vote」、`rule_v016.json`「D6: a stated bound is accepted」；突變本身不變）。`split_checks.json` 有 5 個突變原本錨定被搬走的區段標題，改錨定「21 DFD…」；另增加 3 個突變。
- 等價證據：`run_all` 對主範例、四個變體與一份刻意弄壞的 bundle 回報的 issue、各群組檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同；`sign_examples.py` 0 個檔案變動；331 個錯誤碼；15 份受影響的突變清單在 `main` 與本分支逐項比對（結果見 PR 說明）。

### 拆分 checks.py：稽核紀錄群組（PR-D7）
[ADR 0003](docs/adr/0003-split-checks.md) 的第八步（發現 E8）：
- 新模組 `tools/vchlib/checks_audit.py`（812 行）：`g_audit`、`anchor_counter_problems`、`report_events`、`ownership_events`、`run_log_state`、`pinned_documents`、`artifact_pins`、`run_transitions`、`spot_check`、`spot_check_item`、`job_audit`、`run_structure`、`audit_anchor_tail`，以及 12 個常數（`RUN_TRANSITIONS`、`G1_GATED_NODES`、`AFTER_W1_NODES`、`GATE_ORDER` 等）。
- `checks.py` 由 2,262 行減為 1,468 行；`GROUPS` 仍是 24 組、順序不變。`checks` 只匯入 `g_audit`；不再使用的匯入隨之移除。`checks_audit` 匯入 `checks_engagement`、`checks_runs`、`checks_signatures`，不匯入 `checks`；沒有其他檢查模組匯入它。
- 原文搬移。為通過 mypy 加了 27 行 `type: ignore`（其中一行原本就有說明註解，`type: ignore` 必須排在前面，所以兩段註解對調位置），沒有改任何邏輯。
- 不留 re-export：`test_v07_r9_anchor.py`、`test_v07_r10_anchor.py`、`test_v07_r9_contracts.py`、`test_v07_r13_external.py` 改用新路徑；`docs/02`、`docs/schemas/README.md` 與 `expectations.py` 中的程式名稱同步（`checks.RUN_TRANSITIONS`、`checks.G1_GATED_NODES` → `checks_audit.…`），規則文字沒有動。
- 突變清單：13 份清單的 76 個突變改指新模組，錨點都沒有變。`r13_external.json` 另有一個突變錨定 `docs/02` 中含 `checks.G1_GATED_NODES` 的句子，錨點同步為新名稱。`split_checks.json` 增加 3 個突變。
- 等價證據：`run_all` 對主範例、四個變體與一份刻意弄壞的 bundle 回報的 issue、各群組檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同；`sign_examples.py` 0 個檔案變動；331 個錯誤碼；13 份受影響的突變清單在 `main` 與本分支逐項比對（結果見 PR 說明）。

### 拆分 checks.py：run 與測試案例群組（PR-D6）
[ADR 0003](docs/adr/0003-split-checks.md) 的第七步（發現 E8）：
- 新模組 `tools/vchlib/checks_runs.py`（682 行）：`g_runs`、`run_ownership`、`job_start_rules`、`target_activity_windows`、`result_build`、`result_controls`、`run_manifest`、`artefact_state`、`baseline_checks`、`plan_checks`、`derived_baseline_state` 等與 runs 段的常數；加上只有 `g_runs` 使用的 `s2_not_run`、`snapshot_audit`、`S2_RAN_STATES`、`S2_END_STATES`、`G5_SKIP_OUTCOME`，以及原本在 audit 段的 `JOB_RAN_STATES`。
- 新模組 `tools/vchlib/checks_testcases.py`（348 行）：`g_testcases`、`g_feedback`、`g_report_withdrawal`、`tool_binding_rules`、`access_cells_check`、`feedback_suppression`、`feedback_record_event`、兩個常數，以及原本在 misc 段的 `access_matrix_cells`。
- `checks.py` 由 3,252 行減為 2,262 行；`GROUPS` 仍是 24 組、順序不變。兩個新模組互不匯入，都不匯入 `checks`。`checks` 只匯入它還在用的名稱；不再使用的（`decision_time`、`expected_gaps`、`run_start` 等）隨之移除。
- 原文搬移。為通過 mypy 加了 20 行 `type: ignore`，沒有改任何邏輯。
- Monkeypatch：`test_v03_robustness.py` patch 的 `checks.result_controls` 改為 `checks_runs.result_controls`。該測試斷言 patch 之後出現 `E-INTERNAL`，patch 失效就會失敗。
- 不留 re-export：`test_bl47_access_matrix.py`、`test_v03_manifest.py`、`test_v07_r9_verdict.py`、`test_v03_robustness.py` 改用新路徑；`docs/schemas/README.md` 與 `expectations.py` 各一處程式名稱同步。
- 突變清單：16 份清單的 80 個突變改指新模組。其中 `zdr_and_cname.json` 的「C4: the chain is not checked」是兩行錨點，第一行現在帶 `type: ignore` 註解，錨點改為含該註解（突變仍是刪除這兩行）。`split_checks.json` 有 3 個突變原本錨定「11 runs」的區段標題，改錨定「12b W4 testcases」；另增加 3 個突變。`test_split_checks.py` 的「門面不重新定義搬走的名稱」改為檢查原始碼，不再要求門面一定匯入它們。
- 等價證據：`run_all` 對主範例、四個變體與一份刻意弄壞的 bundle 回報的 issue、各群組檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同；`sign_examples.py` 0 個檔案變動；331 個錯誤碼；16 份受影響的突變清單在 `main` 與本分支逐項比對（結果見 PR 說明）。

### 拆分 checks.py：關卡群組（PR-D5）
[ADR 0003](docs/adr/0003-split-checks.md) 的第六步（發現 E8）：
- 新模組 `tools/vchlib/checks_gates.py`（365 行）：`g_gates`、`oracle_approval_problems`、`gate_sod`、`g5_g4_link`、`carried_decisions`、`opened_time`、`CARRY_GATES`、`GATE_MAX_ROUNDS`，以及 `g5_escalation` 與 `run_start`（`g_gates` 需要前者，前者需要後者）。
- `checks.py` 由 3,599 行減為 3,252 行；`GROUPS` 仍是 24 組、順序不變。`checks` 從新模組匯入 `g_gates` 與它還在用的 `run_start`（實際使用，不是 re-export）。`checks_gates` 匯入 `checks_engagement` 與 `checks_signatures`，不匯入 `checks`。
- 原文搬移。為通過 mypy 加了 21 行 `type: ignore`，沒有改任何邏輯。
- Monkeypatch：`test_bl60_suspend.py` patch 的 `checks.run_start` 改為 `checks_gates.run_start`。該測試先斷言沒有升級、patch 之後斷言有升級，所以 patch 目標若沒有跟著改，測試會失敗。
- 不留 re-export：`test_bl60_suspend.py`、`test_v06_r7_methodology.py`、`test_v03_gates.py` 改用新路徑；`build_variants.py` 一處註解同步。
- 突變清單：11 份清單的 28 個突變改指新模組，錨點都沒有變。`split_checks.json` 有 2 個突變原本錨定在「10 gates」的區段標題，標題已搬走，改錨定「11 runs」；另增加 3 個突變。
- 等價證據：`run_all` 對主範例、四個變體與一份刻意弄壞的 bundle 回報的 issue、各群組檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同；`sign_examples.py` 0 個檔案變動；331 個錯誤碼；11 份受影響的突變清單在 `main` 與本分支逐項比對（結果見 PR 說明）。

### 拆分 checks.py：簽章與 ROE 群組（PR-D4）
[ADR 0003](docs/adr/0003-split-checks.md) 的第五步（發現 E8）：
- 新模組 `tools/vchlib/checks_signatures.py`（231 行）：`verify_signature`、`silent_verify`、`first_verification`、`check_backdating`、`check_signed_doc`、`g_signatures`，以及簽章檢查的時間基準 `MAX_CLOCK_SKEW`、`decision_time`（原本在 ROE 段開頭）。
- 新模組 `tools/vchlib/checks_roe.py`（493 行）：`g_roe`、`legal`、`incident_rules`、`seed_manifest_rules`、`platform_rules`、`shared_platform_proof`、`platform_of`、`chain_platforms`、`cname_platform_problems`、`proven_reads`、`path_shape`、`job_span`、`g4_latest_decisions`、`expected_gaps` 與 5 個常數。
- `anchored_seqs` 移到 `report.py`（不依賴其他名稱，十幾個函式共用）。
- `checks.py` 由 4,294 行減為 3,599 行；`GROUPS` 仍是 24 組、順序不變。`checks` 從新模組匯入它還在用的名稱（實際使用，不是 re-export）。`checks_roe` 匯入 `checks_engagement` 與 `checks_signatures`；`checks_signatures` 不匯入任何檢查模組；兩者都不匯入 `checks`。
- 原文搬移。為通過 mypy：13 行 `type: ignore`；另有兩處只加型別標註（`SKIP_GAP_KIND: dict`，連帶它的兩行續行縮排對齊；`expected_gaps` 的 `out: dict`）。沒有改任何邏輯。
- 不留 re-export：`conftest.py` 與 7 個測試檔改用新路徑；`docs/08`、`docs/schemas/README.md`、ADR 0002 與 `safety.py`、`seal.py` 註解中的程式名稱同步，規則文字沒有動。
- 突變清單：9 份清單的 43 個突變改指新模組，錨點都沒有變。`split_checks.json` 增加 3 個突變。
- 等價證據：`run_all` 對主範例、四個變體與一份刻意弄壞的 bundle 回報的 issue、各群組檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同；`sign_examples.py` 0 個檔案變動；331 個錯誤碼；9 份受影響的突變清單在 `main` 與本分支逐項比對（結果見 PR 說明）。

### 拆分 checks.py：委任與模型群組（PR-D3）
[ADR 0003](docs/adr/0003-split-checks.md) 的第四步（發現 E8）：
- 新模組 `tools/vchlib/checks_engagement.py`（314 行）：`g_engagement` 與 `models_in_use`、`pricing_rules`、`z4_hosts`、`self_hosted`、`provider_rules`、`zdr_problems`、`c_cloud_families`、`transfer_rules`、`missing_jurisdictions`、`cross_border_declared`、`CONFIG_PIN_KINDS`、`config_pin_rules`；以及委任設定的存取函式 `profile`、`deployment`、`deployment_problems`、`consolidation_person`、`SINGLE_HOST`、`ANCHOR_LABEL`（原本在 gates 段，`g_engagement` 需要它們）。
- 新模組 `tools/vchlib/checks_models.py`（209 行）：`reachable_models`、`g_models`。
- `ENGAGEMENT_GATES`、`ROE_GATES` 移到 `report.py`。
- `checks.py` 由 4,789 行減為 4,294 行；`GROUPS` 仍是 24 組、順序不變。`checks` 從新模組匯入它還在用的名稱（`profile`、`deployment`、`ANCHOR_LABEL`、`consolidation_person`、`missing_jurisdictions`、`cross_border_declared`），這是實際使用，不是 re-export；`checks_engagement` 從 `checks_models` 匯入 `reachable_models`，兩者都不匯入 `checks`。
- 原文搬移。為通過 mypy 加了 10 行 `type: ignore`（上方的 `R.check(...)` 已經擋掉 `None`，mypy 追不到），沒有改任何邏輯。
- 不留 re-export：`test_zdr_and_cname.py`、`test_jurisdictions_and_evidence_age.py`、`test_lite_single_host.py`、`test_bl66_pipeline.py`、`test_v04_validator.py` 改用新路徑；`docs/08` 一處程式名稱（`checks_engagement.zdr_problems`）同步，規則文字沒有動。
- 突變清單：10 份清單的 60 個突變改指新模組或 `report.py`，錨點都沒有變。`split_checks.json` 增加 3 個突變、更新 1 個錨點。
- 等價證據：`run_all` 對主範例、四個變體與一份刻意弄壞的 bundle 回報的 issue、各群組檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同；`sign_examples.py` 0 個檔案變動；331 個錯誤碼；10 份受影響的突變清單在 `main` 與本分支逐項比對（結果見 PR 說明）。

### 拆分 checks.py：完整性群組（PR-D2）
[ADR 0003](docs/adr/0003-split-checks.md) 的第三步（發現 E8）：
- 新模組 `tools/vchlib/checks_integrity.py`：`g_schemas`、`g_jcs`、`g_derived`、`g_key_registry`、`g_persons` 五個群組，以及 `JCS_VECTORS` 與 `person_refs`。原文搬移，243 行。搬走的程式不依賴 `checks` 中任何其他名稱。
- `checks.py` 由 5,016 行減為 4,789 行；`GROUPS` 仍是 24 組、順序不變。`g_signatures` 留在 `checks`（與簽章 helpers 一起，留到 ROE 那一步）。
- 為通過 mypy：`g_jcs` 有 2 行加上 `type: ignore`（選用的 `rfc8785` 模組在匯入失敗時設為 `None`；把 RFC 向量傳給 `rfc8785.dumps`）。沒有改任何邏輯。
- 不留 re-export：`test_bl66_config.py`、`test_v07_r12_external2.py`、`test_v07_r13_external.py`、`test_validator.py` 的 `checks.JCS_VECTORS`／`checks.jcs`／`checks.g_jcs` 改為 `checks_integrity.<…>`。這些測試都斷言 patch 之後會出現 `E-JCS`，所以 patch 目標若沒有跟著改，測試會失敗而不是照樣通過。`canonical.py` 與 `expectations.py` 兩處註解中的名稱同步。
- 突變清單：5 份清單的 30 個突變改指 `checks_integrity.py`。`r12_external2.json` 的「rfc8785 is optional」錨點原本以換行結尾，那一行現在多了 `type: ignore` 註解，所以錨點改為不含行尾。`split_checks.json` 增加 2 個突變。
- 等價證據：`run_all` 對主範例、四個變體與一份刻意弄壞的 bundle 回報的 issue、各群組檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同；`sign_examples.py` 0 個檔案變動；331 個錯誤碼；5 份受影響的突變清單在 `main` 與本分支逐項比對（結果見 PR 說明）。

### 拆分 checks.py：校準群組（PR-D1）
[ADR 0003](docs/adr/0003-split-checks.md) 的第二步（發現 E8）：
- 新模組 `tools/vchlib/checks_calibration.py`：`g_calibration` 與校準段的 21 個函式、常數（`theta_problems`、`hypothesis_problems`、`primary_comparison_problems`、`preregistration_problems`、`policy_problems`、`split_problems`、`contamination_problems`、`wilson_lower`／`wilson_upper`、`smoothed_rate`、`lr_weights`、`effective_counts`、`effective_n`、`required_holdout_n`、`bucket_score_max`、`BOUND_CLAIM_RE` 等）。原文搬移，544 行。
- `checks.py` 由 5,563 行減為 5,016 行；`GROUPS` 仍是 24 組、順序不變；`checks.__all__` 不再列 `wilson_lower`。`g_verdicts` 用到的 `BOUND_CLAIM_RE` 由 `checks` 從新模組匯入。
- 為通過 mypy（新模組不得列入豁免）：`calibration.CAL_POLICY` 標註為 `dict[str, Any]`；新模組有 14 行加上 `type: ignore`，都是上方已用 `num(...)` 或 schema 驗過、mypy 追不到的比較與呼叫。沒有改任何邏輯。
- 不留 re-export：13 個測試檔（含 `conftest.py`）的 `checks.<校準函式>` 改為 `checks_calibration.<…>`；`docs/05` 與 `docs/schemas/README.md` 中的程式名稱引用同步（12 處），規則文字沒有動。
- 突變清單：15 份清單的 75 個突變改指 `checks_calibration.py`。其中 3 個的錨點原本以換行結尾，而那一行現在多了 `type: ignore` 註解，所以錨點改為不含行尾（`calibration_theta_reach.json` 2 個、`r14_verdict.json` 1 個）；`split_checks.json` 的 `__all__` 錨點同步，並增加 1 個突變。
- 等價證據：`run_all` 對主範例、四個變體與一份刻意弄壞的 bundle 回報的 issue、各群組檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同；`sign_examples.py` 0 個檔案變動；331 個錯誤碼；15 份受影響的突變清單在 `main` 與本分支逐項比對（結果見 PR 說明）。

### 拆分 checks.py 的第一步：共用基礎與四個小群組（PR-D0）
2026-11-22 審查的發現 E8（[ADR 0003](docs/adr/0003-split-checks.md)；使用者決定處理，推翻先前「不做」的判斷）：
- 新模組 `tools/vchlib/report.py`：`Issue`、`Report`、`doc_guard`、`ts`、格式檢查器（`StrictValidator`、`format_checker` 等）與多個群組共用的常數（`GATE_ROLES`、`FINAL_STATUSES`、`TERMINAL_RUN_STATES` 等）。原文搬移。
- 新模組 `tools/vchlib/checks_config.py`：`g_licenses`、`g_crosswalk`、`g_llm_schemas`、`g_toolkit` 四個群組。原文搬移；為了通過 mypy 加了三個附理由的 `type: ignore`，沒有改任何邏輯。
- `checks.py` 由 5,841 行減為 5,563 行；`GROUPS` 仍是 24 組、順序不變。不留 re-export：測試與 `build_variants.py` 改用 `report.Report`、`report.FINAL_STATUSES` 等（12 個檔案），`checks.__all__` 不再列 `Report`、`Issue`。`run_all` 仍在 `checks`。
- 連帶：`tests/test_seal.py` 的 AST 檢查由只掃 `checks.py` 擴大到 `checks*.py` 與 `report.py`；型別棘輪測試的檔案數改為依目錄計算（22）；ruff 對 `checks.py` 的 F402 豁免移除（`dataclasses.field` 的匯入隨 `Report` 搬走，不再有遮蔽），並更正註解中寫錯的函式名稱。
- 突變清單：14 個突變的 `file` 改指 `checks_config.py`（`bl66_config.json` 9 個、`bl66_pipeline.json` 4 個、`r8_integrity.json` 1 個）。
- 等價證據：
  - `run_all` 對主範例、四個變體與一份刻意弄壞的 bundle（共 6 份）回報的 issue（等級、碼、位置、訊息、順序）、各群組的檢查數與總檢查數，搬移前後以 `cmp` 比對完全相同。
  - `sign_examples.py` 重算後 0 個檔案變動；`build_variants.py --check`、`build_error_table.py --check`（331 個錯誤碼）通過。
  - 受影響的突變清單在 `main`（`36a6b7a`）與本分支各完整執行一次，逐項結果相同（數字見 PR 說明）。
  - 被測試 monkeypatch 的四個名稱（`JCS_VECTORS`、`jcs`、`run_start`、`result_controls`）與使用它們的函式這次都沒有搬動。
- 新增 `tests/test_split_checks.py`（5 個測試，鎖住平面模組、群組順序、依賴方向與不留 re-export）與突變清單 `tests/mutations/split_checks.json`。

### 找不到 TEST ONLY 金鑰時的錯誤（PR-C2a）
C3 動工前的小修正（候選 #2，[ADR 0002](docs/adr/0002-reseal-module.md)）：
- `reseal` 簽 signed YAML、gate record、feedback、report withdrawal 時直接以 `by_fp[...]` 查金鑰，`current_key` 查 registry entry 的金鑰也一樣，所以 fixtures 裡沒有對應的私鑰時會拋出裸的 `KeyError`。現在 4 處都改走新的 `seal.signing_key(by_fp, fingerprint, where)`，改拋 `ResealError("<檔名>: no TEST ONLY key for <fingerprint>")`。訊息格式和舊版 `sign_examples` 簽 YAML 時的 `SystemExit` 相同，C3 改用 `reseal` 之後不會退步；`build_variants` 現在也會乾淨地結束。
- `tests/test_seal.py` 新增 5 個參數化案例（roe.yaml、gate-record、feedback、report-withdrawal、key-registry 的 registry entry）。修正前 5 個都是斷言失敗（拿到的是 `KeyError`），修正後都通過。`signing_key` 也加入「checker 不得使用」的清單。
- 新增突變清單 `tests/mutations/c2a_seal.json`，共 5 個突變：把錯誤換回 `KeyError`，以及 4 處查詢逐一換回 `by_fp[...]`。結果是 `CAUGHT 5/5`。
- 只影響範例壞掉時的錯誤路徑，範例輸出不變。

### 記憶體內的重新封存（PR-C2）
候選 #2 第 2 步（[ADR 0002](docs/adr/0002-reseal-module.md)）：
- `build_variants.resign` 原封不動搬進 `vchlib/seal.py`，成為 `reseal(bundle, keys, *, rounds=30) -> None`。三個呼叫點都改用 `seal.reseal`；`build_variants` 不再自己做推導、簽章與串鏈，因此拿掉了因此用不到的 import 與 `CFG`。
- 新增 `seal.ResealError`：`reseal` 不收斂（原本 `SystemExit("no fixpoint")`），以及 `current_key` 找不到有效的 TEST ONLY 金鑰（原本 `SystemExit`）時拋出。`build_variants.main` 把它轉回 `SystemExit`，訊息不變；`sign_examples` 與 `conftest.rederive` 碰到時，改由 traceback 顯示原本的訊息（只發生在範例壞掉時）。
- 新增 `tests/test_seal.py`：`checks.py` 不得使用 `reseal`、`sign_event_in_place`、`current_key`（以 AST 檢查，已確認兩種違規都會讓測試失敗）；`reseal` 不改動已封存的範例 bundle；`reseal` 會重簽改過的 feedback（C4 之前的 `rederive` 不會）；兩種 `ResealError`。
- 驗收：`build_variants --check` 通過，variant 輸出逐位元組相同。

### 簽章政策（PR-C1）
依架構審查候選 #2「單一重新封存模組」（[ADR 0002](docs/adr/0002-reseal-module.md)，設計逐項經使用者決定），第 1 步：
- 新增 `vchlib/seal.py`，「誰簽什麼」只寫一次：`SIGNED_EVENTS`、`gate_unsigned`、`required_signers(kind, data)`、`event_is_signed`。`checks.g_signatures`、`g_feedback`、`g_report_withdrawal` 改讀政策，錯誤碼分支與讀法不變；`checks.SIGNED_EVENTS` 移除，不留轉出口。
- 寫入端（`sign_examples`、`build_variants.resign`、`conftest.rederive`／`resign_gate`）改讀同一份政策。寫入端讀 feedback 的 `co_signed_by` 由 truthy 改為「是物件」，與 checker 相同；`resign_gate` 也排除 G0a/G0b（26 個呼叫都不指向 G0a/G0b），與其他寫入端相同。
- helper 原封不動搬家：`current_key`、`sign_event_in_place` → `seal`；`dump_json`、`dump_jsonl`、`load_events` → `bundle`。呼叫端（`build_variants`、`conftest`、`test_review_fixes`、`test_v07_r11_anchor`）改用新路徑，`sign_examples` 不留轉出口。
- 突變錨點：沒有錨點落在改動的程式行上，`--anchors-only` 0 個失效，不需重新錨定。
- 新增 `GLOSSARY.md` 的「簽章」詞條（簽章政策、重新封存）。

### 裁決推導模組（PR-B）
- 新增 `vchlib/verdict.py`（[ADR 0001](docs/adr/0001-verdict-derivation-module.md)）。一個裁決版本的推導欄位只由 `derive_verdict(ctx, version) -> DerivedVerdict | None` 產出：`inputs`、`outcome`、`independent_sources`、`tool_corroboration`、`tool_signal`、`diversity_degraded`、`no_eligible_verifier`、`provisional`、`vote(i)`、`score`、`thresholds`、`test_evidence_results`／`test_evidence_class`、`executable_proof`。欄位都在第一次讀取時才計算並快取，例外的位置與順序和原本相同。
- 第 1 步，機械搬移：推導閉包的 55 個定義原封不動搬進 `verdict.py`（`checks.py` 38 個、`derive.py` 17 個，以 AST 呼叫圖計算）。`checks` 從 `verdict` import 回自己還要用的名稱；`derive` 留下 `Index`、`INDEPENDENCE_SPLIT`、`independence_evidence_ok`，因為它們另有其他呼叫者。`g2_latest` 與 `PRE_G3_PHASES` 屬於關卡帳本，**暫時**放在 `verdict.py`，等架構審查候選 #4 再移。
- 第 2 步，介面：`checks.g_verdicts`、`expectations` 的裁決段落和 `build_variants.v_regression` 都改從 `DerivedVerdict` 讀，`build_variants` 不再穿過 `checks.adj` 與 `checks` 的內部。`g_verdicts` 不再對同一版本呼叫兩次 `verdict_inputs`。
  - `expectations` 為裁決段落建一個 `Ctx`；建不出來時，每份裁決文件記進 `problems`。
  - 原本在找不到叢集之前就先查門檻，這一步拿掉了。在 checker 中碰不到差異：形狀錯誤的 calibration 已先被隔離（E-INPUT-SHAPE）。
- 重複的名稱：刪除 `derive.strongest`（與 `adjudicate.strongest` 相同）。`readjudicated_by` 的階段代碼只留一張表 `verdict.PHASE_CODE`，`PHASE_ORDER` 由它產生；`RESULT_PHASES` 是另一個概念，不合併。`derive.oracle_unreviewed`（單一測試結果層級）改名為 `result_oracle_unreviewed`，與裁決層級的 `verdict.oracle_unreviewed` 區分。
- 測試：對 bundle 裡的裁決版本所做的裁決層級斷言（11 個檔）改經 `derive_verdict`；純函式與內部接縫仍直接呼叫 `verdict.X`（使用者決定）。5 處 monkeypatch 改 patch `verdict` 模組，因為被替換的函式現在在那裡被查找。
- README、05、08、`docs/schemas/README.md` 與 `verdict.schema.json` 說明裡的程式名稱同步改名。突變錨點共 30 個重新錨定（第 1 步 25 個、第 2 步 5 個）：多數只改 `file`；其餘的 `old` 與 `new` 套用與程式碼相同的替換（`derive.X` → `X`、`cl.data` → `dv.cluster`、改名、縮排）。

### 拆出校準統計（PR-B0）
- 校準政策與統計原封不動從 `checks.py` 搬到新的 `vchlib/calibration.py`：`CAL_POLICY`、`HIGH_PRECISION_MIN_DEFAULT`、`HIGH_PRECISION_MIN_N`／`HOLDOUT_MIN_N`／`HOLDOUT_MARGIN`、`high_precision_min`、`high_precision_problems`、`_betacf`、`betainc`、`clopper_pearson_lower`、`design_effect`、`effective_n_of`、`corpus_splits`、`clustering_icc`、`apps_problem`。裁決推導模組判斷強工具佐證（`sarif_is_strong`）要用到 `high_precision_problems`，不拆就得 import `checks`；這是候選 #3「校準模組」的機械搬移那一半，合併 calibration.yaml 的讀取與有效性規則留到之後。
- `checks` 從 `calibration` import 回自己還要用的名稱；測試與 `conftest` 改用 `calibration.*`，不保留轉出口；README、05 §4.3／§5.7 附近與 `docs/schemas/README.md` 的程式名稱同步改名。
- 突變清單 `r13_external`（3）、`r14_verdict`（4）的 7 個錨點改指向 `calibration.py`（錨定文字不變）。

### 拆出 `Ctx` 與推導值（PR-A）
- `Ctx` 與 `REQUIRED_AUTOMATION` 原封不動從 `checks.py` 搬到新的 `vchlib/context.py`；推導值（`Expectation`、`expectations`、`compare` 與三個私有輔助函式）原封不動從 `derive.py` 搬到新的 `vchlib/expectations.py`，`derive.py` 只留領域判斷。之後的裁決推導模組要接收 `Ctx`、又要被推導值使用，不拆就會形成 derive → verdict → derive 的循環依賴。
- 呼叫端（`checks`、`sign_examples`、`build_variants`、`conftest` 與測試）改用新路徑，`checks`／`derive` 不保留轉出口；`docs/schemas/README.md` 的 `E-DERIVED` 列同步改名。
- 突變清單 `r8_process`、`r8_validator`、`r9_anchor` 的 4 個錨點改指向 `expectations.py`（錨定文字不變）。
- 新增 `GLOSSARY.md`（裁決相關的 6 個詞條）；CONTRIBUTING 補「不改變規則語意的實作重構不受凍結限制」與它的驗收方式。

## 第十四輪審查（2026-10-30）

依 [2026-10-30 設計審查（第十四輪，內部三組審查）](docs/evidence/review-2026-10-30-r14.md)：三個獨立審查（validator 繞過、裁決與校準、方法論與文件）對 `main@6b4dfb0`，最嚴重的項目由主審查者重跑確認；三處設計變更（W4 事先登記、帶入叢集不投票、Lite 單機 profile 待訂）是使用者決定。

### 方法論、文件與流程（PR3）
- **Lite 的單機部署 profile 待訂**（C1，使用者決定）：07 §1.3 寫明照目前規格 Lite 無法在一台開發機上啟動（`vibecheck init` 沒有規格；KMS／U-05、正式根金鑰／U-07、三把金鑰與獨立 OS 使用者的副簽行程、gVisor 只有 Linux、Postgres、套件鏡像）與要決定的事項，新增 BL-70；08 §4.2 加 `vibecheck init` 列（規格待訂）；README／00 的「本機一把金鑰、確認一次就能跑」改為「單機部署 profile 待訂」；08 開頭的「不需要再做任何設計決定」改為指向 §10 與 BL-70。
- **三個 MVP-0 招牌偵測有不靠 LLM 的輸出路徑**（C2）：ToolResult 新增 `rule_rls`、`rule_public_env`；`tools.yaml` 登錄 `rules:rls`、`rules:public_env`（W1、Z2）與 MVP-0 必要的 `inventory:nextjs`、`inventory:baas_client`；MVP0-X1 改為「三個問題各自出現在 tool-only 或家族叢集，且沒有 LLM 回應的 run 也要出現」。之前 `finding.schema` 的回報者必填模型欄位、ToolResult 只有四種，規則找到的東西沒有地方可放。
- **公開變數 secret 規則只剩一版**（C4）：08 §11.17 的名稱規則加已知公開金鑰的允許清單（`_SUPABASE_ANON_KEY`、`_FIREBASE_API_KEY`、`_PUBLISHABLE_KEY`、`_SITE_KEY`、`_CLIENT_ID` 結尾）與 Z2 內的值分類（Supabase JWT `role` 為 `service_role` 一律命中）；02 W1 與 07 改為引用。之前三處寫法不同，其中一版會把標準的 Supabase anon key 當 secret。
- **副簽服務的介面與不可用處理**（C5）：08 §11.19 改寫為 RPC `countersign(request) → {anchor_counter, countersignature}`，以 `(run_id, seq, event_sha256)` 冪等、計數器持久化在 Z3（Z1 當掉重送不再造成編號缺口與 `E-AUDIT-ANCHOR-GAP` 誤報）；`anchor_rejected` 加入 `audit-event` enum 與 03 §13.2；鍵名改為 `audit.anchor_interval_events`；Z3 不可用統一為 §6.1 的 `Z3Unavailable`（重試用盡 → `SUSPENDED`，需要錨定的事件在 Z3 恢復前不寫入）。
- **G1 問卷流程與決定檔格式**（C6）：02 改為 08 的流程（程式出題、Drafter 提議、人在 G1 確認）；新增 `decisions.schema.json`（`vibecheck gate approve --decisions` 的格式：逐項決定、`carried_from`、G1 的 `edited_item` 與 `answers[]`）與範例。
- **關卡負擔**（C7）：`toolkit.yaml` 新增 `gate_queues.g2_max_items_lite`（15）；MVP0-X8 寫明 2 個家族、15 項 × 5 分鐘的假設（Team 預設 30 項已是 2.5 小時，與 2 小時門檻矛盾）；BL-21 的 G1 一鍵沿用提前到 Lite pilot 之前。
- **報告格式與結束碼**（C8）：`report export` 加 `markdown`（MVP-0 的 `whitebox-report.md`，08 §11.16 定義七個區段）；`E-ENG-PRICING` 在 `run start` 的結束碼統一為 5（`run estimate` 為 10）。
- **里程碑與估算**（C9）：W0 抽取器與 W0 的規則式 PII 偵測器歸 M1（W0 是 M1 節點）；07 §1.5 的 M1／M2 人週重分配（12／10），MVP-0 另列 pilot 人力（前導實驗約 4 人週、Lite pilot 約 3 人週，不在 16 人週內）；滲透測試對照掛 MVP-1 出口（MVP-0 沒有 staging）。
- **Calibration Lab 預算**（C10）：05 §5.1 的標註人力改為約 30 人週（每個缺陷含利用測試與修正版至少 2 小時；之前 6 人週）、模型更換時的語料刷新政策、κ 每批至少 30 題；07 §1.5 同步；新增 BL-73。
- **過時文字**（C11）：五處「R0–R13」改為 R0–R16；08 §11.11 的 provisional 例外補 R14／R16；README／00 的「43 條」改為 45 條；`ci_workflows`／`iac` 旗標補偵測規則（08 §11.1）。
- **治理與 CI**（C12、D）：CI 加 `mutation_check --anchors-only`；PR 範本補 `build_error_table --check`、`build_variants --check`、anchors-only；CONTRIBUTING 的凍結規則加第三類「審查核實成立、經使用者決定的設計變更」；README 的「所有內容經交叉比對核實」改為「設計文件與驗證器互相驗證，工具包本身尚未實作」；`pyproject` 把 `rfc8785` 移到 optional extra `reference`（r12 PR6 起 validator 缺少它只警告）；新增 BL-71（跨 bundle 的校準與規則版本釘選）、BL-72（投票與稽核事件對帳）。
- 新增 `tests/test_v07_r14_docs.py`（23 個；在 PR2 的 `ce3f80c` 上全部失敗）與 `tests/mutations/r14_docs.json`（21，全部 CAUGHT）；`test_v04_round5_examples`、`test_v07_r12_examples` 隨 Lite 的 G2 上限更新。

### 裁決與校準（PR2；`rule_version` 改為 `05-v0.15`）
- **W4 事先登記只認程式產生的 oracle**（C3，使用者決定）：`05-v0.3`–`05-v0.14` 只要 W4 測試的需求經 G1 核准、`oracle_can_pass` 對照 PASS，就算事先登記，可重現 FAIL 直接 `CONFIRMED_EXECUTABLE`——這是校準前唯一的確認路徑，但 oracle 由 LLM 寫、只由另一個 LLM 審，沒有人核准過。現在只有 harness 從 G1 結構產生 oracle 的 `local_rls`／`fake_model` 測試、且 `oracle_can_pass` 與 `oracle_can_fail` 都 PASS 才算；LLM 撰寫的 `unit`／`property` 測試的 FAIL 是 `E_fail_u`（最高 `LIKELY`），裁決加註 `oracle_unreviewed`（R12，新註記），叢集經 G2 `accept` 後的新版才升級；Result Analyst 不能代替。W4 範例測試案例補上 `oracle_can_fail` 對照（CTL-03）。06 §3 新增 #45。
- **帶入叢集不接受投票**（B7，使用者決定；`E-VERDICT-VOTE`）：帶入叢集（`carried_from`）的裁決不得有 `votes`／`missing_votes`，狀態只由回歸測試證據決定；第 15 列改為只看工具訊號。之前一張反駁票讓它 `DISPUTED`、更強的反駁被 `REJECTED` 後又被 R16 抬回來源狀態（非單調）。
- **FIXED 的必要案例沿 `carried_from` 鏈回溯**（B1）：R14 原本只讀直接來源的 `E_proof` 案例，中間經過一個以 R16 維持的 run（沒有自己的證明）或來源是 `CONFIRMED_CORROBORATED` 時必要案例為空，任一案例的合格 PASS 就 FIXED。現在回溯到鏈上第一個持有 `E_proof` 的裁決，都沒有時取第一個持有 `E_fail_u` 的，都沒有就不判 FIXED（R16，`fix_unverified`；`checks.required_regression_testcases`）。
- **合格票與驗證者池用獨立觀察**（B2）：投票模型與任一成員回報者共用 `independence_key`（同家族、同基底血統或經 `derived_from` 合併）→ 票不合格、不在 E 中（`derive.member_observation_keys`）。之前只有 S、來源數與多樣性用這個分組。
- **棄權算在分母**（B8，`E-CAL-WEIGHT`）：`05-v0.9` 把棄權算半對，支持率不再是機率、權重不再是對數概似比。現在 C′＝C、n′＝n＋n_abstain。範例權重重算：nemotron authz 1.3179／1.3878 → 1.1055／1.1384，claude authz 1.2853／1.1897 → 1.0552／0.9787；範例裁決的狀態都沒有變（K-014 S 1.1055 仍 ＜ θ 2.5）。
- **切分統計列出應用**（B5，`E-CAL-THETA`／`E-CAL-HIGH-PRECISION`）：`n_apps` 改為 `apps`＝{app_id: 叢集數}，n 必須等於總和、app_id 必須是 corpus 中同一切分的應用；範例 corpus 由節錄 3 筆改為完整 31 個應用。自填 `n_apps = n` 曾能關掉設計效果並自動滿足 `min_apps`。
- **設計效果用實際筆數、ICC 是下限、保留切分看信賴界**（B6）：DE＝1＋(Σm_i²／n − 1)·ρ（41 筆中 32 筆來自一個應用時 2.2，等大小公式只算 1.15）；`clustering.icc` 必須等於 max(0.05, `rho_observed`)（範例 0.06，之前釘死 0.05 連自己量到的 0.06 都不能用）；`generalised: true` 另需保留切分至少 10 個應用、確認分支 Wilson 下界 ≥ 0.80、駁回分支上界 ≤ 0.13，高精準規則的保留切分 Clopper-Pearson 下界 ≥ 0.85（10 筆全對只有 0.69）。範例保留切分 47／52 → 48／52、authz 37／41 → 39／41。
- **主要假設欄位推導**（B3，`E-CAL-HYPOTHESIS`，新）：`h1`＝CI 下界 ＞ 0、`h2` 只在 H1 成立時評估、`outcome` 推導、Δ 在 CI 內、`holdout_n_final` ≥ 以觀察到的 ψ／ρ 重算的樣本數（`checks.required_holdout_n`）、探索性 CI 有序。範例原本自相矛盾（ci_low 0.02 卻 h1 false、H1 不成立卻 h2 true、CI 顛倒、262 ＜ 379），改為一致（CI 含 0、h2 null、380）。
- **預先登記的控制**（B9，`E-CAL-PREREG`，新）：`doc_sha256` 是 config 本身的 content hash（之前從未比對）；新增必填 `result.frozen_at`，不早於登記、不晚於第一筆保留切分存取；有保留切分統計就要有存取紀錄。
- **文件與 schema 漂移**（B4）：05 §4.2 的 rule_trace 樣式 `1[0-3]` → `1[0-6]`、「五段 A–E」→ 六段 A–F、R11～R13 → R11～R16；schema 的 rule_trace 與 provisional 說明；§4.3 的「三項」→ 四項；§5.10 的 35.1 → 35.01；§5.7 的「約 52 個」→ 51 個。
- 新增 `tests/test_v07_r14_verdict.py`（33 個；在 `679b497` 上 30 個失敗，另 3 個是防誤報）與 `tests/mutations/r14_verdict.json`（34，全部 CAUGHT）；既有測試隨新語意更新（權重數字、`apps` 取代 `n_apps`、保留切分的最小可行數 45 → 50、CORROBORATED 來源沒有測試就不能 FIXED、第 15 列不再看反駁票、W4 範例的第三個對照）；`rule_version` 斷言與突變錨點改為 `05-v0.15`。

### validator 繞過的十項（PR1；`rule_version` 不變）
- **Z3 job 事件的 zone 與 node 必須一致**（`E-JOB-AUDIT`）：之前把 Z3 job 的事件標成 W0／W1／W4 就逃過全部 B4 規則（不在 `run.jobs` 也不報、不需要 G0b／G4／G5、不受所有權時序與時窗約束）。現在 zone `Z3` 的 `sandbox_job_*` 必須 node `B4` 且 job 在 `run.jobs`，B 節點不得在其他 zone，W0／W1／W4 的 job 必須 zone `Z2`；`run_structure` 的 B 階段判定改為「zone Z3 或 node ∈ B0–B6」。
- **沒有結果的 job 也受 G4、時窗與所有權約束**（`E-JOB-G4`、`E-RUN-WINDOW`）：G4 核准、時窗與所有權檢查原本都在「每筆 testresult」的迴圈內，INTERRUPTED 或沒寫結果的 job 全部跳過。現在每個有 `sandbox_job_start` 的 job 在開始時都要有生效的 G4 核准、事件要在 ROE 有效期與時窗內，G5 的 S2 時窗不再只對有結果的 job 檢查。
- **完成的 run 不得留下沒跑的 job**（`E-JOB-AUDIT`、`E-RUN-GAPS`）：G4 核准卻沒跑的 job 原本不是缺口，run 照樣 COMPLETED。現在完成的 run 不得有 PENDING／SNAPSHOTTED／EXECUTING 的 job；INTERRUPTED／STOPPED 是 `stopped` 缺口；G4 最終 `needs_info`、或 `testcase_ids` 裡沒有任何 G4 決定涵蓋的案例，是 `g4_rejected` 缺口。
- **對目標的所有活動都在時窗內**（`E-RUN-WINDOW`）：`ownership_check`、`snapshot_*`、`restore_*`、`restore_drill` 與 Z3 的 job 事件都必須在 ROE 有效期與時窗內。出貨的主範例原本 G0b 09:00、B0 09:30 落在時窗外；G0b、B0、B1、G3 與 `restore_drill` 的時間移進 20:00–23:00 的時窗，`regression` 變體的跟進 run 補一筆時窗內的 `ownership_check`。
- **`VERIFY_FAILED` 之後必須停**（`E-GATE-ORDER`、`E-GATE-G0-VERIFY`）：G0a／G0b `VERIFY_FAILED` 之後的下一筆非錨點事件必須是 `run_status_changed → ABORTED`／`SUSPENDED`；紀錄至少一個 `signer_results[].ok == false` 或有 `reason`。
- **resume 重驗 G0a 與所有權**（`E-RUN-RESUME`、`E-RUN-OWNERSHIP`）：每個 `run_resume` 之後、下一個工作或關卡事件之前要有 VERIFIED 的 G0a；resume 之後的每個 Z3 job 開始前要有該目標的 ok `ownership_check`（02 §1.6、03 §5.4 本來就這樣寫，validator 沒檢查）。
- **終止狀態之後只允許 run_end 錨點**（`E-RUN-STATUS`）：之前 B5 裁決、報告草稿與 `report_published` 都可以寫在終態之後。
- **`baseline_run_id` 必須是更早的祖先**（`E-RUN-BASELINE`，新）：`initial` run 必須 null；其餘必須沿 `parent_run_id` 可達且更早開始；`run_created` payload 新增必填 `baseline_run_id`，由錨定的事件釘住（`E-RUN-COMMIT`）。三個範例 log 補上。
- **GB `EXPIRED` 紀錄寫得出來**（`E-GATE-OUTCOME`）：`gb.choice` 可為 null；EXPIRED 的紀錄不得帶 `choice`／`new_caps`，其餘仍走 choice→outcome 映射。之前 02 §1.3 的 GB EXPIRED → SUSPENDED 路徑無法記錄。
- 新增 `tests/test_v07_r14_validator.py`（34 個；在 `6b4dfb0` 上 32 個失敗，另 2 個是防誤報）與 `tests/mutations/r14_validator.json`（27，全部 CAUGHT）；`test_v07_r11_anchor.py` 的 `signed_resume` 預設補一筆 G0a 重驗；狀態列與 `r9_examples`、`r10_docs`、`r11_docs`、`r12_examples`、`r12_external2` 的錨點隨第十四輪更新，`r9_anchor`、`r11_anchor`、`r12_run` 的錨點隨程式文字更新。

## 第十三輪審查（2026-10-29）

依 [2026-10-29 第三次外部審查（第十三輪）](docs/evidence/review-2026-10-29-r13.md)：規格凍結後的第一次外部審查（對 `main@6f50a79`），四項程式缺陷以記憶體 probe 重現成立，四項規格矛盾與兩處過時文字也成立；依凍結規則屬於「外部審查核實成立的缺陷」。

### 第三次外部審查的九項（PR1；`rule_version` 改為 `05-v0.14`）
- **run 狀態轉移表**（`E-RUN-STATUS`）：之前只檢查每筆 `run_status_changed` 的 `from` 接得上上一筆，`RUNNING → ABORTED → RUNNING` 再接著跑黑箱也零錯誤。現在每筆轉移必須在 02 §1.4 的合法轉移表中（`checks.RUN_TRANSITIONS`，終止狀態沒有出口）；工作事件只能在 `RUNNING`、`gate_decision` 只能在 `RUNNING`／`WAITING_GATE`。測試由 02 的表解析邊集合與程式比對。
- **W 階段的前置條件**（`E-GATE-ORDER`）：W1 在 G1 之前掃描、W1～W3 全部在 G1 之前都過。現在 `W1`～`W5` 的事件之前要有 APPROVED 的 G1，`W2`～`W5` 晚於第一個 W1 事件；Lane A 例外。`regression` 變體的跟進 run 補上 W1 的掃描事件（之前沒有）。
- **JCS 數值**（`canonical.py`）：2^53 以上的整數值浮點數原本印精確二進位值（`1000000000000000100.0` → `1000000000000000128`），與 RFC 8785 參考套件和 JavaScript 不同，跨實作的內容雜湊會不相容。現在只有 2^53 以下走整數路徑，其餘用 ES6 的最短往返數字；`JCS_VECTORS` 加入邊界向量，測試以 20 萬個隨機 double 與參考套件逐一比對零差異。範例沒有這種數值，雜湊沒變。
- **關卡逾時只約束人工決定**（`E-GATE-TIMEOUT`）：`suspend` 變體的 G4 EXPIRED 延後 1 秒就是錯誤，因為「不得晚於期限」與「不得早於期限」同時套在 EXPIRED 上。現在 EXPIRED 只需不早於期限；排程 SLO 寫在 08 §11.19，不由 validator 強制。
- **MVP-0 的錨點副簽**（使用者決定）：07 把 Z3 列為 MVP-0 不包含，但每個錨點都要 Z3 副簽。MVP-0 現在包含最小錨點副簽服務（08 §11.19：身分、金鑰存放、介面、信任界線），不含 Z3 的網路功能；BL-36 拆成 MVP-0（鏈重算）與 MVP-1（Z3 事件核對）。
- **Lite 的人工操作契約**：07 §1.3 的「只需確認一次」改為首次（G0a）與每次 run（claim、G1、G2、GB）的操作表。
- **價格未知的模型預設拒絕**（`E-ENG-PRICING`，使用者決定）：`models.yaml` 新增必填 `hosting: cloud | self`；`hosting: cloud` 且 `pricing: null` 的模型要有委任設定的 `budgets.price_assumptions`（保守單價上界）才可用，估算與 USD 上限以上界計算，報告標示「強制」或「依假設上界估算」。之前文件稱 fail-closed，但價格未知的模型照跑。範例委任設定對三個雲端模型加了假設上界。
- **校準區間的應用內相關**（`05-v0.14`，使用者決定）：θ 門檻與高精準規則的 Wilson／Clopper–Pearson 區間原本按叢集筆數算，40 個叢集來自三個應用也算 40 個樣本。現在每個切分另記 `n_apps`，區間以 n_eff＝n／(1＋(n／n_apps−1)·ρ) 計算（ρ＝0.05，與 §5.5 相同），可行門檻另需 `n_apps` ≥ 10（`config.clustering`，`E-CAL-POLICY` 釘住）；Clopper–Pearson 改以正規化不完全 beta 計算，整數情況與原本的二項尾相同到 10^-14。範例校準檔的下界重算；範例裁決的狀態都沒有變。
- **過時文字**：00 §6「校準完成前所有裁決都是暫定」改為「由投票決定的裁決」；08 §11.13「validator 還沒檢查範本雜湊」改正（`derive.vote_terms` 早已把範本不符的票權重設 0）。
- 新增 `tests/test_v07_r13_external.py`（44 個；在 `6f50a79` 上 37 個失敗，另 7 個是防誤報）與 `tests/mutations/r13_external.json`（30，全部 CAUGHT）；`RULE_VERSION` 斷言與突變錨點改為 `05-v0.14`，`r9_examples`、`r11_docs`、`r12_examples`、`r12_external2` 的狀態列錨點隨第十三輪更新。

## 第十二輪審查（2026-10-28）

依 [2026-10-28 設計審查（第十二輪）](docs/evidence/review-2026-10-28-r12.md)：三個獨立審查（validator 繞過、裁決與校準、方法論與文件），最嚴重的八項由主審查者重跑確認。

### 第二次外部審查（對 `main@782cba3`）（PR6；`rule_version` 改為 `05-v0.13`）
- **獨立性單位可設定，預設保守**（BL-68）：同家族不同血統（openai `gpt`／`gpt-oss`）原本算兩個獨立觀察，有共模失效的風險。現在 S、獨立來源數與多樣性都以 `Index.independence_key` 分組：同一血統根一律合併；同一家族預設合併，只有 `calibration.yaml` 的 `independence.lineage_split` 記錄該家族每一對血統的 M-2 證據（`kappa_ci_upper < 0.6`、`n ≥ 40`）時才拆開。`independence.unit` 釘為 `family`，證據不足的拆分由 `E-CAL-POLICY` 拒絕。範例沒有 M-2 資料，維持保守；範例裁決的狀態都沒有變（沒有同時含兩個 openai 模型且都計分的投票）。
- **`rfc8785` 改為選用**：`checks.py` 不再在模組頂層載入它；缺少時給 `W-JCS-REFERENCE-MISSING` 警告，自製 `canonical.jcs` 仍以 RFC 8785 向量檢查。CI 仍安裝並跑對照（有測試守住）。`validate_schemas` 缺少 `cryptography`、`jsonschema`、`referencing`、`yaml` 時印出套件名稱與安裝指令，結束碼 2，不再是 traceback。
- **README 狀態列**改為「最新一份是第十二輪」；測試由 `docs/evidence/review-*-rN.md` 推導最新輪次，之後新增紀錄忘了改會被擋下。
- **雙軸定位與 MVP-0 入口**：README 與 00 寫明主定位是「針對 AI 生成應用的安全測試控制框架」，`lite` 給單人開發者、`team`／`full` 給企業；07 §1.3 的 Lite 白箱快速模式由降階備案改為 MVP-0 的預設入口，關卡仍是人的決定，不自動核准；07 MVP-2 寫明 Supabase、Firebase 等託管 DB 預期只跑 S0／S1。
- **規格凍結**：CONTRIBUTING 與 09 開頭宣告本 PR 合併後設計規格凍結，之後只接受實作中發現的矛盾或缺口、外部審查核實成立的缺陷。
- 審查的「校準語料空，所有投票裁決都暫定」與「零設定模式自動核准 G0／G1」兩項不採納，理由見[審查紀錄 §10](docs/evidence/review-2026-10-28-r12.md#10-第二次外部審查對-main782cba3rule_version-05-v013)。
- 新增 `tests/test_v07_r12_external2.py`（23 個；在 `782cba3` 上 20 個失敗，另 3 個是防誤報）與 `tests/mutations/r12_external2.json`（21）；`test_v07_r12_verdict.py` 兩個斷言、`r8_validator.json` 兩個與 `r12_verdict.json` 一個錨點隨新語意的文字更新。

### 外部審查（對 `main@48cadf9`）的四項（PR5；`rule_version` 改為 `05-v0.12`）
- **FIXED 逐一要求必要案例的合格 PASS**（R14）：來源以可執行證明確認時，每一個證明的測試案例在本 run 都只能有合格 PASS（`E_pass` 且正對照成立）。`05-v0.11` 把那個案例的 ERROR（`E_inc`）算成「已重跑」，再拿另一個案例的 PASS 補正對照，原本證明漏洞的測試沒再通過也判 FIXED（審查以完整範例重簽後零錯誤重現）。必要案例不明時不判 FIXED，由 R16 維持來源狀態並加註 `fix_unverified`。
- **S2 job 依狀態驗證**（`E-RUN-S2`）：r12 PR1 一律要求 RESTORED，誠實的 `restore_failed`／`RESTORE_FAILED`／run `FAILED` 過不了，G5 駁回而 SKIPPED 的 S2 job 也過不了（後者是核實時另外找到的）。現在 RESTORED、RESTORE_FAILED、其他執行過的狀態與沒有執行的狀態各有規則；還原失敗的終止 run 必須是 `FAILED`。誠實的還原失敗紀錄整包零錯誤。
- **突變工具只把斷言算 CAUGHT**（`tools/mutation_check.py`）：pytest 的 junit `failures` 也包含測試本體中的其他例外，r11 的強化只看數量，突變讓程式丟 `RuntimeError` 也算 CAUGHT。現在讀每個 `<failure>` 的訊息，只有 `assert `、`AssertionError`、`Failed:` 開頭才算；CONTRIBUTING 同步。完整矩陣以新規則重跑：500 個突變中有 2 個原本是靠例外「抓到」的（`test_bl47_access_matrix.py` 的拆包 `ValueError`、`test_v07_r11_anchor.py` 的 `KeyError`），兩個測試改成明確的斷言後重跑，**33 份清單 500 個突變全部 CAUGHT**。
- **08 的 `AdjudicationInputs` 與 `Inputs` 同步**：補上 `proof_overrides_g2`、`pass_positive`、`fail_u_independent`、`regression_fixed`、`later_member_overlap`、`carried_status` 六個欄位與來源，新增測試逐欄比對順序。
- **版本字串**：只改「目前版本」的引用；r12 PR2 的全域取代把 r10／r11 的歷史標記也改成 `05-v0.11`（例如 `adjudicate.Inputs` 的 `regression_fixed` 註解、`verdict.schema.json` 與 `report-manifest.schema.json` 的「審查 r11」、03 的版本歷程「第十輪 `05-v0.11`」），一併改回正確的 `05-v0.9`／`05-v0.10`。
- 新增 `tests/test_v07_r12_external.py`（20 個；在 `48cadf9` 上 15 個失敗，另 5 個是防誤報）與 `tests/mutations/r12_external.json`（18）；`r11_external.json`、`r11_verdict.json`、`r12_run.json`、`r12_verdict.json` 共 5 個錨點隨程式改寫更新，語意不變。

### run 紀錄的推導與反向檢查（PR1）
- **未能測試清單由 validator 推導**（`E-RUN-GAPS`，新）：完成的 run，`gaps` 必須包含 run 的紀錄推導出的每一項——MANUAL 的 W4 需求與測試案例、日誌末端 G4 駁回、SKIPPED job（kind 依 `skip_reason`）、所有權驗證失敗、ERROR／SKIPPED／STOPPED／INVALID 的結果、GB 停止。r11 由 `gaps` 推導終態，但 `gaps` 本身沒人檢查：審查的 probe 把已核准的 job 改成 SKIPPED、清單留空，run 仍 COMPLETED、零錯誤。gap kind 補上 08 §6.1 的 SKIPPED 原因；主範例補 INV-LLM-003（MANUAL），lite 變體補 TC-027-01（MANUAL），兩者仍是 COMPLETED。
- **S2 快照與還原以稽核事件為準**（`E-RUN-S2`）：恰一筆已錨定的 `snapshot_created`（`snapshot_ref` 相符、早於 job 開始）、恰一筆 `snapshot_restored {verified: true}`（晚於 job 結束）、沒有 `restore_failed`。之前日誌寫著還原失敗，run 紀錄仍可寫 RESTORED、run COMPLETED。
- **回饋紀錄的反向檢查**（`E-AUDIT-FEEDBACK`，新）：每筆已錨定的 `feedback_recorded` 都要有對應的紀錄；之前刪掉回饋紀錄（連同 SARIF 抑制與抽查母體）不會報錯。
- **`run_created` 釘住 `run_kind` 與 `trigger`**（`E-RUN-COMMIT`）：`run_kind` 決定 R14 `FIXED`、Lane A 豁免與 `reuse` 規則。
- **金鑰登錄回滾以錨定事實偵測**（`E-KR-ROLLBACK`）：bundle 帶的登錄比任何 run 已錨定的 `key_registry_loaded.version` 舊，就是回滾（BL-43 的寫入端仍未實作）。
- 06 §1.8 工件矩陣補 W1 工具結果一列（Z1 執行期殘餘）並更新 run 紀錄與回饋紀錄兩列；02 B6 寫明 `gaps` 由 validator 推導。
- 新增 `tests/test_v07_r12_run.py`（25 個）與 `tests/mutations/r12_run.json`（18）。

### 裁決（PR2；`rule_version` 改為 `05-v0.11`）
- **R15 的兩個檢查不一致**（`E-VERDICT-VOTE`）：r11 讓 `derive.vote_valid` 以投票當時的成員判定，`E-VERDICT-VOTE` 的自我審查檢查卻仍用叢集目前的成員；r11 設計的情境（round 1 的反駁票、round 2 加入同家族回報者）同時被 `E-DERIVED` 要求 `valid: true` 又被判自我審查，合法的 bundle 做不出來（r11 的測試只看 `weighted_valid`，沒有跑整包驗證）。改為同一條規則；`voted_after_round` 也不再採信自填值：上限是該版裁決的 `verdict_changed` 之前已錨定的 CMD-2 計畫的最高輪次＋1。R15 只標反駁票。
- **`high_precision_min` 由 validator 釘住**（`E-CAL-POLICY`）：審查的 probe 把它改成 0.1、加一列下界 0.13 的規則、重釘並重簽，K-014 從 LIKELY 變成不受 R8 限制、非暫定的 CONFIRMED_CORROBORATED。現在必須是 0.9（或 null 停用）。
- **`FIXED` 不壓過仍在的反證**（第 15 列）：回歸 PASS 但掃描規則仍命中或驗證者反駁 → `DISPUTED`（`fix_contradicted`），與一般 run 裡同樣的證據一致；來源以可執行證明確認時，那些測試案例必須在本 run 重跑。
- **帶入叢集以來源狀態為下限**（R16，第 16 列；使用者決定）：帶入的叢集沒有本 run 的成員，回歸測試 FAIL、出錯或沒跑時前面的規則只會給 UNCORROBORATED／LIKELY，確認過的缺陷因此被降級、甚至進了只列報告的清單。現在維持來源的 `CONFIRMED_*`，加註 `regression_failed` 或 `fix_unverified`（02 §1.6 原本就這樣寫）。
- **已知限制**（使用者決定維持）：同一家族、不同基底血統的模型算兩個獨立觀察（範例 openai 的 `gpt` 與 `gpt-oss`，兩張支持票 S＝2.6358 ≥ θ 2.5）；05 §4.3 與 06 §3 #44 寫明理由與 M-2 的對策。
- 版本字串 `05-v0.10` → `05-v0.11`（歷史紀錄不改）；05 §4.2 的版本段落原本把第十輪寫成 `05-v0.10`，一併更正；CHANGELOG 開頭的歷程補 v0.9～v0.11。
- 新增 `tests/test_v07_r12_verdict.py`（29 個）與 `tests/mutations/r12_verdict.json`（19）；`test_v07_r11_verdict.py` 的 `regression_fixed` 測試改用 TC-012-01 真正的結果（來源證明的重跑），`r11_verdict.json` 一個錨點隨程式改動更新；`test_v07_r9_anchor.py` 的 K-301 輔助函式把註記寫成 `note`（schema 要 `reason`），之前沒有註記所以沒露出，R16 給 K-301 加上 `fix_unverified` 後改正。

### 流程與錨定模型（PR3）
- **到期未續跑的系統清理路徑**（`E-RUN-RESUME`、`E-RUN-GAPS`；使用者決定）：03 §5.2 寫「委任設定到期 → B6 → `COMPLETED_WITH_GAPS`」，但 r11 要求每次離開 `SUSPENDED`／`STOPPED` 都要有 `not_after` 之前人簽的 `run_resume`，這條路徑寫不出合法的紀錄。現在系統寫一筆已錨定的 `resume_expired`（`from_status` 相符），接著 `run_status_changed → COMPLETED_WITH_GAPS`，兩筆都晚於 `not_after`；`gaps` 必須有 `{kind: expired, ref: <run_id>}`（新 gap kind）。轉到其他狀態、人寫的 `resume_expired`、到期前的 `resume_expired` 都不算。
- **`run_resume.from_status` 必填**（schema；`E-AUDIT-ACTOR`）：之前沒寫就當成 STOPPED，03 §5.6 的那句刪除。
- **報告撤回改為委任層級的簽署文件**（新 kind `report-withdrawal`、新錯誤碼 `E-REPORT-WITHDRAWAL`；使用者決定）：06 §1.9 原本要「撤回事件寫入稽核紀錄」，但被撤回的 run 已以 `run_end` 錨點結束，再加一行就是重開 run。新文件由測試負責人與資安審查者簽署，validator 檢查被撤回的報告存在、只撤回一次、取代的報告來自較晚開始的另一個 run 且較晚產生、兩位簽署者不同人（lite 例外）。主範例撤回 `RPT-2026-10-06-001`（新增檢查組，共 24 組）。**金鑰外洩的復原**改為新的 `followup` run 重新走受影響的關卡（不在已結束的 run 裡重簽、不用 `carried_from`），舊報告以撤回文件處理；06 §1.9 #1／#4、§1.8、BL-53／54 同步。
- **`no_eligible_verifier` 進 G2**：r11 起 validator 就要求這類叢集有 G2 決定（`E-PIPELINE`），但 05 §3 規則 2、7、§4.2 邊界情況表、02 W3 第 6 步與 §5.1、03 §5.3 仍寫「不進 G2」；全部改正，03 §6.5 註明對 G2 負擔的影響。
- **`FIXED` 的周邊**：02 W5 寫明 `FIXED` 叢集成為種子威脅（`E-PIPELINE` 只放過 REJECTED；黑箱重播可推翻）；`W4_regression` 節點寫的裁決版本是 `readjudicated_by: W4_readjudicate`（02 §1.6、BL-49 統一）；05 §4.2 暫定例外與 07 MVP0-X4 補第 14～16 列（與 validator 一致）。
- **G4 核准者必須先認領 run**：`E-G4-INITIATOR` 與 `E-RUN-CLAIM` 合起來就是這條規則，02 §1.5 與 08 §4.2 寫明。
- 新增 `tests/test_v07_r12_flow.py`（26 個）與 `tests/mutations/r12_flow.json`（25）。`test_v07_r11_docs.py` 的檢查組數 23 → 24、`r11_docs.json` 的錨點隨 schemas README 的編號更新。

### 範例、估算與過時文字（PR4）
- **新增 `regression` 變體**：跟進 run 改為 `regression`，帶入的叢集 K-301 在 W3 由 R16 維持來源的 `CONFIRMED_EXECUTABLE`（`fix_unverified`），G4 核准重跑來源的可執行證明，B4 PASS 且正對照成立，B5 由 R14 判為 `FIXED`。建置時找到一個 validator 缺口：`E-TRACE` 要求結果的 `cluster_ids` 包含威脅的來源叢集（第一個 run 的 K-005），所以回歸結果永遠無法指向 R14 要裁決的帶入叢集；現在本 run 的帶入叢集代表它的來源叢集（只限結果自己的 run）。
- **`run.initiators` 不重複**（schema `uniqueItems`）：lite 變體把每個人換成 alice 後出現兩次 alice，建置時去重。
- **估算**：Lite 的 `claim_run`／G1／G2 目標改為「同日」（原本各 2 天，加起來超過 1 個工作天的報告目標），Lite 的 G3／G4 補 1 天；G3 由 security_reviewer 與 app_owner 共同核准，app_owner 人時改為 6～10（補 G3 的 5 人時）；07 §1.5 MVP-1 補上 M3（MVP-1 跑完整的 B0–B6），約 18 人週；02 §5.2 G0b「未提供 ROE」的純白箱 run 以 `COMPLETED` 結束（與 §1.4 一致）。
- **過時文字**：02～08 的「現況」、README 與 00 的狀態列改為第十二輪；02 W3 第 4 步亂掉的括號（「第八輪…；第七輪審查」）改為指向 05 §4.2 的版本段落，規則範圍 R0–R16；術語表補 `voted_after_round`、`refute_by_later_member_family`、`CAL_POLICY`、`g4_state`／`approved_since`、`W-RESULT-G4-WITHDRAWN`、回歸註記、`report-withdrawal`；「suspend 變體走 resume」改正（變體停在 SUSPENDED，resume 與到期清理由測試建構）。00 的裁決清單補 `FIXED`。
- **「範例沒有走過的路徑」表**補 `regression`／FIXED、resume、到期清理、COMPLETED_WITH_GAPS、關卡 round > 1、G3 over_cap、`W-RESULT-G4-WITHDRAWN`、報告撤回。
- 09 新增 BL-68（同家族不同血統的相關量測）、BL-69（到期清理與報告撤回的寫入端）。
- 新增 `tests/test_v07_r12_examples.py`（24 個）與 `tests/mutations/r12_examples.json`（13）；`test_bl60_variants.py` 加入 `regression` 變體；`test_v07_r10_docs.py`、`test_v07_r11_docs.py` 的狀態列斷言與 `r10_docs.json`、`r11_docs.json` 的錨點改為第十二輪。

## 第十一輪審查（2026-10-28）

依 [2026-10-28 設計審查（第十一輪）](docs/evidence/review-2026-10-28-r11.md)：三個獨立審查（validator 繞過、裁決與校準、方法論與文件），最嚴重的六項由主審查者重跑確認。

### run 生命週期與 W／B 階段產物的錨定（PR1）
- **resume 需要簽章**（`E-RUN-RESUME`）：`run_status_changed` 離開 `SUSPENDED`／`STOPPED` 時，進入暫停之後必須有一筆已錨定、人簽署的 `run_resume`（`from_status` 相符；簽署人的角色照舊由 `E-AUDIT-ACTOR`／`E-SIG-ROLE` 檢查），收件時間不晚於委任設定的 `validity.not_after`；resume 之後第一個 B 階段事件前必須有新的 G0b `VERIFIED`。之前一行未錨定的系統事件就能把暫停的 run 接回 RUNNING，不需要任何金鑰。
- **狀態鏈**（`E-RUN-STATUS`）：每筆 `run_status_changed` 的 `from` 必須是上一筆的 `to`；`WAITING_GATE → RUNNING` 之間必須有 `gate_decision`；完成的 run 的終態由 `gaps` 推導（只有 `manual` → `COMPLETED`，否則 `COMPLETED_WITH_GAPS`）。
- **W／B 階段產物釘進錨定鏈**（`E-AUDIT-ARTIFACT`）：已錨定的 `artifact_stored` 除了種子威脅，現在也釘住 W0 inventory 與 redaction map、合併與外部 DFD（B1）、run 列出的每份 Commander 計畫（`plan_id`）；每份產物恰有一筆。之前已完成的 run 可以刪掉 inventory 的檔案、盲點與環境變數而報告仍自洽。schema 的 `artifact_stored` 分支改為對所有產物要求 `artifact` 與 `sha256`。主範例與跟進 run 的稽核檔加入這些事件（seq 重編）。切片內容仍未錨定，列為 BL-67。
- **關卡輪數上限**（`E-GATE-ROUND`）：G1、G3 最多 3 輪，G4 最多 2 輪，其他 1 輪；schema 另設 `maximum: 3`。
- **發起者的反向對帳**（`E-RUN-CLAIM`）：`run.initiators` 列出的每個人都要有本 run 已錨定、簽章有效的 `initiator_claim`。範例的 G4 核准者 erin 原本被列為發起者卻從未認領，現在在 G4 開啟前認領；Lane A run 沒有人認領，`initiators` 為空、G0a 紀錄的 `initiator` 為 null（`E-GATE-INITIATOR` 只對 Lane A 允許 null）。
- **小項**：到達 W4／W5 的 initial run 必須有自己的 G1 不變量，followup／regression 以 `reuse[]` 帶入父 run 的 `invariants_ref` 才免檢（`E-W4-COVERAGE`）；還原演練只採計系統帳號寫在已錨定部分的 `restore_drill`（`E-RUN-RESTORE-DRILL`）。
- 新增 `tests/test_v07_r11_anchor.py`（30 個）與 `tests/mutations/r11_anchor.json`；`test_v07_r9_anchor.py` 的回捲測試改用新的 G4 錨點 seq 並預期 CMD-5 計畫失去釘住（`E-AUDIT-ARTIFACT`）。

### 裁決參數與獨立性（PR2；`rule_version` 改為 `05-v0.10`）
- **校準的政策常數由 validator 釘住**（`E-CAL-POLICY`，新）：05 §4.3 的 `smoothing_k`、`near_zero_rules` 與 §5.7 的 `threshold_search` 限制寫在 `checks.CAL_POLICY`，`calibration.yaml` 寫不同的數字就是錯誤。審查的 probe：`wilson_lower_max: 0.0` 加上 θ 1.4，重釘 `config_pins` 並重簽委任設定後，兩個叢集從 LIKELY／UNCORROBORATED 變成 CONFIRMED_CORROBORATED，validator 只剩報告計數一個錯誤。
- **θ 的切分統計記原始計數**（`E-CAL-THETA`）：`calibration`／`holdout` 新增 `tp`，validator 以 tp／n 重算 precision 與 Wilson 95% 界限（新增 `checks.wilson_upper`）；範例的數字重算（例如 authz 的校準切分 43／46 → 0.9348、下界 0.825）。
- **每個有權重的模型都要有 canary 結果**（`E-CAL-CONTAMINATION`）：沒有檢查過不等於乾淨。
- **票的合格性以投票當時的成員判定**（`votes[].voted_after_round`，必填）：只有 `reporter.round` 不大於它的成員算在內（`derive.members_at_vote`）；之後加入的同家族或同基底血統成員不作廢既有票，改加註 `refute_by_later_member_family`（R15）。審查的 probe：K-005 加一張 nvidia 的反駁票是 DISPUTED，再讓 nvidia 的 reviewer 回報同一處，反駁票失效、變成不進 G2 的 LIKELY；現在仍是 DISPUTED 並帶註記。
- **`no_eligible_verifier` 的叢集一律進 G2**（`E-PIPELINE`）：合格驗證家族為空的叢集，它的 LIKELY 只靠回報者，由人決定。
- **事先登記的 PASS 也要求作者獨立**（`derive.classify_result`）：與 `E_proof` 對稱；同家族寫、自己解讀的 W4 PASS 不能把別家族投出的確認降成 DISPUTED，改為 `E_inc`。
- **新裁決狀態 `FIXED`**（R14，決定表第 14 列）：`regression` run 帶入的叢集，來源裁決為 `CONFIRMED_*`、回歸測試合格 PASS 有正對照、沒有 FAIL 類證據。報告列為「已修正」，SARIF `baselineState: absent` 加 `suppressions`（08 §11.16）；`verdict_counts` 多一個鍵；不是暫定裁決。範例沒有 regression run，只在記憶體中測試（BL-49 的 `W4_regression` 節點仍未實作）。
- 版本字串：`05-v0.9` → `05-v0.10`（CHANGELOG 開頭、02 W3、08 §3 原本停在 `05-v0.8`／`05-v0.7`，一併更正）。
- 新增 `tests/test_v07_r11_verdict.py`（23 個）與 `tests/mutations/r11_verdict.json`；`r8_validator.json` 的 F5 錨點隨 G2 條件更新。

### 方法與契約（PR3）
- **Lite 的證據價值寫進報告**（`report-manifest.evidential`，必填；`E-REPORT`）：`separated`（team／full，職責分離）或 `self_attested`（Lite：一人持有所有金鑰、跑所有區域，簽章、錨點與收件時間只供自查，不可作為對外證據）；validator 依 `assurance_profile` 推導，寫錯就是錯誤。02 §1.7、06 §3 #26、08 §11.16 同步。
- **Lite 不能記錄 `false_positive`**（`E-FEEDBACK`）：抑制 FP 要兩個人（08 §11.16），Lite 只有一個；Lite 以 `wont_fix`／`needs_info` 自簽抑制，報告標為自行抑制。
- **`rule_trace` 文字檢查的漏洞**（BL-01；`E-VERDICT-TRACE`）：箭頭可寫 `->`、`→`、`=>`，狀態不分大小寫（之前 `->rejected` 不算宣告）；一個項目只有**最後一個**箭頭是宣告（之前 `not ->REJECTED … ->LIKELY` 是誤報）；數字可寫 `S = 1.0`、`S: 1.0`、`S≈1.0`、`θ_confirm=`、帶正負號（含 Unicode 減號）；`=` 後不是純十進位（`1.3179e3`、`0x1`）直接報錯，之前 `score=1.3179e3` 被讀成 1.3179 而通過。
- **文件矛盾**：純白箱 run 的終態——02 §1.4 原本寫 `COMPLETED_WITH_GAPS`，與 03 §5.2 及 PR1「終態只由 `gaps` 推導」不符，改為 `COMPLETED`；02 W5 的 `report_only` 寫明嚴重度與風險由工具包計算、validator 不檢查（與 schema 說明一致）。
- 新增 `tests/test_v07_r11_contracts.py`（30 個）與 `tests/mutations/r11_contracts.json`；`bl01_trace_text.json` 的兩個錨點隨 regex 改寫更新。

### 文件矛盾、估算與審查紀錄（PR4）
- **SKIPPED／MANUAL**：08 §11.18 把 whoami 與 CAPTCHA 缺失寫成 `MANUAL`，改為 job `SKIPPED` 列入 `gaps`（與 02 B4、06 #41 一致）。
- **帶簽章的事件**：schemas README 補上 `spot_check_result`（`E-AUDIT-SIG` 本來就要求）；「檢查項目（23 組）」補 `g_feedback`、`g_w4_testcases` 兩條。
- **估算對齊**：03 §6.5 的 G1 以 ASVS L1 70 條估（3.5 人時，之前 10～30 條）、G4 上限改引 `g4_max_items`；07 MVP0-X8 的 2 小時門檻不含 G1、G1 另計；07 §1.5 與 08 §9.2 統一為兩位工程師，§1.5 標為下限（BL-63）。
- README 狀態列、審查紀錄清單與術語表（補 10 個詞：變體 bundle、`rule_trace`、`over_cap`、`report_only`、`post_g2_conflict`／`w4_became_disputed`、`gate_load_warning`、`role_consolidation`、`g5_escalation`、`SUSPENDED` 與 resume、`evidential`；裁決狀態補 `FIXED`）；00 的狀態與最新審查紀錄連結。
- 新增 [docs/evidence/review-2026-10-28-r11.md](docs/evidence/review-2026-10-28-r11.md)；09 的 BL-63、BL-65 加註。
- 新增 `tests/test_v07_r11_docs.py`（12 個）與 `tests/mutations/r11_docs.json`。

### 外部審查（對 `2823823`）的三項（PR5）
依 [審查紀錄 §9](docs/evidence/review-2026-10-28-r11.md#9-外部審查對-2823823-的核實)：三項都成立；第 1 項的大半已由 PR2 修正，剩下的尾巴與另外兩項在這裡處理。
- **校準的機率欄位有範圍**（`calibration.schema.json`）：`split_stats` 的 precision／recall／ci_low／ci_high、`threshold_search` 與 `wilson_lower_max` 的限制、`primary_hypothesis` 與 `exploratory` 的比率、M-11 `by_model` 的值限制在 0..1；差值與 κ 限制在 −1..1。PR2 之後重算會抓到寫錯的值，現在 schema 這一層也守住（120% 的 precision 是 `E-SCHEMA`）。
- **θ_reject 的 `tp` 是真缺陷數**（`E-CAL-THETA`，修正 PR2 引入的錯誤）：schema 與 05 §5.7 一向定義 `tp` 為被駁回叢集中的真缺陷數，PR2 的重算也是這樣算 precision，但 `theta_problems` 把 `1 − precision` 當真缺陷比例，結果文件自己的例子（60 個駁回、0 個真缺陷）不可行、`tp = n` 反而可行。改為直接比對 precision 與 Wilson 上界 `ci_high`；r10 的測試資料改為 `tp: 0`。05 §5.7 補上最小可行數：即使 0 個真缺陷，上界 ≤ 0.08 也至少要 45 個被駁回的叢集（n＝40 為 0.0876）。
- **G4 核准只有一條規則**（`derive.g4_state`）：`derive.g4_approved` 跳過整份 `REJECTED` 紀錄、`checks.g4_latest_decisions` 不跳過、`g5_g4_link` 又讀 `EXPIRED`；E-RESULT-G4 以**最新那份**紀錄的時間當核准時間，所以後補一筆相同內容的 accept，就把先前合法的執行誤報成「核准前執行」。現在四處共用 `g4_state(run, testcase, at)`：「執行當時是否已核准」看 job 的 `sandbox_job_start`，「目前是否可派送」看日誌末端；相同內容的再次 accept 不移動核准時間。執行後被撤銷的核准：結果保留事先登記（E_proof），測試案例不得再派送，validator 報警告 `W-RESULT-G4-WITHDRAWN`（使用者決定）。03 新增 §6.6。
- **突變工具不再把任何非零退出碼當成功**（`tools/mutation_check.py`）：選不到測試（exit 5）、用法錯誤（4）、收集或匯入錯誤、基準本來就失敗，全部是 `VERIFY`；先在未突變的複本確認選到的測試全過，突變後必須是斷言失敗才算 `CAUGHT`；子行程不寫 `.pyc`（同大小的突變在同一秒寫入時會載入舊的快取）。全部清單在新工具下重跑，發現兩個舊問題：`r10_anchor.json` 有一項突變把一個多行呼叫換成 `if not True:`，留下語法錯誤，所有測試在載入時就失敗（exit 4），舊工具把它算成抓到，現已改成合法的突變；`r10_verdict.json` 的「保留切分太小」突變沒被抓到，因為 `test_a_threshold_does_not_generalise_on_a_tiny_holdout` 的保留切分沒有 `tp`，PR2 之後它是因「不是計數」而通過、沒有走到大小檢查，現已補上一致的原始計數並斷言大小檢查的訊息。`test_a_w4_result_never_overrides_even_if_named_at_g4` 的 W4 結果比 G4 決定早執行，把執行時間移到 G4 之後（斷言不變），因為「已核准」現在看執行當時。
- 新增 `tests/test_v07_r11_external.py`（33 個）、`tests/test_mutation_check.py`（11 個）、`tests/mutations/r11_external_checks.json`（15）與 `r11_external.json`（7）。

## 待辦 BL-66、BL-01、BL-47、BL-05 與 `suspend` 變體（2026-10-27）

### 每個錯誤碼都有測試（BL-66）
- BL-64 的錯誤碼表列出 96 個沒有任何測試引用的錯誤碼（當時寫 97 個）。四個新測試檔（`tests/test_bl66_trust.py`、`test_bl66_run_gates.py`、`test_bl66_pipeline.py`、`test_bl66_config.py`）逐一觸發每個錯誤碼，列出的每個分支各一個測試；四份突變清單逐一停用每個檢查，147 個突變全部抓到。沒有找到 validator 缺陷。
- `E-AGENT`、`E-MODEL` 在 `run_all` 中被 `E-INPUT-SHAPE` 先擋下，測試另外直接呼叫 `g_models`；`E-LOAD`、`E-KIND`、`E-JCS` 等載入期錯誤以暫存目錄中的壞檔案觸發。
- `tests/test_bl66_coverage.py`：新的錯誤碼沒有測試時失敗；錯誤碼表不再有「—」。

### `rule_trace` 說明文字（BL-01）
- `R<n>:` 之後的說明可以自由書寫，但寫出的事實必須正確：`->狀態`（或 `->cap 狀態`）必須是該規則留下的狀態（`adjudicate.trace_statuses`：決定規則與 R2 是決定時的狀態、R8 是 `LIKELY`、R11～R13 是最終狀態），`score`、`theta_*`、獨立來源與家族數、計權票數寫成 `名稱=數字` 時，必須在寫出的位數內等於重算值（`E-VERDICT-TRACE`）。
- 一上線就找到 5 份範例裁決（K-011 兩版、K-014、K-015、K-016 的 W3 版）的 R2 說明仍是 r10 之前的權重與門檻；05 §4.2 的範例 `rule_trace` 也是舊值。已更正並重簽。`tests/test_review_fixes.py` 有一個測試把唯一的計權票改成非驗證者，現在一併更正 R2 說明。

### 範例 B′ 的存取矩陣（BL-47）
- 範例 `invariants.yaml` 加入 `workspace_member`／`workspace_document` 兩列（同工作區可讀、只有上傳者可改或刪），G1 重簽；04 §6.3 不再註明缺列。報告的存取矩陣涵蓋率如實由 1.0 降為 0.5714（7 格中的 4 格：範例 B′ 沒有 testcase）；釘住 1.0 的 4 個既有測試同步更新。

### `suspend` 變體（BL-60 後續）
- 第三個變體：跟進 run 的 G4 開啟 72 小時沒有人決定，Gate Service 寫入沒有簽章、只有 `needs_info` 的 `EXPIRED` 紀錄，run 轉為 `SUSPENDED`（沒有 `run_end`）；同一個 run 的 ASI09 抽查推翻第一個 run 的 G5，由獨立的 grace 簽署。對之後 run 的 G5 升級仍只在記憶體中測試（範例沒有更晚、帶 G5 的 run）。
- 建置時發現 validator 缺口：`EXPIRED` 的 G3／G4 紀錄只能有 `needs_info`，「結果與決定一致」的檢查卻要求 `PARTIALLY_APPROVED`，任何逾時的 G3／G4 都會被拒絕（`E-GATE-OUTCOME`）。已修正。

### 一個主題一個主頁（BL-05）
- 保留期限（06 §2.2.1）、稽核尾端保護（03 §13.1）、金鑰登錄與簽章（03 §6.1）、OWASP LLM Top 10 版本（04 §2.3）、promptfoo 的出站控制（03 §7.5）各指定一個主頁；其他文件改為一句話加連結，`tests/test_bl05_home_pages.py` 守住。

## 待辦 BL-64、BL-60（2026-10-27）

### 變體 bundle（BL-60）
- 兩個**變體 bundle**在真實簽署的資料上走過主範例沒有走過的路徑：`lite`（單人委任、只有 S0／S1、S2 改為 MANUAL 而沒有 G5、沒有抽查）與 `edge`（G2 駁回由 G2_apply 依 R10 決定、`full` 等級的 G5 兩人核准、跟進 run 觸發停止條件後中止）。
- 變體是覆蓋：`docs/examples/variants/<名稱>/` 只放與主範例不同的檔案與 `removed.txt`；`vchlib.bundle.load_variant` 套用它，`validate_schemas.py --variant` 驗證它。新工具 `tools/build_variants.py` 從主範例以腳本修改、重算並重簽，`--check` 加進 CI。
- 建置時找到兩個 validator 缺口並修正：G4 核准的 MANUAL 測試案例不再要求工具包的 job（`E-JOB-AUDIT`）；G2 駁回的叢集，最新裁決版本必須在 G2 之後（`E-VERDICT-G2`）。`E-SCHEMA-NO-EXAMPLE` 只檢查主範例。
- schemas README 的「範例沒有走過的路徑」表標出變體走過的列，新增停止條件一列；BL-60 移到已完成（SUSPENDED 與抽查推翻後升級 G5 仍只在記憶體中測試）。
- 新增 `tests/test_bl60_variants.py`（17 個）與 `tests/mutations/bl60_variants.json`。

### 錯誤碼表整併（BL-64）
- schemas README 的錯誤碼表原本分成兩段、250 列：11 個錯誤碼散在多列，28 個錯誤碼只出現在檢查清單或別列的說明裡。現在是單一的表，validator 會回報的 314 個錯誤碼與警告碼每碼恰好一列，依 17 個家族分組、組內依字母排序。
- 新工具 `tools/build_error_table.py`：規則欄仍是手寫，工具負責列的集合、排序，以及由 `tests/` 自動產生的「守住的測試」欄；`--check` 加進 CI。
- 產生清單時發現 97 個錯誤碼沒有任何測試直接引用，列為 BL-66。
- 新增 `tests/test_bl64_error_table.py`（11 個）與 `tests/mutations/bl64_error_table.json`。

## 第十輪審查（2026-10-27）

依 [2026-10-27 設計審查（第十輪）](docs/evidence/review-2026-10-27-r10.md)：三個獨立審查（validator 繞過、裁決與校準、方法論與文件），最嚴重的 5 項由主審查者重跑 probe 確認。

### 契約、審查紀錄與待辦（PR4）
- **harness 的可觀測性與值班**（06 §1.11，契約）：健康檢查、Audit Writer 或 Z3 副簽不可用時 fail closed、錨點延遲與關卡等待等指標、三級告警、值班與事故紀錄；BL-61。
- **審查者與抽查人的資格**（06 §1.12，契約）：security_reviewer 的經驗與練習對答（κ ≥ 0.6）、app_owner、利益衝突、抽查推翻率回顧、每 12 個月重新認證；BL-62。
- **人力與時程估算**（07 §1.5，[H]）：M1～M5 合計 48 人週、29 日曆週（兩位工程師），關鍵路徑與重估條件；BL-63。
- 審查紀錄 `docs/evidence/review-2026-10-27-r10.md`；09 待辦加入 BL-61～65（BL-64 錯誤碼表整併、BL-65 外部錨點）；README 的審查紀錄清單與 00 的最新紀錄連結。
- 新增 `tests/test_v07_r10_contracts.py`（5 個）與 `tests/mutations/r10_contracts.json`。第九輪的「00 連到最新紀錄」測試以字串排序找最新紀錄（`r9` 排在 `r10` 之後），改為依日期與輪次排序；兩個第九輪文件突變的錨點改指第十輪的連結。

### 文件整併（PR3）
- **02～08 開頭的變更摘要**（共 432 行，九輪累積）原文移到 [docs/evidence/doc-history.md](docs/evidence/doc-history.md)（標題降一級、相對連結改寫）；每份文件改以一段「現況」開頭，寫明目前的裁決規則版本。
- **版本標籤**：規範性文字中「v0.x：」「v0.x（審查 rN …）：」與「（v0.x）」之類的前綴與括號標籤拿掉（02～08 與 schemas README，約 400 處）；說明「為什麼這樣規定」的句子仍可提到舊版本的行為。帶標籤的標題改名（06 §1.8～1.10、03 §6.5、04 §6.3、07 §1.4、08 §5.4、§11、§11.18、schemas README 三個小節），所有連結跟著改。
- **README**：狀態列改寫（停在第八輪、`05-v0.7`）；術語表補上第八～十輪的詞彙（Audit Writer、`anchor_counter`、`run_end` 錨點、基底血統、`root_score`、棄權、Calibration Lab、`carried_from`、跟進／回歸 run、內容釘選、`observations_source`、`pr_origin`、抽查、checkpoint、`technical_proof`、`db_comment`、infrastructure_owner）。
- **零散修正**：03 §6.5 的 G2 人數與 02 §1.7 一致（兩人規則只在 G5）；Lite 報告標示「未經獨立抽查」（00、02 §1.7）；`RunStatus.SUSPENDED` 的註解加上 ROE 在 B 階段到期；08 U-18 標為已處理；whoami 失敗的 job 是 `SKIPPED` 不是 `MANUAL`；03 §13.1 的尾端保護寫進 `run_end` 規則與錨點編號；04 §7 樣板補上 `db_comment` 與 `technical_proof`；Haiku 4.5 的退役日改為已過；09 §4.1 的標題層級；第八輪 validator 測試數更正為 57。
- 新增 `tests/test_v07_r10_docs.py`（15 個）與 `tests/mutations/r10_docs.json`；第九輪 `03 rule_version history` 突變錨點改指新的歷程寫法。

### 裁決與校準（PR2；`rule_version` 改為 `05-v0.9`）
- **S 每個根取最強的一票**：同根的票立場一致時取 |w| 最大者（`derive.root_score`）；第九輪取平均，同根多一張較弱的支持票會把 S 拉到 θ 以下。
- **棄權當作擲硬幣**：一張棄權票以半對半錯計入正確率、ā 與 Wilson 下界（`checks.effective_counts`）；`abstain_rate_max` 保留為硬上限。範例權重下降（nemotron_self authz support 1.4633 → 1.3179、claude_sonnet 1.4425 → 1.2853），兩個根的支持仍跨過 θ_confirm 2.5，範例裁決狀態不變、分數改變；engagement 的 `config_pins.calibration` 重算。
- **θ_reject 的守衛**（`E-CAL-THETA`）：每個桶的 θ_reject 高於任何一張反駁票的權重，否則一張反駁票就自動駁回單一家族的叢集；`generalised: true` 需要保留切分 n ≥ 10。
- **`sampled` 不能自填**（`E-TC-TRIALS`）：`trials.sampling: sampled` 不再是機率型訊號；只宣告它而沒有目標側訊號是錯誤。第八輪的 `test_sampling_sampled_is_a_signal` 改為斷言新語意。
- **合格分析者不同意 → `E_inc`**：事先登記的解讀不再蓋過合格 Result Analyst 的 `agrees: false`。
- **作者不明不算獨立**：W4 測試作者集合為空 → 不獨立；有 W4 結果時 agents.yaml 必須登錄 test_generator 與 test_critic（`E-AGENT-ROLES`，新）。
- **校準汙染欄位生效**（`E-CAL-CONTAMINATION`、`W-CAL-CONTAMINATION`，新）：canary 重現的模型權重為 0；哨兵 app 在保留切分；`holdout_access_log` 不早於預先登記；有權重的模型被標示變體召回落差時警告。
- **R8 是防禦縱深**：在 `E-CAL-THETA` 之下第 11 列一定需要兩個根，R8 不會觸發；05 §4.2 改寫並以窮舉測試證明。
- 文件：00、03、05（第十輪摘要、§4.2 R8、§4.3、§5.4、§5.7）、08、schemas README、verdict schema。
- 新增 `tests/test_v07_r10_verdict.py`（22 個）與 `tests/mutations/r10_verdict.json`；斷言規則版本的五個既有測試改為 `05-v0.9`；第八、九輪五個突變錨點改指新程式（`ext2 sampling signal` 因語意反轉而移除）；第八輪 `test_derived_from_names_a_registry_lineage` 與第九輪 `test_a_feasible_theta_meets_the_search_limits` 的斷言改指它們守的那一則訊息（突變檢查發現它們被其他檢查遮蔽）。

### 錨定模型的三個缺口與穩健性（PR1）
- **已完成的 run 不能重新打開**（`E-AUDIT-TAIL`）：`run_end` 錨點之後不能再有任何行，不論 run 紀錄自填什麼狀態。第九輪的 `E-RUN-STATUS` 跟著最後一筆 `run_status_changed`，但那一筆可以是 `run_end` 之後附加的未錨定行，所以不需金鑰就能把已完成的 run 改回 RUNNING、繼續附加。
- **報告 manifest 由事件綁住**（`E-AUDIT-REPORT`、`E-ID-DUP`）：每個 run 只有一份 manifest，它必須恰有一筆已錨定的 `report_published`（`report_id` 相同、`report_manifest_sha256` 相符）。第九輪只比對 run 的第一份 manifest；`audit_log` 產物改對照同一 `report_id` 的事件。
- **關卡紀錄的內容釘進 `gate_decision`**（`E-AUDIT-GATE`）：`payload.gate_record_sha256` 是紀錄去掉簽章的 content hash（`derive.gate_record_sha256`）。第九輪只釘關卡、結果與時間，核准者能用自己的金鑰在決定被錨定後增刪決定項目再重簽。
- **紙上的 W4 測試不算覆蓋**（`E-W4-COVERAGE`、`E-W4-AUDIT`）：run 完成後每份 w4-testcase 都要有 W4 結果；每筆 W4 `sandbox_job_end` 指名本 run 的 W4 結果，開始的 W4 job 都有結束事件。
- **所有權結果綁回 Z3 事件**（`E-RUN-OWNERSHIP`）：`ownership_check` 的 payload 列出每個目標的 `{target_id, method, ok}`；每筆 `run.ownership_results` 對應同批次、已錨定的事件，`checked_at` 不晚於收件時間，事件早於對該目標的第一個 B4 job。範例的事件改為列出四個目標。
- **穩健性**：錨點編號缺號改為一次掃描排序後的編號（第九輪建 `set(range(1, max))`，一個編號 10⁹ 的未簽錨點就要數 GB 記憶體）；inventory 參照的表格索引改用 `[0-9]` 正規式（`"²".isdigit()` 為真，`int("²")` 會讓整份文件以 `E-INTERNAL` 跳過）。
- 文件：06 §1.8 完整性矩陣與 §3 #16（整個較晚的 run 被刪除時錨點編號仍連續，外部錨點是唯一防線）、03 §13.1、02 B0、schemas README、audit-event schema（`gate_decision`、`ownership_check` 的 payload）。
- 新增 `tests/test_v07_r10_anchor.py`（19 個）與 `tests/mutations/r10_anchor.json`；第九輪 `r9_examples.json` 的四個 `PER_RUN_SINGLETONS` 突變錨點改短；第九輪的回捲測試多一個 `E-AUDIT-REPORT`（保留下來的 manifest 已沒有 `report_published`）。

## 第九輪審查（2026-10-27）

依 [2026-10-27 設計審查（第九輪）](docs/evidence/review-2026-10-27-r9.md)：三個獨立審查（validator 繞過、裁決與校準、方法論與文件）加上使用者提供的外部審查（2 項，都重現）。

### 範例、穩健性與過時文字（PR4）與審查紀錄
- 範例加上一筆已錨定、簽署的 ASI09 抽查（heidi 重看 V-005-2）；`sign_examples` 簽 `spot_check_result`。
- schemas README 新增「範例沒有走過的路徑」表：每一條文件化但範例沒有走過的路徑（Lite、G2 駁回、ABORTED、STOPPED、PII、G5 兩人、regression、EXPIRED、回捲）指名涵蓋它的測試，由測試守住；第二個 bundle 列為 BL-60。
- `E-ID-DUP` 涵蓋 commander-plan 的 `plan_id`，以及每個 run 一份 inventory、seed-threats、redaction-map、每個 viewpoint 一份 DFD；威脅的 DFD 元素改對照它所屬 run 的 merged DFD。
- 過時文字：README 的審查紀錄清單、00 連到最新紀錄、03 的 `config_pins` 七份與 rule_version 歷程、04 的共享平台清單（21 個，與程式相同）、09 開放項目依編號排序。
- 審查紀錄 `docs/evidence/review-2026-10-27-r9.md`；新增 `tests/test_v07_r9_examples.py`（15 個）與 `tests/mutations/r9_examples.json`。

### 設計契約（PR3）
- **所有權驗證的方法綁回 ROE**（`E-RUN-OWNERSHIP`）：每筆結果的方法等於 ROE 為該目標宣告的方法，B4 job 跑過的每個目標都有 ok 的結果。v0.7 從不讀 `run.ownership_results`，範例的 DB 目標以 `dns_txt`「通過」；run schema 與 03 §5.1 補上 `db_comment`，範例改正。
- **ASI09 抽查的母體**（`E-SPOT-CHECK`）：除了關卡紀錄，也可以抽查裁決、叢集與回饋（06 §1.1 的母體），抽查人獨立於該 run 的發起者、該叢集的 G2 核准者與回饋簽署者；Lite 不做抽查（06 §1.1 原寫「自行抽查」，與獨立性規則矛盾），報告首頁標示「未經獨立抽查」。audit-event schema 列出 `item_kind`。
- **跟進 run 自己的 G1**（`E-RUN-G1`）：有 G3 決定的 run 一定有核准的 G1；範例的跟進 run 以 `GR-G1-0002` 逐項沿用 `GR-G1-0001`，沿用的不變量 `signoff` 指向來源紀錄（`E-TRACE-INVARIANT`）。02 §1.6 的「從 B 階段開始」說明不跳過 G1。
- **文件矛盾**：ROE 在 B 階段入口過期 → `SUSPENDED`（02 §5.2 與 03 的狀態圖改正）；02 §1.4 G2 列的 R10 對齊 v0.6；Lite／Team 的升級只改 G5 規則（02 §1.7、06 的 v0.3 摘要加註）；PII 停止是 job 級（02 B5、06 §1.3）；07 的 Lite pilot 人數對齊 ≥8。
- **補上的規格**（契約，未實作）：03 §6.5 人力負擔與目標周轉；06 §1.10 harness 的多租戶與 CLI／API 角色（BL-58）；06 §2.2 偵測到個資的 CAS 內容與校準語料去識別化；07 §1.2 對照一次外包滲透測試；08 §11.18 受測系統準備檢核表、W4 MANUAL 需求的 G4 核准與執行時釘住的結果 hash（BL-59）。
- 新增 `tests/test_v07_r9_contracts.py`（12 個）與 `tests/mutations/r9_contracts.json`（8 個突變）；第八輪 `r8_validator` 的 M2 突變錨點改指新的變數名。

### 投票的獨立性與校準（PR2；`rule_version` 改為 `05-v0.8`）
- **S 以基底血統計**：同一個根的計權合格票取平均（`derive.root_score`）；v0.7 讓 claude_sonnet＋claude_opus 兩張同根支持票相加跨過 θ_confirm，單一血統就能確認。
- **血統宣告一致**（外部審查 2）：同一血統的模型宣告相同的 `derived_from`（`E-MODEL-LINEAGE`）；根不再依 models.yaml 的順序而變。
- **機率型只判定一次**（外部審查 1）：FAIL 的重播規則用分類時的判定；有機率型訊號的測試必須宣告 `trials.sampling: sampled`（`E-TC-TRIALS`）。
- **W4 事先登記證明要求作者獨立**：回報家族自己寫、自己審的 W4 測試，FAIL 需要合格的 Result Analyst，否則是 `E_fail_u`。
- **θ 的 §5.7 限制重算**（`checks.theta_problems`，`E-CAL-THETA`）；θ_confirm 高於該桶任何單張支持票的權重。
- **棄權率**：校準的每一邊記 `n_abstain`，棄權率 ＞ `abstain_rate_max`（0.3）→ near_zero（`E-CAL-WEIGHT`）。範例每邊約 9% 棄權，權重不變；engagement 的 `config_pins.calibration` 重算。
- **誤報抑制要兩個人**：其中一位是沒有在 G2 決定該叢集的 security_reviewer。
- 文件：00、03、04 §4.4、05（摘要、§4.3、§5.7、§5.10、R2 說明與舊的平滑公式）、08、schemas README、verdict schema。
- 新增 `tests/test_v07_r9_verdict.py`（20 個）與 `tests/mutations/r9_verdict.json`；斷言目前規則版本的四個既有測試改為 `05-v0.8`；第八輪兩份突變清單的錨點跟著改（`ext2` 改指新的 sampling 檢查，`M4` 由本輪的兩個 FP 突變取代）。

### 錨定的根因（PR1）
- **回捲已完成的 run**（致命，不需金鑰）：Z3 對每個副簽的錨點編上本委任的遞增編號 `payload.anchor_counter`（在副簽範圍內）；所有 run 的編號必須連續、依收件時間遞增（`E-AUDIT-ANCHOR-GAP`）。v0.7 第八輪的錨點清單是從稽核檔推回 run 紀錄的，只控制 Z1 的人能把已完成的 run 截回較早的錨點、刪掉 B4 證據、G5、B5 裁決與報告，validator 零錯誤。06 §3 #16「尾端截斷只能截到最後一個錨點」的說法更正。
- **run 紀錄跟著稽核檔**：`run.status` 是最後一筆 `run_status_changed` 的 `to`（`E-RUN-STATUS`）；已錨定的 `run_created` 釘住 `repo_commit`，run 與 W0 inventory 必須相同（`E-RUN-COMMIT`）。
- **未錨定的 `verdict_changed` 不是裁決**（`E-AUDIT-VERDICT`）。
- **裁決釘住叢集、叢集釘住發現項**：verdict 新增 `cluster_sha256`、cluster 新增 `member_finding_sha256`（推導）；v0.7 第八輪在裁決之後改寫成員發現項不會被發現。帶入的叢集不能有自己的成員（`E-CLUSTER-CARRY`）。
- **裁決鏈**：白箱與 tool_only 叢集的第一版一定是 `W3_adjudicate`（`E-VERDICT-PHASE`）；`G2_apply` 版本一定引用決定該叢集的 G2 紀錄（`E-VERDICT-G2`）。
- **種子威脅**：W5 的 `artifact_stored` 釘住 seed-threats 的 content hash（`E-AUDIT-ARTIFACT`）；種子的來源叢集屬於種子文件的 run（`E-TRACE-SEED`）。
- **job**：B 階段的 `sandbox_job_*` 都要對應 `run.jobs`，完成的 run 對 G4 核准的每個測試案例都有 job（`E-JOB-AUDIT`）。
- 文件：02 §1.6、03 §5.4 `run_init` 與 §13.1、06 §1.8 完整性矩陣與 §3 #16、schemas README 錯誤碼表。
- 新增 `tests/test_v07_r9_anchor.py`（20 個）與 `tests/mutations/r9_anchor.json`（15 個突變）；`test_v02_hardening` 的兩個「進行中 run」測試改用真正未完成的跟進 run（把已完成的 run 標成 RUNNING 現在是 `E-RUN-STATUS`）。

## 第八輪審查（2026-10-26）

依 [2026-10-26 設計審查（第八輪）](docs/evidence/review-2026-10-26-r8.md)：三個獨立審查（validator 繞過、裁決與校準、方法論與文件）加上使用者提供的外部審查（6 項，全部重現）。設計文件仍為 v0.5 的版本號；程式與 schema 的註解以 v0.7 標示本輪變更。

### 範例、流程與過時文字（第 5 組）與審查紀錄
- 稽核事件的 `node` 改為列舉（W0～W5、B0～B6、關卡、`claim_run`、`feedback`、`abort_handler`、`resume`、START／END、`CMD-n`）；範例的 `W6` 改為 W5，`budget_exhausted` 移到 W3（它發生在 G2 之前）。
- `run.w4_results` 由 validator 推導（W4 結果的內容 hash）；`repo_commit` 一律 40 字元；checkpoint 的 `schema_version` 對齊。
- 流程證據進 repo（M8）：`.github/pull_request_template.md` 的檢查表；`tools/mutation_check.py` 與 `tests/mutations/*.json`（第八輪三份清單共 54 個突變）；`--anchors-only` 檢查清單是否過期，並有測試守住。
- 相依套件（M9）：`requirements.lock` 釘精確版本，CI 改用它；hash 鎖定列為 BL-57。`pyproject` 與 `toolkit_version` 對齊為 0.5.0。
- 過時文字：schemas README、verdict schema、08 的 `rule_version`；README 的狀態與 `config_pins` 清單；`validate_schemas.py` 的 docstring；09 的 BL-07～09 說明與 BL-51／52 順序、錨點；本 CHANGELOG 的第七輪小節與版本規則；r7 審查紀錄的「本 PR」改為 #19。
- 審查紀錄 `docs/evidence/review-2026-10-26-r8.md`；新增 `tests/test_v07_r8_process.py`。

### 完整性模型與方法論（第 4 組）
- **交付物綁進錨定鏈**（H4）：`verdict_changed` 釘 `verdict_sha256`、`report_published` 釘 `report_manifest_sha256`（`E-AUDIT-VERDICT`／`E-AUDIT-REPORT`）；v0.6 只釘 id 與狀態，錨點之後改裁決的嚴重度、`rule_trace`、證據引用或報告都不會被發現。06 §1.8 新增工件完整性矩陣。
- **`toolkit.yaml` 納入 `config_pins`**（M1）；`gate_queues.*_max_items` ≥ 1（`E-TOOLKIT`）。
- **回饋的抑制要兩個人**（M4）：app_owner 單獨簽署的 `false_positive` 是 `underReview`，security_reviewer 以 `co_signed_by` 副簽才 `accepted`；叢集 `updated` 時抑制失效；被抑制項目列入 ASI09 抽查；只有已裁決的誤報才暫停 high-precision 規則（05 §5.10）。範例 FB-001 改為 `underReview`。
- **ROE 失效的結果統一**（H1）：到期 → `SUSPENDED`，撤銷或驗章失效 → `ABORTED`，不論在 B 階段入口或進行中（02 §1.4 為唯一來源；§1.6、03 §5.6、BL-48 引用）。
- **Lite 的 G2 只能 accept／needs_info**（M3；`E-GATE-OUTCOME`）；MVP0-X8 的 pilot 改為 ≥8 人並計入 `claim_run` 與 G2。
- **人數需求改寫為資安審查者人數**（M7）；升級後只有 G5 規則改變，只有 2 位審查者的委任不能再執行 S2。
- **帶入的叢集是新實例**（外部 5）：cluster 新增 `carried_from`（`E-CLUSTER-CARRY`）；範例跟進 run 以 `K-301` 帶入 `K-005`。
- **W4 觀察資料的可信來源契約**（外部 6）：testresult 新增 `observations_source`（harness／sut），`sut` 只能 `E_inc`（`E-W4-OBSERVATION`）；08 W4 寫明可信觀察者、取得通道與寫入權限。
- **營運手冊**（M5）：06 §1.9（金鑰外洩、根金鑰輪替、Audit Writer／Z3 外洩、報告撤回、備份、通報），待辦 BL-53～56。
- 新增 `tests/test_v07_r8_integrity.py`。

### 裁決與校準設計（第 3 組；`rule_version` 改為 `05-v0.7`）
- **平滑的先驗**：a ＝ (C ＋ k·ā ＋ 1) ／ (n ＋ k ＋ 2)（`checks.smoothed_rate`）。v0.6 只往模型自己的跨桶正確率收縮，單邊全對的模型 a＝1、權重被 `lr_weights` 歸零——最準的驗證者沒有發言權。範例的 a、w 與裁決分數重算（K-014 的 S 由 1.5775 變為 1.4633），θ_confirm 2.5 與所有裁決狀態不變；engagement 的 `config_pins.calibration` 重算。
- **R6 的來源**：`E_fail_u` 只有在測試的作者（`derive.test_author_families`）都在叢集的家族與基底血統之外時才算獨立來源（`Inputs.fail_u_independent`，`checks.fail_u_independent` 推導）；v0.6 讓單一家族回報、自己寫 W4 測試、自己解讀 FAIL 就到 `LIKELY`。它仍是第 7 列的訊號（反駁票遇上它 → `DISPUTED`）。
- **決定表**：第 3、5 列與「G2 駁回後才出現 FAIL 證明」改寫，與 v0.6 的 R10 一致（審查 r8 第 3 項：文件與程式在 2,304 個輸入組合上不符）。
- `provisional` 的例外補上第 10 列（05 §4.2、07 MVP0-X4、08 §11.x）；05 的 K-014 範例數字與 R0 說明更新。
- 04 §4.4：預算不足不再降低 n——測試案例標 `MANUAL`（`budget`）並列入 gaps；v0.6 的文字與 `E-TC-TRIALS` 矛盾。
- 文件：00、02、03、05、07、08 的 `rule_version` 與說明。
- 新增 `tests/test_v07_r8_calibration.py`；既有測試依新數值與語意更新（`test_v03_adjudication`、`test_v04_round5_adjudication`、`test_v06_r7_calibration`、`test_v02_hardening`）。

### validator 繞過與 run 的結構（第 1、2 組，含外部審查 1～4）
- **不需要金鑰的繞過**：
  - 每個 B4 結果的 job 必須在已執行的狀態，每個 job 恰有一份結果，每份結果都要有恰一筆已錨定、outcome 與三個 hash 相符的 `sandbox_job_end`；`classify_result` 對沒有已錨定執行事件的結果一律 `E_inc`（`E-JOB-AUDIT`；審查 r8 F2a／F2b：v0.6 只核對 SKIPPED 與已執行狀態的 job，而且同一 job 只看最後一份結果，所以掛在 PENDING job 上的結果能把 K-011 從 UNCORROBORATED 變成 CONFIRMED_EXECUTABLE）。
  - G2 路由改以 W3 裁決與 validator 推導的 rubric 嚴重度判斷；新增 `cluster.severity`（必填，`E-CLUSTER-SEVERITY`，`derive.rubric_severity` 依 08 §11.17）；範例的 K-015、K-016 因此補上 G2 決定（F5）。
  - 機率型 `E_proof` 的 `trials` 只複製 `{n, k}`，並改用 `is_probabilistic`（F7；v0.6 複製 `n_effective`，每個 LLM 測試的 CONFIRMED_EXECUTABLE 都會是 `E-SCHEMA`）。
  - 重播預算改用 `rate_limit.max_requests_per_trial`（機率型測試必填，`E-TC-RATE`）：`max_requests ＋ replay_n × max_requests_per_trial`，沒有宣告時每次重播以整個 job 計（外部 1）。
  - 機率型由受測功能判定：LLM 威脅（taxonomy owasp-llm／owasp-asi，或來源叢集在 `llm_specific` 桶）、`trials.sampling: sampled`，加上原本的 adapter／`multi_turn`／`target_model` 訊號；有訊號時不能宣告 `deterministic`（`E-TC-TRIALS`、`derive.probabilistic_signals`；外部 2：改綁 `playwright:api`、n＝1 的 LLM 測試原本被當成確定性測試）。
  - 獨立性以血統的根計算：`independent_families` 與 R8 的多樣性都用 `lineage_root`，`derived_from` 的循環與指向不存在血統的宣告由 `E-MODEL-LINEAGE` 拒絕（外部 3）。
  - 校準檔的計數 0 ≤ k ≤ n（`E-CAL-COUNT`；外部 4），θ 必須是 ≥ 0.1 的有限數（`E-CAL-THETA`）；規則輸入的 `weighted_valid` 改為重算（`derive.vote_terms`），不讀裁決自填的旗標。
- **run 的結構（需要 Z3 金鑰才能偽造，但流程錯誤也抓得到）**：
  - `E-GATE-ORDER`：各關卡第一次決定的收件時間依 G0a < G1 < G2 < G0b < G3 < G4 < G5；B 階段事件都在 VERIFIED 的 G0b 之後且中間沒有 VERIFY_FAILED；W4 在 G2 之後、G0b 之前（F1、F3）。
  - `E-RUN-CLAIM`：Lane B run 的第一個 G1 決定、W4 或 B 階段事件之前必須有人簽署的 `initiator_claim`（F4）。
  - `E-RUN-G3`：到 G4 的 run，其測試案例的威脅都在本 run 的 G3 有 accept（可 `carried_from`）；威脅的 `review` 指向來源紀錄（H3）。範例的跟進 run 補上 `GR-G3-0002`。
  - `regression` run 比照 `followup` 允許 `parent_run_id`／`reuse`（`E-RUN-FOLLOWUP`；H2）。
  - `E-SPOT-CHECK`：抽查者是 `security_reviewer`、不是該紀錄的核准者或發起者，`item_id` 是同一委任的關卡紀錄（M2）。
  - Lane A run 必填 `pr_origin`；fork 的 PR 沒有裁決、叢集與 advisories，其他 run 的 `lane_a_advisories` 只能引用 same_repo 的 Lane A 叢集（`E-RUN-LANE-A`；M6）。
- schema：testcase `rate_limit.max_requests_per_trial`、`trials.sampling`；cluster `severity`；run `pr_origin`。
- 文件：02 §1.5、§1.6、W3；03 §12；04 §5；05 §4；06 §1.1；08 §11.7、§11.17；schemas README 的錯誤碼表。
- 新增 `tests/test_v07_r8_validator.py`（57 個測試，含參數化；48 個在 `e5fa57d` 上失敗。第十輪更正：原寫 55 個）。

## 第七輪審查（2026-10-25）

依 [2026-10-25 設計審查（第七輪）](docs/evidence/review-2026-10-25-r7.md)；v0.6 之前這些小節列在 v0.5 之下，設計文件版本沒有升（版本規則見開頭），`rule_version` 升為 `05-v0.6`。

### 第七輪審查：validator 繞過（第 1 組，含外部審查 1～4）
- EXPIRED（沒有簽章）的關卡紀錄只能帶 needs_info 決定（`E-GATE-OUTCOME`），不再算 G1 核准的需求、G2／G3 的決定或 G4 核准的測試案例。
- B4／S2 的執行時間以 `sandbox_job_start`／`end` 的收件時間判斷：`executed_at` 在 job 之內（`E-JOB-AUDIT`）；job 開始晚於核准它的最新 G4 決定（`E-RESULT-G4`）與 G5 決定（`E-RESULT-G5`），並在 ROE 時段內（`E-RESULT-WINDOW`）；B5 裁決晚於 job 結束才收件（`E-VERDICT-PHASE`）；`approved_testcase_ids` 看每個測試案例最新的 G4 決定。
- W4 測試案例新增必填的 `target_files`；每個叢集的位置必須在測試涵蓋的檔案內（`E-W4-TC`）。
- `sandbox_job_end` 釘住 `testcase_sha256`、`artifact_sha256`、`result_sha256`（W4：`E-W4-AUDIT`；B4：`E-JOB-AUDIT`）。
- 誤報回饋由採用它的 run 以已錨定的 `feedback_recorded` 事件記錄，以收件時間驗章（`E-FEEDBACK`）；`audit-event` 新增此事件種類。
- Scope Proxy：沒有路徑變數的 PATCH／PUT／DELETE 只能以 query 選取已綁定的列（body ID 不算）；`object_refs` 的 `{created:x}` 綁定 x 的 path_templates；Server Action 拒絕解析不到的參照，並以區分 JSON 型別的方式比對。
- `read_only_endpoints` 不能是 W0 標為會寫入的端點（`E-SEED-SIDE-EFFECT`）；一個發現項只屬於一個叢集（`E-CLUSTER-BINDING`）；裁決規則改用推導出的 score。
- 穩健性：推導值與 inventory／invariants／baseline 檢查逐份文件保護，一份壞文件不再遮蔽其他文件的錯誤。
- 新增 `tests/test_v05_r7_bypasses.py`。

### 第七輪審查：方法論與架構（第 4 組）與審查紀錄
- 共享平台目標新增 `ownership_proof.technical_proof`；沒有技術證明只允許 S0（`E-ROE-PLATFORM`）。
- PII 停止條件排除登記的合成值與 canary（`safety.pii_stop_hits`）；測試案例可宣告 `expected_error_statuses`（只限 429／5xx，`E-TC-EXPECTED-STATUS`），不計入 run 層級停止條件（`safety.counts_for_run_stop`）。
- ASI09 抽查推翻 G5 後，同一委任之後的 run 一律需要兩位資安審查者（`checks.g5_escalation`，`E-G5-TWO-PERSON`）；over_cap 清單重算 G3 的完整性（`E-REPORT-QUEUE`）。
- `g_roe` 分成 14 個區段各自保護（第 5 組）。
- 文件：W4 以乾淨設定執行並在行程外判定結果、自動觸發只跑 W0／W0.5、各保證等級的最少人數、`regression` 帶入叢集、ROE 在 B 階段入口失效、fork PR、本機目標的 loopback 例外、07 的精簡 Lite 候選；修正多處過時文字；schemas README 補上 154 個錯誤碼。
- 審查紀錄 [docs/evidence/review-2026-10-25-r7.md](docs/evidence/review-2026-10-25-r7.md)；09 新增 BL-48～BL-52。
- 新增 `tests/test_v06_r7_methodology.py`。

### 第七輪審查：安全等級（第 3 組之三）
- 種子新增 `side_effects`／`contained`；寫入副作用沒有被圍住的種子 → 至少 S2，沒有宣告時依 ROE integrations 採 fail closed。範例的種子都宣告 `none`／`contained`，ROE 的 seed manifest hash 已更新。
- 請求預算包含重播（`max_requests ＋ replay_n × ⌈max_requests／n⌉`）。計畫原本寫 `max_requests ×（1＋replay_n）`，但重播只重跑一個 trial，那樣會高估：LLM 範例會從 350 變成 5250。
- GraphQL 只能 POST，並以 `graphql_document_sha256` 釘住 document（testcase `request_allowlist` 新欄位）；否則 S3。
- 新增 `tests/test_v06_r7_safety.py`。

### 第七輪審查：校準（第 3 組之二）
- 權重改為兩邊比率的對數概似比（SUPPORT＝ln(TPR／(1−TNR))、REFUTE＝ln(TNR／(1−TPR))），任一邊 near_zero → 兩邊都是 0；範例的權重、θ_confirm（2.5，新尺度）與 K-011 的 provisional 隨之更新。
- θ_confirm／θ_reject 依 CWE 桶分開（`by_bucket`）；沒有列出的桶、不可行或未能類推（`generalised: false`）的門檻都視為 +∞。
- `high_precision_rules` 記錄 tp／fp 與保留切分計數，由 validator 重算 Clopper-Pearson 下界與列入條件（新錯誤碼 `E-CAL-HIGH-PRECISION`）。
- 模型版本或驗證 prompt 與校準時不同 → 權重 0（`Index.calibrated_setup_problem`）；`valid_for_model_keys` 空清單代表沒有任何模型有效。
- models.yaml 新增 `derived_from`；家族與血統的獨立性以血統的根判定。
- 新增 `tests/test_v06_r7_calibration.py`。

### 第七輪審查：裁決規則（第 3 組之一；`rule_version` 改為 `05-v0.6`）
- R10：只有 G4 核准、重播至少命中一次的 B4 證明能推翻 G2 駁回；W4 證明只加註 `post_g2_conflict`（`checks.proof_overrides_g2`）。
- Result Analyst 排除寫測試的家族（W4 的 test_generator／test_critic；黑箱的 test_designer、test_implementer、test_critic 與威脅的 threat_modeler）。
- 機率型測試依 adapter、`multi_turn` 與 `trials.record` 判定，n 必須達到 PASS 所需的有效次數（`E-TC-TRIALS`）。
- R0：沒有任何接地證據、至少一項 NOT_FOUND（NOT_CHECKED 不再能逃過）。
- 05 寫明反駁票的一致決設計。
- 不採納：審查 3.7（CMD-2 加入的家族不併入 `cluster.families`）。那會讓加派回報的家族也能驗證自己的回報，重新引入自我偏好；保留排除只會讓驗證者池變小，這已由 `no_eligible_verifier` 顯示出來。
- 新增 `tests/test_v06_r7_adjudication.py`。

### 第七輪審查：流程完整性與有效覆蓋率（第 2 組，含外部審查 5）
- 新增 `E-PIPELINE`：叢集都有裁決、已驗證的發現項都在叢集中；DISPUTED／高嚴重度 UNCORROBORATED 叢集經過 G2 或列為 over_cap；沒有被駁回的白箱叢集是種子或 report_only；G2 駁回的不是種子；G3 後種子都有威脅；`manual_review_clusters` 由裁決推導；報告的 gaps 與 artifacts 完整。
- 範例修正：K-014（LIKELY）原本既不是種子也不是 report_only，補上種子 ST-004（T-012）；報告 artifacts 補上 V-014-1、V-015-2、V-016-1 與 W4 結果 R-WTC-015-01-1。
- report `metrics`：`access_matrix_coverage`／`endpoint_test_coverage` 改名為 `planned_*`，新增 `executed_access_matrix_coverage`、`executed_endpoint_test_coverage`（只算有有效執行結果的測試案例，`checks.execution_backed`）。
- 新增 `tests/test_v05_r7_pipeline.py`。

## v0.5（2026-10-25）

依 [2026-10-25 設計審查](docs/evidence/review-2026-10-25.md)。v0.5 分支（`07658d7`）是從 v0.3 分出的，直接合併會還原 v0.4；本版把它的內容在 v0.4 上重做（審查紀錄 §3、§7）。工具包本體仍未實作；新增的契約大多只有規格，交付時點見 [07 §1.4](docs/07-roadmap.md#14-v05-的前置工作與驗收順序-h)。第 2 組改變了 R4 與合格票的語意，`rule_version` 升為 `05-v0.5`；R10 保留 v0.4 的語意（使用者確認）。

### 寫入範圍（schema 與 validator，不相容的收緊）
- `create_only_endpoints[]` 必填 `created_resource`（`type`、`id_pointer`、`path_templates`）；`{created:step_id}` 只能用在宣告的路徑，其他變數段綁定那次建立請求的值，巢狀資源由內層的建立端點宣告；建立的 `step_id` 不能重複（`E-SEED-MANIFEST`、`E-TC-MUTATION-SCOPE`；`safety.created_resource_problem`、`created_path_allowed`）。缺少宣告的舊 manifest 一律 S3，要由基礎設施擁有者補齊並重新簽署。
- GraphQL mutation 只能以 POST 送出（v0.4 的 ROE `graphql_paths` 規則保留）。

### validator 漏洞（第 1 組）
- 有關卡紀錄的 run 必須有稽核紀錄，關卡決定一定要有收件時間（`E-AUDIT-GATE`）；範例後續 run 補上稽核紀錄。
- 測試結果只能掛到自己威脅的叢集（`E-TRACE`）。
- R10 只套用到 G2 之後的裁決版本；新增 `readjudicated_by: G2_apply`。
- `testcase.seed_manifest_ref` 必填（`E-TC-SEEDS`）。
- 新增 `tests/test_v05_round6_group1.py`。

### 裁決設計（第 2 組；`rule_version` 改為 `05-v0.5`）
- R4：只有單一獨立家族回報的叢集會被反駁票自動駁回；兩個以上獨立家族回報 → `DISPUTED`，送 G2（使用者決定）。
- 棄權票不算計權合格票。
- 引用相關性比對到行號；反駁票另可引用成員切片或 inventory 中的位置（使用者決定）。
- 校準結果中 `invalidated_by` 列出、或不在 `valid_for_model_keys` 的模型，權重為 0。
- 裁決版本只看自己階段的測試結果（W4 版看不到 B4 結果）。
- 強工具佐證（第 10 列）不標 `provisional`。
- `calibration.yaml`、`crosswalk.yaml` 加入 `config_pins`。
- 新增 `tests/test_v05_round6_group2.py`。

### 信任錨（第 3 組）
- 關卡的開啟時間改用 `gate_opened` 事件的收件時間；`opened_at` 與它不符或沒有事件 → `E-GATE-OPENED`。
- EXPIRED 紀錄不簽章（`signatures: []`，`E-GATE-EXPIRED-SIG`），也不再報 `E-SIG-MISSING`。
- `z3-executor` 是服務身分：不能當發起者、核准者或人為事件的行為者；`z3_executor` 角色不得兼任（`E-KR-SERVICE`）。
- 委任設定／ROE 的金鑰撤銷與到期都以首次驗章的收件時間判斷；`issued_at` 晚於首次驗章 → `E-SIG-ISSUED-AT`。
- G0 驗章記錄的登錄版本可以比目前舊；法務聲明者簽完 ROE 後可以輪替金鑰。
- 稽核事件改為寫入端去重（文件與 validator 一致）。
- Z3 副簽改蓋 `{domain, run_id, seq, prev_hash, event_sha256}`；Z3 簽之前重算鏈並核對自己產生的事件（規格）。
- 未錨定尾端的工具輸出不能當裁決證據。
- 委任設定沒有列的關卡逾時沿用 toolkit 上限。
- 每個裁決版本都必須有 `verdict_changed` 事件。
- 範例重簽；新增 `tests/test_v05_round6_group3.py`。

### 方法論（第 4 組）
- Scope Proxy 的物件綁定規則（`safety.request_binding_problem`）補上 query 字串（PostgREST 只接受 `eq.`，擋 `or=`／`and=` 與其他運算子）、ID 鍵下的陣列或物件、複數 ID 鍵，以及沒有任何綁定 ID 的整表寫入。
- Server Action 以 `request_allowlist[].server_action {action_id, args}` 逐字綁定（`safety.server_action_problem`）；testcase schema 新增必填欄位 `server_action`（不是 Server Action 時為 null）。
- DB 目標的所有權改以 `db_comment`（token 放在資料庫註解，Z3 以唯讀 oracle 憑證讀出）或 `platform_project` 證明；共享平台上的 DB 主機也要 `platform_project`。範例 ROE 已改並重簽。
- 範例 A 的 oracle：只有 2xx 且洩漏或改動才是 FAIL，405／422／5xx 為 INCONCLUSIVE；CTL-02 涵蓋狀態碼。
- 機率型測試的重播只記錄重現率，不再把達到 `fail_k_min` 的 FAIL 降成 `E_inc`；重播次數必須等於 `replay_n`。
- G3 超出上限的項目以 `decision: over_cap` 記錄（只限 G3、不能是高風險項目），視同駁回（D5、R13、`over_cap_items`）。
- G4 佇列上限 `gate_queues.g4_max_items`（預設 40），超出的測試案例改 `MANUAL`。
- LLM02／08／09、ASI06 的 oracle 另比對種子紀錄的結構化欄位值；04 補上帳號復原、Supabase Auth 設定、API10 三列，並寫明 Lite 沒有黑箱注入測試。
- 新增 `tests/test_v05_round6_group4.py`。

### 一致性（第 5 組）
- run.schema 的 `skip_reason`、`gaps[].kind` 補齊文件要求的值；audit-event enum 加入 `gate_load_warning`。
- Z2 單一 job 輸出上限統一為 200 MiB；Hypothesis／fast-check 的授權用途改為 `w4_test`；crosswalk 補 T-031 用到的 CWE-862 與 ASI 對照（engagement 重新釘選、重簽）。
- 03 的 W3 補上驗證者節點 `W3_verify`；08 的分層以 L3 `lgapi` 解開 `nodes`／`graph` 的循環；契約往返改用 `exclude_unset=True`。
- G0b 與 `legal_review` 移到 MVP-1；M2-X9、M2-X13 加上 U-10 前的部分驗收；W0 的規則式 PII 偵測器提前到 M2（MVP-0）。
- `whoami` 簽名、ROE `edge_ip_ranges`、`executed_jobs`（job 帳本才是權威）、成本模型（B3、W4、W3 的 M）在 03 與 08 之間對齊。
- 架構圖：雲端 LLM 與 Z4 的資料等級、W1 方塊不含 secrets、補上 Calibration Lab。
- 其他：MVP0-X7 補 psycopg 與 G-11、promptfoo 的條件、00 的三個範例、共享平台清單（21 個）、範例 B 的請求數、08 的測試清單。
- 新增 `tests/test_v05_round6_group5.py`。

### 其餘的 validator 繞過（追加組）
- 裁決版本必須形成單一線性鏈（`E-VERDICT-CHAIN`），`verdict_counts` 取每條鏈的最新版。
- 同一種文件的 ID 不能重複（`E-ID-DUP`）；`Ctx.runs` 與 `Index.first` 都取第一個文件。
- 白箱叢集的位置、sink、symbol 與 CWE 桶綁定成員證據，指紋不重複（`E-CLUSTER-BINDING`；新增 `facets.CWE_BUCKETS`）。
- B4 job、`sandbox_job_*` 事件與測試結果對帳（`E-JOB-AUDIT`）。
- `readjudicated_by` 不能倒填（`E-VERDICT-PHASE`）。
- 新增 `tests/test_v05_round6_group6.py`。

### 低優先項目（審查 §4.3）
- 嚴格載入器拒絕巢狀超過 64 層與孤立 surrogate（原本是 `RecursionError`／整組 `E-INTERNAL`）；`Bundle.doc("")` 不再對到第一個文件。
- `reporter.round` 由指揮官計畫推導（`E-FINDING-ROUND`）。
- E(cluster) 只算可以收該資料等級的驗證者；`g4_approved` 看最後一份對該測試案例做決定的 G4；高風險威脅的機率型 PASS 需要 n′ ≥ 60。
- Scope Proxy 白名單比對的參考實作 `safety.allowlist_match`；SUSPENDED 的 resume 由 run_owner 或發起者簽；ASI09 抽查改用簽章事件 `spot_check_result`。
- 安全等級的 S1 下限改看 `is_mutation`；純白箱 bundle 可以沒有 ROE；FAIL 必須 k ≥ `fail_k_min`；`E-TC-TOOL`（Schemathesis 只讀、zap baseline 要 `-S`）、`E-THREAT-ATTACK-TREE`、`E-COVERAGE-D5`；`E-SEED-SIDE-EFFECT` 以路徑形狀比對。
- 文件：quorum 的檢查範圍、`min_version` 的限制、`report_only` 拉回 G3 的方式、範例 B′ 需要的 G1 列。
- 新增 `tests/test_v05_round6_lowprio.py`。

### 待辦清單整理
- `docs/09-backlog.md` 新增 §4：第六輪只寫成規格或參考實作的部分，以及處理時記下的限制（BL-36～BL-47）；已處理的 BL-15、BL-24、BL-25、BL-26 移到 §5，編號保留。

### schema 待辦（BL-14、16～20、40）
- 每家族的 USD 上限：engagement `budgets.families`（家族必須存在於 models.yaml，上限不超過 run_total；`E-ENG-BUDGET`）。
- B1 爬行預設：toolkit `b1_crawl`（只允許 GET／HEAD／OPTIONS、不送表單、同 origin、每目標 ≤ 200 個請求、深度 ≤ 5；跳過關鍵字只能加不能刪，`E-TOOLKIT-B1`）。
- PR／issue 發布：engagement `publishing`，預設關閉；開啟時必須宣告平台與最小權限的權杖範圍（`E-ENG-PUBLISH`）。
- 誤報回饋：新增 `feedback.schema.json`。回饋紀錄要簽章、指紋必須是所指叢集的、SARIF suppression 依標籤決定（`E-FEEDBACK`）；`sign_examples.py` 會簽回饋範例 FB-001。
- 排程工作：inventory 的 `kind: scheduled`（`method` 為 null、路徑寫成 `schedule:`／`queue:`；`E-INVENTORY`）；範例加上一個排程工作。
- 覆蓋指標：testcase 與 w4-testcase 新增 `access_cells`（`E-TC-ACCESS-CELL`）；report `metrics` 新增 `access_matrix_coverage`、`endpoint_slice_coverage`、`endpoint_test_coverage`，由 validator 重算（`E-REPORT-METRICS`）。
- 外洩比對：seed `sensitive_fields` 與參考實作 `safety.sensitive_leaks`（`E-SEED-SENSITIVE`）。seed manifest 內容改變，ROE 的 `seed_manifest_sha256` 隨之更新並重簽。
- 新增 `tests/test_v05_schema_backlog.py`。每個新檢查都做過驗證：單獨停用時，只有它自己的測試失敗。

### 白箱測試案例（BL-27）
- 新增 `w4-testcase.schema.json`：W4 在 Z2 執行的單元、性質、本地 RLS 與假模型測試，與黑箱 testcase 分開。validator 檢查 run 與叢集、oracle 只引用 G1 已核准的 `requirement_ids`、reachability 對照、`local_rls` 的拋棄式 Postgres 與 migration（`E-W4-TC`、`E-TC-REQ-UNAPPROVED`、`E-TC-CONTROLS`）。
- 修正：W4 的測試結果原本只能在黑箱測試案例中查找，等於借用黑箱測試案例的對照與 oracle。現在 `phase: W4` 的結果以 `testcase_id` 指向 W4 測試案例，借用黑箱測試案例是錯誤；W4 結果的 `target_ids` 為空，B4 結果至少一個目標（`E-RESULT-TARGETS`）。
- 範例：K-015 的本地 RLS 測試 WTC-015-01、結果 R-WTC-015-01-1、裁決 V-015-2（`W4_readjudicate`，R1 `CONFIRMED_EXECUTABLE`）；種子 ST-003 改指這一版，報告的裁決統計與結果數隨之更新，稽核紀錄在 G2 之後插入一筆 `verdict_changed`，之後的序號順延一號。
- 修正：W4 結果原本不需要任何執行證據，寫一份 W4 FAIL 就能讓叢集成為 `CONFIRMED_EXECUTABLE`。現在每個 W4 結果要對應一筆已錨定的 W4／Z2 `sandbox_job_end`（`E-W4-AUDIT`）；範例補上 WTC-015-01 的執行事件。
- W4 完成條件：每條 G1 核准的不變量都有 W4 測試案例，或列在 run 新增的 `w4_manual_requirements`（`E-W4-COVERAGE`）；範例的 INV-LLM-003 標為 MANUAL。
- `W4_testgen` 的輸出加入跨廠商 LLM schema 子集（`LLM_OUTPUTS` 的 `w4-testcase`）。
- 新增 `CONTRIBUTING.md`：每個宣稱修好的錯誤都要有回歸測試，並證明拿掉修正時測試會失敗。
- 新增 `tests/test_v05_bl27_w4.py`；既有測試中借用黑箱測試案例的 W4 結果改用 W4 測試案例。

### 提升為高優先的待辦（BL-04、BL-13、BL-21、BL-22、BL-23；schema 與 validator）
- G5 紀錄新增 `g4_gate_record_id`：指向本 run 中該測試案例最新且 accept 的 G4，在 G5 開啟前決定，G4 與 G5 的核准者不重疊（`E-G5-G4`，BL-04）。
- 逐項決定新增必填的 `carried_from`，重新啟用跨 run 的 G1／G3 沿用：只限 accept、來源是祖先 run 的同一關卡、同項目同 hash，來源簽章以現行金鑰登錄重新驗證，G3 另要求同一份 ROE；G4／G5 不沿用（`E-GATE-CARRY`，BL-21）。
- run 的 `config_refs.invariants`／`seed_manifest` 可以是 `{state: pending, expected_node}` 或 `{state: not_applicable, reason}`；validator 依 run 已到達的節點判斷「應存在但遺失」，沒有說明的 null 一律是錯誤（`E-RUN-CONFIG`，BL-22）。沒有 B 階段內容的 run 可以把 `seed_manifest` 標為不適用（BL-23）；範例的 Lane A run 改用這個寫法。
- 叢集新增 `origin: tool_only` 與必填的 `tool_report_refs`：沒有 LLM 成員，引發叢集的工具結果是回報、不算佐證（`E-CLUSTER-ORIGIN`、`E-SARIF-REF`）；run 新增 writer 導出的 `tool_results_ref`（BL-13）。
- 範例新增純工具叢集 K-016 與裁決 V-016-1（`UNCORROBORATED`，列在報告的 `report_only_clusters`）；W1 稽核事件加一筆 opengrep 結果，其後的稽核序號順延一號。
- 修正：中途結束（ABORTED、FAILED）、沒有走到產生節點的 run，產物仍可以是「尚未產生」（正常完成的 run 不能留下「尚未產生」），不再誤報「應存在但遺失」；G5 只看它開啟時最新的 G4 決定，之後的 G4 重審不會讓已核准的 G5 變成錯誤。
- 修正：SARIF 參照（`sarif_refs`、`tool_report_refs`）只能由 W1 的 `tool_invocation_end` 事件支持（`E-SARIF-REF`）；之前同一筆工具結果記成其他節點的事件時，run 的 `tool_results_ref` 是 null，叢集卻仍可引用它。
- 本節之前的「跨 run 的 G1／G3 沿用停用，直到 BL-21 完成」由上面的 `carried_from` 取代。
- 新增 `tests/test_v05_backlog_high.py`；09 待辦清單把這五項移到 §5。

### 執行期契約（只有規格）
- job 的原子領取、租約與 fencing token（在出口強制），結果不明時不自動重送（03 §5.8，BL-31）。
- 整庫還原前取得資料庫層級的排他租約；外部寫入停不下來就不還原（03 §5.8、§7.6，BL-28）。
- CAS 依委任隔離、hash 不是授權、每個 run 一筆生命週期參照（08 §7.3、§7.5，BL-29）。
- 取樣與重播分開；無法支持獨立同分布時不給二項上界（04 §4.4，BL-30）。
- run 產物的四種狀態（08 §11.13，BL-22／23）、純工具路徑（08 §11.2，BL-13）、Scope Proxy 選型前的原型關卡（08 §11.7、07 MVP2-X5，BL-32）。

### 流程與報告
- 跨 run 的 G1／G3 沿用停用，直到 BL-21 完成；W0 → W0.5／認領與 G1 → W1，自動觸發的 run 在 G1 前停在 `claim_run`。
- G2 駁回後的新證據：裁決依 R10，報告醒目呈現、去重、不覆寫歷史（02 B6，BL-34）。
- 前導實驗加入純工具組、等費用比較與盲測紀律（07 §1.2，BL-33）；07 §1.4 列出各項前置工作的交付時點。
- 06 §3 增為 43 條（#42 共用 staging 無法安全整庫還原、#43 二項上界的前提）。

### 文件
- `rule_version` 的「目前版本」陳述在 03、08、schemas README 改為 `05-v0.4`；08 §11.6 的範例說明改為 `delete_namespace`；08 §11.7 的 `edge_ip_ranges` 說明更新。
- 新增 [docs/evidence/review-2026-10-25.md](docs/evidence/review-2026-10-25.md)、`tests/test_v05_round6_group0.py`。

## v0.4（2026-10-24）

依 [2026-10-24 設計審查](docs/evidence/review-2026-10-24.md) 的第一到第三優先項目，以及寫入範圍的其餘項目與第五輪（見下方各節）：修正裁決規則的邊界與 validator 的繞過；把跨境聲明移到 G0a、補上事故應變、釘選設定檔、修正信任錨與 Scope Proxy；在 MVP-1 前加入核心假設的前導實驗、降低人工關卡負擔、修正對照表與範例。其餘審查項目與理由見該紀錄 §5。

### 裁決規則（語意改變，`rule_version` 改為 `05-v0.4`）
- **R0** 只在叢集沒有任何其他證據時成立：除了成員證據全部 `NOT_FOUND`，還要沒有已解析的 SARIF、沒有 `E_proof`／`E_fail_u`。（A1）
- **R10**：G2 駁回後出現 `E_proof` → `CONFIRMED_EXECUTABLE`（R10、R1），加註 `post_g2_conflict` 並列入 B6 人工複核；對投票、SARIF 與 `E_fail_u` 仍是最終決定。（A4）
- **R11** 只有在合格 PASS 有正對照（`oracle_can_fail` PASS）時才把 `CONFIRMED_CORROBORATED`／`LIKELY` 降為 `DISPUTED`；否則只加註 `test_not_reproduced`。（A3）
- 只有 `NOT_CHECKED` 證據的發現項不計入獨立家族。（A2）
- 補上 quorum 與 `single_best_resampled` 下的裁決定義。（A8、A9）

### validator
- `E-SARIF-REF`：`payload.sarif_results[]` 新增 `file`、`symbol`、`cwe_bucket`，必須等於叢集鍵；黑箱叢集不收 SARIF。（D1）
- 自架（Z4）模型改由 `toolkit.yaml` 新增的 `z4_model_hosts` 確切主機名稱判定，不再看 `z4-` 前綴。（D2）
- 新增 `E-PLAN-COVERAGE`、`E-PLAN-FAMILIES`：CMD-1 計畫涵蓋 run 的每個切片，每個切片的 reviewer 至少 min(2, 合格家族數) 個家族。（D3）
- `E-FINDING-EVIDENCE`：程式片段至少 12 個非空白字元並含識別字，檔案必須在發現項的切片中。（D4）
- `graphql_operation: query／introspection` 只在 ROE 新增的 `targets[].graphql_paths` 宣告的路徑、GET／POST 上算讀取；其他帶這個標籤的請求一律 S3。（B1）
- 新增 `tests/test_v04_adjudication.py`、`tests/test_v04_validator.py`（每項修正都有正反向案例）；測試由 454 個增加到 576 個。

### 第二優先：資料出境、法務與信任錨
- **跨境聲明移到 G0a**：委任設定新增 `data_transfer`（來源法域、聲明者、逐家族的區域與傳輸機制）；能收 C 級資料的雲端家族 `providers[].region` 不得為 null（`E-ENG-TRANSFER`）。委任設定宣告跨境時，ROE 的 `cross_border` 不能寫不適用（`E-ROE-TRANSFER`）；範例 ROE 改為 true。（C1）
- **ROE 事故應變**：新增 `incident_response`（聯絡人、1–72 小時內通報、四種事故、處理程序與責任條款，`E-ROE-INCIDENT`）。（C5）
- **W0 個資掃描**：secrets 之後以確定性偵測器掃描 repo，命中的值遮罩並記入遮罩表（`kind: pii`）。（C3）
- **設定檔釘選**：委任設定新增 `config_pins`，釘選 `models.yaml`、`agents.yaml`、`tools.yaml`、`licenses.yaml` 的內容 hash（`E-ENG-CONFIG-PIN`）。（E1）
- **關卡時間以 Audit Writer 收件時間為準**：GateRecord 的自填 `timestamp` 與 `gate_decision` 事件 `ts` 相差不超過 5 分鐘（`E-AUDIT-GATE`）；金鑰效期、ROE 有效期、逾時與 G5 時間窗都以收件時間判定。（E4）
- **執行期狀態**（03 §5.8、08 §6–§7）：B4 job 的權威帳本在 Z3、不受 checkpoint 回溯影響；每個 run 一把 advisory lock；kill switch 走圖外通道；有副作用的節點用同步 checkpoint；LLM 快取鍵加入 `engagement_id`、資料等級與取樣序號。（E3、E7、E9）
- **HMAC 遮罩金鑰**改為每個 run 一把、只存在 W0 job 內的臨時金鑰，解決「金鑰在 Z1、遮罩在 Z2」的矛盾。（E6）
- **Z3 工具容器需求表**（03 §2）：每個 job 一個 gVisor／microVM、只能連 Scope Proxy、沒有 DNS、只解密本角色的 storageState、沒有 Relay 憑證。（E2）
- **Scope Proxy**：參考實作 `safety.ip_problem`（擋 NAT64、IPv4-mapped、6to4、Teredo、ULA、`fec0::/10`、multicast 與一切非公開位址）；封鎖 h2c、QUIC 與 CONNECT 後的非 TLS 流量；路徑的 `\`／`%5C` 視為 `/`；共享平台網域加入 `lovable.app`、`replit.app`、`workers.dev`、`github.io` 等 12 個，實作版以 Public Suffix List 為來源。（B8、B9）
- 新增 `tests/test_v04_legal_trust.py`、`tests/test_v04_scope_proxy.py`；`test_validator.py` 的 G5 時間窗測試改以收件時間為準。

### 第三優先：路線圖、人工關卡負擔、對照表與範例
- **前導實驗**（07 §1.2、MVP0-X6）：MVP-1 之前，在 ≥10 個不是工具包團隊撰寫的應用上，比較多家族與單一最佳模型取樣 3 次；依預先登記的規則決定 MVP-1 起的 `w2_review.strategy`，並報告只有 LLM 找到的缺陷比例。正式檢定仍是 05 §5.6；M2 的預設值必須照它的結果切換（M2-X13）。
- **法務閘門綁到 MVP-0**（MVP0-X7）：MVP-0 用到的雲端模型條款與 ZDR 必須先結案。
- **Lite 使用者 pilot**（07 §1.3、MVP0-X8）：≥3 位外部單人開發者；第一份報告中位數 ≤ 1 個工作天、人工關卡總耗時中位數 ≤ 2 小時；未達門檻時的降階路徑（白箱快速模式、精簡問卷、託管控制面）。
- **路由改用 rubric 嚴重度**：G2 佇列、W4 輸入、B2 高風險條件 4 不再採信 reviewer 自報的嚴重度（08 §11.17）。
- **人工關卡負擔**：G2 每個 run 預設最多 30 項、G3 50 項（高風險與 critical／high 不受限），依嚴重度排序；G2 逾時比例超過 50% 時告警；低嚴重度、單一來源的 `UNCORROBORATED` 叢集只列報告、不轉成種子威脅（G3 可拉回）。設定欄位尚未進 schema（09 BL-26）。
- **ASI09 抽查**納入沒有人看過的項目：R0／R4 的自動駁回、只列報告的叢集、超出 G2 上限與 G2 逾時的項目；Lite 改為自行延後抽查。
- **對照表**：`zap-api-scan.py` 用於 `zap:baseline` 時必須帶 `-S`（依 E:blackbox-07，否則是主動掃描）；open redirect 不再誤對 `WSTG-v42-CLNT-04`；CSRF 的 SameSite 驗證改為 `MANUAL`；認證控制列寫清楚 oracle 的範圍；ASI04／05／08 列改以注入內容觸發、以工具端效果判定。
- **範例**：範例 B 更正為工具端授權（confused deputy），不是第三方內容的間接注入；oracle 查詢新增 `returns: row_hash`（偵測 PUT 就地修改）與 `Q-unconfirmed-refunds`；測試結果新增 `trials.n_effective`（`E-RESULT-TRIALS`）；K-015 改由 W4 本地 RLS 測試確認。
- 新增 `tests/test_v04_examples.py`。

### 寫入範圍的其餘項目
- **路徑沒有變數段的寫入**（BL-24 延伸）：`request_allowlist[].object_refs` 指出請求在 body、query、GraphQL variables、Server Action 參數或 PostgREST 過濾條件中碰的種子；有效時就在寫入範圍內，Next.js Server Actions 與 PostgREST 不再一律 S3。
- **Scope Proxy 的內容綁定**：寫入請求 body 與 query 中的 ID 類欄位必須是本請求綁定的種子或建立物件（參考實作 `safety.body_id_problem`）；移除 method override 標頭、擋下 `_method`。
- **會改變狀態的 GET**：seed manifest 新增 `state_changing_reads`，算寫入；W0 inventory 新增 `endpoints[].writes`，會寫入的 GET 都必須列入（`E-SEED-SIDE-EFFECT`）。B1 爬行的跳過關鍵字擴充。
- **唯讀的 POST**（BL-25）：seed manifest 新增 `read_only_endpoints`，算讀取。
- **看不到的副作用**：`create_only_endpoints[]` 新增 `side_effects`（`none`／`external`／`llm_tools`）與 `contained`；沒有聲明 contained 就至少 S2。範例的聊天端點宣告 `llm_tools`、`contained: true`。
- **seed manifest 由基礎設施擁有者簽署**：ROE `db_access.seed_manifest_sha256`（`E-ROE-SEED-MANIFEST`）。
- **種子重置**改為只處理本 run 命名空間的種子腳本，`teardown: delete_namespace`；整庫快照還原只用於 S2。
- **Schemathesis** 的 S1 模式只跑 GET／HEAD 操作。
- 新增 `tests/test_v04_write_scope.py`。

### 第五輪：審查紀錄 §5 的剩餘項目
- **支持／反駁權重分開**：`calibration.yaml` 的每列改為 `support` 與 `refute` 兩側，各自 n、correct、a、w、near_zero；SUPPORT 票用 `support.w`，REFUTE 票用 `refute.w`。
- **`provisional` 只標在受投票影響的裁決**：R0、R1、R9、R10 決定的裁決與黑箱叢集一律 false；範例 K-202 改為 false。
- **合格票的引用必須與叢集相關**：至少一項落在叢集的 canonical 檔案或等於成員的 inventory 事實，否則視為棄權。
- **旗標與排序**：`anonymized`／`order_randomized` 由 run 的 verifier prompt 範本推導（`run.prompt_templates[].anonymizes_candidates`／`randomizes_order`）；G4「最新紀錄」以 Audit Writer 收件時間排序；`initiator_claim`、`run_resume` 必須是 `human`，`run_resume` 要 `test_lead`。
- **`E-GATE-EXPIRED-EARLY`**：無簽章的 EXPIRED 不能早於 `opened_at`＋逾時。**`E-AUDIT-IDEMPOTENCY`**：`idempotency_key` 必填、格式 `run_id:node:<鍵>`、同 run 不重複。
- **稽核錨點由 Z3 副簽**：`audit_anchor` 的 `payload.z3_countersignature`（`E-AUDIT-ANCHOR-SIG`）。
- **`E-SIG-BACKDATED`**：以非 compromised 原因撤銷的金鑰，文件第一次被驗章必須早於撤銷時間。
- **CDN 邊緣 IP 範圍**（BL-15）：ROE `targets[].edge_ip_ranges`（`E-ROE-EDGE-RANGE`）、`safety.ip_in_ranges`。
- **Public Suffix List 比對**：`tools/check_platform_suffixes.py`（選用，不在 CI 執行）；`safety.PSL_EXCEPTIONS`。
- **G2／G3 佇列欄位**（BL-26）：`toolkit.yaml` `gate_queues`；report-manifest `over_cap_items`、`report_only_clusters`（`E-REPORT-QUEUE`）。
- **框架與平台的威脅列**（04 §4.3 F 表）：Next.js 只靠 middleware 授權、Server Actions、Supabase RLS 寫入與 `WITH CHECK`、MCP 工具描述投毒、受測應用的 CI／CD 與 IaC。inventory `features` 新增 `ci_workflows`、`iac`；新面向 `cicd_iac`（共 13 個）；G1 `llm_tools[]` 新增 `mcp_server`、`description_sha256`；W4 本地 RLS 測試加入寫入。
- **範例 B′**（04 §6.3）：第三方文件的間接注入；seed manifest 新增 `u2_doc`。
- **BL-27**：W4 測試案例的 schema（K-015 的 W4 確認範例等它）。
- 新增 `tests/test_v04_round5_adjudication.py`、`tests/test_v04_round5_trust.py`、`tests/test_v04_round5_examples.py`。

### 文件
- README 新增系統架構圖（`docs/architecture.svg`：四個信任區、元件、資料流與人／LLM／程式碼的分界）與 v0.4 的術語。
- docs/00、02、03、04、05、06、07、08、09 與 schemas README 依上述修改；新增 [docs/evidence/review-2026-10-24.md](docs/evidence/review-2026-10-24.md)。

## v0.3（2026-09-26）

依 [2026-09-26 深度審查](docs/evidence/review-2026-09-26.md) 修正 v0.2。高、中優先項目本輪處理；低優先與延後項目見 [docs/09-backlog.md](docs/09-backlog.md)。

### 裁決規則（語意改變）
- **審查者與驗證者不再收到掃描器結果**。SARIF 只有在校準證實為高精準規則（`high_precision_rules`）時才算強佐證；其他 SARIF 與 `E_fail_u` 只算一個「獨立來源」，最多到 `LIKELY`（R6 改為「獨立來源 ≥ 2」）。範例 K-014 因此由 `CONFIRMED_CORROBORATED` 改為 `LIKELY`。（H-A1）
- **確定性的測試失敗不需要 LLM 就能成為可執行證明**：oracle 是確定性的、重播一致、對照都通過，而且解讀事先登記過（黑箱在 G4 核准；W4 綁定 G1 已簽核需求並有 `oracle_can_pass` 對照）。Result Analyst 改為每個家族各一位。黑箱起源的問題另建 `origin: black_box` 叢集。（H-A3、N-8）
- **修正多樣性旗標倒置**：`diversity_degraded` 改以「可投票的合格家族」計算，多家族回報的叢集不再被永遠封頂。（N-1）
- 新增 `tool_signal`、`independent_sources`、`provisional`、`votes[].cited_evidence`；`rule_version` 為 `05-v0.3`。

### 資料模型與 validator
- 發現項證據新增 `inventory_fact`、`config_fact`，片段比對改為對遮罩後文字容錯比對。（H-A5）
- 測試案例必須宣告 `controls[]`；任一對照沒通過，結果就是 `INVALID`，不算 PASS；報告列出對照通過率。（H-B1）
- 所有寫入請求都要綁 `{seed:}`、`{created:}` 或 create-only 端點，否則為 S3；路徑排除先正規化再比對；主機排除支援 `*.`；base URL 必須是 https（localhost 除外）。（H-B3、C-1～C-3）
- ROE `build_identity` 與結果的 `observed_build_id`；共享平台網域改用 `platform_project` 證明與 `platform_policies`；登入的 MFA／CAPTCHA／IdP 與每個角色的 whoami。（H-B4、H-D3、H-E8）
- 保證等級 `assurance_profile`（Lite／Team／Full）、engagement `gate_approvers`、`providers[]`（ZDR／DPA）。（M-G3、H-D2、H-E14）
- inventory、invariants、DFD、seed manifest、run manifest、叢集指紋與 `baseline_state` 的新欄位；面向擴充為 12 個並依 W0 強制必要面向；指揮官沒有工具、計畫的加派目標型別化。（H-E1～H-E6、H-E13、H-B5、H-F1、H-C1、H-C2）
- 送給 LLM 的 schema 先移除 harness 欄位再降級，不支援的結構一律拒絕。（H-A4、C-7）
- validator 的強韌性：輸入形狀錯誤不再崩潰、單一錯誤不再讓整組檢查被略過、gate record 不能跨 run 借用、G1 駁回的需求不能測試、分析者角色與來源欄位都會檢查。（C-4～C-13）
- 測試由 175 個增加到 454 個。

### 文件
- 新增 [docs/00-overview.md](docs/00-overview.md)（總覽與依角色的閱讀路徑）、[docs/09-backlog.md](docs/09-backlog.md)（待辦）。
- docs/02：保證等級（§1.7）、W0 先遮罩、W1 結果只給確定性規則、12 個面向、對照與寫入範圍、黑箱起源叢集。
- docs/03：指揮官的型別化視圖、核准者來源與逐項核准、保證等級對簽署的影響、LLM 輸出投影、成本模型。
- docs/04：binding 表補約 30 類並加上 OWASP API Security Top 10 2023 編號；安全等級演算法；範例與 JSON 一致。
- docs/05：強／弱工具佐證、可執行證明、多樣性、暫定裁決、高精準規則名單的程序（§5.10）。
- docs/06：「做不到」增為 41 條並分成四類；ASI09 抽查母體修正。
- docs/07：分段 MVP（MVP-0～3）與出場條件。
- docs/08：§11 共 17 節元件規格；必須拒絕清單 N-32～N-43；待決事項 U-15～U-23。
- 證據帳本新增 10 條已查證事實（共 456 條），其中 2 條（SARIF 的 kind／level 規則、8 個 WSTG v4.2 ID）是獨立事實查核時補查的。

### 工具與 repo
- 帳本與參考文獻產生器：跳脫 `< > &`、穩定錨點、`--check` 模式；連結檢查支援 `~~~` fence、inline code、reference-style link 與 GitHub 的錨點規則；新增手動執行的外部連結檢查。
- CI：Actions 鎖 commit SHA、token 只有 `contents: read`、檢查產生的檔案是否最新。
- 授權：工具與測試 Apache-2.0（`LICENSE`），文件 CC BY-SA 4.0（`LICENSE-docs`）；Python 檔加上 SPDX 標頭；`.gitignore` 補上 secrets 與 session 檔。

## v0.2（2026-09-24～25）

- 新增實作規格 `docs/08-implementation-spec.md`、33 個 JSON Schema、`tools/vchlib` 驗證程式與參考演算法、175 個測試與 CI。
- U-11（Claude Opus 4.8 取代 Haiku 4.5）、U-12（GPT-6 Sol）已決定。

## v0.1（2026-09-23）

- 初版方法論與系統架構文件（docs/01–07）、證據帳本與參考資料。
