# 貢獻指南

本 repo 的測試、建置與驗證一律直接用 `python` 執行；指令見 [README「快速驗證本 repo 的資料模型」](README.md#快速驗證本-repo-的資料模型)。

## 規格變更管制（第十二輪第二次外部審查起）

設計規格（`docs/00`～`09`、schema、validator 的規則）在第十二輪第二次外部審查的 PR 合併後進入**變更管制**（change control），接下來以 MVP-0 的實作為主。這一節原本叫「規格凍結」；規格實際上一直在有條件地修改，所以 2026-12-08 依使用者決定改用符合實況的名稱（較早的審查紀錄與 CHANGELOG 仍寫「凍結」，指的是同一套規則）。之後的規格修改只接受下列三種：

1. **實作中發現的矛盾或缺口**：寫明是哪個實作步驟發現的；
2. **外部審查或內部審查核實成立的缺陷**：附重現方式；
3. **審查核實成立、經使用者決定的設計變更**（第十四輪起明列；例如第十三輪的 `hosting` 必填欄位與 `n_apps`、第十四輪的 W4 事先登記與帶入叢集不投票）：審查紀錄或 `docs/evidence/` 的設計決定紀錄記下考慮過的選項與理由；改變規則語意時升 `rule_version`；CHANGELOG 標「使用者決定」。

三種都照下一節的規則附回歸測試。不屬於這三種的新設計想法記入 [09 待辦清單](docs/09-backlog.md)，不直接改規格。

**不改變規則語意的實作重構不受變更管制限制**：只搬移或重組 validator 的程式碼，錯誤碼、錯誤訊息、schema 與範例輸出都不變，`rule_version` 也不升。文件只同步更新程式名稱的引用，不動規則文字。這類變更沒有要修的錯誤，PR 範本的「先失敗／後通過」與「放寬限制」標為「不適用：純重構」；改以等價證據驗收：`sign_examples.py` 重算後 `docs/` 沒有差異、`build_variants.py --check` 與 `build_error_table.py --check` 通過、完整 pytest 通過，搬移所涉及的突變清單全部重新錨定，完整執行的結果不比搬移前差。CHANGELOG 記在「架構重構（非規格變更）」一節。

## 修正錯誤一定要有回歸測試

所有宣稱「修好」的錯誤，都必須經過回歸測試的驗證：

1. **先寫測試，重現錯誤**：在修正前的程式碼上執行，測試必須失敗，而且失敗的原因就是要修的那個錯誤。
2. **再修正**：同一個測試在修正後必須通過。
3. **證明測試抓得到這個錯誤**：一次只把一項修正換回舊程式碼，重跑測試，確認只有對應的測試失敗；換回修正版後全部通過。一次修多個錯誤時，每一項都要各自驗證。把每項突變寫進 `tests/mutations/<name>.json`（檔案、原文、換回的文字、對應測試的 `-k`），以 `python tools/mutation_check.py tests/mutations/<name>.json` 執行；清單留在 repo 裡，之後 `--anchors-only` 能檢查它是否過期（v0.7，審查 r8 M8）。工具只在**選到的測試在原始碼上全部通過、突變後至少一個斷言失敗且沒有收集或匯入錯誤**時才算 `CAUGHT`。「斷言失敗」是 junit 報告中 `<failure>` 的訊息以 `assert `、`AssertionError` 或 `Failed:`（`pytest.fail`／`pytest.raises`）開頭；測試本體中其他例外（`RuntimeError`、`KeyError`…）pytest 也計入 `failures`，但不是斷言抓到的，算 `VERIFY`（第十二輪外部審查）；`-k` 選不到測試、用法錯誤、收集錯誤、基準本來就失敗都是 `VERIFY`（結束碼 1），不是成功（外部審查，`tests/test_mutation_check.py`）。
4. **寫進 PR 說明**：列出每個錯誤與對應的測試名稱，並說明驗證方式（例如「拿掉第 N 行的條件，`test_x` 失敗；恢復後通過」）。
5. 放寬限制的修正（讓原本被誤判的資料通過），另外要有一個測試確認沒有放寬過頭：原本該報錯的情況仍然報錯。

沒有回歸測試的修正，只能說「已修改」，不能說「已修好」。

## 提交前

- `python tools/sign_examples.py`：改了範例或推導規則時，重算到穩定為止（TEST ONLY 簽章）；接著 `python tools/build_variants.py` 重建變體 bundle。
- `python tools/generate_models.py`：改了 `docs/schemas/*.schema.json` 時，重新產生 `src/vibecheck/models/_generated/`（08 §3；需要 `requirements-dev.txt` 的 datamodel-code-generator）。產生的檔案不手改；`tests/test_generated_models.py` 會重新產生一次比對，並讓 `docs/schemas/examples/` 每個範例走一趟模型往返。
- `python tools/validate_schemas.py`、`python -m pytest tests`、`python tools/check_doc_links.py`，以及四個 generator（證據帳本、參考文獻、錯誤碼表、變體 bundle）的 `--check`，以及 `python tools/check_rule_version.py`（文件裡「目前的規則版本」要等於 `RULE_VERSION`），全部通過才推送。相依套件以 `requirements.lock`（CI 用的精確版本）安裝；升級套件時重產 lock（檔頭有指令）。PR 說明依 `.github/pull_request_template.md` 的檢查表填寫。
- 改變 validator 行為時，同步更新 `docs/schemas/README.md` 的錯誤碼表、相關設計文件與 `CHANGELOG.md`。
- 升級或新增相依套件後，執行 `python tools/lock_hashes.py requirements.lock requirements-dev.txt`（需要網路）重產 hash，再執行 `python tools/lock_hashes.py --closure requirements.lock requirements-dev.txt` 確認六個 CI 環境（Linux／Windows × Python 3.11／3.12／3.13）需要的相依都有釘住（`pip freeze` 只看得到你這台機器的）；CI 以 `--require-hashes` 安裝，少一個 hash 或少釘一個相依就裝不起來。請把 hash 的 diff 當成相依套件變更來審。
- **CI 會執行突變清單**：pull request 新增或改動的清單（以及測試檔有改動的清單）由 `mutations` job 實際執行（`tools/changed_mutation_lists.py`）；全部清單每週跑一次（`.github/workflows/mutations.yml`）。提交前仍請自己先跑過。
- 測試可以平行執行：`python -m pip install -r requirements-dev.txt` 之後用 `python -m pytest -n auto tests`（CI 也這樣跑）。每個測試拿到的是範例 bundle 的副本，寫檔的測試都寫在暫存目錄，所以新測試也要守這兩點，不能改 repo 內的檔案或依賴執行順序。
- `python -m ruff check tools tests src` 要通過（CI 的 `lint` job）：只檢查語法錯誤與 pyflakes，不做排版。
