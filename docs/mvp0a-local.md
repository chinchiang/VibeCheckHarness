# MVP-0a 本機檢查

在 Linux 上使用 Python 3.11 以上與 Git。從 VibeCheck Harness 儲存庫執行下列指令。套件、相依弱點資料與前端產物皆可從本機提供。

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
```

## 正式委任設定

將已簽署的 `engagement.yaml`、`key-registry.yaml` 與委任已釘選的 `toolkit.yaml`、`models.yaml`、`agents.yaml`、`tools.yaml`、`licenses.yaml`、`calibration.yaml`、`crosswalk.yaml` 放在操作者控制、受測專案以外的本機目錄。先以可信管道取得 `toolkit.yaml` 的組織根指紋與最低登錄版本。用於檢查的目錄只需公鑰和已簽署的文件。

在簽署前，於 `engagement.yaml` 確認 `assurance_profile: lite`、`deployment_profile: single_host` 及已確認的兼任聲明。把實際專案根目錄的絕對 `file://` URI 加入 `code_ownership.repositories`，並用同一 URI 與完整提交雜湊填入 `mvp0a_scope.repo_uri`、`mvp0a_scope.commit`。變更受核准的專案、提交或釘選設定時，須重簽委任。這個入口使用既有的簽署與核發程序。

C 級專案選擇純靜態檢查時，委任可填 `allowed_models.C: []` 及 `lane_a_model: null`。供應商與跨境傳輸項目可為空清單。委任簽章、效期、資料傳輸聲明的簽署人、釘選設定及專案範圍仍須通過 G0a。

G0a 依金鑰登錄同時檢查委任宣告的簽署時間 `issued_at` 與每次掃描的驗證時間。任一時間超出簽署金鑰的有效期，或驗證時金鑰已撤銷，掃描會在讀取專案快照前停止。

## 啟動

MVP-0a 的程式名稱是 `vibecheck-mvp0a`（`--help` 顯示的名稱），以 `python tools/mvp0a_cli.py` 執行；`vibecheck` 指的是 runtime（`src/vibecheck`），兩者是不同的程式。

將範例路徑替換為本機檔案。從命令列下載檢查結果使用 `scan`，一般操作使用 `web`。

```sh
repo=/path/to/project
commit=$(git -C "$repo" rev-parse HEAD)
python tools/mvp0a_cli.py mvp0a scan --dir /path/to/approval --repo "$repo" \
  --commit "$commit" --out /path/to/output --json \
  --package-snapshot /path/to/packages.json --advisory-snapshot /path/to/advisories.json \
  --build-provenance prebuilt/provenance.json

python tools/mvp0a_cli.py mvp0a web --dir /path/to/approval --repo "$repo" \
  --commit "$commit" --out /path/to/output \
  --package-snapshot /path/to/packages.json --advisory-snapshot /path/to/advisories.json \
  --build-provenance prebuilt/provenance.json
```

MVP-0a 一律離線執行。委任設定的 `public_package_registry` 即使已核准，目前也不會發出任何查詢，套件存在性只讀取 `--package-snapshot`；沒有提供快照時列為缺口。MVP-0a 也不使用容器、不執行受測專案的程式碼，因此沒有降階模式，也不提供 `vibecheck init` 與 `vibecheck doctor`；這兩個指令屬於完整 MVP-0。

可省略任一快照。資料不足時，檢查結果會列出缺口。前端來源紀錄的相對路徑須存在於核准的提交，應包含來源及產物路徑與雜湊。程式以提交中 Git 物件的內容重算雜湊，唯讀建立快照。首版接受 UTF-8 相對路徑；名稱含控制字元、`:` 或 `\` 的檔案與目錄不納入快照，列為缺口。快照上限為 10,000 項、一般檔案合計 64 MiB，超過即中止。單檔超過 2 MiB 時不讀取內容，在盤點標為 `too_large`；這類檔案與符號連結、子模組一樣列為缺口。

快照可帶一個選填欄位 `generated_at`（RFC 3339，須含時區，例如 `2026-12-01T00:00:00Z`），說明資料何時產生。沒有這個欄位、格式無法辨識或時間晚於掃描時，列缺口 `snapshot_undated`；比掃描時間早超過 30 天時，列缺口 `snapshot_stale`。兩種情況都照常使用快照內容，結果仍會列出，缺口只說明資料的日期無法確認或已經偏舊。快照沒有簽章：內容與日期的可信度由提供快照的人負責。

W0 會遮罩下列形狀的值，不論它被指定給什麼名稱：名稱看起來是機密（如 `PASSWORD`、`SECRET`、`API_KEY`、`TOKEN`）的引號字串、PEM 私鑰、連線字串中的密碼（`scheme://user:密碼@host`）、裸 JWT，以及 AWS、GitHub、Stripe、Slack 的固定前綴金鑰。連線字串中的佔位符（如 `${DB_PASS}`）與指定給公開名稱（如 `NEXT_PUBLIC_SUPABASE_ANON_KEY`）的 JWT 不遮。這是盡力而為的偵測：不屬於這些形狀、名稱也不像機密的值不會被遮罩，可能原樣出現在盤點與報告中。

網頁使用 `127.0.0.1` 的暫用連接埠。瀏覽器是以一個只有本人可讀的暫存轉址檔開啟的，工作階段網址不會出現在瀏覽器的命令列；服務結束時刪除該檔。加上 `--no-open` 可手動開啟命令列提供的工作階段網址。完成後，按終端機的 Ctrl-C 關閉服務，結束碼為 0；若檢查仍在進行，會先停止檢查並回傳 14。

## 結果與受控驗收

`--out` 不可位於受測專案或 `--dir` 核准設定目錄之內。每次成功執行都在 `--out` 下建立獨立目錄，內含 `status.json`、`inventory.json`、`tool-results.json` 及 `results.sarif`。狀態記錄 G0a 驗證時間、委任雜湊及金鑰登錄雜湊。單筆 SARIF 放在 `objects/<sha256>`，用工具結果的 `sarif_ref` 回查。

- `COMPLETED` 代表檢查完成。零筆結果的案例會產出有效的空 SARIF。
- `COMPLETED_WITH_GAPS` 代表可用檢查已完成。查看 `gaps` 取得未完成的檢查與原因。同步 CLI 的兩種完成狀態都回傳 0。
- 核准失敗、中止或產物驗證失敗時，介面提供診斷，成功產物目錄只在整組檔案完成後才發布。
- `scan` 與 `web` 共用 `vchlib.mvp0a.scan` 完成驗證與發布。W0 將偵測到的遮罩值比對盤點的來源欄位，包括檔案路徑與抽取後的路由。W1 另將已核對前端產物中偵測到的遮罩值比對整份盤點，包括 W0 掃描與 W1 公開變數分類的命中。若有重疊，執行回報 `inventory_redaction_conflict`，整組產物停止發布。工具結果的來源定位、符號、套件、公告識別碼與快照來源也會比對遮罩值，命中時移除受影響的欄位或結果並記錄缺口。這些檢查也會比對嵌在較長字串中的短值。

從乾淨工作目錄重跑固定的四個案例。測試會建立暫用 Git 專案與新的測試簽章。CLI 與網頁的預期結果均為有發現 3 項、已修正 0 項、空結果 0 項、缺套件快照時 2 項並列一項缺口。

```sh
VCH_REQUIRE_LOOPBACK=1 python -m pytest -q tests/test_mvp0a_entry.py tests/test_mvp0a_web.py
```

CI 在僅啟用回環介面的 Linux 網路命名空間執行這組驗收。

[真人網頁驗收紀錄](evidence/mvp0a-a6-browser-acceptance-2026-12-03.md) 收錄缺套件快照、完整快照、已修正與空結果四個案例的結果及下載驗證。

若要手動試走，可產生暫用且已簽署的合成案例，接著複製工具印出的 `scan` 或 `web` 指令。

```sh
PYTHONPATH=tools:tests python - <<'PY'
from pathlib import Path
from shlex import join
from tempfile import mkdtemp

from test_mvp0a_entry import prepare

command, _, _ = prepare(Path(mkdtemp(prefix="vch-mvp0a-demo-")), "findings")
print(join(command))
web = ["web" if part == "scan" else part for part in command if part != "--json"]
print(join(web))
PY
```
