# MVP-0a A6 本機網頁真人驗收

2026-12-03（臺灣時間），操作者在本機瀏覽器以四組合成簽章案例完成「確認專案 → 開始檢查 → 查看結果 → 下載 SARIF」。四次執行均重新通過 G0a 驗章。案例依 [A1 受控驗收資料](../../tests/fixtures/mvp0a/README.md) 建立暫用 Git 專案與金鑰。

| 案例 | G0a 驗證時間（UTC+8） | 執行狀態 | 發現／缺口 | 下載驗證 |
|---|---|---|---|---|
| 缺套件快照（`missing-data`） | 05:39:45 | `COMPLETED_WITH_GAPS` | 2 項發現。套件存在性檢查缺少快照（`pkgcheck:exists`、`snapshot_missing`） | 符合 SARIF 2.1.0，下載檔與掃描產物逐位元一致 |
| 完整快照（`findings`） | 05:45:22 | `COMPLETED` | 3 項發現、零缺口 | 符合 SARIF 2.1.0，下載檔與掃描產物逐位元一致 |
| 已修正（`fixed`） | 05:49:48 | `COMPLETED` | 零發現、零缺口 | 有效的空 SARIF，下載檔與掃描產物逐位元一致 |
| 空結果（`empty`） | 05:52:22 | `COMPLETED` | 零發現、零缺口 | 有效的空 SARIF。SARIF 與 `status.json` 的下載檔均與掃描產物逐位元一致 |

試走缺套件快照與完整快照後，操作者回饋為「都清楚」。詢問涵蓋開始前的委任狀態、完成後的缺口說明與 SARIF 下載操作。

| 案例 | 執行識別碼 | 受測提交 | SARIF SHA-256 |
|---|---|---|---|
| `missing-data` | `run-0402968f9cac4af69650932418234e60` | `2c1500d236818c3c6af1cd3fae31ab5099072953` | `e91d6b1310720e7602ca0f3a0211534a041af10c9a4626733ab09f4d87c42cb2` |
| `findings` | `run-6244913ebb1a4f58ac50c4d5f872a3c9` | `e0c3cfcc8f08d4e2933df46199d834b5411242e2` | `aff4363208d0db3d0b8fc0e2ee2a06b28151914cb38d338c81271680f0b3b791` |
| `fixed` | `run-03119f1e4b2745c598e00e2a5ce20e3e` | `db0c7d2748ba4044a8635fe8488884ec20212559` | `10a47134e24b53f69ef3cacc4b3d72c9feda5e23b8b82912debcddcb6a192a9c` |
| `empty` | `run-724231afafbc485abd6dc00efce17c65` | `ee38b4138857a5a72268bfa5aadaa0c1b4d17c48` | `10a47134e24b53f69ef3cacc4b3d72c9feda5e23b8b82912debcddcb6a192a9c` |

兩份空 SARIF 的內容完全相同。各自的 `status.json` 有不同的執行識別碼與受測提交。空結果案例下載的狀態檔對應上表的 `empty` 執行，SHA-256 為 `8a4b11ec67a10c1c7bbe6c610556bf50dad51f495d92f51c570bbae1d8b30f58`。

證據取自各次執行的 `status.json`、`results.sarif` 與操作者下載的檔案。GitHub CI 的網路隔離步驟仍待實跑。[本機驗收方式](../mvp0a-local.md#結果與受控驗收)
