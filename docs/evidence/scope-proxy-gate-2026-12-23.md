# Scope Proxy 原型關卡報告：第一段 SP-01–SP-08（BL-32／U-13／MVP1-X5）

- **日期**：2026-12-23
- **依據規格**：[docs/08 §11.7](../08-implementation-spec.md#117-scope-proxy-實作) 的必要案例與決策規則
- **結論**：兩個候選在 SP-01–SP-07 全部通過。SP-08 只在網路命名空間裡通過，**還沒有在工具容器裡執行**，所以第一段**尚未全部通過**，`playwright:api` 維持停用。
- **U-13**：已選定 mitmproxy（使用者，2026-12-23，§5）；尚未結案，SP-08 的容器部分與第二段未執行。
- **性質**：拋棄式原型，不是產品程式。§8.2 的 N-17、N-18、N-32、N-33 仍要在產品程式上執行。

## 1. 版本與環境

| 項目 | 版本 |
|---|---|
| 候選 A：mitmproxy | 12.3.2，wheel `sha256:96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291` |
| 候選 B：自製代理 | Python 3.13.18 標準函式庫，[candidate_stdlib.py](scope-proxy-gate/candidate_stdlib.py) |
| Executor 的 HTTP 用戶端 | httpx 0.28.1 |
| `playwright:api` | Playwright 1.63.0（Node.js 22.24.0）的 `APIRequestContext` |
| 系統 | Linux 6.18.44；沒有執行中的 Docker daemon |

mitmproxy 12.3.2 套件內的 `LICENSE` 是 MIT 條文（已讀全文）；相依套件的授權見 §6。

兩個候選呼叫同一份規則（[rules.py](scope-proxy-gate/rules.py)），規則重用產品的 `safety.allowlist_match`、`path_may_match`、`path_chars_ok` 與 `SqliteJobLedger.check`。

## 2. 結果

| 案例 | mitmproxy | 自製代理 | 檢查數 | 內容 |
|---|---|---|---|---|
| SP-01 | 通過 | 通過 | 6 | 正確權杖得到回應；沒有權杖、錯的權杖、別的 job 的權杖都被拒絕；同一條連線的第二個請求不會沿用第一個的權杖 |
| SP-02 | 通過（做法二） | 通過（做法二） | 6 | 做法一（代理認證）不成立，做法二（每個 job 一個監聽埠）成立；見 §3 |
| SP-03 | 通過 | 通過 | 8 | `Host` 不一致、少了埠號、重複、缺少，以及把目標寫成 userinfo |
| SP-04 | 通過 | 通過 | 13 | 10 個路徑變體都擋下；3 個允許的路徑（含查詢字串）原樣送達 |
| SP-05 | 通過 | 通過 | 9 | 長度標頭同時出現、重複、格式不合、冒號前有空白 |
| SP-06 | 通過 | 通過 | 8 | 導向接收器、`169.254.169.254`、`10.0.0.1` 與 `https` 的轉址都不交給工具；範圍內的轉址可用 |
| SP-07 | 通過 | 通過 | 6 | 租約過期、被別人接手、帳本讀不到時拒絕；代理被終止時請求失敗，不重送、不改走直連 |
| SP-08 | 網路命名空間：通過；容器：未執行 | 網路命名空間：通過；容器：未執行 | 4 | 不經代理時，Playwright、socket、DNS 與跳回主機的命名空間都失敗 |

- **越界接收器**：正式執行時命中 0 次。被禁止的請求每一個都有拒絕紀錄；除了 SP-06 的轉址來源與 SP-01 的第一個合法請求，目標也收到 0 個。逐項紀錄在 [results-2026-12-23.json](scope-proxy-gate/results-2026-12-23.json)。
- **對照組**：每個案例另外關掉一條規則重跑，16 次都偵測到案例失敗，所以「零命中」不是因為接收器收不到請求。
- **重現性**：整套執行兩次，每一項的判定都相同。唯一的差異是代理拒絕 `CONNECT` 時，Playwright 有時讀到 403，有時只看到連線被關閉。

## 3. 發現

1. **Playwright 對明文 HTTP 目標也送 `CONNECT`**。§11.7 規定 `CONNECT` 之後的第一個位元組不是 TLS ClientHello 就斷線，所以在第一段的本地目標上，代理認證的做法不成立。原型沒有放寬這條規則。
2. **每個 job 一個監聽埠可行**。工具在自己的網路命名空間裡，目標的位址（例如 `localhost:3000`）直接接到該 job 的監聽埠；工具不必設定代理，`Host` 也不變。監聽埠決定 job，請求自帶的權杖不能改變身分。#318 要採用這個做法。
3. **mitmproxy 自己拒絕的請求不一定經過 addon**。標頭不合法時，它先呼叫 `requestheaders`（`flow.error` 已設定）再拒絕；addon 不檢查 `flow.error` 就會記成放行。請求行無法解析時完全不呼叫 addon，只寫日誌。採用 mitmproxy 的產品程式兩種都要處理，否則稽核紀錄不完整。

## 4. 限制

- SP-08 用 `unshare -n` 加上非特權使用者代替工具容器。映像、掛載與容器執行環境的設定都沒有測到；#318 要在容器上重跑。
- 只測了 loopback 上的明文 HTTP。HTTPS、HTTP/2、WebSocket、SSE、DNS 固定與 ZAP 屬於第二段（SP-09–SP-16），沒有執行。
- 沒有測效能、大量並行，也沒有做模糊測試（fuzzing）；候選 B 的解析器只用上面的案例驗證過。
- 規則是原型用的子集：body 與 query 的物件綁定、GraphQL、Server Action、method override 沒有納入，由 #310 實作。

## 5. 比較與決定（U-13）

| | mitmproxy | 自製代理 |
|---|---|---|
| 第一段 | 通過（SP-08 容器未執行） | 通過（SP-08 容器未執行） |
| 新增相依套件 | 41 個，都要在 Z3 以 hash 釘住版本；授權見 §6 | 無 |
| 第二段需要的 TLS 終結與 HTTP/2 | 產品本身支援，未驗證 | 要自己寫 |
| 主要風險 | 供應鏈較大；拒絕紀錄要另外補齊 | 自己維護 HTTP 解析 |

**決定**（使用者，2026-12-23）：**選定 mitmproxy**，從 MVP-1 起使用，不採用自製代理。報告原本建議 MVP-1 先用自製代理、第二段再評估 mitmproxy，以延後承擔相依套件；使用者選擇一開始就用同一個代理，日後不必更換前端。

U-13 仍未結案：SP-08 的容器部分與第二段（SP-09–SP-16）還沒有執行，相容範圍要等這些案例通過才能宣稱。任何必要案例不通過時，依決策規則 4 換候選重跑。

依決策規則 1，第一段沒有全部通過時，MVP-1 只能使用 Executor 自己的 HTTP 用戶端；它需要的 SP-01、SP-03–SP-07 已通過，#310 可以開工。

## 6. mitmproxy 12.3.2 相依套件的授權

2026-12-23 在上面的環境逐一讀取已安裝套件的 metadata，共 41 個（Linux、Python 3.13）。這是套件自己的宣告，不是法務意見。

| 授權 | 套件 |
|---|---|
| **LGPL-3.0** | `ldap3` 2.9.1（mitmproxy 的 `proxyauth` addon 會載入） |
| **LGPL-2.1-only** | `urwid` 4.2.5（只有互動式介面 `mitmproxy` 使用；`mitmdump` 不需要，但仍會安裝） |
| MPL-2.0（檔案層級 copyleft） | `certifi`；`publicsuffix2`（MIT 與 MPL-2.0） |
| MIT、BSD、Apache-2.0、PSF-2.0 | 其餘 37 個；`mitmproxy_rs` 與 `mitmproxy_linux` 的 metadata 沒有標示，已讀 LICENSE，為 MIT 條文 |

兩個 LGPL 套件比照 psycopg（[06 §2.3](../06-security-legal-limitations.md)）：內部部署只需保留授權聲明；把工具包連同它們打包散布（例如容器映像交給客戶）之前，要由法務確認。

## 7. 重現指令

需要 Linux、root（建立網路命名空間）、Node.js 與 Playwright。約 35 秒，不連任何外部主機。

```bash
python3.13 -m venv /tmp/gate && /tmp/gate/bin/pip install mitmproxy==12.3.2 httpx==0.28.1 pyyaml==6.0.5
```

```bash
PYTHONPATH=src /tmp/gate/bin/python docs/evidence/scope-proxy-gate/run_gate.py --json /tmp/gate/results.json
```
