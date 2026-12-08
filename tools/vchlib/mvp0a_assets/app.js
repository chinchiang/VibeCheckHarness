'use strict';

const get = (id) => document.getElementById(id);
const fragment = new URLSearchParams(location.hash.slice(1));
const token = fragment.get('session') || sessionStorage.getItem('vibecheck-session');
if (fragment.has('session')) {
  sessionStorage.setItem('vibecheck-session', token);
  history.replaceState(null, '', '/');
}

const names = {
  'results.sarif': '下載 SARIF',
  'inventory.json': '下載盤點',
  'tool-results.json': '下載工具結果',
  'status.json': '下載檢查狀態',
};
const reasons = {
  g0a_config_unavailable: '找不到所需的委任設定，或無法讀取',
  g0a_schema_invalid: '委任設定的格式無效',
  g0a_registry_invalid: '金鑰登錄驗證失敗',
  g0a_signature_invalid: '委任簽章驗證失敗',
  g0a_expired_or_future: '委任設定目前不在效期內',
  g0a_scope_denied: '專案或提交超出核准範圍',
  g0a_policy_denied: '委任設定未通過政策檢查',
  g0a_profile_denied: '此入口需要 Lite 單機委任設定',
  snapshot_missing: '缺少離線快照',
  snapshot_invalid: '離線快照無效',
  snapshot_outside_coverage: '離線快照涵蓋範圍不足',
  snapshot_undated: '離線快照沒有可用的產生日期',
  snapshot_stale: '離線快照超過 30 天',
  build_missing: '缺少前端產物',
  build_unverified: '前端產物未通過驗證',
  snapshot_files_excluded: '提交中有排除的檔案',
  inventory_redaction_conflict: '盤點檔有欄位與掃描偵測到的遮罩資料重疊，本次報告未發布',
  scan_cancelled: '檢查已停止',
  invalid_arguments: '啟動參數無效',
  invalid_input_directory: '核准設定或專案目錄無效（不存在，或核准設定位於專案內）',
  output_inside_project: '輸出目錄不可位於受測專案內',
  output_inside_approval: '輸出目錄不可位於核准設定目錄內',
  runtime_unavailable: '此環境缺少檢查所需的功能（需要 Git，且不支援 Windows）',
  git_unavailable: '無法執行 Git',
  git_project_root_required: '專案路徑必須是 Git 專案的根目錄',
  git_commit_required: '指定的提交不存在，或不是提交物件',
  git_snapshot_unavailable: '無法從 Git 讀取提交內容',
  snapshot_integrity_failed: '提交內容未通過完整性檢查',
  snapshot_limit: '提交內容超過可處理的上限',
  snapshot_path_invalid: '提交中有無效的路徑',
  run_busy: '另一個檢查正在進行，請稍後再試',
  run_id_conflict: '輸出目錄已有同名的執行結果',
  inventory_validation_failed: '盤點產物未通過格式驗證',
  sarif_integrity_failed: 'SARIF 產物未通過完整性檢查',
  scan_or_publication_failed: '檢查或產物發布失敗',
  internal_error: '發生未預期的內部錯誤',
  snapshot_unreadable: '無法讀取離線快照',
  snapshot_too_large: '離線快照過大',
  snapshot_changed: '離線快照在讀取時變更',
  manifest_missing: '找不到套件清單',
  manifest_invalid: '套件清單無效',
  manifest_unreadable: '無法讀取套件清單',
  manifest_too_large: '套件清單過大',
  manifest_changed: '套件清單與盤點時的內容不同',
  manifest_excluded: '套件清單被排除在檢查之外',
  lock_missing: '找不到鎖定檔',
  lock_invalid: '鎖定檔無效',
  lock_unreadable: '無法讀取鎖定檔',
  lock_too_large: '鎖定檔過大',
  lock_changed: '鎖定檔與盤點時的內容不同',
  lock_excluded: '鎖定檔被排除在檢查之外',
  lock_unsupported: '不支援此鎖定檔格式',
  lock_manifest_mismatch: '鎖定檔與套件清單不一致',
  version_unresolved: '無法確定套件版本',
  workspace_unsupported: '尚不支援多套件工作區',
  build_value_unresolved: '前端產物中有無法解析的設定值',
  inventory_partial: '盤點資料不完整',
  inventory_unavailable: '盤點資料無法使用',
  rls_state_unknown: '無法確定資料表的列層級安全性（RLS）狀態',
  source_unavailable: '無法對應到可用的原始碼位置',
  redacted_field: '部分欄位含遮罩資料，已移除',
  redacted_package: '套件資訊含遮罩資料，已移除',
};
let timer;
let readyInfo;

const request = async (path, method = 'GET') => {
  if (!token) throw Error('請使用工具提供的本機連結開啟本頁');
  const response = await fetch(path, { method, headers: { Authorization: 'Bearer ' + token }, cache: 'no-store' });
  if (!response.ok) throw Error('請確認本機工作階段仍開啟');
  return response;
};

function render(state) {
  const ready = state.status === 'READY';
  if (ready) readyInfo = state;
  if (readyInfo) {
    get('project-info').hidden = false;
    get('project').textContent = readyInfo.project;
    get('commit').textContent = readyInfo.repo_commit;
    get('approval').textContent = readyInfo.approval === 'VERIFIED' ? '已驗證' : '待處理';
    get('packages').textContent = readyInfo.package_snapshot ? '已提供' : '缺少';
    get('advisories').textContent = readyInfo.advisory_snapshot ? '已提供' : '缺少';
  }

  const complete = state.status === 'COMPLETED' || state.status === 'COMPLETED_WITH_GAPS';
  if (ready) {
    get('status').textContent = state.approval === 'VERIFIED' ? '已確認，可開始離線檢查' : (reasons[state.reason] ?? state.reason);
  } else if (complete) {
    const count = state.finding_count;
    get('status').textContent = state.status === 'COMPLETED_WITH_GAPS'
      ? `檢查完成，仍有未完成的檢查。已取得 ${count} 項發現。`
      : (count ? `檢查完成，共 ${count} 項發現。` : '已執行的檢查未發現問題');
  } else {
    get('status').textContent = state.status === 'RUNNING' ? '正在檢查'
      : state.status === 'CANCELLING' ? '正在停止檢查' : (reasons[state.reason] ?? state.reason);
  }
  const running = state.status === 'RUNNING' || state.status === 'CANCELLING';
  get('start').hidden = running;
  get('start').disabled = !readyInfo || readyInfo.approval !== 'VERIFIED' || (ready && state.approval !== 'VERIFIED');
  get('start').textContent = complete ? '重新檢查' : '開始檢查';
  get('cancel').hidden = state.status !== 'RUNNING';
  get('recheck').hidden = running || (ready && state.approval === 'VERIFIED');
  const gaps = get('gaps');
  gaps.replaceChildren();
  for (const gap of state.gaps ?? []) {
    const item = document.createElement('li');
    item.textContent = `${gap.check} · ${reasons[gap.reason] ?? gap.reason}`;
    gaps.append(item);
  }
  gaps.hidden = !gaps.childElementCount;

  const downloads = get('downloads');
  downloads.replaceChildren();
  for (const name of state.downloads ?? []) {
    if (!Object.hasOwn(names, name)) continue;
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = names[name];
    button.addEventListener('click', () => download(name));
    downloads.append(button);
  }
  downloads.hidden = !downloads.childElementCount;
  if (running) timer = setTimeout(refresh, 400);
}

async function refresh() {
  clearTimeout(timer);
  try {
    render(await (await request('/api/state')).json());
  } catch (error) {
    get('status').textContent = error.message;
  }
}

async function action(name) {
  get(name).disabled = true;
  try {
    await request('/api/' + name, 'POST');
    await refresh();
  } catch (error) {
    get('status').textContent = error.message;
    // A refused start leaves no new state to render, so restore the button from the last preview.
    if (name === 'start') get(name).disabled = !readyInfo || readyInfo.approval !== 'VERIFIED';
  } finally {
    if (name !== 'start') get(name).disabled = false;
  }
}

async function download(name) {
  try {
    const response = await request('/api/download/' + name);
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    get('status').textContent = error.message;
  }
}

get('start').addEventListener('click', () => action('start'));
get('cancel').addEventListener('click', () => action('cancel'));
get('recheck').addEventListener('click', () => action('recheck'));
refresh();
