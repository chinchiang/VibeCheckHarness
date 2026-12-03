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
  build_missing: '缺少前端產物',
  build_unverified: '前端產物未通過驗證',
  snapshot_files_excluded: '提交中有排除的檔案',
  inventory_redaction_conflict: '盤點檔有欄位與掃描偵測到的遮罩資料重疊，本次報告未發布',
  scan_cancelled: '檢查已停止',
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
