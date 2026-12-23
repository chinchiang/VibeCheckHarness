// SPDX-License-Identifier: Apache-2.0
// THROWAWAY prototype (BL-32): Playwright's APIRequestContext as a tool. argv: {"proxy": {...} | null, "requests": [...]}
const { request } = require('playwright');
(async () => {
  const { proxy, requests } = JSON.parse(process.argv[2]);
  const context = await request.newContext(proxy ? { proxy } : {});
  const out = [];
  for (const { method, url, data, headers } of requests) {
    try {
      const r = await context.fetch(url, { method, data, headers, timeout: 5000 });
      out.push({ status: r.status(), body: await r.text() });
    } catch (e) { out.push({ error: String(e.message).split('\n')[0] }); }
  }
  await context.dispose();
  console.log(JSON.stringify(out));
})();
