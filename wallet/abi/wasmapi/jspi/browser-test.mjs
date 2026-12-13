import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { chromium, firefox } from 'playwright';

const browserName = process.argv[2];
const wasmPath = process.argv[3];
if (!['chrome', 'firefox', 'safari'].includes(browserName) || !wasmPath) {
  throw new Error('Usage: node browser-test.mjs chrome|firefox|safari path/to/probe.wasm');
}
const files = new Map(await Promise.all(['probe.html', 'probe.mjs', 'transport.mjs'].map(async name => [name, await readFile(new URL(name, import.meta.url))])));
files.set('probe.wasm', await readFile(wasmPath));
const server = createServer(async (request, response) => {
  if (request.url === '/http' && request.method === 'POST') {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    response.end(Buffer.concat(chunks));
    return;
  }
  const name = request.url === '/' ? 'probe.html' : request.url.slice(1);
  if (!files.has(name)) { response.writeHead(404).end(); return; }
  response.setHeader('content-type', name.endsWith('.mjs') ? 'text/javascript' : name.endsWith('.wasm') ? 'application/wasm' : 'text/html');
  response.end(files.get(name));
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const url = `http://127.0.0.1:${server.address().port}`;
let browser;
let driver;
let session;
async function webdriver(path, body, method = 'POST') {
  const response = await fetch(`http://127.0.0.1:4444${path}`, { method, headers: { 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const result = await response.json();
  if (!response.ok || result.value?.error) throw new Error(`Safari WebDriver: ${JSON.stringify(result)}`);
  return result.value;
}
try {
  let result;
  let version;
  if (browserName === 'safari') {
    driver = spawn('/usr/bin/safaridriver', ['--port', '4444'], { stdio: 'inherit' });
    const deadline = Date.now() + 10000;
    while (true) {
      try { await webdriver('/status', undefined, 'GET'); break; }
      catch (error) { if (Date.now() >= deadline) throw error; await new Promise(resolve => setTimeout(resolve, 100)); }
    }
    const opened = await webdriver('/session', { capabilities: { alwaysMatch: { browserName: 'safari' } } });
    session = opened.sessionId;
    version = opened.capabilities.browserVersion;
    if (!version.startsWith('27.')) throw new Error(`Expected Safari 27, got ${version}`);
    await webdriver(`/session/${session}/timeouts`, { script: 60000 });
    await webdriver(`/session/${session}/url`, { url });
    result = await webdriver(`/session/${session}/execute/async`, { script: 'const done=arguments[0]; const poll=()=>{if(window.probeResult||window.probeError) done({result:window.probeResult,error:window.probeError}); else setTimeout(poll,20);}; poll();', args: [] });
  } else {
    browser = await (browserName === 'chrome' ? chromium : firefox).launch({ headless: true, ...(browserName === 'chrome' ? { executablePath: process.env.CHROME_EXECUTABLE } : {}) });
    version = browser.version();
    const expected = browserName === 'chrome' ? '137.0.7151.119' : '153.0';
    if (version !== expected) throw new Error(`Expected ${browserName} ${expected}, got ${version}`);
    const page = await browser.newPage();
    await page.goto(url, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(() => window.probeResult || window.probeError, null, { timeout: 60000 });
    result = await page.evaluate(() => ({ result: window.probeResult, error: window.probeError }));
  }
  if (result.error || result.result?.status !== 'passed') throw new Error(JSON.stringify(result));
  console.log(JSON.stringify({ browser: browserName, version, ...result.result }, null, 2));
} finally {
  try {
    if (session) await webdriver(`/session/${session}`, undefined, 'DELETE');
    if (browser) await browser.close();
  } finally {
    if (driver) driver.kill();
    server.close();
  }
}
