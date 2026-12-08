import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { startVerifier } from './verifier.mjs';

test('browser static module graph loads through the bounded HTTP server', async t => {
  const verifier = await startVerifier(process.env.WALLET_WASM);
  t.after(() => verifier.close());
  const { stdout } = await promisify(execFile)(process.execPath, ['--experimental-vm-modules', '--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { SourceTextModule } from 'node:vm';
    const origin = process.argv[1], modules = new Map();
    async function load(url) {
      assert.equal(new URL(url).origin, origin);
      if (!modules.has(url)) modules.set(url, (async () => {
        const response = await fetch(url);
        assert.equal(response.status, 200, url);
        assert.match(response.headers.get('content-type') ?? '', new RegExp('^text/javascript(?:;|$)'), url);
        return new SourceTextModule(await response.text(), { identifier: url });
      })());
      return modules.get(url);
    }
    const entry = await load(new URL('/browser.mjs', origin).href);
    await entry.link((specifier, parent) => load(new URL(specifier, parent.identifier).href));
    console.log([...modules.keys()].join('\\n'));
  `, verifier.origin]);
  t.diagnostic(stdout.trim());
  for (const path of ['/missing.mjs', '/verifier.mjs', '/node.mjs', '/fixture.json?raw', '/wallet/go.mod']) {
    assert.equal((await fetch(verifier.origin + path)).status, 404, path);
  }
  assert.deepEqual(await (await fetch(verifier.origin + '/fixture.json')).json(), { root: verifier.fixture.root });
});
