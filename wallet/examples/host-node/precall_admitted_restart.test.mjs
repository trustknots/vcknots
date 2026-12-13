import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const wasm = process.env.WALLET_CANDIDATE_WASM, binary = process.env.REFERENCE_BIN;

test('a protected admitted Flow reopens its reserved holder after losing the allocation reply', {
  skip: !wasm || !binary ? 'set WALLET_CANDIDATE_WASM and REFERENCE_BIN' : false,
  timeout: 240_000,
}, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'wallet-admitted-restart-'));
  t.after(() => rm(dir, { recursive: true }));
  const script = fileURLToPath(new URL('recovery.mjs', import.meta.url));
  const env = { ...process.env, RECOVERY_TEST_KEY: randomBytes(32).toString('base64') };
  const run = phase => promisify(execFile)(process.execPath, [script, phase, dir, wasm, binary, 'protected'], { env, timeout: 100_000 });
  const crashed = await run('issue').then(() => assert.fail('issue exited instead of crashing'), error => {
    assert.equal(error.signal, 'SIGKILL', error.stderr);
    return JSON.parse(error.stdout);
  });
  assert.deepEqual(crashed.holder.error.codes, ['call_cancelled']);
  assert.match(crashed.holder.id, /^issuance\/.+\/holder$/);
  assert.equal(crashed.holder.refs.length, 1);
  assert.equal(crashed.pending.status, 'active');
  assert.equal(crashed.pending.recovery_pending, true);
  assert.deepEqual(crashed.records, []);
  assert.equal(crashed.calls['repository.add_admitted'] ?? 0, 0);
  assert.equal(crashed.calls['repository.put_issuance_end_admitted'] ?? 0, 0);

  const recovered = JSON.parse((await run('recover')).stdout);
  assert.notEqual(recovered.reference, crashed.reference);
  assert.equal(recovered.namespace, crashed.namespace);
  assert.equal(recovered.allocation, crashed.holder.id);
  assert.deepEqual(recovered.refs, crashed.holder.refs);
  assert.deepEqual(recovered.allocations.sort(), crashed.allocations.sort());
  assert.deepEqual(recovered.keys.sort(), crashed.keys.sort());
  assert.deepEqual(recovered.verified, { verified: true });
  assert.equal(recovered.tokenRequests, 0);
  assert.deepEqual(recovered.records.map(row => row.bound_key), [crashed.holder.refs[0].id]);
  assert.equal(recovered.calls['repository.add_admitted'], 1);
  assert.equal(recovered.calls['repository.put_issuance_end_admitted'], 1);
  assert.equal(recovered.end.ok, true);
  assert.equal(recovered.end.end.state, 'completed');
});
