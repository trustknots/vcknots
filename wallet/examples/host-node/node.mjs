import { WASI } from 'node:wasi';
import { readFile } from 'node:fs/promises';
import { scenario } from './scenario.mjs';
import { startVerifier } from './verifier.mjs';
import { assert } from './host.mjs';

const wasmPath = process.argv[2];
assert(wasmPath, 'Usage: node node.mjs path/to/wallet.wasm');
const verifier = await startVerifier(wasmPath);
try {
  const wasi = new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true });
  const result = await scenario(await readFile(wasmPath), wasi, verifier.origin, verifier.fixture);
  const counts = verifier.counts();
  assert(counts.verified === 1 && counts.metadata > 0, 'Verifier or metadata endpoint not reached');
  console.log(JSON.stringify({ runtime: process.version, ...result, verifier: counts }, null, 2));
} finally { await verifier.close(); }
