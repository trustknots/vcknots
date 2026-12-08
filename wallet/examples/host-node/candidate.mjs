// The Node host composition that selects the reference Repository.
//
// The host registers the Repository port explicitly and forwards every
// repository.* call of its Wallet to one open reference of the native
// process; it creates no Repository of its own and never falls back to one.
// Holder keys live in the durable key store, and the in-process issuer
// answers HTTP. Each image is one WASM instance over those stores.

import { WASI } from 'node:wasi';
import { cloneJSON } from './json.mjs';
import { refuse } from './errors.mjs';
import { instantiateWallet } from './transport.mjs';

export const ports = { repository: 'repository', keys: 'key_store', http: 'http', roots: 'roots_of_trust', wallet_attester: 'wallet_attester' };

// openImage instantiates a Wallet over reference ref of process. hooks.repository,
// when set, wraps each forwarded call: (method, request, signal, send) => answer.
export async function openImage(bytes, { process, ref, keyStore, issuer, hooks = {} }) {
  const calls = {};
  // A call whose caller cancelled before it left the host is never sent, and
  // a reference process that is gone answers as an unavailable Repository.
  const send = async (method, request, signal) => {
    if (signal?.aborted) return JSON.stringify({ error: { codes: ['call_cancelled'], message: `${method} cancelled before it left the host` } });
    return process.call(ref, method, request, signal)
      .catch(error => JSON.stringify({ error: { codes: ['unavailable'], message: String(error) } }));
  };
  const forward = {
    repository: (method, request, signal) => {
      calls[method] = (calls[method] ?? 0) + 1;
      return hooks.repository ? hooks.repository(method, request, signal, send) : send(method, request, signal);
    },
  };
  const host = async (registered, request, reenter, cancellation) => {
    const method = registered.slice(registered.indexOf('/') + 1);
    calls[method] = (calls[method] ?? 0) + 1;
    if (method.startsWith('key_store.')) return keyStore.invoke(registered, request, reenter, cancellation);
    try {
      if (request.deadline_ms && request.deadline_ms <= Date.now()) refuse('deadline_exceeded');
      switch (method) {
        case 'roots_of_trust.roots': return { output: [{ certificate: issuer.root }] };
        case 'wallet_attester.attest': return { output: await issuer.attest(request.input) };
        case 'http.round_trip': return { output: cloneJSON(await issuer.roundTrip(request.input)) };
        default: refuse('unsupported', `Unsupported host method ${method}`);
      }
    } catch (error) {
      return { error: { codes: [error.abiCode ?? 'internal'], message: String(error) } };
    }
  };
  const wasi = new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true });
  const transport = await instantiateWallet(bytes, wasi, host, forward);
  for (const name of Object.values(ports)) {
    const registered = await transport.register(name);
    if (registered.error) throw new Error(`register ${name}: ${registered.error.message}`);
  }
  return { transport, calls };
}

// must returns the outputs of a call that must succeed.
export async function must(transport, ref, op, input = {}, deadline, signal) {
  const response = await transport.call(ref, op, input, deadline, signal);
  if (response.error) throw Object.assign(new Error(`${op}: ${response.error.codes} ${response.error.message}`), { codes: response.error.codes });
  return response.output;
}
