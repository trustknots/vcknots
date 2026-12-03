import { parseJSON, stringifyJSON, uint64 } from './json.mjs';
import { instantiateTransport } from '../../abi/wasmapi/jspi/transport.mjs';
import { utf8 } from './bytes.mjs';

const decode = bytes => parseJSON(new TextDecoder().decode(bytes));
const args = (ref, op, input, deadline = Date.now() + 30000) => [uint64(ref), utf8(op), utf8(stringifyJSON({ input, deadline_ms: deadline }))];

function cancelled(signal) {
  const code = signal.reason?.name === 'TimeoutError' ? 'deadline_exceeded' : 'call_cancelled';
  return { output: null, error: { codes: [code], message: String(signal.reason) } };
}

export async function instantiateWallet(bytes, wasi, host) {
  let activeSignal;
  const invoke = await instantiateTransport(bytes, wasi, async (method, request, reenter) => {
    let data;
    try { data = decode(request); }
    catch (error) { return utf8(JSON.stringify({ error: { codes: ['malformed'], message: String(error) } })); }
    const deadline = data.deadline_ms ? AbortSignal.timeout(Math.max(0, data.deadline_ms - Date.now())) : new AbortController().signal;
    const signal = activeSignal ? AbortSignal.any([activeSignal, deadline]) : deadline;
    const response = await host(method, data, async (ref, op, input) => signal.aborted ? cancelled(signal) : decode(await reenter('wallet_call', ...args(ref, op, input))), { signal });
    return utf8(stringifyJSON(response));
  });
  let tail = Promise.resolve();
  const direct = async (ref, op, input, deadline = Date.now() + 30000, signal) => {
    if (signal?.aborted) return cancelled(signal);
    const previous = activeSignal;
    const timer = AbortSignal.timeout(Math.max(0, deadline - Date.now()));
    activeSignal = signal ? AbortSignal.any([signal, timer]) : timer;
    try { return decode(await invoke('wallet_call', ...args(ref, op, input, deadline))); }
    finally { activeSignal = previous; }
  };
  return {
    stats: invoke.stats,
    register: async name => decode(await invoke('wallet_register_port', utf8(name))),
    direct,
    call(ref, op, input = {}, deadline, signal) {
      const pending = tail.then(() => direct(ref, op, input, deadline, signal));
      tail = pending.catch(() => {});
      return pending;
    },
  };
}
