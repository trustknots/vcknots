import { parseJSON, stringifyJSON, uint64 } from './json.mjs';
import { instantiateTransport } from '../../abi/wasmapi/jspi/transport.mjs';
import { utf8 } from './bytes.mjs';

const decode = bytes => parseJSON(new TextDecoder().decode(bytes));
const args = (ref, op, input, deadline = Date.now() + 30000) => [uint64(ref), utf8(op), utf8(stringifyJSON({ input, deadline_ms: deadline }))];

function cancelled(signal) {
  const code = signal.reason?.name === 'TimeoutError' ? 'deadline_exceeded' : 'call_cancelled';
  return { output: null, error: { codes: [code], message: String(signal.reason) } };
}

// forward maps a registered port to the Repository the host selected for
// it: an async function of the method, the request text and the caller's
// signal that returns the answer text. A forwarded call skips the host's own
// decoding and checks; only a caller who cancelled before the call left the
// host is refused here.
export async function instantiateWallet(bytes, wasi, host, forward = {}) {
  let activeSignal, activeCaller;
  const invoke = await instantiateTransport(bytes, wasi, async (method, request, reenter) => {
    const port = method.slice(0, method.indexOf('/'));
    if (Object.hasOwn(forward, port)) {
      if (activeCaller?.aborted) return utf8(stringifyJSON({ error: cancelled(activeCaller).error }));
      return utf8(await forward[port](method.slice(port.length + 1), new TextDecoder().decode(request), activeCaller));
    }
    let data;
    try { data = decode(request); }
    catch (error) { return utf8(JSON.stringify({ error: { codes: ['malformed'], message: String(error) } })); }
    const deadline = data.deadline_ms ? AbortSignal.timeout(Math.max(0, data.deadline_ms - Date.now())) : new AbortController().signal;
    const signal = activeSignal ? AbortSignal.any([activeSignal, deadline]) : deadline;
    // A deferred key batch has one outcome. Just before its reply is copied
    // to the guest it is published, and the guest gets success only when the
    // publication committed; a publication the host refuses (a stopped call,
    // a failed write) reaches the guest as that refusal instead. A batch whose
    // reply is never copied (an error answer, a rejected host call, a
    // cancellation, bytes that cannot be prepared) is abandoned. A copy that
    // fails after the commit leaves a committed batch whose reply was lost.
    let publish, abandon;
    const cancellation = { signal };
    if (method === 'key_store/key_store.generate' || method === 'key_store/key_store.allocate') cancellation.deferKeyBatch = (commit, drop) => { publish = commit; abandon = drop; };
    let response;
    try {
      response = await host(method, data, async (ref, op, input) => signal.aborted ? cancelled(signal) : decode(await reenter('wallet_call', ...args(ref, op, input))), cancellation);
    } catch (error) {
      abandon?.();
      throw error;
    }
    if (!publish || response.error) {
      abandon?.();
      return utf8(stringifyJSON(response));
    }
    return copy => {
      let bytes;
      try {
        if (signal.aborted) {
          abandon?.();
          return copy(utf8(stringifyJSON({ error: cancelled(signal).error })));
        }
        bytes = utf8(stringifyJSON(response));
      } catch (error) {
        abandon?.();
        throw error;
      }
      const refused = publish();
      return copy(refused ? utf8(stringifyJSON({ error: refused })) : bytes);
    };
  });
  let tail = Promise.resolve();
  const direct = async (ref, op, input, deadline = Date.now() + 30000, signal) => {
    if (signal?.aborted) return cancelled(signal);
    const previous = [activeSignal, activeCaller];
    const timer = AbortSignal.timeout(Math.max(0, deadline - Date.now()));
    activeSignal = signal ? AbortSignal.any([signal, timer]) : timer;
    activeCaller = signal;
    try { return decode(await invoke('wallet_call', ...args(ref, op, input, deadline))); }
    finally { [activeSignal, activeCaller] = previous; }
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
