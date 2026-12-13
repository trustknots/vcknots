// A key store that keeps synthetic test keys in one JSON file, so that a new
// process can reopen it. It answers key store revision 1 as the sample host
// does: an allocation exists once its keys are published, which the Wallet
// transport defers until the reply reaches the guest; a retired or released
// key no longer signs. The private keys sit in the file in the clear, so the
// store suits local tests only.

import { openSync, writeFileSync, fsyncSync, closeSync, renameSync, readFileSync, existsSync } from 'node:fs';
import { cloneJSON } from './json.mjs';
import { encode, decode } from './bytes.mjs';
import { refuse } from './errors.mjs';

export const KEY_STORE_WIRE_VERSION = "1.0.0";
const ALGORITHM = { name: 'ECDSA', namedCurve: 'P-256' };

export function openKeyStore(path, { create = false } = {}) {
  if (create === existsSync(path)) throw new Error(create ? `${path} already exists` : `${path} does not exist`);
  let state = create ? { keys: {}, allocations: {} } : JSON.parse(readFileSync(path, 'utf8'));
  const calls = {};
  // commit is the one way state changes: the next state is written to the
  // file first and replaces the live state only once the file holds it, so a
  // failed write leaves memory as the file has it.
  function commit(next) {
    const temporary = `${path}.next`, fd = openSync(temporary, 'w');
    try { writeFileSync(fd, JSON.stringify(next)); fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(temporary, path);
    state = next;
  }
  // change builds the next state from the live one and commits it.
  const change = edit => { const next = cloneJSON(state); edit(next); commit(next); };
  if (create) commit(state);

  // locks holds, per allocation ID, the queue of calls that decide it; the
  // first holds the lock. A queued call withdraws when its caller stops, and
  // the holder checks again once it has the lock, before it reads the state.
  const locks = new Map();
  function lock(id, signal) {
    return new Promise((resolve, reject) => {
      const queue = locks.get(id) ?? [];
      locks.set(id, queue);
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        queue.shift();
        if (queue.length) queue[0].grant();
        else locks.delete(id);
      };
      const withdraw = () => {
        const at = queue.indexOf(waiter);
        if (at < 1) return;
        queue.splice(at, 1);
        reject(signal.reason);
      };
      const waiter = { grant() { signal?.removeEventListener('abort', withdraw); resolve(release); } };
      queue.push(waiter);
      if (queue.length === 1) waiter.grant();
      else signal?.addEventListener('abort', withdraw, { once: true });
    });
  }
  // exclusive runs work under the ID's lock once the call is still live.
  // work may keep the lock past its return by taking it with keep(); whoever
  // takes it must release it.
  async function exclusive(id, { signal, stop }, work) {
    const release = await lock(id, signal);
    let kept = false;
    try {
      stop();
      return await work(() => { kept = true; return release; });
    } finally {
      if (!kept) release();
    }
  }

  // createKeys makes a batch and stages it. apply records the batch in the
  // next state; release, when given, is the ID's lock, which the batch's one
  // terminal settle releases whether it publishes, discards or fails.
  async function createKeys(spec, cancellation, apply, keep) {
    if (!Number.isSafeInteger(spec?.count) || spec.count < 1 || !['credential_binding', 'client_instance', 'dpop'].includes(spec.use)) refuse('internal', 'Invalid key Spec');
    if (spec.algorithm !== 'ES256' || spec.storage?.some(value => value !== 'software') || spec.user_authentication?.length) refuse('unsupported');
    const staged = {}, refs = [];
    for (let i = 0; i < spec.count; i++) {
      const pair = await crypto.subtle.generateKey(ALGORITHM, true, ['sign', 'verify']);
      const id = crypto.randomUUID();
      staged[id] = await crypto.subtle.exportKey('jwk', pair.privateKey);
      refs.push({ id, algorithm: 'ES256', public: await crypto.subtle.exportKey('jwk', pair.publicKey) });
    }
    const response = { output: cloneJSON(refs) };
    cancellation.stop();
    const release = cancellation.deferKeyBatch ? keep?.() : undefined;
    // settle is the batch's one outcome. Publishing runs the call's stop and
    // commits; it returns the refusal when the call stopped or the write
    // failed, and nothing when the batch committed. Either way the ID's lock
    // is released.
    let settled = false;
    const settle = publish => {
      if (settled) return { codes: ['internal'], message: 'Key batch already settled' };
      settled = true;
      try {
        if (!publish) return undefined;
        cancellation.stop();
        change(next => { Object.assign(next.keys, staged); apply?.(next, refs); });
        return undefined;
      } catch (error) {
        return refusal(error);
      } finally {
        release?.();
      }
    };
    if (cancellation.deferKeyBatch) {
      cancellation.deferKeyBatch(() => settle(true), () => { settle(false); });
      return response;
    }
    const refused = settle(true);
    if (refused) refuse(refused.codes[0], refused.message);
    return response;
  }

  async function answer(method, input, cancellation) {
    switch (method) {
      case 'key_store.algorithms': return ['ES256'];
      case 'key_store.capabilities': return { key_store_version: KEY_STORE_WIRE_VERSION };
      case 'key_store.generate': return (await createKeys(input, cancellation)).output;
      case 'key_store.allocate':
        idValue(input?.id);
        return exclusive(input.id, cancellation, async keep => {
          const stored = state.allocations[input.id];
          if (stored?.released || stored?.retired.length) refuse('invalidated', 'Allocation was released');
          if (stored) {
            if (JSON.stringify(specKey(stored.spec)) !== JSON.stringify(specKey(input.spec))) refuse('internal', 'Allocation has another Spec');
            return stored.refs;
          }
          const spec = cloneJSON(input.spec);
          return (await createKeys(input.spec, cancellation, (next, refs) => {
            next.allocations[input.id] = { spec, refs: cloneJSON(refs), released: false, retired: [] };
          }, keep)).output;
        });
      case 'key_store.release':
        idValue(input?.id);
        return exclusive(input.id, cancellation, async () => {
          if (state.allocations[input.id]?.retired.length) refuse('internal', 'Release after a member retired');
          change(next => {
            const stored = next.allocations[input.id] ?? { refs: [], retired: [] };
            for (const ref of stored.refs) delete next.keys[ref.id];
            next.allocations[input.id] = { ...stored, released: true };
          });
          return {};
        });
      case 'key_store.retire':
        idValue(input?.id); idValue(input?.key_id);
        return exclusive(input.id, cancellation, async () => {
          if (!state.allocations[input.id]?.refs.some(ref => ref.id === input.key_id)) refuse('internal', 'Key outside the allocation');
          change(next => {
            const stored = next.allocations[input.id];
            delete next.keys[input.key_id];
            if (!stored.retired.includes(input.key_id)) stored.retired.push(input.key_id);
          });
          return {};
        });
      case 'key_store.sign': {
        const jwk = state.keys[input?.id];
        if (!jwk) refuse('invalidated');
        if (input.algorithm !== 'ES256') refuse('unsupported');
        const privateKey = await crypto.subtle.importKey('jwk', jwk, ALGORITHM, false, ['sign']);
        return { signature: encode(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, decode(input.message)))), encoding: 'raw' };
      }
      case 'key_store.delete':
        if ((input ?? []).some(id => Object.values(state.allocations).some(a => a.refs.some(ref => ref.id === id)))) refuse('internal', 'Allocated keys leave only by Release or Retire');
        change(next => { for (const id of input ?? []) delete next.keys[id]; });
        return {};
      default: refuse('unsupported', `Unsupported key store method ${method}`);
    }
  }

  return {
    calls,
    async invoke(registeredMethod, request, reenter, cancellation = {}) {
      const method = registeredMethod.slice(registeredMethod.indexOf('/') + 1);
      calls[method] = (calls[method] ?? 0) + 1;
      try {
        // stop ends the call once its caller's signal or its deadline does. The
        // deadline is also compared directly, since its timer may not have
        // fired yet when it passed.
        const deadline = request.deadline_ms;
        const signals = [cancellation.signal, deadline && AbortSignal.timeout(Math.max(0, deadline - Date.now()))].filter(Boolean);
        const signal = signals.length ? AbortSignal.any(signals) : undefined;
        const stop = () => {
          if (deadline && deadline <= Date.now()) refuse('deadline_exceeded');
          signal?.throwIfAborted();
        };
        stop();
        return { output: cloneJSON(await answer(method, request.input, { ...cancellation, signal, stop })) };
      } catch (error) {
        return { error: refusal(error) };
      }
    },
  };
}

function refusal(error) {
  const code = error.abiCode ?? (error.name === 'TimeoutError' ? 'deadline_exceeded' : error.name === 'AbortError' ? 'call_cancelled' : 'internal');
  return { codes: [code], message: String(error) };
}
function idValue(id) {
  if (typeof id !== 'string' || !id.length) refuse('malformed', 'Invalid ID');
}
// specKey compares protection lists in order, with null and empty lists equal.
function specKey(spec) {
  return [spec?.algorithm, spec?.count, spec?.use, spec?.storage ?? [], spec?.user_authentication ?? []];
}
