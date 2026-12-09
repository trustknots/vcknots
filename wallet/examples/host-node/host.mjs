import { cloneJSON, parseJSON } from './json.mjs';
import { createRepository, validateRepositoryRequest } from './repository.mjs';
import { refuse } from './errors.mjs';

import { base64url, encode, decode, utf8 } from './bytes.mjs';
export { encode, decode, utf8, base64url, digest } from './bytes.mjs';
export const KEY_STORE_WIRE_VERSION = "1.0.0";
export const typeURI = 'https://wallet-sample.invalid/type';

export function assert(condition, message) {
  if (!condition) throw new Error(message);
}

export function createHost(origin, fixture) {
  const repository = createRepository(), keys = new Map(), allocations = new Map(), creating = new Map();
  const calls = {};

  async function createKeys(input, cancellation, onPublish) {
    if (!Number.isSafeInteger(input.count) || input.count < 1 || !['credential_binding', 'client_instance', 'dpop'].includes(input.use)) refuse('internal', 'Invalid key Spec');
    if (input.algorithm !== 'ES256' || input.storage?.some(value => value !== 'software') || input.user_authentication?.length) refuse('unsupported');
    const pending = new Map(), refs = [];
    for (let i = 0; i < input.count; i++) {
      const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
      assert(!pair.privateKey.extractable, 'Holder key is extractable');
      const id = crypto.randomUUID();
      pending.set(id, pair.privateKey);
      refs.push({ id, algorithm: 'ES256', public: await crypto.subtle.exportKey('jwk', pair.publicKey) });
    }
    const response = { output: cloneJSON(refs) };
    cancellation.signal?.throwIfAborted();
    const publish = () => {
      for (const [id, privateKey] of pending) keys.set(id, privateKey);
      onPublish?.(refs);
    };
    if (cancellation.deferKeyBatch) cancellation.deferKeyBatch(publish);
    else publish();
    return response;
  }
  // settled waits until no creation of allocation id is in flight.
  async function settled(id) {
    while (creating.has(id)) await creating.get(id).catch(() => {});
    return allocations.get(id);
  }

  const host = {
    calls,
    onList: null,
    async invoke(registeredMethod, request, reenter, cancellation = {}) {
      let method;
      try {
        const [port, operation] = registeredMethod.split('/');
        method = operation;
        assert(port === method.split('.')[0], `Unexpected registration ${registeredMethod}`);
        calls[method] = (calls[method] ?? 0) + 1;
        if (request.deadline_ms && request.deadline_ms <= Date.now()) refuse('deadline_exceeded');
        cancellation.signal?.throwIfAborted();
        const input = request.input;
        let output;
        if (method.startsWith('repository.')) {
          validateRepositoryRequest(request);
          if (method === 'repository.list' && host.onList) await host.onList(reenter);
          return { output: cloneJSON(await repository(method, request, cancellation)) };
        }
        switch (method) {
          case 'key_store.algorithms': output = ['ES256']; break;
          case 'key_store.capabilities': output = { key_store_version: KEY_STORE_WIRE_VERSION }; break;
          case 'key_store.generate': return await createKeys(input, cancellation);
          case 'key_store.allocate': {
            idValue(input?.id);
            const stored = await settled(input.id);
            if (stored?.released || stored?.retired.size) refuse('invalidated', 'Allocation was released');
            if (stored) {
              if (JSON.stringify(specKey(stored.spec)) !== JSON.stringify(specKey(input.spec))) refuse('internal', 'Allocation has another Spec');
              return { output: cloneJSON(stored.refs) };
            }
            // The allocation exists once its keys are published; a retry after a
            // lost reply, or in parallel, then returns the same batch.
            const spec = cloneJSON(input.spec);
            const call = createKeys(input.spec, cancellation, refs => allocations.set(input.id, { spec, refs: cloneJSON(refs), released: false, retired: new Set() }));
            creating.set(input.id, call);
            try { return await call; } finally { creating.delete(input.id); }
          }
          case 'key_store.release': {
            idValue(input?.id);
            const stored = await settled(input.id) ?? { refs: [], retired: new Set() };
            if (stored.retired.size) refuse('internal', 'Release after a member retired');
            for (const ref of stored.refs) keys.delete(ref.id);
            allocations.set(input.id, { ...stored, released: true });
            output = {};
            break;
          }
          case 'key_store.retire': {
            idValue(input?.id); idValue(input?.key_id);
            const stored = await settled(input.id);
            if (!stored?.refs.some(ref => ref.id === input.key_id)) refuse('internal', 'Key outside the allocation');
            keys.delete(input.key_id);
            stored.retired.add(input.key_id);
            output = {};
            break;
          }
          case 'key_store.sign':
            if (!keys.has(input.id)) refuse('invalidated');
            if (input.algorithm !== 'ES256') refuse('unsupported');
            output = { signature: encode(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.get(input.id), decode(input.message)))), encoding: 'raw' };
            break;
          case 'key_store.delete':
            if ((input ?? []).some(id => [...allocations.values()].some(a => a.refs.some(ref => ref.id === id)))) refuse('internal', 'Allocated keys leave only by Release or Retire');
            for (const id of input ?? []) keys.delete(id);
            output = {};
            break;
          case 'roots_of_trust.roots': output = [{ certificate: fixture.root }]; break;
          case 'http.round_trip': {
            assert(input && input.url === typeURI && input.method === 'GET', `HTTP outside sample: ${input.url}`);
            // This reserved HTTPS name maps only to the local fixture server.
            const response = await fetch(origin + '/type', { signal: cancellation.signal ?? AbortSignal.timeout(Math.max(1, (request.deadline_ms || Date.now() + 30000) - Date.now())) });
            const header = {};
            response.headers.forEach((value, name) => { header[name] = [value]; });
            output = { status_code: response.status, header, body: encode(new Uint8Array(await response.arrayBuffer())) };
            break;
          }
          case 'type_metadata.fetch': output = encode(utf8(JSON.stringify({ vct: typeURI, name: 'Sample identity' }))); break;
          case 'log.handle': output = {}; break;
          case 'key_attester.attest':
          case 'wallet_attester.attest': refuse('unsupported');
          default: refuse('unsupported', `Unsupported host method ${method}`);
        }
        return { output: cloneJSON(output) };
      } catch (error) {
        const code = error.abiCode ?? (error.name === 'TimeoutError' ? 'deadline_exceeded' : error.name === 'AbortError' ? 'call_cancelled' : method === 'http.round_trip' && error instanceof TypeError ? 'unavailable' : 'internal');
        return { error: { codes: [code], message: `${error}${error.cause ? `: ${error.cause}` : ''}` } };
      }
    },
  };
  return host;
}

function idValue(id) {
  if (typeof id !== 'string' || !id.length) refuse('malformed', 'Invalid ID');
}
// specKey compares protection lists in order, with null and empty lists equal.
function specKey(spec) {
  return [spec?.algorithm, spec?.count, spec?.use, spec?.storage ?? [], spec?.user_authentication ?? []];
}

const creationPurpose = 'vcknots/oid4vci/creation/v1.0.0';
const checkpointPurpose = 'vcknots/oid4vci/admitted-checkpoint/v1.0.0';

function protectedContext(purpose, walletID, namespace, identity, keyID) {
  const fields = [purpose, walletID, namespace, identity, keyID];
  if (fields.some(value => typeof value !== 'string' || !value || value.includes('\0'))) refuse('malformed', 'Invalid protected context');
  return utf8(fields.join('\0'));
}

function protectedBytes(value) {
  if (typeof value !== 'string') refuse('malformed', 'Expected base64');
  try {
    const bytes = decode(value);
    if (encode(bytes) === value) return bytes;
  } catch {
    // atob rejects invalid base64 before the canonical spelling check.
  }
  refuse('malformed', 'Expected canonical base64');
}

export async function newProtectionKey() {
  return {
    id: crypto.randomUUID(),
    key: await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
  };
}

export function createIssuanceDriver(call, wallet, { walletID, namespace, protection, admission }) {
  const keyID = protection?.id;
  const key = protection?.key;
  const context = (purpose, identity) => protectedContext(purpose, walletID, namespace, identity, keyID);
  let savedCreation, savedCheckpoint, retryID, flow, busy = false;
  let admitted = admission && structuredClone(admission);

  async function seal(additionalData, value) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData }, key, utf8(JSON.stringify(value)));
    return utf8(JSON.stringify({ version: '1.0.0', key_id: keyID, nonce: encode(nonce), ciphertext: encode(new Uint8Array(ciphertext)) }));
  }

  async function open(purpose, identity, saved) {
    let envelope, nonce, ciphertext;
    try {
      if (!(saved instanceof Uint8Array)) throw new Error();
      envelope = parseJSON(new TextDecoder('utf-8', { fatal: true }).decode(saved));
      if (Object.keys(envelope).length !== 4 || envelope.version !== '1.0.0' || typeof envelope.key_id !== 'string') throw new Error();
      nonce = protectedBytes(envelope.nonce);
      ciphertext = protectedBytes(envelope.ciphertext);
      if (nonce.length !== 12 || ciphertext.length < 16) throw new Error();
    } catch {
      refuse('malformed', 'Invalid protected envelope');
    }
    if (!key || envelope.key_id !== keyID) refuse('unavailable', 'Protected state key unavailable');
    try {
      const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: context(purpose, identity) }, key, ciphertext);
      return parseJSON(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
    } catch {
      refuse('malformed', 'Protected state authentication failed');
    }
  }

  const exclusive = async operation => {
    if (busy) refuse('busy', 'Issuance driver is busy');
    busy = true;
    try { return await operation(); } finally { busy = false; }
  };
  function requireFlow() {
    if (flow === undefined) refuse('invalidated', 'No live Flow');
    return flow;
  }
  function requireIdle() {
    if (flow !== undefined) refuse('busy', 'An issuance Flow is already live');
  }

  return {
    get admission() { return admitted && structuredClone(admitted); },
    get checkpoint() { return savedCheckpoint?.slice(); },
    prepare: (observedMS, lifetimeMS) => exclusive(async () => {
      if (savedCreation || admitted) refuse('busy', 'Creation is already recorded');
      if (!key) refuse('unavailable', 'Protected state key unavailable');
      const id = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const notAfter = new Date(observedMS + lifetimeMS).toISOString().replace(/(\.\d*?[1-9])0+Z$|\.000Z$/, '$1Z');
      const request = { namespace, retry_id: id, not_after: notAfter, kind: 'initial', dataset: '' };
      savedCreation = await seal(context(creationPurpose, id), { wallet_id: walletID, request });
      retryID = id;
      return savedCreation.slice();
    }),
    allocate: (saved = savedCreation) => exclusive(async () => {
      const original = saved instanceof Uint8Array && savedCreation && saved.length === savedCreation.length &&
        saved.every((byte, index) => byte === savedCreation[index]);
      const value = await open(creationPurpose, retryID, saved);
      const request = value?.request;
      if (!original || value?.wallet_id !== walletID || request?.namespace !== namespace || request.retry_id !== retryID ||
          Object.keys(request).length !== 5 || request.kind !== 'initial' || request.dataset !== '' || typeof request.not_after !== 'string') {
        refuse('malformed', 'Creation context mismatch');
      }
      const [{ admission: result }] = await call(wallet, 'issuances.allocate_admission', { request });
      if (result.ref.namespace !== namespace || (admitted && !sameAdmission(admitted, result))) refuse('malformed', 'Returned admission mismatch');
      admitted = { ref: result.ref, deadline: result.deadline };
      return structuredClone(admitted);
    }),
    receive: offerURL => exclusive(async () => {
      requireIdle();
      if (!admitted || !retryID) refuse('invalidated', 'No recorded creation');
      if (savedCheckpoint) refuse('busy', 'Use the saved checkpoint to resume');
      [flow] = await call(wallet, 'oid4vci.receive_offer_admitted', { offer_url: offerURL, admission: admitted.ref });
    }),
    requestToken: () => exclusive(() => call(requireFlow(), 'flow.request_token', { tx_code: '' })),
    requestCredentials: () => exclusive(() => call(requireFlow(), 'flow.request_credentials', {})),
    pause: () => exclusive(async () => {
      const ref = requireFlow();
      const [raw] = await call(ref, 'flow.checkpoint', {});
      savedCheckpoint = await seal(context(checkpointPurpose, admitted.ref.id), {
        wallet_id: walletID, namespace, admission_id: admitted.ref.id, payload: raw,
      });
      await call(ref, 'release', {});
      flow = undefined;
      return savedCheckpoint.slice();
    }),
    restore: saved => exclusive(async () => {
      requireIdle();
      const value = await open(checkpointPurpose, admitted?.ref.id, saved);
      if (value?.wallet_id !== walletID || value.namespace !== namespace || value.admission_id !== admitted.ref.id || Object.keys(value).length !== 4 ||
          admitted.ref.namespace !== namespace || !protectedBytes(value.payload).length) refuse('malformed', 'Checkpoint context mismatch');
      const [ref] = await call(wallet, 'oid4vci.restore', { raw: value.payload });
      try {
        const [restored, found] = await call(ref, 'flow.admission', {});
        if (!found || !sameAdmission(admitted, restored)) refuse('malformed', 'Restored admission mismatch');
      } catch (error) {
        await call(ref, 'release', {});
        throw error;
      }
      flow = ref;
    }),
  };
}

function sameAdmission(a, b) {
  return a.ref.namespace === b.ref.namespace && a.ref.id === b.ref.id && a.deadline === b.deadline;
}
