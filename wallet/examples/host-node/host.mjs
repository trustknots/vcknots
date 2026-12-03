import { cloneJSON } from './json.mjs';
import { createRepository, validateRepositoryRequest } from './repository.mjs';
import { refuse } from './errors.mjs';

import { encode, decode, utf8 } from './bytes.mjs';
export { encode, decode, utf8, base64url, digest } from './bytes.mjs';
export const typeURI = 'https://wallet-sample.invalid/type';

export function assert(condition, message) {
  if (!condition) throw new Error(message);
}

export function createHost(origin, fixture) {
  const repository = createRepository(), keys = new Map();
  const calls = {};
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
          case 'key_store.generate': {
            if (!Number.isSafeInteger(input.count) || input.count < 1 || !['credential_binding', 'client_instance', 'dpop'].includes(input.use)) refuse('internal', 'Invalid key Spec');
            if (input.algorithm !== 'ES256' || input.storage?.some(value => value !== 'software') || input.user_authentication?.length) refuse('unsupported');
            output = [];
            for (let i = 0; i < input.count; i++) {
              const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
              assert(!pair.privateKey.extractable, 'Holder key is extractable');
              const id = crypto.randomUUID();
              keys.set(id, pair.privateKey);
              output.push({ id, algorithm: 'ES256', public: await crypto.subtle.exportKey('jwk', pair.publicKey) });
            }
            break;
          }
          case 'key_store.sign':
            if (!keys.has(input.id)) refuse('invalidated');
            if (input.algorithm !== 'ES256') refuse('unsupported');
            output = { signature: encode(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.get(input.id), decode(input.message)))), encoding: 'raw' };
            break;
          case 'key_store.delete': for (const id of input ?? []) keys.delete(id); output = {}; break;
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
