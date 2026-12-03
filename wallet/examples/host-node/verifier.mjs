import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { createPrivateKey, createPublicKey, diffieHellman, createHash, createDecipheriv } from 'node:crypto';
import { assert, typeURI } from './host.mjs';
import { utf8, decode, encode, base64url, digest } from './bytes.mjs';

export async function startVerifier(wasmPath) {
  const fixture = JSON.parse(await readFile(new URL('fixture.json', import.meta.url)));
  const publicKey = createPublicKey({ key: fixture.privateKey, format: 'jwk' }).export({ format: 'jwk' });
  const encryptionKey = createPublicKey({ key: fixture.verifierKey, format: 'jwk' }).export({ format: 'jwk' });
  assert(publicKey.x !== encryptionKey.x || publicKey.y !== encryptionKey.y, 'Issuer and verifier must use distinct keys');
  const issuer = await crypto.subtle.importKey('jwk', fixture.privateKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const issuerPublic = await crypto.subtle.importKey('jwk', publicKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const privateKey = createPrivateKey({ key: fixture.verifierKey, format: 'jwk' });
  const fromURL = text => decode(text.replaceAll('-', '+').replaceAll('_', '/'));
  const json = text => JSON.parse(new TextDecoder().decode(fromURL(text)));
  const nonce = 'sample-nonce';
  const files = new Map(await Promise.all(['index.html', 'browser.mjs', 'scenario.mjs', 'host.mjs', 'bytes.mjs', 'json.mjs', 'repository.mjs', 'errors.mjs', 'poll.mjs', 'transport.mjs'].map(async name => ['/' + name, await readFile(new URL(name, import.meta.url))])));
  files.set('/abi/wasmapi/jspi/transport.mjs', await readFile(new URL('../../abi/wasmapi/jspi/transport.mjs', import.meta.url)));
  files.set('/fixture.json', Buffer.from(JSON.stringify({ root: fixture.root })));
  files.set('/wallet.wasm', await readFile(wasmPath));
  let verified = 0, metadata = 0;
  async function verifyJWT(token, key, typ) {
    const parts = token.split('.');
    assert(parts.length === 3, 'Invalid JWT serialization');
    const [header, payload, signature] = parts;
    assert(json(header).alg === 'ES256' && json(header).typ === typ, 'Unexpected JWT header');
    assert(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, fromURL(signature), utf8(`${header}.${payload}`)), 'Invalid JWT signature');
    return json(payload);
  }
  function decryptResponse(compact) {
    const parts = compact.split('.');
    assert(parts.length === 5 && parts[1] === '', 'Invalid JWE serialization');
    const [protectedHeader, , iv, ciphertext, tag] = parts, header = json(protectedHeader);
    assert(header.alg === 'ECDH-ES' && header.enc === 'A128GCM' && header.kid === 'verifier' && !header.zip && !header.crit && !header.epk.d, 'Unexpected JWE header');
    const shared = diffieHellman({ privateKey, publicKey: createPublicKey({ key: header.epk, format: 'jwk' }) });
    const uint32 = value => { const bytes = Buffer.alloc(4); bytes.writeUInt32BE(value); return bytes; };
    const prefixed = value => Buffer.concat([uint32(value.length), value]);
    const derived = createHash('sha256').update(Buffer.concat([uint32(1), shared, prefixed(Buffer.from(header.enc)), prefixed(fromURL(header.apu ?? '')), prefixed(fromURL(header.apv ?? '')), uint32(128)])).digest().subarray(0, 16);
    const decipher = createDecipheriv('aes-128-gcm', derived, fromURL(iv), { authTagLength: 16 });
    decipher.setAAD(Buffer.from(protectedHeader));
    decipher.setAuthTag(fromURL(tag));
    return JSON.parse(Buffer.concat([decipher.update(fromURL(ciphertext)), decipher.final()]));
  }
  async function verifyCredential(token, bound) {
    const [jwt, disclosure, kb, ...extra] = token.split('~');
    assert(extra.length === 0 && (bound ? !!kb : kb === ''), 'Unexpected SD-JWT serialization');
    const claims = await verifyJWT(jwt, issuerPublic, 'dc+sd-jwt'), disclosed = json(disclosure);
    assert(claims.iss === origin && claims.vct === typeURI && claims.exp > Date.now() / 1000, 'Unexpected issuer, type or expiry');
    assert(claims._sd.includes(await digest(utf8(disclosure))) && disclosed[1] === 'name' && disclosed[2] === 'Ada', 'Invalid name disclosure');
    if (bound) {
      const holder = await crypto.subtle.importKey('jwk', claims.cnf.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      const binding = await verifyJWT(kb, holder, 'kb+jwt');
      assert(binding.nonce === nonce && binding.aud === 'origin:' + origin, 'Invalid holder nonce or audience');
      assert(binding.sd_hash === await digest(utf8(`${jwt}~${disclosure}~`)), 'Invalid holder sd_hash');
    } else assert(!claims.cnf, 'Bearer credential has cnf');
    return disclosed[2];
  }
  const server = createServer(async (request, response) => {
    try {
      if (request.url === '/type' && request.method === 'GET') {
        metadata++;
        response.setHeader('content-type', 'application/json');
        response.end(JSON.stringify({ vct: typeURI, name: 'Sample identity', padding: 'x'.repeat(180000) }));
      } else if (request.url === '/request' && request.method === 'GET') {
        response.setHeader('content-type', 'application/json');
        response.end(JSON.stringify({ protocol: 'openid4vp-v1-unsigned', data: {
          response_type: 'vp_token', response_mode: 'dc_api.jwt', nonce,
          dcql_query: { credentials: ['bearer', 'identity'].map(id => ({ id, format: 'dc+sd-jwt', require_cryptographic_holder_binding: id === 'identity', claims: [{ path: ['name'] }] })) },
          client_metadata: { jwks: { keys: [{ ...encryptionKey, kid: 'verifier', alg: 'ECDH-ES', use: 'enc' }] } },
        } }));
      } else if ((request.url === '/credential' || request.url === '/verify') && request.method === 'POST') {
        const chunks = [];
        let size = 0;
        for await (const chunk of request) { size += chunk.length; assert(size <= 65536, 'Request too large'); chunks.push(chunk); }
        const input = JSON.parse(Buffer.concat(chunks));
        response.setHeader('content-type', 'application/json');
        if (request.url === '/credential') {
          const disclosure = base64url(utf8(JSON.stringify(['fixed-test-salt', 'name', 'Ada'])));
          const header = base64url(utf8(JSON.stringify({ alg: 'ES256', typ: 'dc+sd-jwt', x5c: [fixture.certificate] })));
          const payload = base64url(utf8(JSON.stringify({ iss: origin, vct: typeURI, iat: 1577836800, exp: 2208988800, _sd_alg: 'sha-256', _sd: [await digest(utf8(disclosure))], ...(input.holder ? { cnf: { jwk: input.holder } } : {}) })));
          const message = `${header}.${payload}`;
          const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, issuer, utf8(message)));
          response.end(JSON.stringify({ raw: encode(utf8(`${message}.${base64url(signature)}~${disclosure}~`)) }));
        } else {
          assert(input.dcapi.protocol === 'openid4vp-v1-unsigned', 'Unexpected DC API protocol');
          const claims = decryptResponse(input.dcapi.data.response);
          assert(Object.keys(claims.vp_token).sort().join() === 'bearer,identity' && claims.vp_token.bearer.length === 1 && claims.vp_token.identity.length === 1, 'Unexpected VP tokens');
          const names = await Promise.all([verifyCredential(claims.vp_token.bearer[0], false), verifyCredential(claims.vp_token.identity[0], true)]);
          verified++;
          response.end(JSON.stringify({ names, keyBound: true }));
        }
      } else {
        const path = request.url === '/' ? '/index.html' : request.url;
        if (!files.has(path)) { response.writeHead(404).end(); return; }
        response.setHeader('content-type', path.endsWith('.mjs') ? 'text/javascript' : path.endsWith('.wasm') ? 'application/wasm' : path.endsWith('.json') ? 'application/json' : 'text/html');
        response.end(files.get(path));
      }
    } catch (error) { response.writeHead(400, { 'content-type': 'text/plain' }).end(error.message); }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  return { origin, fixture, counts: () => ({ verified, metadata }), close: () => new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const verifier = await startVerifier(process.argv[2]);
  console.log(`Open ${verifier.origin} in a JSPI browser; Ctrl-C stops the server.`);
}
