// A synthetic OID4VCI issuer that the host's http port answers in process.
// It signs SD-JWT VCs with the public test issuer of fixture.json and binds
// each to the key of one holder proof; it checks no token or proof, so it
// suits only local tests.

import { readFile } from 'node:fs/promises';
import { decode, encode, utf8, base64url, digest } from './bytes.mjs';
import { typeURI } from './host.mjs';
import { refuse } from './errors.mjs';

export const issuerURL = 'https://issuer.example';
export const offerURL = `openid-credential-offer://?credential_offer=${JSON.stringify({ credential_issuer: issuerURL, credential_configuration_ids: ['identity'], grants: { 'urn:ietf:params:oauth:grant-type:pre-authorized_code': { 'pre-authorized_code': 'code' } } })}`;

export async function createIssuer({ batchSize = 2 } = {}) {
  const fixture = JSON.parse(await readFile(new URL('fixture.json', import.meta.url)));
  const signer = await crypto.subtle.importKey('jwk', fixture.privateKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const counts = { token: 0, credential: 0, issued: 0 };
  const json = value => ({ status_code: 200, header: { 'Content-Type': ['application/json'] }, body: encode(utf8(JSON.stringify(value))) });
  const fromURL = text => decode(text.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(text.length / 4) * 4, '='));

  async function credential(holder, n) {
    const disclosure = base64url(utf8(JSON.stringify([`salt-${n}`, 'name', 'Ada'])));
    const header = { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [fixture.certificate] };
    return `${await jwt(header, { iss: issuerURL, vct: typeURI, iat: 1577836800, exp: 2208988800, _sd_alg: 'sha-256', _sd: [await digest(utf8(disclosure))], cnf: { jwk: holder } })}~${disclosure}~`;
  }

  async function jwt(header, claims) {
    const message = `${base64url(utf8(JSON.stringify(header)))}.${base64url(utf8(JSON.stringify(claims)))}`;
    return `${message}.${base64url(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signer, utf8(message))))}`;
  }

  return {
    counts,
    root: fixture.root,
    // issue returns an SD-JWT VC bound to the holder's public JWK.
    issue: holder => credential(holder, ++counts.issued),
    // attest answers wallet_attester.attest with a client attestation the
    // test issuer signs for the Wallet's instance key.
    async attest(input) {
      const now = Math.floor(Date.now() / 1000);
      return { jwt: await jwt({ alg: 'ES256', typ: 'oauth-client-attestation+jwt' }, { iss: 'https://attester.example', sub: 'client', iat: now, exp: now + 3600, cnf: { jwk: input.instance_key } }), client_id: 'client' };
    },
    // roundTrip answers one http.round_trip input.
    async roundTrip(input) {
      const url = new URL(input.url);
      if (input.url === typeURI) return json({ vct: typeURI, name: 'Sample identity' });
      if (url.origin !== issuerURL) refuse('unavailable', `HTTP outside the sample: ${input.url}`);
      switch (url.pathname) {
        case '/.well-known/openid-credential-issuer':
          return json({
            credential_issuer: issuerURL, credential_endpoint: `${issuerURL}/credential`, nonce_endpoint: `${issuerURL}/nonce`,
            batch_credential_issuance: { batch_size: batchSize },
            credential_configurations_supported: { identity: { format: 'dc+sd-jwt', vct: typeURI, cryptographic_binding_methods_supported: ['jwk'], credential_signing_alg_values_supported: ['ES256'], proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } } },
          });
        case '/.well-known/oauth-authorization-server':
          return json({ issuer: issuerURL, token_endpoint: `${issuerURL}/token`, token_endpoint_auth_methods_supported: ['attest_jwt_client_auth'], dpop_signing_alg_values_supported: ['ES256'], grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code', 'refresh_token'] });
        case '/token':
          counts.token++;
          return json({ access_token: `access-${counts.token}`, token_type: 'DPoP', expires_in: 3600, refresh_token: `refresh-${counts.token}`, authorization_details: [{ type: 'openid_credential', credential_configuration_id: 'identity', credential_identifiers: ['identity-1'] }] });
        case '/nonce':
          return json({ c_nonce: `nonce-${counts.credential}` });
        case '/credential': {
          counts.credential++;
          const body = JSON.parse(new TextDecoder().decode(decode(input.body)));
          const proofs = body.proofs?.jwt ?? (body.proof ? [body.proof.jwt] : []);
          const credentials = [];
          for (const proof of proofs) credentials.push({ credential: await credential(JSON.parse(new TextDecoder().decode(fromURL(proof.split('.')[0]))).jwk, ++counts.issued) });
          return json({ credentials });
        }
        default:
          refuse('unavailable', `No issuer endpoint ${url.pathname}`);
      }
    },
  };
}
