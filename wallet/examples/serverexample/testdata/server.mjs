import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:https'
import { createRequire } from 'node:module'
import {
  AuthorizationServerIssuer, AuthorizationServerMetadata, AuthzOAuthClients, AuthzOAuthPolicy,
  CredentialIssuerMetadata, initializeAuthzFlow, initializeContext, initializeIssuerFlow,
  initializeVerifierFlow, VerifierClientId, VerifierMetadata,
} from '../../../../issuer+verifier/lib/index.js'
import { createApp } from '../../../../server/core/lib/app.js'

const require = createRequire(new URL('../../../../server/core/package.json', import.meta.url))
const { getRequestListener } = await import(require.resolve('@hono/node-server'))
const load = async (name) => JSON.parse(await readFile(new URL(`../../../../server/samples/${name}`, import.meta.url), 'utf8'))
// The Wallet-owned test chain; its leaf certifies the shared public sample key.
const certificate = await readFile(new URL('pki/localhost.pem', import.meta.url), 'utf8')
const privateKey = await readFile(new URL('../../../../server/samples/certificate-openid-test/private_key_openid.pem', import.meta.url), 'utf8')
const root = new X509Certificate(await readFile(new URL('pki/root_ca.pem', import.meta.url)))
const leaf = new X509Certificate(certificate)
assert(leaf.verify(root.publicKey))
assert.notEqual(leaf.fingerprint256, root.fingerprint256)
assert.equal(leaf.ca, false)
const fingerprint = (jwk) => createHash('sha256').update(createPublicKey({ key: jwk, format: 'jwk' }).export({ type: 'spki', format: 'der' })).digest('hex')
const jwt = (raw) => {
  const [header, payload] = raw.split('~')[0].split('.')
  return { header: JSON.parse(Buffer.from(header, 'base64url')), payload: JSON.parse(Buffer.from(payload, 'base64url')) }
}
const clients = AuthzOAuthClients(await load('oauth-clients.json'))
const registration = clients.clients.find((client) => client.client_id === 'test-client-id')
assert(registration)
const stats = { requests: [], tokenAttempts: [], credentials: [], requestCertificates: [], keyBindings: [], callbackResponses: [] }
const signedRequests = new Map()
let app
let wrongType = false
// Real routers log tokens; this fixture exposes only sanitized observations.
console.log = () => {}
console.warn = () => {}
console.info = () => {}
const server = createServer({ key: privateKey, cert: certificate }, getRequestListener(async (request) => {
  const path = new URL(request.url).pathname
  if (path === '/__stats') return Response.json(stats)
  if (path === '/__wrong-type' && request.method === 'POST') {
    wrongType = true
    return new Response(null, { status: 204 })
  }
  assert(app)
  // Only the negative case changes the requested type; real routers still sign and verify it.
  if (path === '/request-object' && wrongType) {
    const body = await request.clone().json()
    const credential = body.query.dcql_query.credentials[0]
    assert.equal(credential.format, 'jwt_vc_json')
    assert.equal(credential.meta.type_values.length, 1)
    assert(credential.meta.type_values[0].includes('UniversityDegreeCredential'))
    credential.meta.type_values[0] = credential.meta.type_values[0].map((type) => type === 'UniversityDegreeCredential' ? 'DifferentDegreeCredential' : type)
    const headers = new Headers(request.headers)
    headers.delete('content-length')
    request = new Request(request, { headers, body: JSON.stringify(body) })
  }
  const form = ['/token', '/callback', '/callback-kbjwt'].includes(path) ? await request.clone().formData() : undefined
  const response = await app.fetch(request)
  stats.requests.push({ path, status: response.status })
  if (path === '/token' && form) {
    const assertionRaw = form.get('client_assertion')
    const assertion = typeof assertionRaw === 'string' ? jwt(assertionRaw) : undefined
    const proof = request.headers.get('DPoP')
    const dpop = proof ? jwt(proof) : undefined
    stats.tokenAttempts.push({
      status: response.status, clientID: form.get('client_id'), kid: assertion?.header.kid, algorithm: assertion?.header.alg,
      audience: assertion?.payload.aud, assertionJTI: assertion?.payload.jti, dpopJTI: dpop?.payload.jti,
      dpopKey: dpop ? fingerprint(dpop.header.jwk) : undefined, registeredKey: fingerprint(registration.jwks.keys[0]),
    })
  }
  if (path.startsWith('/callback') && form) {
    const error = form.get('error') ?? ''
    stats.callbackResponses.push({ path, status: response.status, error, state: form.get('state'), hasVPToken: form.has('vp_token'), fields: [...form.keys()].sort(),
      contentType: response.headers.get('content-type'), responseBody: error ? await response.clone().text() : undefined,
      formBody: error ? new URLSearchParams({ error, state: form.get('state') }).toString() : undefined })
  }
  if (path.startsWith('/callback') && response.status === 200 && form?.has('vp_token')) {
    const tokens = JSON.parse(form.get('vp_token'))
    for (const token of Object.values(tokens).flat()) {
      const end = token.lastIndexOf('~')
      if (end < 0 || end === token.length - 1) continue
      const proof = token.slice(end + 1)
      const binding = jwt(proof)
      const expected = signedRequests.get(binding.payload.nonce)
      assert(expected)
      assert.equal(binding.payload.aud, expected.client_id)
      assert.equal(binding.payload.sd_hash, createHash('sha256').update(token.slice(0, end + 1)).digest('base64url'))
      const [header, payload, signature] = proof.split('.')
      const holder = createPublicKey({ key: jwt(token).payload.cnf.jwk, format: 'jwk' })
      assert(verify('sha256', Buffer.from(`${header}.${payload}`), { key: holder, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')))
      stats.keyBindings.push({ audience: binding.payload.aud, nonce: binding.payload.nonce, digest: binding.payload.sd_hash, signatureVerified: true })
    }
  }
  if (path === '/credentials' && response.status === 200) {
    const body = await response.clone().json()
    for (const item of body.credentials) {
      const credential = jwt(item.credential)
      stats.credentials.push({ issuer: credential.payload.iss, kid: credential.header.kid, algorithm: credential.header.alg,
        digest: createHash('sha256').update(item.credential).digest('hex') })
    }
  }
  if (path.startsWith('/request.jwt/') && response.status === 200) {
    const { header, payload } = jwt(await response.clone().text())
    signedRequests.set(payload.nonce, payload)
    assert.equal(header.x5c.length, 1)
    const supplied = new X509Certificate(Buffer.from(header.x5c[0], 'base64'))
    assert.equal(supplied.fingerprint256, leaf.fingerprint256)
    stats.requestCertificates.push({ count: header.x5c.length, leaf: supplied.fingerprint256, root: root.fingerprint256, state: payload.state, typeValues: payload.dcql_query.credentials[0].meta?.type_values })
  }
  return response
}))
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
const baseURL = `https://localhost:${server.address().port}`
const context = initializeContext()
const issuerMetadata = await load('issuer_metadata.json')
Object.assign(issuerMetadata, {
  credential_issuer: baseURL, authorization_servers: [baseURL], credential_endpoint: `${baseURL}/credentials`,
  deferred_credential_endpoint: `${baseURL}/deferred_credential`, nonce_endpoint: `${baseURL}/nonce`,
})
await initializeIssuerFlow(context).createIssuerMetadata(CredentialIssuerMetadata(issuerMetadata))
const authz = initializeAuthzFlow(context)
const authorization = await load('authorization_metadata.json')
// The shared sample omits grant_types_supported, whose RFC 8414 default excludes the pre-authorized grant these tests use.
Object.assign(authorization, { issuer: baseURL, authorization_endpoint: `${baseURL}/authorize`, token_endpoint: `${baseURL}/token`,
  grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code'] })
await authz.createAuthzServerMetadata(AuthorizationServerMetadata(authorization))
await authz.createAuthzOAuthPolicy(AuthorizationServerIssuer(baseURL), AuthzOAuthPolicy((await load('oauth-server.json')).authorization_server))
for (const client of clients.clients) await authz.createAuthzOAuthClient(AuthorizationServerIssuer(baseURL), client)
await initializeVerifierFlow(context).createVerifierMetadata(VerifierClientId(baseURL), VerifierMetadata(await load('verifier_metadata.json')), { privateKey, certificate, format: 'pem', alg: 'ES256' })
app = createApp(context, baseURL)
process.stdout.write(`${JSON.stringify({ baseURL, leaf: leaf.fingerprint256, root: root.fingerprint256 })}\n`)
process.stdin.resume()
process.stdin.once('end', () => { server.closeAllConnections(); server.close() })
