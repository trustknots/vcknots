import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import {
  AuthorizationServerIssuer,
  AuthorizationServerMetadata,
  AuthzOAuthClients,
  AuthzOAuthPolicy,
  CredentialConfigurationId,
  CredentialFormats,
  CredentialIssuer,
  CredentialIssuerMetadata,
  initializeAuthzFlow,
  initializeContext,
  initializeIssuerFlow,
  PreAuthorizedCode,
} from '../../../../issuer+verifier/lib/index.js'
import {
  inMemoryDpopProofJtiStore,
  inMemoryNonceStore,
  inMemoryOAuthClientAssertionJtiStore,
  inMemoryPreAuthorizedCodeStore,
} from '../../../../issuer+verifier/lib/providers/in-memory/index.js'
import { createAuthzRouter } from '../../../../server/core/lib/routes/authz.js'
import { createIssueRouter } from '../../../../server/core/lib/routes/issue.js'

const load = async (name: string) =>
  JSON.parse(await readFile(new URL(`../../../../server/samples/${name}`, import.meta.url), 'utf8'))
const stats = {
  assertionJtis: [] as string[],
  dpopJtis: [] as string[],
  codeAttempts: 0,
  redeemed: 0,
  statuses: [] as number[],
  redemptionAtResponse: [] as number[],
}
const nonce = inMemoryNonceStore()
const dpopJti = inMemoryDpopProofJtiStore()
const assertionJti = inMemoryOAuthClientAssertionJtiStore()
const code = inMemoryPreAuthorizedCodeStore()
const context = initializeContext({
  providers: [
    nonce,
    {
      ...dpopJti,
      async saveIfAbsent(...args: Parameters<typeof dpopJti.saveIfAbsent>) {
        const accepted = await dpopJti.saveIfAbsent(...args)
        if (accepted) stats.dpopJtis.push(args[1])
        return accepted
      },
    },
    {
      ...assertionJti,
      async saveIfAbsent(...args: Parameters<typeof assertionJti.saveIfAbsent>) {
        const accepted = await assertionJti.saveIfAbsent(...args)
        if (accepted) stats.assertionJtis.push(args[1])
        return accepted
      },
    },
    {
      ...code,
      async consume(...args: Parameters<typeof code.consume>) {
        stats.codeAttempts++
        const result = await code.consume(...args)
        if (result) stats.redeemed++
        return result
      },
    },
  ],
})
const flow = initializeAuthzFlow(context)
const issuerFlow = initializeIssuerFlow(context)
let app: ReturnType<typeof createAuthzRouter> | undefined
let issuerMetadata: CredentialIssuerMetadata | undefined
console.warn = () => {} // The actual route logs authentication details; JSONL is response-only.
console.log = () => {} // Issuer routes also log bearer material; retain only explicit JSONL replies.
const routerURL = new URL('../../../../server/core/lib/routes/authz.js', import.meta.url)
const resolution = createRequire(routerURL).resolve('@trustknots/vcknots')
const issuerResolution = createRequire(
  new URL('../../../../server/core/lib/routes/issue.js', import.meta.url)
).resolve('@trustknots/vcknots')
if (
  resolution !==
    fileURLToPath(new URL('../../../../issuer+verifier/lib/index.js', import.meta.url)) ||
  issuerResolution !== resolution
)
  throw new Error('router did not resolve this checkout build')
for await (const line of createInterface({ input: process.stdin })) {
  try {
    const message = JSON.parse(line)
    let result: unknown
    switch (message.op) {
      case 'init': {
        const metadata = await load('authorization_metadata.json')
        metadata.issuer = message.baseURL
        metadata.authorization_endpoint = `${message.baseURL}/authorize`
        metadata.token_endpoint = `${message.baseURL}/token`
        // The shared sample omits grant_types_supported, whose RFC 8414 default excludes the pre-authorized grant.
        metadata.grant_types_supported = ['urn:ietf:params:oauth:grant-type:pre-authorized_code']
        const issuer = AuthorizationServerIssuer(message.baseURL)
        await flow.createAuthzServerMetadata(AuthorizationServerMetadata(metadata))
        await flow.createAuthzOAuthPolicy(
          issuer,
          AuthzOAuthPolicy((await load('oauth-server.json')).authorization_server)
        )
        for (const client of AuthzOAuthClients(await load('oauth-clients.json')).clients)
          await flow.createAuthzOAuthClient(issuer, client)
        app = createAuthzRouter(context, message.baseURL)
        if (message.actualIssuer) {
          const metadata = await load('issuer_metadata.json')
          metadata.credential_issuer = message.baseURL
          metadata.authorization_servers = [message.baseURL]
          metadata.credential_endpoint = `${message.baseURL}/credentials`
          metadata.deferred_credential_endpoint = `${message.baseURL}/deferred_credential`
          metadata.nonce_endpoint = `${message.baseURL}/nonce`
          issuerMetadata = CredentialIssuerMetadata(metadata)
          await issuerFlow.createIssuerMetadata(issuerMetadata)
          app.route('/', createIssueRouter(context, message.baseURL))
        }
        result = {
          resolution,
          issuerResolution,
          distinctStores:
            nonce !== (dpopJti as unknown) &&
            dpopJti !== (assertionJti as unknown) &&
            nonce !== (assertionJti as unknown),
        }
        break
      }
      case 'seed':
        await code.save(PreAuthorizedCode(message.code), [CredentialConfigurationId('degree')])
        result = { seeded: true }
        break
      case 'alternateCredential': {
        if (!issuerMetadata) throw new Error('actual issuer not initialized')
        const provider = context.providers
          .get('issue-credential-provider')
          .find((p) => p.canHandle(CredentialFormats.JWT_VC_JSON))
        if (!provider) throw new Error('JWT issuer provider missing')
        const configuration =
          issuerMetadata.credential_configurations_supported?.UniversityDegreeCredential
        if (!configuration) throw new Error('actual sample configuration missing')
        result = {
          credential: await provider.createCredential(
            CredentialIssuer(issuerMetadata.credential_issuer),
            configuration,
            {
              subject: message.holder,
              keyAlg: 'ES256',
              claims: { given_name: 'test', family_name: 'taro' },
            }
          ),
        }
        break
      }
      case 'request': {
        if (!app) throw new Error('bridge not initialized')
        const response = await app.fetch(
          new Request(message.url, {
            method: message.method,
            headers: message.headers,
            ...(message.method === 'GET' ? {} : { body: message.body }),
          })
        )
        stats.statuses.push(response.status)
        stats.redemptionAtResponse.push(stats.redeemed)
        result = {
          status: response.status,
          headers: Object.fromEntries(response.headers),
          body: await response.text(),
        }
        break
      }
      case 'stats':
        result = stats
        break
      default:
        throw new Error('unknown bridge operation')
    }
    process.stdout.write(`${JSON.stringify(result)}\n`)
  } catch (error) {
    process.stdout.write(`${JSON.stringify({ bridgeError: String(error) })}\n`)
  }
}
