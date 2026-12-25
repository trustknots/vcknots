import assert from 'node:assert/strict'
import { before, describe, it, mock } from 'node:test'
import { type JWK } from 'jose'
import { SignJWT } from 'jose/jwt/sign'
import { importJWK } from 'jose/key/import'
import {
  AuthorizationResponse,
  AuthorizationServerIssuer,
  AuthorizationServerMetadata,
  ClientId,
  ClientIdentifier,
  VerifierMetadata,
} from '../src'
import { CredentialConfigurationId, CredentialIssuerMetadata } from '../src/credential-issuer.types'
import { PreAuthorizedCode } from '../src/pre-authorized-code.types'
import { inMemoryNonceStore } from '../src/providers/in-memory/in-memory-nonce-store.provider'
import { GrantType, TokenRequest, TokenResponse } from '../src/token-request.types'
import { Vcknots, vcknots } from '../src/vcknots'

const holderDid = 'did:key:zDnaeYiwHNeMYaj21Wo9jPCowtnBrY8he8UCK8ZZN1mhhx8PM'
const vcIssuerUrl = 'https://test-vc-issuer.example.com'

const issuerPrivateJwk: JWK = {
  kty: 'EC',
  crv: 'P-256',
  x: 'zKmE5LwiZJODzqTSPldiLdpZR5c6TeD9OZR5v1B0Ric',
  y: 'kWhtuePk21iIxKrjylm3gUmjkw8M5JiZckWJdh64pu0',
  d: '3pfYp7OpO3oUkHNUdhsNJl5AtejEUYHopxQC1CQcN1Q',
  kid: 'test-dc-sd-jwt-issuer-key',
}

const issuerPublicJwk: JWK = {
  kty: 'EC',
  crv: 'P-256',
  x: 'zKmE5LwiZJODzqTSPldiLdpZR5c6TeD9OZR5v1B0Ric',
  y: 'kWhtuePk21iIxKrjylm3gUmjkw8M5JiZckWJdh64pu0',
  kid: 'test-dc-sd-jwt-issuer-key',
}

const holderPrivateJwk: JWK = {
  kty: 'EC',
  crv: 'P-256',
  x: 'ezZgKwMueAyZLHUgSpzNkbOWDgjJXTAOJn8MftOnayQ',
  y: 'Fy_U4KyZQf-9jKpFJtH6OFFRXmwAcveyfuoDp1hSOFo',
  d: 'jAfOh_53IRxqpEsFojZK8iHP--L8ol3ePEo3DnwiIyM',
}

async function createVcJwt(): Promise<string> {
  const privateKey = await importJWK(issuerPrivateJwk, 'ES256')
  return new SignJWT({
    vc: {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      type: ['VerifiableCredential'],
      issuer: vcIssuerUrl,
      issuanceDate: '2024-01-01T00:00:00Z',
      credentialSubject: { id: holderDid },
    },
    iss: vcIssuerUrl,
    sub: holderDid,
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'JWT' })
    .sign(privateKey)
}

async function createJwt(nonce: string, aud: string): Promise<string> {
  const privateKey = await importJWK(holderPrivateJwk, 'ES256')
  const vcJwt = await createVcJwt()
  return new SignJWT({
    iss: holderDid,
    aud,
    vp: {
      type: ['VerifiablePresentation'],
      verifiableCredential: [vcJwt],
      holder: holderDid,
    },
    nonce,
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: holderDid })
    .sign(privateKey)
}

async function createDcSdJwt(iss: string): Promise<string> {
  const privateKey = await importJWK(issuerPrivateJwk, 'ES256')
  const jwt = await new SignJWT({ iss, vct: 'TestCredential' })
    .setProtectedHeader({ alg: 'ES256', typ: 'dc+sd-jwt', kid: issuerPrivateJwk.kid })
    .sign(privateKey)
  return `${jwt}~`
}

async function createSdJwtVpWithNewKbJwt(
  sdJwtVp: string,
  newAud: string,
  nonce: string
): Promise<string> {
  const { createHash } = await import('node:crypto')
  const privateKey = await importJWK(holderPrivateJwk, 'ES256')

  // SD-JWT VP: <issuer-signed-jwt>~<disc1>~...~<discN>~<kb-jwt>
  // presentation to hash = everything except the last segment (the kb-jwt), ending with ~
  const parts = sdJwtVp.split('~')
  const presentation = `${parts.slice(0, -1).join('~')}~`
  const sdHash = createHash('sha256').update(presentation).digest('base64url')

  const kbJwt = await new SignJWT({
    aud: newAud,
    iat: Math.floor(Date.now() / 1000),
    nonce,
    sd_hash: sdHash,
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'kb+jwt' })
    .sign(privateKey)

  return presentation + kbJwt
}

describe('Vcknots', () => {
  let vk: Vcknots

  const issuerMetadata = CredentialIssuerMetadata({
    credential_issuer: 'https://example.com/issuer/1',
    credential_endpoint: 'https://example.com/issuer/1/offer',
    authorization_servers: ['https://example.com/authz'],
    nonce_endpoint: 'https://example.com/issuer/1/nonce',
    credential_response_encryption: {
      alg_values_supported: ['ECDH-ES+A256KW'],
      enc_values_supported: ['A256GCM'],
      encryption_required: true,
    },
    credential_configurations_supported: {
      EmployeeID_jwt_vc_json: {
        format: 'jwt_vc_json',
        scope: 'employee_id',
        cryptographic_binding_methods_supported: ['did:example'],
        cryptographic_suites_supported: ['ES256K'],
        credential_definition: {
          type: ['VerifiableCredential', 'EmployeeIDCredential'],
        },
        credential_metadata: {
          claims: [
            {
              path: ['employee_id'],
              mandatory: true,
            },
            {
              path: ['given_name'],
              display: [{ name: 'Given Name', locale: 'en-US' }],
            },
          ],
          display: [
            {
              name: 'Employee ID',
              locale: 'en-US',
              logo: {
                uri: 'https://example.com/logo.png',
                alt_text: 'Employee ID Logo',
              },
              description: 'Digital Employee ID Card',
              background_color: '#0000FF',
              text_color: '#FFFFFF',
            },
          ],
        },
        proof_types_supported: {
          jwt: {
            proof_signing_alg_values_supported: ['ES256'],
          },
        },
        credential_signing_alg_values_supported: ['ES256'],
      },
    },
  })

  const authzIssuer = AuthorizationServerIssuer('https://example.com/issuer')
  const authzMetadata = AuthorizationServerMetadata({
    issuer: 'https://example.com/issuer',
    authorization_endpoint: 'https://example.com/auth',
    token_endpoint: 'https://example.com/token',
    response_types_supported: ['code'],
  })

  before(async () => {
    vk = vcknots()
    // First, create issuerMetadata and authorizationServerMetadata
    const existingIssuer = await vk.issuer.findIssuerMetadata(issuerMetadata.credential_issuer)
    if (!existingIssuer) {
      await vk.issuer.createIssuerMetadata(issuerMetadata)
    }

    const existingAuthz = await vk.authz.findAuthzServerMetadata(authzIssuer)
    if (!existingAuthz) {
      await vk.authz.createAuthzServerMetadata(authzMetadata)
    }
  })

  describe('issuer', () => {
    it('should save and find issuer metadata', async () => {
      // Since the metadata is already created, test only the metadata retrieval process
      const found = await vk.issuer.findIssuerMetadata(issuerMetadata.credential_issuer)

      assert.ok(found)
      assert.deepEqual(found, issuerMetadata)
    })

    it('should throw duplicate_issuer when creating duplicate issuer metadata', async () => {
      // Since it has already been created in the before hook, a duplicate error should occur
      await assert.rejects(vk.issuer.createIssuerMetadata(issuerMetadata), {
        name: 'duplicate_issuer',
        message: `issuer ${issuerMetadata.credential_issuer} is already registered.`,
      })
    })

    it('should create credential offer with pre authorized code', async () => {
      const configurations = [CredentialConfigurationId('EmployeeID_jwt_vc_json')]
      const { offer, tx_code } = await vk.issuer.offerCredential(
        issuerMetadata.credential_issuer,
        configurations,
        {
          usePreAuth: true,
          txCode: {
            input_mode: 'numeric',
            length: 4,
            description: 'PIN',
          },
        }
      )

      assert.ok(offer)
      assert.equal(offer.credential_issuer, issuerMetadata.credential_issuer)
      assert.deepEqual(offer.credential_configuration_ids, configurations)
      assert.ok(offer.grants)
      assert.ok(offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code'])
      const pre = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']
      assert.ok(pre['pre-authorized_code'])
      assert.equal(pre.tx_code?.input_mode, 'numeric')
      assert.equal(pre.tx_code?.length, 4)
      assert.equal(pre.tx_code?.description, 'PIN')
    })
    it('should create access token when grant_type is urn:ietf:params:oauth:grant-type:pre-authorized_code', async () => {
      // Since the authzIssuer has already been created, remove the creation step
      const configurations = [CredentialConfigurationId('EmployeeID_jwt_vc_json')]
      const { offer, tx_code } = await vk.issuer.offerCredential(
        issuerMetadata.credential_issuer,
        configurations,
        {
          usePreAuth: true,
          txCode: {
            input_mode: 'numeric',
            length: 4,
            description: 'PIN',
          },
        }
      )

      assert.ok(offer.grants)
      const grant = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']
      assert.ok(grant)
      const code = grant?.['pre-authorized_code']
      assert.ok(code)

      const tokenRequest: TokenRequest = {
        grant_type: GrantType.PreAuthorizedCode,
        'pre-authorized_code': PreAuthorizedCode(code),
        ...(tx_code !== undefined && { tx_code }),
      }

      const accessToken = await vk.authz.createAccessToken(authzIssuer, tokenRequest, {
        ttlSec: 3600,
      })

      const tokenResponse = accessToken as TokenResponse

      assert.ok(tokenResponse)
      assert.ok(typeof tokenResponse.access_token === 'string')
      assert.equal(tokenResponse.token_type, 'bearer')
      assert.ok(typeof tokenResponse.expires_in === 'number' && tokenResponse.expires_in > 0)
    })

    it('should fail to create access token when wrong tx_code is provided', async () => {
      const configurations = [CredentialConfigurationId('EmployeeID_jwt_vc_json')]
      const { offer } = await vk.issuer.offerCredential(
        issuerMetadata.credential_issuer,
        configurations,
        {
          usePreAuth: true,
          txCode: {
            input_mode: 'numeric',
            length: 4,
            description: 'PIN',
          },
        }
      )

      assert.ok(offer.grants)
      const grant = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']
      assert.ok(grant)

      const tokenRequest: TokenRequest = {
        grant_type: GrantType.PreAuthorizedCode,
        'pre-authorized_code': PreAuthorizedCode(grant['pre-authorized_code']),
        tx_code: 0, // outside valid 4-digit range (1000–9999)
      }

      await assert.rejects(
        vk.authz.createAccessToken(authzIssuer, tokenRequest, { ttlSec: 3600 }),
        { name: 'invalid_grant' }
      )
    })

    it('should fail to create access token when tx_code is omitted but required', async () => {
      const configurations = [CredentialConfigurationId('EmployeeID_jwt_vc_json')]
      const { offer } = await vk.issuer.offerCredential(
        issuerMetadata.credential_issuer,
        configurations,
        {
          usePreAuth: true,
          txCode: {
            input_mode: 'numeric',
            length: 4,
            description: 'PIN',
          },
        }
      )

      assert.ok(offer.grants)
      const grant = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']
      assert.ok(grant)

      const tokenRequest: TokenRequest = {
        grant_type: GrantType.PreAuthorizedCode,
        'pre-authorized_code': PreAuthorizedCode(grant['pre-authorized_code']),
      }

      await assert.rejects(
        vk.authz.createAccessToken(authzIssuer, tokenRequest, { ttlSec: 3600 }),
        { name: 'invalid_request' }
      )
    })

    it('should create access token without tx_code when offer has no txCode', async () => {
      const configurations = [CredentialConfigurationId('EmployeeID_jwt_vc_json')]
      const { offer, tx_code } = await vk.issuer.offerCredential(
        issuerMetadata.credential_issuer,
        configurations,
        { usePreAuth: true }
      )

      assert.equal(tx_code, undefined)
      assert.ok(offer.grants)
      const grant = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']
      assert.ok(grant)
      assert.equal(grant.tx_code, undefined)

      const tokenRequest: TokenRequest = {
        grant_type: GrantType.PreAuthorizedCode,
        'pre-authorized_code': PreAuthorizedCode(grant['pre-authorized_code']),
      }

      const accessToken = await vk.authz.createAccessToken(authzIssuer, tokenRequest, {
        ttlSec: 3600,
      })
      const tokenResponse = accessToken as TokenResponse

      assert.ok(typeof tokenResponse.access_token === 'string')
      assert.equal(tokenResponse.token_type, 'bearer')
    })

    it('should fail to reuse pre-authorized code after successful token exchange', async () => {
      const configurations = [CredentialConfigurationId('EmployeeID_jwt_vc_json')]
      const { offer, tx_code } = await vk.issuer.offerCredential(
        issuerMetadata.credential_issuer,
        configurations,
        { usePreAuth: true }
      )

      assert.ok(offer.grants)
      const grant = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']
      assert.ok(grant)
      const tokenRequest: TokenRequest = {
        grant_type: GrantType.PreAuthorizedCode,
        'pre-authorized_code': PreAuthorizedCode(grant['pre-authorized_code']),
        ...(tx_code !== undefined && { tx_code }),
      }

      const accessToken = await vk.authz.createAccessToken(authzIssuer, tokenRequest, {
        ttlSec: 3600,
      })
      assert.ok((accessToken as TokenResponse).access_token)

      await assert.rejects(
        vk.authz.createAccessToken(authzIssuer, tokenRequest, { ttlSec: 3600 }),
        { name: 'invalid_grant' }
      )
    })

    it('should create access token with text mode tx_code', async () => {
      const configurations = [CredentialConfigurationId('EmployeeID_jwt_vc_json')]
      const { offer, tx_code } = await vk.issuer.offerCredential(
        issuerMetadata.credential_issuer,
        configurations,
        {
          usePreAuth: true,
          txCode: {
            input_mode: 'text',
            length: 8,
            description: 'PIN',
          },
        }
      )

      assert.ok(typeof tx_code === 'string')
      assert.ok(offer.grants)
      const grant = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']
      assert.ok(grant)
      assert.equal(grant.tx_code?.input_mode, 'text')

      const tokenRequest: TokenRequest = {
        grant_type: GrantType.PreAuthorizedCode,
        'pre-authorized_code': PreAuthorizedCode(grant['pre-authorized_code']),
        tx_code,
      }

      const accessToken = await vk.authz.createAccessToken(authzIssuer, tokenRequest, {
        ttlSec: 3600,
      })
      const tokenResponse = accessToken as TokenResponse

      assert.ok(typeof tokenResponse.access_token === 'string')
      assert.equal(tokenResponse.token_type, 'bearer')
    })
  })

  describe('authz', () => {
    it('should save and find authorization server metadata', async () => {
      // Since the metadata is already created, test only the metadata retrieval process
      const found = await vk.authz.findAuthzServerMetadata(authzIssuer)

      assert.ok(found)
      assert.equal(found.issuer, authzIssuer)
      assert.deepEqual(found, authzMetadata)
    })

    it('should throw duplicate_authz_server when creating duplicate authz server metadata', async () => {
      // Since it has already been created in the before hook, a duplicate error should occur
      await assert.rejects(vk.authz.createAuthzServerMetadata(authzMetadata), {
        name: 'duplicate_authz_server',
        message: `issuer ${authzIssuer} is already registered.`,
      })
    })
  })

  describe('verifier', () => {
    const verifierId = ClientId('https://example.com/verifier')
    const metadata = VerifierMetadata({
      client_name: 'Test Verifier',
      vp_formats_supported: {
        jwt_vc_json: {
          alg_values: ['ES256'],
        },
        'dc+sd-jwt': {
          'sd-jwt_alg_values': ['ES256', 'ES384'],
          'kb-jwt_alg_values': ['ES256', 'ES384'],
        },
      },
    })
    const dcqlQuery = {
      credentials: [
        {
          id: 'my_credential',
          format: 'dc+sd-jwt',
          meta: {
            vct_values: ['https://credentials.example.com/identity_credential'],
          },
          claims: [
            { path: ['last_name'] },
            { path: ['first_name'] },
            { path: ['address', 'street_address'] },
          ],
        },
      ],
    }

    before(async () => {
      await vk.verifier.createVerifierMetadata(verifierId, metadata)
    })

    it('should throw duplicate_verifier when creating duplicate verifier metadata', async () => {
      // Since it has already been created in the before hook, a duplicate error should occur
      await assert.rejects(vk.verifier.createVerifierMetadata(verifierId, metadata), {
        name: 'duplicate_verifier',
        message: `verifier ${verifierId} is already registered.`,
      })
    })

    it('should create authorization request with dcql', async () => {
      const authzRequest = await vk.verifier.createAuthzRequest(
        verifierId,
        'vp_token',
        `redirect_uri:${verifierId}`,
        'direct_post',
        {
          dcql_query: dcqlQuery,
        },
        false,
        {}
      )

      assert.ok(authzRequest)
      assert.equal(authzRequest.request.client_id, `redirect_uri:${verifierId}`)
      if (!('response_type' in authzRequest.request)) {
        assert.fail('Expected inline DCQL flow')
      }
      assert.equal(authzRequest.request.response_type, 'vp_token')
      assert.equal(authzRequest.request.response_mode, 'direct_post')
      assert.equal(authzRequest.request.client_metadata?.client_name, metadata.client_name)
      assert.deepEqual(
        authzRequest.request.client_metadata?.vp_formats_supported,
        metadata.vp_formats_supported
      )
      assert.ok(authzRequest.request.client_metadata.jwks)
      assert.ok(authzRequest.request.client_metadata.jwks.keys)
      assert.deepEqual(
        authzRequest.request.client_metadata?.vp_formats_supported,
        metadata.vp_formats_supported
      )
      assert.ok(authzRequest.request.nonce)
      assert.ok('dcql_query' in authzRequest.request && authzRequest.request.dcql_query)
      assert.equal(authzRequest.request.dcql_query.credentials[0].id, dcqlQuery.credentials[0].id)
      assert.equal(
        authzRequest.request.dcql_query.credentials[0].format,
        dcqlQuery.credentials[0].format
      )
    })

    it('should create authorization request with request_uri', async () => {
      const authzRequest = await vk.verifier.createAuthzRequest(
        verifierId,
        'vp_token',
        `redirect_uri:${verifierId}`,
        'direct_post',
        {
          dcql_query: dcqlQuery,
        },
        true,
        { base_url: 'https://example.com' }
      )

      assert.ok(authzRequest)
      assert.equal(authzRequest.request.client_id, `redirect_uri:${verifierId}`)
      if (!('request_uri' in authzRequest.request)) {
        assert.fail('Expected request_uri flow')
      }
      assert.ok(authzRequest.request.request_uri)
    })

    it('should verify presentations', async () => {
      const jwtVcDcqlQuery = {
        credentials: [
          {
            id: 'my_vp',
            format: 'jwt_vc_json',
            meta: { type_values: [['VerifiableCredential']] },
          },
        ],
      }
      const authzRequest = await vk.verifier.createAuthzRequest(
        verifierId,
        'vp_token',
        `redirect_uri:${verifierId}`,
        'direct_post',
        { dcql_query: jwtVcDcqlQuery },
        false,
        {}
      )
      if (!('nonce' in authzRequest.request)) {
        assert.fail('Expected inline DCQL flow')
      }
      const nonce = authzRequest.request.nonce
      if (typeof nonce !== 'string') {
        assert.fail('nonce must be a string')
      }
      const vpJwt = await createJwt(nonce, ClientIdentifier(`redirect_uri:${verifierId}`))

      const response: AuthorizationResponse = AuthorizationResponse({
        vp_token: { my_vp: [vpJwt] },
      })

      mock.method(globalThis, 'fetch', async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          issuer: vcIssuerUrl,
          jwks: { keys: [issuerPublicJwk] },
        }),
      }))

      await vk.verifier.verifyPresentations(response, authzRequest.transactionId)

      mock.reset()
    })

    it('should verify presentations (dc+sd-jwt not kbjwt)', async () => {
      const sdJwtDcqlQuery = {
        credentials: [
          { id: 'my_credential', format: 'dc+sd-jwt', meta: { vct_values: ['TestCredential'] } },
        ],
      }
      const authzRequest = await vk.verifier.createAuthzRequest(
        verifierId,
        'vp_token',
        `redirect_uri:${verifierId}`,
        'direct_post',
        { dcql_query: sdJwtDcqlQuery },
        false,
        {}
      )
      if (!('response_type' in authzRequest.request)) {
        assert.fail('Expected inline DCQL flow')
      }
      if (typeof authzRequest.request.nonce !== 'string') {
        assert.fail('nonce must be a string')
      }
      const issuerUrl = 'https://dc-sd-jwt-issuer.example.com'
      const dcSdJwtVp = await createDcSdJwt(issuerUrl)

      const response: AuthorizationResponse = AuthorizationResponse({
        vp_token: { my_credential: [dcSdJwtVp] },
      })

      mock.method(globalThis, 'fetch', async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          issuer: issuerUrl,
          jwks: { keys: [issuerPublicJwk] },
        }),
      }))
      await vk.verifier.verifyPresentations(response, authzRequest.transactionId)

      mock.reset()
    })
    it('should verify presentations (dc+sd-jwt with kbjwt)', async () => {
      const nonceStore = inMemoryNonceStore()
      const baseKbJwtFixture =
        'eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCIsIng1YyI6WyJNSUlDSGpDQ0FjT2dBd0lCQWdJVVpYOUJTNUNET0pSVzJ0MUZLMVVETXQvUXdNRXdDZ1lJS29aSXpqMEVBd0l3SVRFTE1Ba0dBMVVFQmhNQ1IwSXhFakFRQmdOVkJBTU1DVTlKUkVZZ1ZHVnpkREFlRncweU5ERXhNalV3T0RNMk1EUmFGdzB6TkRFeE1qTXdPRE0yTURSYU1DRXhDekFKQmdOVkJBWVRBa2RDTVJJd0VBWURWUVFEREFsUFNVUkdJRlJsYzNRd1dUQVRCZ2NxaGtqT1BRSUJCZ2dxaGtqT1BRTUJCd05DQUFUVC9kTHNkNTFMTEJyR1Y2UjIzbzZ2eW1SeEhYZUZCb0k4eXEzMXk1a0ZWMlZWMGdpOXg1WnpFRmlxOERNaUFIdWNMQUNGbmR4THRab3JDaGE5enpuUW80SFlNSUhWTUIwR0ExVWREZ1FXQkJTNWNiZGdBZU1CaTV3eHBicHdJU0doU2hBV0VUQWZCZ05WSFNNRUdEQVdnQlM1Y2JkZ0FlTUJpNXd4cGJwd0lTR2hTaEFXRVRBUEJnTlZIUk1CQWY4RUJUQURBUUgvTUlHQkJnTlZIUkVFZWpCNGdoQjNkM2N1YUdWbGJtRnVMbTFsTG5WcmdoMWtaVzF2TG1ObGNuUnBabWxqWVhScGIyNHViM0JsYm1sa0xtNWxkSUlKYkc5allXeG9iM04wZ2hac2IyTmhiR2h2YzNRdVpXMXZZbWw0TG1OdkxuVnJnaUprWlcxdkxuQnBaQzFwYzNOMVpYSXVZblZ1WkdWelpISjFZMnRsY21WcExtUmxNQW9HQ0NxR1NNNDlCQU1DQTBrQU1FWUNJUUNQYm5MeENJK1dSMXZoT1crQThLem5BV3YxTUpvK1lFYjFNSTQ1TktXL1ZRSWhBTHpzcW94OFZ1QlJ3TjJkbDVMa3BueFA0b0g5cDZIMEFPWm1LUCtZN25YUyJdfQ.eyJfc2QiOlsiMDRVY1lqOEV1T1ExWWZHNzdWUDZQdWdPVWF1dnRNQ0tSU1RvdUR4aldidyIsIkgwdElaUGhWVFVqTnhCd1VzelFrMW95VlVQNU5zZGRLNWo2ZGcyb0NPemMiLCJXelV0Nkd2ZnJyVHlLWmFIRFhTcERYWHJGLUxURm1UME9WTFhvYmFpZnVNIiwiWGVuek44TVl1LU5fMXpGV3g1dVVYb0FWLWhwdG1MV2d5ekczbUVkR0tDZyIsImVMbVlqTGVLY0ZQS2dVN1YwQWlVOVVMeXZ3cWVKLWJ4ZWdDUGlMTWlTMFkiLCJsdmtZMVh3OFE5M1BUOERQRHhHSlhCMzlobHJTNFpOUVZCbkhmcFZOUVZBIiwibXY3T0tCMnRoUWpOV2lxU3ZBTDAxY2VOUG5wTDlDVmhlNGRmNHRSYUxGTSIsIm52Mm9rMjFXejVkN2lsenNkczE1Vk5tRXI1U0VPYlBzVWNxNmpjemxXaEUiXSwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIuZXVkaXcuZGV2IiwidmN0IjoidXJuOmV1LmV1cm9wYS5lYy5ldWRpOnBpZDoxIiwiX3NkX2FsZyI6InNoYS0yNTYiLCJjbmYiOnsiandrIjp7Imt0eSI6IkVDIiwiY3J2IjoiUC0yNTYiLCJ4IjoiZXpaZ0t3TXVlQXlaTEhVZ1Nwek5rYk9XRGdqSlhUQU9KbjhNZnRPbmF5USIsInkiOiJGeV9VNEt5WlFmLTlqS3BGSnRINk9GRlJYbXdBY3ZleWZ1b0RwMWhTT0ZvIn19LCJpYXQiOjE3NzIwMTU0NjV9.gseVu9AStknO-locvvCKcnj8PnUWSZtMF4wE-SqqXteI4xMOfUaA0zFpZR6hGfNBPUSZL3ROw4RYDLQIOQjsMQ~WyJkMTQ2V0NwTVg1MDZpZzY3UHoxVGtBIiwgImZhbWlseV9uYW1lIiwgIlRFU1QiXQ~WyJzQnE1aUY1dTFibVRfU2dYblF1UmtBIiwgImdpdmVuX25hbWUiLCAiVEFSTyJd~WyJRNG80UjFxdDhacENFSkhIWFRZRmpRIiwgImJpcnRoZGF0ZSIsICIyMDAwLTAzLTAzIl0~WyJHUDRwcXpKaVJ4RGN0TEVlcEZ5VzJBIiwgIm5hdGlvbmFsaXRpZXMiLCBbIkpQIl1d~WyJKX2pYUkZxT0poR18yRmFmOHl4bFBBIiwgImlzc3VpbmdfYXV0aG9yaXR5IiwgIlRlc3QgUElEIGlzc3VlciJd~WyJiNDk2UGotUDdXS05iWkFKMDJ3NVhnIiwgImlzc3VpbmdfY291bnRyeSIsICJGQyJd~WyJ4bGlVZlExX050Y3IyYnBJcGJCN1lnIiwgIjE4IiwgdHJ1ZV0~WyJ3dDJCRVFYVDBfUDNIQ0N4VVVoSmZBIiwgImFnZV9lcXVhbF9vcl9vdmVyIiwgeyJfc2QiOiBbInNDczNOZlNLYVRoR3pRbERVRTd5WnR4VmVBSm5lRGY2dS1nNFk1NVdRekUiXX1d~WyJxcm1aeGpLNUtPZXRGUHFOSGpWN0h3IiwgImxvY2FsaXR5IiwgIkpBUEFOIl0~WyJpc0ZDcF8xREhnUUpZLVBtZWYwRHV3IiwgInBsYWNlX29mX2JpcnRoIiwgeyJfc2QiOiBbIjF1LWszbEFKMHlPV2x4OUJLLWFSVEVaUUZyLXVPUFRrTGdEN3U5aTFlMEUiXX1d~eyJhbGciOiJFUzI1NiIsInR5cCI6ImtiK2p3dCJ9.eyJhdWQiOiJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUuY29tIiwiaWF0IjoxNzcyMDE1NDg4LCJub25jZSI6ImJjYjIwMWI3ZTE4NmVkMzgwMTI3YjkxNThhOWQ1N2E2Iiwic2RfaGFzaCI6IkdpNkkxZTFqdVgyU29QVmwwR3pXamZTZHBkaUVxOFowc2FKX3B4Y3poVVkifQ.bHaKF05dNqYM7jOlhgQGjqO958lTMTMM4Pu9YJVM9fjDW_zTVur5ZzDKHWxImq_8lPQ3euAJvXJlz6j7Yj2mtw'

      const vkWithCnonceStore = vcknots({
        providers: [nonceStore],
      })
      await vkWithCnonceStore.verifier.createVerifierMetadata(verifierId, metadata).catch(() => {})

      const kbAuthzRequest = await vkWithCnonceStore.verifier.createAuthzRequest(
        verifierId,
        'vp_token',
        `redirect_uri:${verifierId}`,
        'direct_post',
        {
          dcql_query: {
            credentials: [
              {
                id: 'my_credential',
                format: 'dc+sd-jwt',
                meta: { vct_values: ['urn:eu.europa.ec.eudi:pid:1'] },
              },
            ],
          },
        },
        false,
        {}
      )

      if (
        !('nonce' in kbAuthzRequest.request) ||
        typeof kbAuthzRequest.request.nonce !== 'string'
      ) {
        assert.fail('nonce must be a string in the authz request')
      }
      const nonce = kbAuthzRequest.request.nonce

      const sampleDcSdJwtVp = await createSdJwtVpWithNewKbJwt(
        baseKbJwtFixture,
        `redirect_uri:${verifierId}`,
        nonce
      )

      const response: AuthorizationResponse = AuthorizationResponse({
        vp_token: { my_credential: [sampleDcSdJwtVp] },
      })

      await vkWithCnonceStore.verifier.verifyPresentations(response, kbAuthzRequest.transactionId, {
        isKbJwt: true,
      })

      mock.reset()
    })
  })
})
