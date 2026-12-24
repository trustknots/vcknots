import { VcknotsError, err } from '../errors/vcknots.error'
import { VerifyVerifiablePresentationProvider } from './provider.types'
const { SdJwtInstance } = require('@sd-jwt/core')
import { ES256, digest } from '@sd-jwt/crypto-nodejs'
import { decodeSdJwt, splitSdJwt } from '@sd-jwt/decode'
import * as jose from 'jose'
import { X509Certificate } from 'node:crypto'
import { WithProviderRegistry, withProviderRegistry } from './provider.registry'
import { kbJwtJsonPayloadSchema } from '../keyBindingJwt.types'
import { sdJwtPayloadSchema, VpTokenPayload } from '../presentation.types'

const DEFAULT_KB_JWT_MAX_TOKEN_AGE_SECONDS = 300
const DEFAULT_KB_JWT_CLOCK_TOLERANCE_SECONDS = 60

function isProhibitedAlg(alg: string): boolean {
  const trimmed = alg.trim()
  if (trimmed.length === 0) return true
  if (trimmed.toLowerCase() === 'none') return true
  return /^hs/i.test(trimmed)
}

export type VerifyVerifiablePresentationDcSdJwtFactoryOptions = {
  maxTokenAgeSeconds?: number
  clockToleranceSeconds?: number
}

export const verifyVerifiablePresentationDcSdJwt = (
  factoryOptions?: VerifyVerifiablePresentationDcSdJwtFactoryOptions
): VerifyVerifiablePresentationProvider & WithProviderRegistry => {
  const maxTokenAge = factoryOptions?.maxTokenAgeSeconds ?? DEFAULT_KB_JWT_MAX_TOKEN_AGE_SECONDS
  const clockTolerance =
    factoryOptions?.clockToleranceSeconds ?? DEFAULT_KB_JWT_CLOCK_TOLERANCE_SECONDS

  return {
    kind: 'verify-verifiable-presentation-provider',
    name: 'verify-verifiable-presentation-dc-sd-jwt-provider',
    single: false,

    ...withProviderRegistry,

    async verify(vp, options): Promise<VpTokenPayload> {
      if (!options) {
        throw err('illegal_argument', {
          message: 'verify options are required for dc+sd-jwt.',
        })
      }
      if (options.kind !== 'dc+sd-jwt') {
        throw err('illegal_argument', {
          message: `${options.kind} is not supported.`,
        })
      }

      const vct_values = options.meta?.vct_values
      if (!Array.isArray(vct_values) || vct_values.length === 0) {
        throw err('invalid_request', {
          message: 'dc+sd-jwt credential query must include non-empty meta.vct_values',
        })
      }

      const specifiedDisclosures = options.specifiedDisclosures ?? []
      const isKbJwt = options.isKbJwt ?? false

      if (isKbJwt && vp.endsWith('~')) {
        throw err('invalid_sd_jwt', {
          message: 'Expected Key-Binding JWT, but it was not present.',
        })
      }

      const decodedSdJwt = await decodeSdJwt(vp, digest)
      const sdJwtHeader = decodedSdJwt.jwt.header

      const sdJwtTyp = typeof sdJwtHeader.typ === 'string' ? sdJwtHeader.typ : undefined
      if (sdJwtTyp !== 'dc+sd-jwt') {
        throw err('invalid_sd_jwt', {
          message: `SD-JWT typ must be 'dc+sd-jwt', got: ${sdJwtTyp ?? 'missing'}`,
        })
      }
      const sdJwtAlg = typeof sdJwtHeader.alg === 'string' ? sdJwtHeader.alg : undefined
      if (!sdJwtAlg || isProhibitedAlg(sdJwtAlg)) {
        throw err('verifier_vp_formats_not_supported', {
          message: `SD-JWT algorithm '${sdJwtAlg ?? 'missing'}' is not acceptable.`,
        })
      }
      if (options.allowedSdJwtAlgs && !options.allowedSdJwtAlgs.includes(sdJwtAlg)) {
        throw err('verifier_vp_formats_not_supported', {
          message: `Algorithm '${sdJwtAlg}' is not in dc+sd-jwt sd-jwt_alg_values. Allowed: ${options.allowedSdJwtAlgs.join(', ')}`,
        })
      }
      if (sdJwtAlg !== 'ES256') {
        throw err('verifier_vp_formats_not_supported', {
          message: `SD-JWT algorithm '${sdJwtAlg}' is not supported. Only ES256 is currently supported.`,
        })
      }
      if (!vp.endsWith('~')) {
        const vpParts = vp.split('~')
        const kbJwtStr = vpParts[vpParts.length - 1]
        if (kbJwtStr) {
          let kbHeader: Record<string, unknown>
          try {
            kbHeader = JSON.parse(Buffer.from(kbJwtStr.split('.')[0], 'base64url').toString())
          } catch {
            throw err('invalid_sd_jwt', { message: 'KB-JWT header is malformed' })
          }
          if (kbHeader.typ !== 'kb+jwt') {
            throw err('invalid_sd_jwt', {
              message: `KB-JWT typ must be 'kb+jwt', got: ${kbHeader.typ ?? 'missing'}`,
            })
          }
          const kbAlg = typeof kbHeader.alg === 'string' ? kbHeader.alg : undefined
          if (!kbAlg || isProhibitedAlg(kbAlg)) {
            throw err('invalid_sd_jwt', {
              message: `KB-JWT algorithm '${kbAlg ?? 'missing'}' is not acceptable.`,
            })
          }
          if (options.allowedKbJwtAlgs && !options.allowedKbJwtAlgs.includes(kbAlg)) {
            throw err('verifier_vp_formats_not_supported', {
              message: `KB-JWT algorithm '${kbAlg}' is not in dc+sd-jwt kb-jwt_alg_values. Allowed: ${options.allowedKbJwtAlgs.join(', ')}`,
            })
          }
          if (kbAlg !== 'ES256') {
            throw err('verifier_vp_formats_not_supported', {
              message: `KB-JWT algorithm '${kbAlg}' is not supported. Only ES256 is currently supported.`,
            })
          }
        }
      }

      let publicJwk: jose.JWK | undefined
      if (
        !sdJwtHeader.x5c &&
        decodedSdJwt.jwt.payload.iss &&
        typeof decodedSdJwt.jwt.payload.iss === 'string'
      ) {
        const issUri = new URL(decodedSdJwt.jwt.payload.iss)
        if (issUri.hostname !== 'localhost' && issUri.protocol !== 'https:') {
          throw err('invalid_sd_jwt', {
            message: 'Issuer URI must use https scheme',
          })
        }
        let metadataUrl: string
        // Remove any terminating / from pathname as per spec
        const pathname = issUri.pathname.replace(/\/+$/, '')
        if (pathname === '' || pathname === '/') {
          // Use origin to ensure pathname is replaced, not appended
          metadataUrl = new URL('.well-known/jwt-vc-issuer', issUri.origin).toString()
        } else {
          // Remove leading / and insert between host and path component
          const pathWithoutLeadingSlash = pathname.replace(/^\/+/, '')
          // Use origin to ensure pathname is replaced, not appended
          metadataUrl = new URL(
            `.well-known/jwt-vc-issuer/${pathWithoutLeadingSlash}`,
            issUri.origin
          ).toString()
        }
        const metadataResponse = await fetch(metadataUrl)
        if (!metadataResponse.ok) {
          throw err('invalid_sd_jwt', {
            message: `Failed to fetch issuer metadata: ${metadataResponse.statusText}`,
          })
        }
        const metadata = await metadataResponse.json().catch(() => {
          throw err('invalid_sd_jwt', {
            message: `Issuer metadata at ${metadataUrl} is not valid JSON`,
          })
        })
        if (metadata.issuer !== decodedSdJwt.jwt.payload.iss) {
          throw err('invalid_sd_jwt', {
            message: 'Issuer in metadata does not match SD-JWT issuer',
          })
        }

        let jwks: jose.JSONWebKeySet
        if (metadata.jwks_uri && typeof metadata.jwks_uri === 'string') {
          const jwksResponse = await fetch(metadata.jwks_uri)
          if (!jwksResponse.ok) {
            throw err('invalid_sd_jwt', {
              message: `Failed to fetch JWKS: ${jwksResponse.statusText}`,
            })
          }
          jwks = await jwksResponse.json().catch(() => {
            throw err('invalid_sd_jwt', {
              message: `JWKS at ${metadata.jwks_uri} is not valid JSON`,
            })
          })
        } else if (metadata.jwks && typeof metadata.jwks === 'object') {
          jwks = metadata.jwks as jose.JSONWebKeySet
        } else {
          throw err('invalid_sd_jwt', {
            message: 'No JWKS or JWKS URI found in issuer metadata',
          })
        }
        let jwkFound: jose.JWK | undefined
        if (sdJwtHeader.kid && typeof sdJwtHeader.kid === 'string') {
          jwkFound = jwks.keys.find((key) => key.kid === sdJwtHeader.kid)
          if (!jwkFound) {
            throw err('invalid_sd_jwt', {
              message: `No matching JWK found for kid: ${sdJwtHeader.kid}`,
            })
          }
          publicJwk = jwkFound
        } else {
          throw err('invalid_sd_jwt', {
            message: 'SD-JWT header missing kid for JWKs',
          })
        }
      } else if (sdJwtHeader.x5c && Array.isArray(sdJwtHeader.x5c) && sdJwtHeader.x5c.length > 0) {
        const leafCert = sdJwtHeader.x5c[0]
        try {
          const cert = leafCert.includes('BEGIN CERTIFICATE')
            ? new X509Certificate(leafCert)
            : new X509Certificate(Buffer.from(leafCert, 'base64'))
          publicJwk = await jose.exportJWK(cert.publicKey)
        } catch {
          throw err('invalid_sd_jwt', {
            message: 'Invalid x5c certificate in SD-JWT header',
          })
        }
      } else {
        throw err('invalid_sd_jwt', {
          message: 'No method to obtain public JWK for SD-JWT verification',
        })
      }

      if (!publicJwk) {
        throw err('invalid_sd_jwt', {
          message: 'Unable to obtain public JWK for SD-JWT verification',
        })
      }
      const verifier = await ES256.getVerifier(publicJwk)
      // cnf only support jwk
      const cnf = decodedSdJwt.jwt.payload.cnf as { jwk: jose.JWK }
      if (isKbJwt) {
        if (!cnf?.jwk) {
          throw err('invalid_sd_jwt', {
            message: 'Key binding JWT verification failed: cnf claim with jwk is missing',
          })
        }
      }
      const kbVerifier = isKbJwt ? await ES256.getVerifier(cnf.jwk) : undefined
      const sdJwtInst = new SdJwtInstance({
        verifier,
        hasher: digest,
        kbVerifier: kbVerifier,
      })
      try {
        await sdJwtInst.validate(vp)
      } catch (e) {
        if (e instanceof VcknotsError) throw e
        throw err('invalid_sd_jwt', {
          message: e instanceof Error ? e.message : 'SD-JWT validation failed',
        })
      }
      let nonce: string | undefined
      if (isKbJwt) {
        const { kbJwt } = splitSdJwt(vp)
        if (!kbJwt) {
          throw err('invalid_sd_jwt', {
            message: 'Key binding JWT is missing in SD-JWT VP',
          })
        }
        const rawKbPayload = await jose.decodeJwt(kbJwt)
        const kbPayloadParseResult = kbJwtJsonPayloadSchema.safeParse(rawKbPayload)
        if (!kbPayloadParseResult.success) {
          throw err('invalid_sd_jwt', {
            message: `KB-JWT payload is invalid: ${kbPayloadParseResult.error.message}`,
          })
        }
        const kbSdJwtDecoded = kbPayloadParseResult.data
        const nowSeconds = Math.floor(Date.now() / 1000)
        if (kbSdJwtDecoded.iat > nowSeconds + clockTolerance) {
          throw err('invalid_sd_jwt', {
            message: 'KB-JWT iat is in the future.',
          })
        }
        if (nowSeconds - kbSdJwtDecoded.iat > maxTokenAge + clockTolerance) {
          throw err('invalid_sd_jwt', {
            message: 'KB-JWT iat exceeds max token age.',
          })
        }
        nonce = kbSdJwtDecoded.nonce
        const { expectedAud } = options
        if (kbSdJwtDecoded.aud !== expectedAud) {
          throw err('invalid_sd_jwt', {
            message: 'Key binding JWT aud does not match expected client_id.',
          })
        }
      }
      if (isKbJwt && options.expectedNonce !== undefined && nonce !== options.expectedNonce) {
        throw err('invalid_nonce', {
          message: 'nonce does not match.',
        })
      }
      let claims: unknown
      try {
        const result = await sdJwtInst.verify(vp, {
          requiredClaimKeys: specifiedDisclosures,
          keyBindingNonce: nonce,
        })
        claims = result.payload
      } catch (e) {
        if (e instanceof VcknotsError) throw e
        throw err('invalid_sd_jwt', {
          message: e instanceof Error ? e.message : 'SD-JWT verification failed',
        })
      }
      const parseResult = sdJwtPayloadSchema().safeParse(claims)
      if (!parseResult.success) {
        throw err('invalid_sd_jwt', {
          message: `SD-JWT payload does not match expected schema: ${parseResult.error.message}`,
        })
      }
      if (!vct_values.includes(parseResult.data.vct)) {
        throw err('invalid_sd_jwt', {
          message: `SD-JWT vct '${parseResult.data.vct}' does not match DCQL vct_values: [${vct_values.join(', ')}]`,
        })
      }
      return parseResult.data
    },
    canHandle(format: string): boolean {
      return format === 'dc+sd-jwt'
    },
  }
}
