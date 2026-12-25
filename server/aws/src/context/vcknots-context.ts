import { initializeContext } from '@trustknots/vcknots'
import type { VcknotsOptions } from '@trustknots/vcknots'

export function createVcknotsContext(options?: VcknotsOptions) {
  return initializeContext({
    ...options,
    debug: process.env.NODE_ENV !== 'production',
  })
}

/**
 * Resolves the public base URL, which is also used as the issuer / authz / verifier identifier.
 *
 * On Lambda this is the HTTP API default endpoint. The API is served from its $default stage,
 * so the URL has no stage path: OID4VCI / RFC 8414 insert /.well-known/... between the host and
 * the path of the identifier, and a stage path would send that request to a stage that does not
 * exist. No trailing slash, matching the identifiers the routes derive from it.
 */
export function getBaseUrl({ port = 8080, baseUrl = `http://localhost:${port}` }: { port?: number; baseUrl?: string } = {}) {
  const apiId = process.env.API_GATEWAY_ID
  const region = process.env.AWS_REGION

  if (apiId && region) {
    return `https://${apiId}.execute-api.${region}.amazonaws.com`
  }

  return baseUrl
}
