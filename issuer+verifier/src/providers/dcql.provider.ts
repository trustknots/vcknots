import { Dcql } from '../dcql.type'
import { err } from '../errors'
import { CredentialQueryProvider } from './provider.types'
import { DcqlQuery } from 'dcql'

const META_KEYS_BY_FORMAT: Record<string, string[]> = {
  mso_mdoc: ['doctype_value'],
  'dc+sd-jwt': ['vct_values'],
  ldp_vc: ['type_values'],
  jwt_vc_json: ['type_values'],
}

const REQUIRED_META_BY_FORMAT: Record<string, string[]> = {
  'dc+sd-jwt': ['vct_values'],
}

const validateMetaKeysByFormat = (credentials: unknown[]) => {
  for (const cred of credentials) {
    if (typeof cred !== 'object' || cred === null) continue
    const { format, meta } = cred as Record<string, unknown>
    if (typeof meta !== 'object' || meta === null) continue

    const allowed = META_KEYS_BY_FORMAT[format as string]
    if (!allowed) continue

    const invalid = Object.keys(meta).filter((k) => !allowed.includes(k))
    if (invalid.length > 0) {
      throw err('invalid_request', {
        message: `credential format '${format}' meta must only contain [${allowed.map((k) => `'${k}'`).join(', ')}], found invalid keys: [${invalid.map((k) => `'${k}'`).join(', ')}]`,
      })
    }
  }
}

const validateRequiredMetaByFormat = (credentials: unknown[]) => {
  for (const cred of credentials) {
    if (typeof cred !== 'object' || cred === null) continue
    const { format, meta } = cred as Record<string, unknown>

    const required = REQUIRED_META_BY_FORMAT[format as string]
    if (!required) continue

    const metaObj =
      typeof meta === 'object' && meta !== null ? (meta as Record<string, unknown>) : {}
    for (const key of required) {
      const value = metaObj[key]
      if (!Array.isArray(value) || value.length === 0) {
        throw err('invalid_request', {
          message: `credential format '${format}' meta must include non-empty '${key}'`,
        })
      }
    }
  }
}

export const dcql = (): CredentialQueryProvider => {
  return {
    kind: 'credential-query-provider',
    name: 'default-dcql-provider',
    single: true,

    async generate(query) {
      try {
        const parsed = DcqlQuery.parse(query.dcql_query as unknown as DcqlQuery.Input)
        DcqlQuery.validate(parsed)
        const credentials = query.dcql_query?.credentials
        if (credentials) {
          validateMetaKeysByFormat(credentials)
          validateRequiredMetaByFormat(credentials)
        }
        return Dcql({ dcql_query: parsed })
      } catch (e) {
        throw err('invalid_request', {
          message: `invalid dcql query: ${e}`,
        })
      }
    },
  }
}
