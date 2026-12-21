import assert from 'node:assert/strict'
import { afterEach, beforeEach, describe, it } from 'node:test'
import { getBaseUrl } from '../context/vcknots-context.js'

const ENV_KEYS = ['API_GATEWAY_ID', 'AWS_REGION', 'DEPLOY_STAGE'] as const

describe('getBaseUrl', () => {
  const saved: Partial<Record<(typeof ENV_KEYS)[number], string | undefined>> = {}

  beforeEach(() => {
    for (const key of ENV_KEYS) {
      saved[key] = process.env[key]
      delete process.env[key]
    }
  })

  afterEach(() => {
    for (const key of ENV_KEYS) {
      if (saved[key] === undefined) delete process.env[key]
      else process.env[key] = saved[key]
    }
  })

  it('returns the HTTP API endpoint without a stage path on Lambda', () => {
    process.env.API_GATEWAY_ID = 'abc123xyz0'
    process.env.AWS_REGION = 'ap-northeast-1'

    assert.equal(getBaseUrl(), 'https://abc123xyz0.execute-api.ap-northeast-1.amazonaws.com')
  })

  it('ignores the deployment stage, so it never becomes part of the identifier', () => {
    process.env.API_GATEWAY_ID = 'abc123xyz0'
    process.env.AWS_REGION = 'ap-northeast-1'
    process.env.DEPLOY_STAGE = 'prod'

    assert.equal(getBaseUrl(), 'https://abc123xyz0.execute-api.ap-northeast-1.amazonaws.com')
  })

  it('falls back to the given base URL outside Lambda', () => {
    assert.equal(
      getBaseUrl({ baseUrl: 'https://example.devtunnels.ms' }),
      'https://example.devtunnels.ms'
    )
  })

  it('falls back to localhost with the given port outside Lambda', () => {
    assert.equal(getBaseUrl({ port: 8081 }), 'http://localhost:8081')
  })

  it('needs both the API id and the region to build the Lambda URL', () => {
    process.env.API_GATEWAY_ID = 'abc123xyz0'

    assert.equal(getBaseUrl({ port: 8081 }), 'http://localhost:8081')
  })
})
