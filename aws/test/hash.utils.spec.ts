import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { afterEach, describe, it } from 'node:test'
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb'
import { mockClient } from 'aws-sdk-client-mock'
import { dynamodbPreAuthorizedCodeStore } from '../src/providers/dynamodb-pre-authorized-code-store.provider'
import { hashTxCode } from '../src/providers/hash.utils'

const ddbMock = mockClient(DynamoDBDocumentClient)

describe('TX_CODE_PEPPER', () => {
  const original = process.env.TX_CODE_PEPPER

  afterEach(() => {
    process.env.TX_CODE_PEPPER = original
  })

  // Servers that never hash tx_code (the Verifier) must be able to import @trustknots/aws without
  // the pepper. This process already evaluated the package with the pepper set, so import it for
  // the first time in a child process that does not have it.
  it('is not required to import the package', () => {
    const { TX_CODE_PEPPER: _, ...env } = process.env
    const result = spawnSync(
      process.execPath,
      ['--import', 'tsx', '--eval', "require('./src/index')"],
      { cwd: resolve(__dirname, '..'), env, encoding: 'utf8' }
    )
    assert.equal(result.status, 0, result.stderr)
  })

  it('is required to construct the pre-authorized code store', () => {
    delete process.env.TX_CODE_PEPPER
    assert.throws(
      () =>
        dynamodbPreAuthorizedCodeStore({
          client: ddbMock as unknown as DynamoDBDocumentClient,
          tableName: 'PreCodesTable',
        }),
      /TX_CODE_PEPPER environment variable is required/
    )
  })

  it('is required to hash a tx_code', () => {
    delete process.env.TX_CODE_PEPPER
    assert.throws(() => hashTxCode('1234'), /TX_CODE_PEPPER environment variable is required/)
  })

  it('is read when hashing, not cached at import', () => {
    process.env.TX_CODE_PEPPER = 'pepper-a'
    const a = hashTxCode('1234')
    process.env.TX_CODE_PEPPER = 'pepper-b'
    assert.notEqual(hashTxCode('1234'), a)
  })
})
