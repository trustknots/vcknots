import assert from 'node:assert/strict'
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

  // The import above already succeeded; this checks it keeps working without the pepper, so
  // servers that never hash tx_code (the Verifier) can import @trustknots/aws.
  it('is not required to import the package', async () => {
    delete process.env.TX_CODE_PEPPER
    await assert.doesNotReject(import('../src/index'))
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
