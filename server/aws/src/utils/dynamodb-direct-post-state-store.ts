import { createHash, randomUUID } from 'node:crypto'
import { DeleteCommand, GetCommand, PutCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb'
import { DynamoDbProviderOptions, resolveDynamoDbDocumentClient } from '@trustknots/aws'
import type { DirectPostVpAudTransactionStore } from '@trustknots/server-core'

const DEFAULT_TTL_MS = 5 * 60 * 1000

type StoredState = {
  /** `<verifier key>#<SHA-256 (hex) of state>`; see `keyOf`. */
  id: string
  /** The OAuth `state` as received, kept for inspection (the key holds only its hash). */
  state: string
  /** Base URL of the verifier that created the binding. */
  verifier_url: string
  transaction_id: string
  reservation_token: string
  status: 'reserved' | 'registered' | 'processing'
  /** Epoch milliseconds — application-level expiry check (parity with in-memory / Firestore). */
  expires_at: number
  /** Epoch seconds — DynamoDB TTL attribute (see CDK `timeToLiveAttribute: 'ttl'`). */
  ttl: number
}

// `state` is chosen by the client, so hash it to keep arbitrary values safe as a key.
const hashState = (state: string) => createHash('sha256').update(state).digest('hex')

// Same verifier identifier as the Firestore store's `verifiers/<md5(verifierUrl)>/` path.
const hashVerifierUrl = (verifierUrl: string) =>
  createHash('md5').update(verifierUrl).digest('base64url')

// DynamoDB TTL expects epoch seconds; round up so TTL never deletes before the real (ms) expiry.
const toTtl = (expiresAtMs: number) => Math.ceil(expiresAtMs / 1000)

const isConditionalCheckFailed = (error: unknown): boolean =>
  (error as { name?: string })?.name === 'ConditionalCheckFailedException'

const errorResult = (error_description: string) => ({
  ok: false as const,
  error: { error: 'invalid_request', error_description },
})

export const createDynamoDbDirectPostStateStore = (
  options: DynamoDbProviderOptions & {
    tableName: string
    /** Base URL of this verifier. Bindings are keyed per verifier, as in the Firestore store. */
    verifierUrl: string
    ttlMs?: number
  }
): DirectPostVpAudTransactionStore => {
  const client = resolveDynamoDbDocumentClient(options)
  const { tableName, verifierUrl } = options
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS
  const verifierKey = hashVerifierUrl(verifierUrl)
  const keyOf = (state: string) => `${verifierKey}#${hashState(state)}`

  // Each operation is a single conditional write on one item, which DynamoDB applies atomically:
  // of concurrent callers on the same state, only one passes the condition.
  // An item counts as live up to and including `expires_at`, matching the in-memory store; an
  // expired item may still exist until DynamoDB TTL removes it, so conditions check `expires_at`.

  const reserve = async (state: string) => {
    const now = Date.now()
    const expiresAt = now + ttlMs
    const reservationToken = randomUUID()
    try {
      await client.send(
        new PutCommand({
          TableName: tableName,
          Item: {
            id: keyOf(state),
            state,
            verifier_url: verifierUrl,
            transaction_id: '',
            reservation_token: reservationToken,
            status: 'reserved',
            expires_at: expiresAt,
            ttl: toTtl(expiresAt),
          } satisfies StoredState,
          ConditionExpression: 'attribute_not_exists(id) OR expires_at < :now',
          ExpressionAttributeValues: { ':now': now },
        })
      )
      return { ok: true as const, reservationToken }
    } catch (error) {
      // The put may have been applied even though this call failed: DynamoDB can return a 5xx (or
      // the response can be lost) after applying a write, and the SDK's retry then fails the
      // condition against our own item. The token is ours alone, so finding it proves the
      // reservation succeeded; otherwise the item would block this state until TTL removes it.
      if (await isReservedBy(state, reservationToken)) {
        return { ok: true as const, reservationToken }
      }
      if (isConditionalCheckFailed(error)) {
        return errorResult('state is already in use for an active presentation transaction')
      }
      throw error
    }
  }

  const register = async (state: string, transactionId: string, reservationToken: string) => {
    const now = Date.now()
    const expiresAt = now + ttlMs
    try {
      await client.send(
        new UpdateCommand({
          TableName: tableName,
          Key: { id: keyOf(state) },
          UpdateExpression:
            'SET transaction_id = :transactionId, #status = :registered, expires_at = :expiresAt, #ttl = :ttl',
          ConditionExpression:
            'attribute_exists(id) AND expires_at >= :now AND #status = :reserved AND reservation_token = :reservationToken',
          ExpressionAttributeNames: { '#status': 'status', '#ttl': 'ttl' },
          ExpressionAttributeValues: {
            ':transactionId': transactionId,
            ':registered': 'registered',
            ':reserved': 'reserved',
            ':reservationToken': reservationToken,
            ':expiresAt': expiresAt,
            ':ttl': toTtl(expiresAt),
            ':now': now,
          },
        })
      )
      return { ok: true as const }
    } catch (error) {
      // The update may have been applied even though this call failed: DynamoDB can return a 5xx
      // after applying a write, and the SDK's retry then fails the condition because the item is
      // already `registered`. Treat our own binding as registered instead of leaving it behind
      // pointing at a transaction the caller is about to delete.
      if (await isRegisteredBy(state, transactionId, reservationToken)) {
        return { ok: true as const }
      }
      if (isConditionalCheckFailed(error)) {
        return errorResult('state is already in use for an active presentation transaction')
      }
      throw error
    }
  }

  /**
   * Strongly consistent read of the item for `state`. Returns `undefined` when it is missing or the
   * read fails, so callers checking an ambiguous write fall back to reporting the original failure.
   */
  const readItem = async (state: string): Promise<StoredState | undefined> => {
    try {
      const result = await client.send(
        new GetCommand({
          TableName: tableName,
          Key: { id: keyOf(state) },
          ConsistentRead: true,
        })
      )
      return result.Item as StoredState | undefined
    } catch {
      return undefined
    }
  }

  /** Whether `state` is reserved under this reservation token. */
  const isReservedBy = async (state: string, reservationToken: string): Promise<boolean> => {
    const item = await readItem(state)
    return item?.status === 'reserved' && item.reservation_token === reservationToken
  }

  /** Whether `state` is bound to `transactionId` under this reservation token. */
  const isRegisteredBy = async (
    state: string,
    transactionId: string,
    reservationToken: string
  ): Promise<boolean> => {
    const item = await readItem(state)
    return (
      item?.status === 'registered' &&
      item.reservation_token === reservationToken &&
      item.transaction_id === transactionId
    )
  }

  const acquire = async (state: string | undefined) => {
    if (state == null || state.trim() === '') {
      return errorResult('state is required for VP audience validation')
    }
    const now = Date.now()
    try {
      const result = await client.send(
        new UpdateCommand({
          TableName: tableName,
          Key: { id: keyOf(state) },
          UpdateExpression: 'SET #status = :processing',
          ConditionExpression:
            'attribute_exists(id) AND expires_at >= :now AND #status = :registered',
          ExpressionAttributeNames: { '#status': 'status' },
          ExpressionAttributeValues: {
            ':processing': 'processing',
            ':registered': 'registered',
            ':now': now,
          },
          ReturnValues: 'ALL_NEW',
        })
      )
      const item = result.Attributes as StoredState | undefined
      if (!item) return errorResult('unknown or expired state')
      return { ok: true as const, transactionId: item.transaction_id }
    } catch (error) {
      if (isConditionalCheckFailed(error)) {
        // Like the Firestore store, remove an expired binding instead of leaving it for TTL.
        await deleteIfExpired(state, now)
        return errorResult('unknown or expired state')
      }
      throw error
    }
  }

  /**
   * Deletes the binding only if it had expired at `now`, so one that a concurrent `reserve`
   * has just recreated survives. A failure here does not change the caller's result.
   */
  const deleteIfExpired = async (state: string, now: number) => {
    try {
      await client.send(
        new DeleteCommand({
          TableName: tableName,
          Key: { id: keyOf(state) },
          ConditionExpression: 'expires_at < :now',
          ExpressionAttributeValues: { ':now': now },
        })
      )
    } catch (error) {
      if (!isConditionalCheckFailed(error)) {
        console.warn('[dynamodb-direct-post-state-store] failed to delete expired state:', error)
      }
    }
  }

  /** Deletes only if the binding still belongs to `transactionId`, so a newer generation survives. */
  const consume = async (state: string, transactionId: string) => {
    try {
      await client.send(
        new DeleteCommand({
          TableName: tableName,
          Key: { id: keyOf(state) },
          ConditionExpression: 'transaction_id = :transactionId',
          ExpressionAttributeValues: { ':transactionId': transactionId },
        })
      )
    } catch (error) {
      if (!isConditionalCheckFailed(error)) throw error
    }
  }

  const release = async (state: string, reservationToken: string) => {
    try {
      await client.send(
        new DeleteCommand({
          TableName: tableName,
          Key: { id: keyOf(state) },
          ConditionExpression: '#status = :reserved AND reservation_token = :reservationToken',
          ExpressionAttributeNames: { '#status': 'status' },
          ExpressionAttributeValues: {
            ':reserved': 'reserved',
            ':reservationToken': reservationToken,
          },
        })
      )
    } catch (error) {
      if (!isConditionalCheckFailed(error)) throw error
    }
  }

  return { reserve, register, acquire, consume, release }
}
