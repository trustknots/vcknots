import { createHmac } from 'node:crypto'

/**
 * Returns `TX_CODE_PEPPER`, throwing if it is unset. Read on use rather than at import time so that
 * servers that never hash `tx_code` (e.g. the Verifier) can import `@trustknots/aws` without it.
 */
export const requireTxCodePepper = (): string => {
  const pepper = process.env.TX_CODE_PEPPER
  if (!pepper) {
    throw new Error('TX_CODE_PEPPER environment variable is required')
  }
  return pepper
}

export const hashTxCode = (txCode: string | number): string => {
  const input = typeof txCode === 'number' ? txCode.toString() : txCode
  return createHmac('sha256', requireTxCodePepper()).update(input).digest('hex')
}
