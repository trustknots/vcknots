import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  dynamodbNonceStore,
  dynamodbRequestObjectStore,
  dynamodbVerifierMetadataStore,
  dynamodbVerifierTransactionDataStore,
  kmsVerifierSignatureKeyStore,
  secretsManagerVerifierCertificateStore,
} from '@trustknots/aws'
import { createVerifierRouter } from '@trustknots/server-core/routes/verify'
import {
  VerifierClientId,
  VerifierMetadata,
  initializeVerifierFlow,
} from '@trustknots/vcknots/verifier'
import type { VcknotsOptions } from '@trustknots/vcknots'
import { createDynamoDbDirectPostStateStore } from '../utils/dynamodb-direct-post-state-store.js'
import { createBaseApp } from './create-base-app.js'

export function createVerifierApp(options?: VcknotsOptions) {
  const verifiersTableName = process.env.VERIFIERS_TABLE_NAME
  if (!verifiersTableName) {
    throw new Error('VERIFIERS_TABLE_NAME is required')
  }

  const requestObjectsTableName = process.env.REQUEST_OBJECTS_TABLE_NAME
  if (!requestObjectsTableName) {
    throw new Error('REQUEST_OBJECTS_TABLE_NAME is required')
  }

  const noncesTableName = process.env.NONCES_TABLE_NAME
  if (!noncesTableName) {
    throw new Error('NONCES_TABLE_NAME is required')
  }

  const verifierTransactionsTableName = process.env.VERIFIER_TRANSACTIONS_TABLE_NAME
  if (!verifierTransactionsTableName) {
    throw new Error('VERIFIER_TRANSACTIONS_TABLE_NAME is required')
  }

  const verifierStatesTableName = process.env.VERIFIER_STATES_TABLE_NAME
  if (!verifierStatesTableName) {
    throw new Error('VERIFIER_STATES_TABLE_NAME is required')
  }

  const rawPort = process.env.VERIFIER_PORT ?? '8083'
  const port = Number.parseInt(rawPort, 10)
  if (!Number.isFinite(port)) throw new Error(`Invalid VERIFIER_PORT: "${rawPort}"`)

  const verifierMetadataStore = dynamodbVerifierMetadataStore({ tableName: verifiersTableName })
  const requestObjectStore = dynamodbRequestObjectStore({ tableName: requestObjectsTableName })
  const nonceStore = dynamodbNonceStore({ tableName: noncesTableName })
  const transactionStore = dynamodbVerifierTransactionDataStore({
    tableName: verifierTransactionsTableName,
  })
  const signatureKeyStore = kmsVerifierSignatureKeyStore()
  const certificateStore = secretsManagerVerifierCertificateStore({
    secretPrefix: process.env.VERIFIER_CERTIFICATE_SECRET_PREFIX,
  })
  const { app, context } = createBaseApp(
    (context, baseUrl) =>
      createVerifierRouter(context, baseUrl, {
        // The state → transaction id binding is a server-layer concern, so it is injected into
        // the router rather than registered as a library provider. Without it the router falls
        // back to an in-memory map, which is not shared across Lambda instances. It is created
        // here so it is keyed by the resolved base URL, which identifies this verifier.
        vpAudTransactionStore: createDynamoDbDirectPostStateStore({
          tableName: verifierStatesTableName,
          verifierUrl: baseUrl,
        }),
      }),
    { port, baseUrl: process.env.VERIFIER_BASE_URL },
    {
      ...options,
      providers: [
        verifierMetadataStore,
        requestObjectStore,
        nonceStore,
        transactionStore,
        signatureKeyStore,
        certificateStore,
        ...(options?.providers ?? []),
      ],
    }
  )

  async function initialize(baseUrl: string) {
    const verifierId = VerifierClientId(baseUrl)
    const verifierFlow = initializeVerifierFlow(context)

    const existing = await verifierFlow.findVerifierMetadata(verifierId)
    if (existing) {
      console.log('Verifier metadata already exists, skipping initialization')
      // Metadata (DynamoDB) and the signing key (KMS) / certificate (Secrets Manager) live in
      // separate stores, so they can drift apart — most often when an environment that ran on
      // the in-memory stores is pointed at AWS. createVerifierMetadata rejects an
      // already-registered verifier and cannot repair that, so just make the gap visible.
      // This is a diagnostic, so a KMS or Secrets Manager failure here (missing permissions, a
      // transient error) must not take the startup down with it: fetch() rethrows everything
      // except a missing key or certificate.
      const keyAlg = signatureKeyStore.defaultAlg
      try {
        const publicKey = await signatureKeyStore.fetch(verifierId, keyAlg)
        if (!publicKey) {
          console.warn(
            `Verifier metadata exists but no ${keyAlg} key is registered in KMS: signing authorization requests will fail`
          )
        }
      } catch (error) {
        console.warn(`Could not check the verifier ${keyAlg} signing key in KMS: ${error}`)
      }
      try {
        const certificate = await verifierFlow.findVerifierCertificate(verifierId)
        if (!certificate || certificate.length === 0) {
          console.warn(
            'Verifier metadata exists but no certificate is registered: x509_san_dns / x509_san_uri requests will fail'
          )
        }
      } catch (error) {
        console.warn(`Could not check the verifier certificate in Secrets Manager: ${error}`)
      }
      return
    }

    const samplesDir = join(dirname(fileURLToPath(import.meta.url)), '../../../samples')
    const sampleVerifierMetadata = JSON.parse(
      readFileSync(join(samplesDir, 'verifier_metadata.json'), 'utf-8')
    )

    // The sample key pair is bundled in the repo, so it must never be registered against a
    // deployed verifier — anyone can read it and forge that verifier's JARs. Only a local
    // baseUrl (the default for `pnpm start:verifier`) may fall back to it; a deployed API URL,
    // e.g. when repairing a verifier per the README, requires PRIVATE_KEY_PATH/CERTIFICATE_PATH
    // explicitly.
    const local = isLocalBaseUrl(baseUrl)

    // Registering with a certificate is what populates the certificate store; without it the
    // verifier cannot sign JAR requests for x509_san_dns / x509_san_uri client ids.
    const option = {
      privateKey: readPem(
        'PRIVATE_KEY_PATH',
        local ? join(samplesDir, DEFAULT_PRIVATE_KEY) : undefined
      ),
      certificate: readPem(
        'CERTIFICATE_PATH',
        local ? join(samplesDir, DEFAULT_CERTIFICATE) : undefined
      ),
      format: 'pem',
      alg: 'ES256',
    } as const

    const metadata = VerifierMetadata(sampleVerifierMetadata)
    await verifierFlow.createVerifierMetadata(verifierId, metadata, option)
    console.log('Verifier metadata and certificate initialized')
  }

  return { app, initialize }
}

const DEFAULT_PRIVATE_KEY = 'certificate-openid-test/private_key_openid.pem'
const DEFAULT_CERTIFICATE = 'certificate-openid-test/certificate_openid.pem'

/** Whether a base URL is a local development endpoint, e.g. `http://localhost:8083`. */
function isLocalBaseUrl(baseUrl: string): boolean {
  try {
    const { hostname } = new URL(baseUrl)
    return hostname === 'localhost' || hostname === '127.0.0.1'
  } catch {
    return false
  }
}

/**
 * Reads a PEM from a path env var, or — only when `defaultPath` is given — the bundled sample.
 * Throws if neither is available so a deployed verifier can never be silently registered with
 * the bundled sample's publicly known private key.
 */
function readPem(pathEnv: string, defaultPath?: string): string {
  const path = process.env[pathEnv]
  if (path) return readFileSync(resolve(path), 'utf-8')
  if (defaultPath) return readFileSync(defaultPath, 'utf-8')
  throw new Error(
    `${pathEnv} is required: VERIFIER_BASE_URL is not local, and the bundled sample certificate must not be registered for a deployed verifier.`
  )
}
