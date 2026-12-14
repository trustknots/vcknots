import 'dotenv/config'
import { handle } from '@hono/aws-lambda'
import type { LambdaEvent, LambdaContext, APIGatewayProxyResult } from '@hono/aws-lambda'
import { serve } from '@hono/node-server'
import { createAuthzApp } from '../apps/create-authz-app.js'

const { app, initialize } = createAuthzApp()

export { app }
export const handler = (
  event: LambdaEvent,
  lambdaContext?: LambdaContext
): Promise<APIGatewayProxyResult> => handle(app)(event, lambdaContext)

if (!process.env.AWS_LAMBDA_FUNCTION_NAME) {
  const rawPort = process.env.AUTHZ_PORT ?? '8082'
  const port = Number.parseInt(rawPort, 10)
  if (!Number.isFinite(port)) throw new Error(`Invalid AUTHZ_PORT: "${rawPort}"`)
  const baseUrl = process.env.AUTHZ_BASE_URL ?? `http://localhost:${port}`
  await initialize(baseUrl)
  serve({ fetch: app.fetch, port }, () => {
    console.log(`Authz is running on ${baseUrl}`)
  })
}
