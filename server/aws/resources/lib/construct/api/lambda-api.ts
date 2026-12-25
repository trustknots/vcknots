import { Construct } from 'constructs';
import * as cdk from 'aws-cdk-lib';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as lambdaNode from 'aws-cdk-lib/aws-lambda-nodejs';
import * as apigwv2 from 'aws-cdk-lib/aws-apigatewayv2';
import { HttpLambdaIntegration } from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import { Duration } from 'aws-cdk-lib';
import { handlerEntry } from '../../util/paths';

/**
 * Deployment stage (test, prod, ...). It names the environment in physical names and selects the
 * CORS rule; it is not an API Gateway stage and never appears in the API URL ($default stage).
 */
const deployStage = process.env.DEPLOY_STAGE ?? 'test';

/** GET/POST/DELETE cover server-core routes; OPTIONS is added for preflight. */
const corsAllowMethods = [
  apigwv2.CorsHttpMethod.GET,
  apigwv2.CorsHttpMethod.POST,
  apigwv2.CorsHttpMethod.DELETE,
  apigwv2.CorsHttpMethod.OPTIONS,
];

/** Same set as the REST API default (apigateway.Cors.DEFAULT_HEADERS). */
const corsAllowHeaders = [
  'Content-Type',
  'X-Amz-Date',
  'Authorization',
  'X-Api-Key',
  'X-Amz-Security-Token',
  'X-Amz-User-Agent',
];

function corsAllowOrigins(): string[] {
  const configured = process.env.CORS_ALLOWED_ORIGINS?.split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);
  if (configured && configured.length > 0) {
    return configured;
  }
  // test/dev: permissive CORS for local wallets and conformance tools.
  if (deployStage !== 'prod') {
    return ['*'];
  }
  throw new Error(
    'CORS_ALLOWED_ORIGINS must be set when DEPLOY_STAGE=prod (comma-separated HTTPS origins)',
  );
}

function stageScopedLogGroupName(serviceName: string): string {
  return `/vcknots/${deployStage}/${serviceName}`;
}

function stageScopedApiName(serviceName: string): string {
  return `vcknots-${serviceName}-${deployStage}`;
}

/** Reads a required synth-time env var (e.g. TX_CODE_PEPPER), throwing if unset. */
export function requiredEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} environment variable is required to deploy this stack`);
  }
  return value;
}

export interface LambdaApiProps {
  /** Handler file name under server/aws/lambda/src/handlers/ (e.g. issuer.ts). */
  handlerFile: string;
  /** Short service id used in stage-scoped physical names (e.g. issuer → /vcknots/{stage}/issuer). */
  serviceName: string;
  readWriteTables?: dynamodb.ITable[];
  writeOnlyTables?: dynamodb.ITable[];
  environment?: Record<string, string>;
}

/** Reusable Lambda + API Gateway (HTTP API, proxy) pair. */
export class LambdaApi extends Construct {
  public readonly role: iam.Role;
  public readonly handler: lambdaNode.NodejsFunction;
  public readonly httpApi: apigwv2.HttpApi;

  constructor(scope: Construct, id: string, props: LambdaApiProps) {
    super(scope, id);

    const logGroup = new logs.LogGroup(this, 'LogGroup', {
      logGroupName: stageScopedLogGroupName(props.serviceName),
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    this.role = new iam.Role(this, 'LambdaRole', {
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole'),
      ],
    });

    for (const table of props.readWriteTables ?? []) {
      table.grantReadWriteData(this.role);
    }
    for (const table of props.writeOnlyTables ?? []) {
      table.grantWriteData(this.role);
    }

    logGroup.grantWrite(this.role);

    this.handler = new lambdaNode.NodejsFunction(this, 'Handler', {
      entry: handlerEntry(props.handlerFile),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_24_X,
      architecture: lambda.Architecture.ARM_64,
      timeout: Duration.seconds(29),
      memorySize: 512,
      role: this.role,
      logGroup,
      bundling: {
        format: lambdaNode.OutputFormat.ESM,
        // CJS packages bundled into ESM output need a require() polyfill.
        // createRequire makes require available in the module scope so that
        // esbuild's __require2 helper can find it at runtime.
        banner: 'import { createRequire } from "module"; const require = createRequire(import.meta.url);',
      },
      environment: {
        NODE_ENV: 'production',
        ...props.environment,
      },
    });

    // HTTP API instead of REST API: a REST API always serves under a stage path
    // (https://{id}.execute-api.{region}.amazonaws.com/{stage}), which becomes part of the
    // issuer identifier. OID4VCI / RFC 8414 place /.well-known/... between the host and that path,
    // so the metadata request starts with /.well-known and API Gateway rejects it as an unknown
    // stage (403) before it reaches Lambda. The HTTP API $default stage is served from the root.
    this.httpApi = new apigwv2.HttpApi(this, 'HttpApi', {
      apiName: stageScopedApiName(props.serviceName),
      // Every path and method goes to the Lambda; Hono routes inside (the $default route).
      defaultIntegration: new HttpLambdaIntegration('LambdaIntegration', this.handler),
      // Created below so throttling can be set on it.
      createDefaultStage: false,
      corsPreflight: {
        allowOrigins: corsAllowOrigins(),
        allowMethods: corsAllowMethods,
        allowHeaders: corsAllowHeaders,
      },
    });

    new apigwv2.HttpStage(this, 'DefaultStage', {
      httpApi: this.httpApi,
      stageName: '$default',
      autoDeploy: true,
      throttle: {
        burstLimit: 100,
        rateLimit: 50,
      },
    });

    // Only the API id is passed: the Lambda builds its base URL from it (getBaseUrl()). The id
    // comes from the API resource itself, which does not depend on the Lambda, so this adds no
    // circular dependency.
    this.handler.addEnvironment('API_GATEWAY_ID', this.httpApi.apiId);
  }
}
