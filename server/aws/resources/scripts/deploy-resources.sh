#!/bin/sh
set -eu

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Deploy the vcknots AWS CDK stack (ResourcesStack).

Options:
  -p, --profile PROFILE   AWS profile to use (optional).
  -s, --stage STAGE       Deployment stage name (default: test). Not part of the API URL.
  -h, --help              Show this help.

Configuration:
  Loads server/aws/resources/scripts/.env when present (if it exists).
  CLI options override .env and existing environment variables.

Environment:
  AWS_PROFILE   AWS profile (used when --profile is omitted).
  DEPLOY_STAGE  Deployment stage (default: test). Not part of the API URL.
  STACK_NAME    CloudFormation stack name (default: ResourcesStack).
  CORS_ALLOWED_ORIGINS  Comma-separated CORS origins (required when DEPLOY_STAGE=prod).
EOF
}

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RESOURCES_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [ -f "${SCRIPT_DIR}/.env" ]; then
  set -a
  # shellcheck source=/dev/null
  . "${SCRIPT_DIR}/.env"
  set +a
fi

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -p|--profile)
      if [ $# -lt 2 ]; then
        echo "Error: --profile requires a value" >&2
        exit 1
      fi
      AWS_PROFILE="$2"
      shift 2
      ;;
    -s|--stage)
      if [ $# -lt 2 ]; then
        echo "Error: --stage requires a value" >&2
        exit 1
      fi
      DEPLOY_STAGE="$2"
      shift 2
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ -n "${AWS_PROFILE:-}" ]; then
  export AWS_PROFILE
fi

export DEPLOY_STAGE="${DEPLOY_STAGE:-test}"
STACK_NAME="${STACK_NAME:-ResourcesStack}"

cd "${RESOURCES_DIR}"

echo "==> AWS profile: ${AWS_PROFILE:-default}"
echo "==> Deployment stage: ${DEPLOY_STAGE}"
echo "==> Stack: ${STACK_NAME}"
echo "==> Working directory: ${RESOURCES_DIR}"

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
if [ -z "${REGION}" ]; then
  REGION="$(aws configure get region || true)"
fi
if [ -z "${REGION}" ]; then
  echo "Error: AWS region is not configured. Set AWS_REGION, AWS_DEFAULT_REGION, or profile region." >&2
  exit 1
fi

export CDK_DEFAULT_ACCOUNT="${ACCOUNT_ID}"
export CDK_DEFAULT_REGION="${REGION}"

aws sts get-caller-identity

echo "==> CDK account: ${CDK_DEFAULT_ACCOUNT}"
echo "==> CDK region: ${CDK_DEFAULT_REGION}"

# The Lambda bundles import the workspace packages (@trustknots/aws, server-core, vcknots) through
# their built lib/, which is not in Git. Build them so a stale lib/ is never deployed.
echo "==> Build workspace dependencies"
pnpm --filter "@trustknots/server-aws^..." run build

# cdk.json runs the app with tsx, which strips types without checking them; type-check first.
echo "==> Type check"
pnpm exec tsc --noEmit

echo "==> CDK bootstrap (no-op if already bootstrapped)"
pnpm cdk bootstrap

echo "==> CDK deploy"
pnpm cdk deploy "${STACK_NAME}" --require-approval never
