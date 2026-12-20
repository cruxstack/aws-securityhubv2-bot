# aws-securityhubv2-bot

AWS Lambda function that closes AWS Security Hub v2 findings that match your
rules and can post the rest to Slack.

It reads Security Hub v2 findings in OCSF format only, not the ASFF findings of
Security Hub CSPM.

## Features

- Suppress, resolve or archive findings automatically with JSON rules
- Match findings by type, severity, product, resource, tag, account or region
- Works with GuardDuty, Inspector, Macie and other Security Hub sources
- Optional Slack alerts with remediation and console links
- Console links can sign in through your AWS access portal
- Keep large rule sets in S3

## How it works

1. EventBridge invokes the function for each `Findings Imported V2` event.
2. The function checks the finding against the rules in order. The first
   enabled rule whose filters all match wins.
3. On a match, it sets the rule's status and comment with
   `BatchUpdateFindingsV2`, then posts to Slack unless the rule has
   `skip_notification`. A finding already in the rule's status is left alone,
   so the update does not loop.
4. With no match, it posts to Slack if the finding is `New` and either failed
   a compliance check or has `Critical`, `High` or `Medium` severity.

## Usage

The [terraform-aws-securityhubv2-bot](https://github.com/cruxstack/terraform-aws-securityhubv2-bot)
module builds and deploys the function with its EventBridge rule and role:

```hcl
module "securityhub_bot" {
  source = "github.com/cruxstack/terraform-aws-securityhubv2-bot?ref=v1.x.x"

  name = "securityhub-bot"

  rules = [{
    name    = "suppress-low-severity-dev"
    enabled = true
    filters = {
      severity = ["Low"]
      accounts = ["123456789012"]
    }
    action = {
      status_id = 3
      comment   = "Auto-suppressed: low severity in dev"
    }
  }]

  rules_s3_bucket = {
    create = false
  }
}
```

To deploy it yourself, build the binary, then create a function with runtime
`provided.al2023`, handler `bootstrap` and architecture `x86_64`:

```sh
mkdir -p dist
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -C cmd/lambda -o ../../dist/bootstrap
cd dist && zip deployment.zip bootstrap
```

Point an EventBridge rule at it:

```json
{
  "source": ["aws.securityhub"],
  "detail-type": ["Findings Imported V2"]
}
```

To cut volume, filter by severity or product in the same pattern, for example
`"detail": {"findings": {"severity": ["Critical", "High"]}}`. Findings the
pattern drops never reach the rules, so keep anything a rule should close.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `APP_AUTO_CLOSE_RULES` | | Rules as a JSON array, or a JSON string that holds one. |
| `APP_AUTO_CLOSE_RULES_S3_BUCKET` | | Bucket to load more rules from. |
| `APP_AUTO_CLOSE_RULES_S3_PREFIX` | `rules/` | Key prefix for rule files in that bucket. |
| `APP_SLACK_TOKEN` | | Slack bot token with `chat:write`, or the ARN of an SSM parameter that holds it. Set it and the channel to turn on Slack. |
| `APP_SLACK_CHANNEL` | | Slack channel ID. |
| `APP_AWS_CONSOLE_URL` | `https://console.aws.amazon.com` | Base URL for console links. |
| `APP_AWS_ACCESS_PORTAL_URL` | | AWS access portal URL. With a role name, console links sign in through the portal. |
| `APP_AWS_ACCESS_ROLE_NAME` | | Role to sign in with through the portal. |
| `APP_AWS_SECURITYHUBV2_REGION` | finding's region | Region of the Security Hub v2 console to link to. |
| `APP_DEBUG_ENABLED` | `false` | Log each event and how it was handled. |

Rules from the variable come first, then rules from S3 in key order. The bucket
is read once per Lambda container: every `.json` object under the prefix holds
one rule or an array of rules, and every invocation fails if it finds none.

## Rules

```json
[
  {
    "name": "auto-close-github-runners",
    "enabled": true,
    "filters": {
      "finding_types": ["Execution:Runtime/NewBinaryExecuted"],
      "resource_tags": [{"name": "component-type", "value": "github-action-runners"}]
    },
    "action": {
      "status_id": 5,
      "comment": "Auto-archived: expected CI/CD behavior"
    },
    "skip_notification": true
  }
]
```

| Field | Description |
| --- | --- |
| `name` | Name shown in logs. |
| `enabled` | The rule is skipped unless this is `true`. |
| `filters` | Conditions the finding must meet; see below. |
| `action.status_id` | Status to set, from the table below. |
| `action.comment` | Comment to add to the finding. |
| `skip_notification` | Don't post matched findings to Slack. |

Every filter set must match. A filter matches if any of its values does,
except `resource_tags`, which needs one resource with all of its tags.

| Filter | Matches | Example |
| --- | --- | --- |
| `finding_types` | `finding_info.types` | `["Execution:Runtime/NewBinaryExecuted"]` |
| `severity` | `severity` | `["Critical", "High"]` |
| `product_name` | `metadata.product.name` | `["GuardDuty", "Inspector"]` |
| `resource_types` | a resource's `type` | `["AWS::EC2::Instance"]` |
| `resource_tags` | a resource's `tags` | `[{"name": "Environment", "value": "dev"}]` |
| `accounts` | `cloud.account.uid` | `["123456789012"]` |
| `regions` | `cloud.region` | `["us-east-1"]` |

Status IDs follow
[OCSF 1.6.0](https://schema.ocsf.io/1.6.0/classes/detection_finding):

| ID | Status | Use for |
| --- | --- | --- |
| 0 | Unknown | |
| 1 | New | |
| 2 | In Progress | |
| 3 | Suppressed | Benign findings and false positives |
| 4 | Resolved | Remediated findings |
| 5 | Archived | Expected behavior |
| 6 | Deleted | Findings created in error |
| 99 | Other | |

[examples/github-actions-runner-example.md](examples/github-actions-runner-example.md)
walks through one rule from start to end.

## Permissions

The role needs `AWSLambdaBasicExecutionRole` plus:

```json
{
  "Effect": "Allow",
  "Action": ["securityhub:BatchUpdateFindingsV2"],
  "Resource": "*"
}
```

For S3 rules, add `s3:ListBucket` on the bucket and `s3:GetObject` on its
objects.

For a token in SSM, add `ssm:GetParameter` on the parameter, plus `kms:Decrypt`
on its key if that is a customer managed key.

## Development

```sh
make test                 # unit tests
make test-verify          # integration tests
make test-verify-verbose  # integration tests with request logs
go vet ./... && gofmt -l .
```

The integration tests run the app against mock Security Hub and Slack APIs on
`localhost`, using the scenarios in
[fixtures/scenarios.json](fixtures/scenarios.json); they need no credentials.
Run one with `go run ./cmd/verify -filter <name>`. See
[cmd/verify/README.md](cmd/verify/README.md) for details.

To replay the findings in `fixtures/samples.json` through real APIs, copy
`.env.example` to `.env`, fill it in, and run `make debug` from the repository
root. Auto-close calls need AWS credentials.

## License

Apache-2.0. See [LICENSE](LICENSE).
