package app

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/cockroachdb/errors"
)

// resolveSlackToken returns token as is, or the decrypted value of the ssm
// parameter it names, read in the parameter's own region.
func resolveSlackToken(ctx context.Context, awsCfg aws.Config, token string) (string, error) {
	if !isSSMARN(token) {
		return token, nil
	}

	region, err := ssmParameterRegion(token)
	if err != nil {
		return "", err
	}

	client := ssm.NewFromConfig(awsCfg, func(o *ssm.Options) {
		o.Region = region
	})

	out, err := client.GetParameter(ctx, &ssm.GetParameterInput{
		Name:           aws.String(token),
		WithDecryption: aws.Bool(true),
	})
	if err != nil {
		return "", errors.Wrapf(err, "failed to get ssm parameter %s", token)
	}
	if out.Parameter == nil || aws.ToString(out.Parameter.Value) == "" {
		return "", errors.Newf("ssm parameter %s has no value", token)
	}

	return *out.Parameter.Value, nil
}

func isSSMARN(s string) bool {
	parts := strings.SplitN(s, ":", 4)
	return len(parts) == 4 && parts[0] == "arn" && parts[2] == "ssm"
}

func ssmParameterRegion(s string) (string, error) {
	a, err := arn.Parse(s)
	if err != nil {
		return "", errors.Wrapf(err, "invalid ssm parameter arn %q", s)
	}
	if a.Service != "ssm" || a.Region == "" || a.AccountID == "" || !strings.HasPrefix(a.Resource, "parameter/") {
		return "", errors.Newf("invalid ssm parameter arn %q", s)
	}
	return a.Region, nil
}
