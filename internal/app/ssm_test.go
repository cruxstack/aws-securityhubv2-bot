package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const testParamARN = "arn:aws:ssm:eu-west-1:123456789012:parameter/securityhub-bot/slack-token"

func TestIsSSMARN(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{testParamARN, true},
		{"arn:aws-us-gov:ssm:us-gov-west-1:123456789012:parameter/slack-token", true},
		{"arn:aws:ssm:", true},
		{"xoxb-123-456-abc", false},
		{"", false},
		{"arn:aws:secretsmanager:us-east-1:123456789012:secret:slack", false},
		{"arn:aws:s3:::bucket", false},
	}

	for _, tt := range tests {
		if got := isSSMARN(tt.input); got != tt.want {
			t.Errorf("isSSMARN(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestSSMParameterRegion(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{input: testParamARN, want: "eu-west-1"},
		{input: "arn:aws:ssm:us-east-1:123456789012:parameter/slack-token", want: "us-east-1"},
		{input: "arn:aws-cn:ssm:cn-north-1:123456789012:parameter/a/b/c", want: "cn-north-1"},
		{input: "arn:aws:ssm:", wantErr: true},
		{input: "arn:aws:ssm::123456789012:parameter/slack-token", wantErr: true},
		{input: "arn:aws:ssm:us-east-1::parameter/slack-token", wantErr: true},
		{input: "arn:aws:ssm:us-east-1:123456789012:document/slack-token", wantErr: true},
	}

	for _, tt := range tests {
		got, err := ssmParameterRegion(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ssmParameterRegion(%q) = %q, want error", tt.input, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ssmParameterRegion(%q) error: %v", tt.input, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ssmParameterRegion(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestResolveSlackToken_PlainToken(t *testing.T) {
	got, err := resolveSlackToken(context.Background(), aws.Config{}, "xoxb-plain")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "xoxb-plain" {
		t.Errorf("got %q, want %q", got, "xoxb-plain")
	}
}

func TestResolveSlackToken_InvalidARN(t *testing.T) {
	if _, err := resolveSlackToken(context.Background(), aws.Config{}, "arn:aws:ssm:us-east-1"); err == nil {
		t.Error("expected error for invalid arn")
	}
}

type ssmDoer struct {
	host string
	body map[string]any
	resp string
}

func (d *ssmDoer) Do(req *http.Request) (*http.Response, error) {
	d.host = req.URL.Host
	raw, _ := io.ReadAll(req.Body)
	_ = json.Unmarshal(raw, &d.body)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}},
		Body:       io.NopCloser(strings.NewReader(d.resp)),
	}, nil
}

func testAWSConfig(doer *ssmDoer) aws.Config {
	return aws.Config{
		Region:     "us-east-1",
		HTTPClient: doer,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "AKID", SecretAccessKey: "SECRET"}, nil
		}),
	}
}

func TestResolveSlackToken_SSMParameter(t *testing.T) {
	doer := &ssmDoer{resp: `{"Parameter":{"Name":"/securityhub-bot/slack-token","Value":"xoxb-from-ssm"}}`}

	got, err := resolveSlackToken(context.Background(), testAWSConfig(doer), testParamARN)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "xoxb-from-ssm" {
		t.Errorf("got %q, want %q", got, "xoxb-from-ssm")
	}
	if doer.host != "ssm.eu-west-1.amazonaws.com" {
		t.Errorf("request host = %q, want the arn's region", doer.host)
	}
	if doer.body["Name"] != testParamARN {
		t.Errorf("Name = %v, want %q", doer.body["Name"], testParamARN)
	}
	if doer.body["WithDecryption"] != true {
		t.Errorf("WithDecryption = %v, want true", doer.body["WithDecryption"])
	}
}

func TestResolveSlackToken_EmptyParameter(t *testing.T) {
	doer := &ssmDoer{resp: `{"Parameter":{"Name":"/securityhub-bot/slack-token","Value":""}}`}

	if _, err := resolveSlackToken(context.Background(), testAWSConfig(doer), testParamARN); err == nil {
		t.Error("expected error for empty parameter")
	}
}
