package aws

import (
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
)

// A rule's conditions all have to hold, and the values of one condition are
// alternatives. What is kept says which is which: one entry for each
// condition, its values joined with OR. (AWS repeats a condition's values in
// Values and in the field's own config: they are one list.)
func TestRuleConditionsKeepWhatIsOrAndWhatIsAnd(t *testing.T) {
	got := ruleConditions([]elbtypes.RuleCondition{
		{Field: aws.String("path-pattern"), Values: []string{"/api", "/api/*"},
			PathPatternConfig: &elbtypes.PathPatternConditionConfig{Values: []string{"/api/*", "/api"}}},
		{Field: aws.String("host-header"), HostHeaderConfig: &elbtypes.HostHeaderConditionConfig{Values: []string{"shop.example.com"}, RegexValues: []string{"^b[0-9]+\\.example\\.com$"}}},
		{Field: aws.String("http-header"), HttpHeaderConfig: &elbtypes.HttpHeaderConditionConfig{HttpHeaderName: aws.String("X-Tier"), Values: []string{"gold", "beta"}}},
		{Field: aws.String("http-header"), HttpHeaderConfig: &elbtypes.HttpHeaderConditionConfig{HttpHeaderName: aws.String("X-Tier"), Values: []string{"internal"}}},
		{Field: aws.String("query-string"), QueryStringConfig: &elbtypes.QueryStringConditionConfig{Values: []elbtypes.QueryStringKeyValuePair{
			{Key: aws.String("v"), Value: aws.String("2")}, {Value: aws.String("debug")}}}},
		{Field: aws.String("http-request-method"), HttpRequestMethodConfig: &elbtypes.HttpRequestMethodConditionConfig{Values: []string{"POST", "GET"}}},
		{Field: aws.String("source-ip"), SourceIpConfig: &elbtypes.SourceIpConditionConfig{Values: []string{"192.0.2.0/24"}}},
	})
	want := []string{
		"host-header=shop.example.com OR ~^b[0-9]+\\.example\\.com$",
		// Two conditions on one header are two entries: both have to hold.
		"http-header:X-Tier=beta OR gold",
		"http-header:X-Tier=internal",
		"http-request-method=GET OR POST",
		"path-pattern=/api OR /api/*",
		"query-string=debug OR v=2",
		"source-ip=192.0.2.0/24",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("conditions:\n got %q\nwant %q", got, want)
	}
	// The order AWS lists conditions and values in does not matter.
	again := ruleConditions([]elbtypes.RuleCondition{
		{Field: aws.String("path-pattern"), Values: []string{"/api/*", "/api"}},
	})
	if !reflect.DeepEqual(again, []string{"path-pattern=/api OR /api/*"}) {
		t.Errorf("one condition with two values: %q", again)
	}
}
