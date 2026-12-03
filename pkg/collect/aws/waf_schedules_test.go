package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	ebtypes "github.com/aws/aws-sdk-go-v2/service/eventbridge/types"
	"github.com/aws/aws-sdk-go-v2/service/scheduler"
	schtypes "github.com/aws/aws-sdk-go-v2/service/scheduler/types"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	waftypes "github.com/aws/aws-sdk-go-v2/service/wafv2/types"

	"github.com/brioly/brioly/pkg/collect"
	"github.com/brioly/brioly/pkg/facts"
)

const (
	aclARN       = "arn:aws:wafv2:ap-northeast-2:111122223333:regional/webacl/edge/1"
	globalACLARN = "arn:aws:wafv2:us-east-1:111122223333:global/webacl/main/1"
	ruleARN      = "arn:aws:events:ap-northeast-2:111122223333:rule/nightly-report"
	scheduleARN  = "arn:aws:scheduler:ap-northeast-2:111122223333:schedule/default/hourly-sync"
	reportFamily = "arn:aws:ecs:ap-northeast-2:111122223333:task-definition/report"
	// What a rule matches and what a target is given must never be stored.
	wafSecret    = "x-internal-token-value"
	inputSecret  = "override-env-value"
	blockedRange = "198.51.100.0/24"
)

// ---- WAF ----

type fakeWAF struct {
	WAFAPI
	arn      string
	g        gen
	fail     error // of GetWebACL
	failList error // of ListResourcesForWebACL
}

func (f fakeWAF) ListWebACLs(_ context.Context, in *wafv2.ListWebACLsInput, _ ...func(*wafv2.Options)) (*wafv2.ListWebACLsOutput, error) {
	if in.NextMarker != nil {
		return &wafv2.ListWebACLsOutput{NextMarker: aws.String("again")}, nil // a marker and nothing listed ends it
	}
	return &wafv2.ListWebACLsOutput{NextMarker: aws.String("more"), WebACLs: []waftypes.WebACLSummary{{ARN: aws.String(f.arn), Name: aws.String("edge"),
		Id: aws.String("1"), LockToken: aws.String("lock-" + f.g.s())}}}, nil
}

func (f fakeWAF) GetWebACL(context.Context, *wafv2.GetWebACLInput, ...func(*wafv2.Options)) (*wafv2.GetWebACLOutput, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	return &wafv2.GetWebACLOutput{LockToken: aws.String("lock-" + f.g.s()), WebACL: &waftypes.WebACL{ARN: aws.String(f.arn), Name: aws.String("edge"),
		DefaultAction: &waftypes.DefaultAction{Allow: &waftypes.AllowAction{}}, Capacity: int64(f.g),
		CustomResponseBodies: map[string]waftypes.CustomResponseBody{"blocked": {Content: aws.String(wafSecret)}},
		TokenDomains:         []string{"internal.acme.com"},
		Rules: []waftypes.Rule{
			{Name: aws.String("common"), Priority: 1, OverrideAction: &waftypes.OverrideAction{None: &waftypes.NoneAction{}},
				Statement: &waftypes.Statement{ManagedRuleGroupStatement: &waftypes.ManagedRuleGroupStatement{VendorName: aws.String("AWS"), Name: aws.String("AWSManagedRulesCommonRuleSet")}}},
			{Name: aws.String("bots"), Priority: 2, OverrideAction: &waftypes.OverrideAction{Count: &waftypes.CountAction{}},
				Statement: &waftypes.Statement{ManagedRuleGroupStatement: &waftypes.ManagedRuleGroupStatement{VendorName: aws.String("AWS"), Name: aws.String("AWSManagedRulesBotControlRuleSet")}}},
			{Name: aws.String("per-ip"), Priority: 3, Action: &waftypes.RuleAction{Block: &waftypes.BlockAction{}},
				Statement: &waftypes.Statement{RateBasedStatement: &waftypes.RateBasedStatement{Limit: aws.Int64(1000)}}},
			{Name: aws.String("internal-header"), Priority: 4, Action: &waftypes.RuleAction{Allow: &waftypes.AllowAction{}},
				Statement: &waftypes.Statement{ByteMatchStatement: &waftypes.ByteMatchStatement{SearchString: []byte(wafSecret)}}},
			{Name: aws.String("blocked-ranges"), Priority: 5, Action: &waftypes.RuleAction{Block: &waftypes.BlockAction{}},
				Statement: &waftypes.Statement{IPSetReferenceStatement: &waftypes.IPSetReferenceStatement{ARN: aws.String("arn:aws:wafv2:::ipset/" + blockedRange)}}},
		}}}, nil
}

func (f fakeWAF) ListResourcesForWebACL(_ context.Context, in *wafv2.ListResourcesForWebACLInput, _ ...func(*wafv2.Options)) (*wafv2.ListResourcesForWebACLOutput, error) {
	if f.failList != nil {
		return nil, f.failList
	}
	if in.ResourceType == waftypes.ResourceTypeApiGateway {
		return &wafv2.ListResourcesForWebACLOutput{ResourceArns: []string{"arn:aws:apigateway:ap-northeast-2::/restapis/abc123/stages/prod"}}, nil
	}
	return &wafv2.ListResourcesForWebACLOutput{ResourceArns: []string{lbARN}}, nil
}

type deniedWAF struct{ WAFAPI }

func (deniedWAF) ListWebACLs(context.Context, *wafv2.ListWebACLsInput, ...func(*wafv2.Options)) (*wafv2.ListWebACLsOutput, error) {
	return nil, code("AccessDeniedException")
}

func TestWebACLs(t *testing.T) {
	res := regional(Clients{WAF: fakeWAF{arn: aclARN, g: 1}})
	fs, es := index(res)
	acl, ok := fs[facts.AWSID(aclARN)]
	if !ok {
		t.Fatal("no web ACL fact")
	}
	if u := facts.Undeclared(acl); len(u) > 0 {
		t.Errorf("undeclared attributes %v", u)
	}
	if got := fmt.Sprint(acl.Attributes["managed_rule_groups"]); got != "[AWS/AWSManagedRulesBotControlRuleSet (count only) AWS/AWSManagedRulesCommonRuleSet]" {
		t.Errorf("managed rule groups = %s", got)
	}
	if got := fmt.Sprint(acl.Attributes["rules"]); got != "[blocked-ranges (block) internal-header (allow) per-ip (rate limit, block)]" {
		t.Errorf("rules = %s", got)
	}
	if acl.Attributes["default_action"] != "allow" || acl.Attributes["scope"] != "regional" {
		t.Errorf("attributes = %v", acl.Attributes)
	}
	for _, want := range []string{
		facts.AWSID(lbARN) + " -uses-> " + acl.ID,
		facts.AWSID("arn:aws:apigateway:ap-northeast-2::/restapis/abc123") + " -uses-> " + acl.ID,
	} {
		if !es[want] {
			t.Errorf("missing edge %s", want)
		}
	}
	if c := coverageOf(res, "aws.wafv2.web_acl"); c.Status != facts.CoverageComplete {
		t.Errorf("coverage = %+v", c)
	}
	// It is on one stage of the API, and that is kept.
	if got := fmt.Sprint(acl.Attributes["api_stages"]); got != "[abc123/prod]" {
		t.Errorf("api_stages = %s", got)
	}
	// What it stands in front of was refused: said once on the web ACL,
	// with no claim about stages, and no link.
	refusedList := regional(Clients{WAF: fakeWAF{arn: aclARN, g: 1, failList: code("AccessDeniedException")}})
	rfs, res2 := index(refusedList)
	if got := rfs[facts.AWSID(aclARN)]; fmt.Sprint(got.Attributes["unread"]) != "[resources]" || got.Attributes["api_stages"] != nil || res2[facts.AWSID(lbARN)+" -uses-> "+got.ID] {
		t.Errorf("refused resources: %v", got.Attributes)
	}
	// What a rule matches, a response body, a token domain: none of it.
	raw, _ := json.Marshal(res)
	for _, never := range []string{wafSecret, blockedRange, "internal.acme.com", "lock-1"} {
		if strings.Contains(string(raw), never) {
			t.Errorf("the result holds %q", never)
		}
	}

	// CloudFront's: read once per account, and the distribution names it.
	g := global(GlobalClients{CloudFront: fakeCloudFront{g: 1}, WAF: fakeWAF{arn: globalACLARN, g: 1}})
	gfs, ges := index(g)
	if gfs[facts.AWSID(globalACLARN)].Attributes["scope"] != "cloudfront" || !ges[facts.AWSID(distARN)+" -uses-> "+facts.AWSID(globalACLARN)] {
		t.Errorf("the distribution's web ACL: %v", gfs[facts.AWSID(globalACLARN)].Attributes)
	}
	if c := coverageOf(g, "aws.wafv2.web_acl"); c.Status != facts.CoverageComplete || c.Region != "" {
		t.Errorf("coverage = %+v", c)
	}

	// Refused for this one web ACL: it says so itself and the kind is complete.
	res = regional(Clients{WAF: fakeWAF{arn: aclARN, g: 1, fail: code("AccessDeniedException")}})
	fs, _ = index(res)
	acl = fs[facts.AWSID(aclARN)]
	if fmt.Sprint(acl.Attributes["unread"]) != "[rules]" || coverageOf(res, "aws.wafv2.web_acl").Status != facts.CoverageComplete {
		t.Errorf("refused rules: %v, %+v", acl.Attributes, coverageOf(res, "aws.wafv2.web_acl"))
	}
	if _, set := acl.Attributes["managed_rule_groups"]; set {
		t.Error("an unread web ACL says it has no managed rule groups")
	}
	// Any other failure: partial. Deleted meanwhile: not there.
	res = regional(Clients{WAF: fakeWAF{arn: aclARN, g: 1, fail: code("WAFInternalErrorException")}})
	if c := coverageOf(res, "aws.wafv2.web_acl"); c.Status != facts.CoveragePartial {
		t.Errorf("coverage after a failure = %+v", c)
	}
	res = regional(Clients{WAF: fakeWAF{arn: aclARN, g: 1, fail: code("WAFNonexistentItemException")}})
	if fs, _ = index(res); len(fs[facts.AWSID(aclARN)].ID) != 0 || coverageOf(res, "aws.wafv2.web_acl").Status != facts.CoverageComplete {
		t.Errorf("a web ACL deleted after the listing: %+v", coverageOf(res, "aws.wafv2.web_acl"))
	}
}

// ---- Scheduled tasks ----

type fakeEvents struct {
	EventsAPI
	revision int32
}

func (fakeEvents) ListRuleNamesByTarget(_ context.Context, in *eventbridge.ListRuleNamesByTargetInput, _ ...func(*eventbridge.Options)) (*eventbridge.ListRuleNamesByTargetOutput, error) {
	if aws.ToString(in.TargetArn) != clusterARN {
		return nil, fmt.Errorf("asked for the rules of %s", aws.ToString(in.TargetArn))
	}
	return &eventbridge.ListRuleNamesByTargetOutput{RuleNames: []string{"nightly-report"}}, nil
}

func (fakeEvents) DescribeRule(context.Context, *eventbridge.DescribeRuleInput, ...func(*eventbridge.Options)) (*eventbridge.DescribeRuleOutput, error) {
	return &eventbridge.DescribeRuleOutput{Arn: aws.String(ruleARN), Name: aws.String("nightly-report"), ScheduleExpression: aws.String("cron(0 18 * * ? *)"),
		State: ebtypes.RuleStateEnabled, Description: aws.String("made by " + inputSecret)}, nil
}

func (f fakeEvents) ListTargetsByRule(context.Context, *eventbridge.ListTargetsByRuleInput, ...func(*eventbridge.Options)) (*eventbridge.ListTargetsByRuleOutput, error) {
	return &eventbridge.ListTargetsByRuleOutput{Targets: []ebtypes.Target{
		{Id: aws.String("report"), Arn: aws.String(clusterARN), RoleArn: aws.String("arn:aws:iam::111122223333:role/events-run-task"),
			Input: aws.String(`{"containerOverrides":[{"name":"report","environment":[{"name":"TOKEN","value":"` + inputSecret + `"}]}]}`),
			EcsParameters: &ebtypes.EcsParameters{TaskDefinitionArn: aws.String(reportFamily + ":" + itoa(f.revision)), LaunchType: ebtypes.LaunchTypeFargate, TaskCount: aws.Int32(1),
				NetworkConfiguration: &ebtypes.NetworkConfiguration{AwsvpcConfiguration: &ebtypes.AwsVpcConfiguration{Subnets: []string{"sub-priv"}, SecurityGroups: []string{"sg-app"}}}}},
		{Id: aws.String("notify"), Arn: aws.String("arn:aws:sns:ap-northeast-2:111122223333:alerts"), Input: aws.String(inputSecret)},
	}}, nil
}

type fakeScheduler struct {
	SchedulerAPI
	asked *[]string
}

func (fakeScheduler) ListSchedules(context.Context, *scheduler.ListSchedulesInput, ...func(*scheduler.Options)) (*scheduler.ListSchedulesOutput, error) {
	return &scheduler.ListSchedulesOutput{Schedules: []schtypes.ScheduleSummary{
		{Name: aws.String("hourly-sync"), GroupName: aws.String("default"), Target: &schtypes.TargetSummary{Arn: aws.String(clusterARN)}},
		{Name: aws.String("one-off-migration"), GroupName: aws.String("default"), Target: &schtypes.TargetSummary{Arn: aws.String(clusterARN)}},
		{Name: aws.String("invoke-fn"), GroupName: aws.String("default"), Target: &schtypes.TargetSummary{Arn: aws.String("arn:aws:lambda:ap-northeast-2:111122223333:function:fn")}},
	}}, nil
}

func (f fakeScheduler) GetSchedule(_ context.Context, in *scheduler.GetScheduleInput, _ ...func(*scheduler.Options)) (*scheduler.GetScheduleOutput, error) {
	if f.asked != nil {
		*f.asked = append(*f.asked, aws.ToString(in.Name))
	}
	out := &scheduler.GetScheduleOutput{Arn: aws.String(strings.Replace(scheduleARN, "hourly-sync", aws.ToString(in.Name), 1)), Name: in.Name, GroupName: in.GroupName,
		ScheduleExpression: aws.String("rate(1 hour)"), ScheduleExpressionTimezone: aws.String("Asia/Seoul"), State: schtypes.ScheduleStateDisabled,
		Target: &schtypes.Target{Arn: aws.String(clusterARN), RoleArn: aws.String("arn:aws:iam::111122223333:role/scheduler-run-task"), Input: aws.String(inputSecret),
			// The family alone: whatever its latest revision is.
			EcsParameters: &schtypes.EcsParameters{TaskDefinitionArn: aws.String(reportFamily), LaunchType: schtypes.LaunchTypeFargate, TaskCount: aws.Int32(2)}}}
	if aws.ToString(in.Name) == "one-off-migration" {
		out.ScheduleExpression = aws.String("at(2026-12-24T03:00:00)")
	}
	return out, nil
}

// scheduledECS answers for the "report" family as well, which no service uses.
type scheduledECS struct {
	fakeECS
	asked *[]string
}

func (f scheduledECS) DescribeTaskDefinition(ctx context.Context, in *ecs.DescribeTaskDefinitionInput, o ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
	if f.asked != nil {
		*f.asked = append(*f.asked, aws.ToString(in.TaskDefinition))
	}
	if !strings.Contains(aws.ToString(in.TaskDefinition), "report") {
		return f.fakeECS.DescribeTaskDefinition(ctx, in, o...)
	}
	return &ecs.DescribeTaskDefinitionOutput{TaskDefinition: &ecstypes.TaskDefinition{
		TaskDefinitionArn: aws.String(reportFamily + ":" + itoa(f.revision)), Family: aws.String("report"), Revision: f.revision,
		ContainerDefinitions: []ecstypes.ContainerDefinition{{Name: aws.String("report"), Image: aws.String("111122223333.dkr.ecr.ap-northeast-2.amazonaws.com/report:" + f.imageTag),
			Environment: []ecstypes.KeyValuePair{{Name: aws.String("FEATURE_SECRET"), Value: aws.String(envSecret)}}}},
	}}, nil
}

func runScheduled(revision int32, tag string, asked, described *[]string) collect.Result {
	return CollectRegion(context.Background(), Clients{
		EC2: fakeEC2{}, ASG: fakeASG{}, ELB: fakeELB{}, ECS: scheduledECS{fakeECS{revision: revision, imageTag: tag}, described}, RDS: fakeRDS{}, Lambda: deniedLambda{},
		Events: fakeEvents{revision: revision}, Scheduler: fakeScheduler{asked: asked},
	}, Account{ID: acct, Partition: "aws"}, region, time.Unix(0, 0))
}

func TestScheduledTasks(t *testing.T) {
	var asked, described []string
	res := runScheduled(4, "1.0.0", &asked, &described)
	fs, es := index(res)
	for _, f := range res.Facts {
		if u := facts.Undeclared(f); len(u) > 0 {
			t.Errorf("%s (%s) sets undeclared attributes %v", f.Name, f.Kind, u)
		}
	}
	rule, ok := fs[facts.AWSID(ruleARN)+":target/report"]
	sched, ok2 := fs[facts.AWSID(scheduleARN)]
	if !ok || !ok2 {
		t.Fatalf("scheduled tasks: rule %v, schedule %v", ok, ok2)
	}
	n := 0
	for _, f := range res.Facts {
		if f.Kind == "aws.ecs.scheduled_task" {
			n++
		}
	}
	// Not the rule's other target, not the schedule of a function, not the
	// schedule for one moment.
	if n != 2 {
		t.Errorf("%d scheduled tasks, want 2", n)
	}
	if fmt.Sprint(asked) != "[hourly-sync one-off-migration]" {
		t.Errorf("schedules read further: %v (only those of a cluster)", asked)
	}
	if rule.Attributes["schedule_expression"] != "cron(0 18 * * ? *)" || rule.Attributes["started_by"] != "eventbridge_rule" || rule.Attributes["trigger"] != "schedule" ||
		rule.Attributes["task_definition_family"] != "report" || rule.Attributes["launch_type"] != "FARGATE" {
		t.Errorf("the rule's task: %v", rule.Attributes)
	}
	if sched.Attributes["timezone"] != "Asia/Seoul" || sched.Attributes["state"] != "DISABLED" || sched.Attributes["task_count"] != 2 || sched.Attributes["started_by"] != "eventbridge_scheduler" {
		t.Errorf("the schedule's task: %v", sched.Attributes)
	}
	cluster, td := facts.AWSID(clusterARN), facts.AWSID(reportFamily)
	for _, want := range []string{
		cluster + " -contains-> " + rule.ID, cluster + " -contains-> " + sched.ID,
		rule.ID + " -uses-> " + td, sched.ID + " -uses-> " + td,
		facts.AWSID("arn:aws:ec2:ap-northeast-2:111122223333:security-group/sg-app") + " -attached_to-> " + rule.ID,
	} {
		if !es[want] {
			t.Errorf("missing edge %s", want)
		}
	}
	// The role EventBridge starts the task with is not the task's.
	if es[rule.ID+" -uses-> "+facts.AWSID("arn:aws:iam::111122223333:role/events-run-task")] {
		t.Error("the role that starts the task is linked as if the task ran as it")
	}
	// The task definition no service uses is read, once, at the revision
	// the rule names.
	if fs[td].Kind != "aws.ecs.task_definition" || fmt.Sprint(described) != fmt.Sprintf("[%s:4 %s:4]", tdFamily, reportFamily) {
		t.Errorf("task definitions described: %v", described)
	}
	if c := coverageOf(res, "aws.ecs.scheduled_task"); c.Status != facts.CoverageComplete {
		t.Errorf("coverage = %+v", c)
	}
	// A target's input, a rule's description, an environment value: none.
	raw, _ := json.Marshal(res)
	for _, never := range []string{inputSecret, envSecret, "containerOverrides"} {
		if strings.Contains(string(raw), never) {
			t.Errorf("the result holds %q", never)
		}
	}

	// A deployment (a new revision, a new image tag) changes no hash.
	hashes := func(res collect.Result) map[string]string {
		s := facts.Snapshot{Facts: res.Facts, Edges: res.Edges}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, f := range s.Facts {
			out[f.ID] = f.StructuralHash + f.DetailHash
		}
		for _, e := range s.Edges {
			out[e.ID] = e.Hash
		}
		return out
	}
	before, after := hashes(res), hashes(runScheduled(5, "1.1.0", nil, nil))
	if len(before) != len(after) {
		t.Fatalf("%d hashes before a deployment, %d after", len(before), len(after))
	}
	for id, h := range before {
		if after[id] != h {
			t.Errorf("a deployment changed %s", id)
		}
	}
}

// A role made before these were read: each new kind is denied and what
// else was read is as it was.
type deniedEvents struct{ EventsAPI }

func (deniedEvents) ListRuleNamesByTarget(context.Context, *eventbridge.ListRuleNamesByTargetInput, ...func(*eventbridge.Options)) (*eventbridge.ListRuleNamesByTargetOutput, error) {
	return nil, code("AccessDeniedException")
}

type deniedScheduler struct{ SchedulerAPI }

func (deniedScheduler) ListSchedules(context.Context, *scheduler.ListSchedulesInput, ...func(*scheduler.Options)) (*scheduler.ListSchedulesOutput, error) {
	return nil, code("AccessDeniedException")
}

// One of the two is refused, or a rule names a task definition that was
// deregistered: what was read is kept and nothing is called complete that
// is not.
type goneReportECS struct{ scheduledECS }

func (f goneReportECS) DescribeTaskDefinition(ctx context.Context, in *ecs.DescribeTaskDefinitionInput, o ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
	if strings.Contains(aws.ToString(in.TaskDefinition), "report") {
		return nil, code("ClientException")
	}
	return f.scheduledECS.DescribeTaskDefinition(ctx, in, o...)
}

func TestScheduledTasksReadInPart(t *testing.T) {
	base := Clients{EC2: fakeEC2{}, ASG: fakeASG{}, ELB: fakeELB{}, ECS: scheduledECS{fakeECS{revision: 4, imageTag: "1"}, nil}, RDS: fakeRDS{}, Lambda: deniedLambda{}}
	collectWith := func(c Clients) collect.Result {
		return CollectRegion(context.Background(), c, Account{ID: acct, Partition: "aws"}, region, time.Unix(0, 0))
	}
	c := base
	c.Events, c.Scheduler = fakeEvents{revision: 4}, deniedScheduler{}
	res := collectWith(c)
	fs, _ := index(res)
	if _, ok := fs[facts.AWSID(ruleARN)+":target/report"]; !ok || coverageOf(res, "aws.ecs.scheduled_task").Status != facts.CoveragePartial {
		t.Errorf("rules read, schedules refused: %+v", coverageOf(res, "aws.ecs.scheduled_task"))
	}
	if coverageOf(res, "aws.ecs.task_definition").Status != facts.CoverageComplete {
		t.Errorf("task definitions: %+v", coverageOf(res, "aws.ecs.task_definition"))
	}

	c = base
	c.ECS, c.Events, c.Scheduler = goneReportECS{scheduledECS{fakeECS{revision: 4, imageTag: "1"}, nil}}, fakeEvents{revision: 4}, fakeScheduler{}
	res = collectWith(c)
	fs, _ = index(res)
	if _, read := fs[facts.AWSID(reportFamily)]; read || coverageOf(res, "aws.ecs.task_definition").Status != facts.CoverageComplete ||
		coverageOf(res, "aws.ecs.scheduled_task").Status != facts.CoverageComplete || fs[facts.AWSID(scheduleARN)].Attributes["task_definition_family"] != "report" {
		t.Errorf("a deregistered task definition: %+v, %+v", coverageOf(res, "aws.ecs.task_definition"), coverageOf(res, "aws.ecs.scheduled_task"))
	}
}

func TestARoleWithoutWAFAndSchedules(t *testing.T) {
	old := run(t, 4, "1.0.0")
	res := CollectRegion(context.Background(), Clients{
		EC2: fakeEC2{}, ASG: fakeASG{}, ELB: fakeELB{}, ECS: fakeECS{revision: 4, imageTag: "1.0.0"}, RDS: fakeRDS{}, Lambda: deniedLambda{},
		WAF: deniedWAF{}, Events: deniedEvents{}, Scheduler: deniedScheduler{},
	}, Account{ID: acct, Partition: "aws"}, region, time.Unix(0, 0))
	if len(res.Facts) != len(old.Facts) || len(res.Edges) != len(old.Edges) {
		t.Errorf("denied new services changed what else was read: %d facts, %d edges; want %d, %d", len(res.Facts), len(res.Edges), len(old.Facts), len(old.Edges))
	}
	for kind, want := range map[string]string{
		"aws.wafv2.web_acl": facts.CoverageDenied, "aws.ecs.scheduled_task": facts.CoverageDenied,
		"aws.ecs.service": facts.CoverageComplete, "aws.ecs.task_definition": facts.CoverageComplete, "aws.elbv2.load_balancer": facts.CoverageComplete,
	} {
		if c := coverageOf(res, kind); c.Status != want {
			t.Errorf("coverage of %s = %q, want %q", kind, c.Status, want)
		}
	}
	g := global(GlobalClients{CloudFront: fakeCloudFront{g: 1}, WAF: deniedWAF{}})
	if c := coverageOf(g, "aws.wafv2.web_acl"); c.Status != facts.CoverageDenied {
		t.Errorf("CloudFront's web ACLs: %+v", c)
	}
	if c := coverageOf(g, "aws.cloudfront.distribution"); c.Status != facts.CoverageComplete {
		t.Errorf("distributions: %+v", c)
	}
}
