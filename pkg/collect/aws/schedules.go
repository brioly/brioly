package aws

import (
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/aws/aws-sdk-go-v2/service/scheduler"

	"github.com/brioly/brioly/pkg/facts"
)

// ---- ECS tasks started by a rule or a schedule ----

// scheduledTask is what a rule or a schedule says about the ECS task it
// starts, whichever of the two services it is written in.
type scheduledTask struct {
	id, arn, name string // the fact's ID, the ARN it is read from, its name
	by            string // "eventbridge_rule" or "eventbridge_scheduler"
	expression    string // "" for a rule that answers events
	timezone      string
	state         string
	group         string
	cluster       string // the cluster's ARN
	providers     []string
	taskDef       string // as written: with a revision, or the family alone
	launch        string
	platform      string
	publicIP      string
	count         int32
	subnets, sgs  []string
}

// collectScheduledTasks reads what starts tasks on the region's ECS
// clusters without a service: the EventBridge rules that have a cluster as
// a target, and the EventBridge Scheduler schedules that do. Tasks
// themselves are not read: one started by hand or by a schedule comes and
// goes, and what stays is the rule that starts it.
//
// The role a rule or a schedule starts the task with is EventBridge's own,
// not the task's, and is not linked. A rule on another event bus than the
// default one is not found (the documents say so).
//
// A rule is found by the cluster it targets (on the default event bus), so
// the targets of other rules are never asked for. A target's input (which
// can override a container's command and environment) is in the answer and
// is not kept, and neither is a rule's event pattern. A schedule for one
// moment ("at(...)") is not kept: it is gone once it has run.
//
// taskDefs gets the task definitions these name, to be described with
// those of the services.
func (s *scan) collectScheduledTasks(clusters map[string]string, taskDefs map[string]bool) (ruleErr, scheduleErr error) {
	if s.c.Events == nil || s.c.Scheduler == nil || len(clusters) == 0 {
		return nil, nil
	}
	var tasks []scheduledTask
	var firstError, schedError error
	arns := make([]string, 0, len(clusters))
	for a := range clusters {
		arns = append(arns, a)
	}
	sort.Strings(arns)

	// EventBridge rules, by the cluster they target.
	rules := map[string]bool{}
	for _, cluster := range arns {
		var token *string
		n := 0
		for {
			out, err := s.c.Events.ListRuleNamesByTarget(s.ctx, &eventbridge.ListRuleNamesByTargetInput{TargetArn: aws.String(cluster), NextToken: token})
			if err != nil {
				firstError = firstErr(firstError, err)
				break
			}
			for _, name := range out.RuleNames {
				rules[name] = true
			}
			if n += len(out.RuleNames); n > maxRulesPerCluster {
				firstError = firstErr(firstError, errLimit("rules that target one cluster", maxRulesPerCluster))
				break
			}
			if token = out.NextToken; aws.ToString(token) == "" || len(out.RuleNames) == 0 {
				break
			}
		}
	}
	for _, name := range sortedSet(rules) {
		rule, err := s.c.Events.DescribeRule(s.ctx, &eventbridge.DescribeRuleInput{Name: aws.String(name)})
		if err != nil {
			if !gone(err) {
				firstError = firstErr(firstError, err)
			}
			continue
		}
		var token *string
		for {
			out, err := s.c.Events.ListTargetsByRule(s.ctx, &eventbridge.ListTargetsByRuleInput{Rule: aws.String(name), NextToken: token})
			if err != nil {
				if !gone(err) {
					firstError = firstErr(firstError, err)
				}
				break
			}
			for _, t := range out.Targets {
				p := t.EcsParameters
				if p == nil || clusters[aws.ToString(t.Arn)] == "" {
					continue
				}
				st := scheduledTask{
					id: facts.AWSID(aws.ToString(rule.Arn)) + ":target/" + aws.ToString(t.Id), arn: aws.ToString(rule.Arn), name: name,
					by: "eventbridge_rule", expression: aws.ToString(rule.ScheduleExpression), state: string(rule.State),
					cluster: aws.ToString(t.Arn), taskDef: aws.ToString(p.TaskDefinitionArn), launch: string(p.LaunchType),
					platform: aws.ToString(p.PlatformVersion), count: aws.ToInt32(p.TaskCount),
				}
				for _, cp := range p.CapacityProviderStrategy {
					st.providers = append(st.providers, aws.ToString(cp.CapacityProvider))
				}
				if nc := p.NetworkConfiguration; nc != nil && nc.AwsvpcConfiguration != nil {
					st.subnets, st.sgs, st.publicIP = nc.AwsvpcConfiguration.Subnets, nc.AwsvpcConfiguration.SecurityGroups, string(nc.AwsvpcConfiguration.AssignPublicIp)
				}
				tasks = append(tasks, st)
			}
			if token = out.NextToken; aws.ToString(token) == "" || len(out.Targets) == 0 {
				break
			}
		}
	}

	// EventBridge Scheduler: the listing names each schedule's target, so
	// only those of a cluster are read further.
	type named struct{ group, name string }
	var schedules []named
	p := scheduler.NewListSchedulesPaginator(s.c.Scheduler, &scheduler.ListSchedulesInput{MaxResults: aws.Int32(100)})
	listed := 0
	for p.HasMorePages() {
		out, err := p.NextPage(s.ctx)
		if err != nil {
			schedError = firstErr(schedError, err)
			break
		}
		for _, sc := range out.Schedules {
			if sc.Target != nil && clusters[aws.ToString(sc.Target.Arn)] != "" {
				schedules = append(schedules, named{aws.ToString(sc.GroupName), aws.ToString(sc.Name)})
			}
		}
		if listed += len(out.Schedules); listed > maxSchedules {
			schedError = firstErr(schedError, errLimit("schedules", maxSchedules))
			break
		}
	}
	for _, n := range schedules {
		out, err := s.c.Scheduler.GetSchedule(s.ctx, &scheduler.GetScheduleInput{Name: aws.String(n.name), GroupName: aws.String(n.group)})
		if err != nil {
			if !gone(err) {
				schedError = firstErr(schedError, err)
			}
			continue
		}
		expr := aws.ToString(out.ScheduleExpression)
		t := out.Target
		if t == nil || t.EcsParameters == nil || strings.HasPrefix(expr, "at(") {
			continue
		}
		ep := t.EcsParameters
		st := scheduledTask{
			id: facts.AWSID(aws.ToString(out.Arn)), arn: aws.ToString(out.Arn), name: n.name, by: "eventbridge_scheduler",
			expression: expr, timezone: aws.ToString(out.ScheduleExpressionTimezone), state: string(out.State), group: n.group,
			cluster: aws.ToString(t.Arn), taskDef: aws.ToString(ep.TaskDefinitionArn), launch: string(ep.LaunchType),
			platform: aws.ToString(ep.PlatformVersion), count: aws.ToInt32(ep.TaskCount),
		}
		for _, cp := range ep.CapacityProviderStrategy {
			st.providers = append(st.providers, aws.ToString(cp.CapacityProvider))
		}
		if nc := ep.NetworkConfiguration; nc != nil && nc.AwsvpcConfiguration != nil {
			st.subnets, st.sgs, st.publicIP = nc.AwsvpcConfiguration.Subnets, nc.AwsvpcConfiguration.SecurityGroups, string(nc.AwsvpcConfiguration.AssignPublicIp)
		}
		tasks = append(tasks, st)
	}

	for _, st := range tasks {
		f := facts.NewObserved(st.id, "aws.ecs.scheduled_task", st.name, s.source(), facts.SourceRef{Type: facts.RefARN, Value: st.arn}, s.now)
		f.Attributes["started_by"] = st.by
		f.Attributes["trigger"] = "schedule"
		if st.expression == "" {
			f.Attributes["trigger"] = "event"
		}
		f.Attributes["schedule_expression"] = st.expression
		f.Attributes["timezone"] = st.timezone
		f.Attributes["state"] = st.state
		if st.launch == "" && len(st.providers) > 0 {
			st.launch = "capacity_provider:" + strings.Join(facts.SortedStrings(st.providers), ",")
		}
		f.Attributes["launch_type"] = st.launch
		f.Attributes["assign_public_ip"] = st.publicIP
		f.Attributes["subnet_ids"] = facts.SortedStrings(st.subnets)
		f.Attributes["security_group_ids"] = facts.SortedStrings(st.sgs)
		f.Attributes["group"] = st.group
		f.Attributes["platform_version"] = st.platform
		f.Attributes["task_count"] = int(max(st.count, 1))
		family := taskDefFamilyARN(st.taskDef)
		f.Attributes["task_definition_family"] = familyName(family)
		f.Volatile = map[string]any{"task_definition_revision": st.taskDef}
		s.add(f)
		s.edge(facts.EdgeContains, clusters[st.cluster], f.ID)
		s.placeInVPC(f.ID, st.subnets, st.sgs)
		// A task definition of another account or region is named, not read.
		if strings.HasPrefix(st.taskDef, "arn:"+s.acct.Partition+":ecs:"+s.region+":"+s.acct.ID+":task-definition/") {
			taskDefs[st.taskDef] = true
			s.edge(facts.EdgeUses, f.ID, facts.AWSID(family))
		}
	}
	return firstError, schedError
}
