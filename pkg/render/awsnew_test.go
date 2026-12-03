package render

import (
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
)

// Fargate profiles, scheduled tasks and web ACLs in the documents, and
// what is said about a web ACL when the web ACLs were not read.
func TestFargateScheduledTasksAndWebACLs(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	mk := func(id, kind string, attrs map[string]any) facts.Fact {
		f := facts.NewObserved("aws:"+id, kind, id, src, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	obs := facts.Derivation{Type: facts.Observed}
	edge := func(typ, from, to string) facts.Edge { return facts.NewEdge(typ, "aws:"+from, "aws:"+to, obs, nil) }
	build := func(withACL bool, coverage string) (*facts.Snapshot, string, string) {
		s := &facts.Snapshot{Facts: []facts.Fact{
			mk("alb", "aws.elbv2.load_balancer", map[string]any{"scheme": "internet-facing", "type": "application"}),
			mk("nlb", "aws.elbv2.load_balancer", map[string]any{"scheme": "internet-facing", "type": "network"}),
			mk("eks", "aws.eks.cluster", map[string]any{"version": "1.37"}),
			mk("fp", "aws.eks.fargate_profile", map[string]any{"cluster": "eks", "selectors": []string{"batch (tier=job)", "default"}}),
			mk("ecs", "aws.ecs.cluster", nil),
			mk("nightly", "aws.ecs.scheduled_task", map[string]any{"started_by": "eventbridge_rule", "trigger": "schedule", "schedule_expression": "cron(0 18 * * ? *)",
				"state": "DISABLED", "launch_type": "FARGATE", "task_definition_family": "report"}),
			mk("report", "aws.ecs.task_definition", map[string]any{"containers": []any{map[string]any{"name": "report", "image": "repo/report"}}}),
			mk("on-upload", "aws.ecs.scheduled_task", map[string]any{"started_by": "eventbridge_rule", "trigger": "event", "state": "ENABLED", "task_definition_family": "elsewhere"}),
		}, Edges: []facts.Edge{
			edge(facts.EdgeContains, "eks", "fp"), edge(facts.EdgeContains, "ecs", "nightly"), edge(facts.EdgeContains, "ecs", "on-upload"),
			edge(facts.EdgeUses, "nightly", "report"),
		}}
		if withACL {
			s.Facts = append(s.Facts, mk("edge-acl", "aws.wafv2.web_acl", map[string]any{"scope": "regional", "default_action": "allow",
				"managed_rule_groups": []string{"AWS/AWSManagedRulesCommonRuleSet"}, "rules": []string{"per-ip (rate limit, block)"}}))
			s.Edges = append(s.Edges, edge(facts.EdgeUses, "alb", "edge-acl"))
		}
		if coverage != "" {
			s.Coverage = append(s.Coverage, facts.Coverage{Connector: "aws", Scope: "1", Region: "r", Kind: "aws.wafv2.web_acl", Status: coverage})
		}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		components.Build(s, nil)
		g := newGraph(s)
		return s, Architecture(g, ""), Exposure(g, s)
	}

	s, arch, exposure := build(true, facts.CoverageComplete)
	for _, want := range []string{
		"  - Fargate profile **fp**: runs the pods of `batch (tier=job)`, `default` on Fargate, without nodes",
		"### ECS scheduled tasks",
		"| nightly | ecs | `cron(0 18 * * ? *)` (disabled) | EventBridge rule | FARGATE |",
		"| on-upload | ecs | on an event (the pattern is not kept) | EventBridge rule | — | task definition elsewhere (not read) |",
		"## Web application firewall (WAF)",
		"| edge-acl | this region | allow | AWS/AWSManagedRulesCommonRuleSet | per-ip (rate limit, block) | load balancer alb |",
	} {
		if !strings.Contains(arch, want) {
			t.Errorf("architecture.md lacks %q\n%s", want, arch)
		}
	}
	if !strings.Contains(exposure, "Load balancer **alb** (application), listening on nothing, behind web ACL **edge-acl**, sends traffic to") ||
		strings.Contains(exposure, "with no web ACL (WAF), sends") || strings.Contains(exposure, "has no web ACL") {
		t.Errorf("the exposure review with a web ACL:\n%s", exposure)
	}
	// A scheduled task is a workload of its own, with its task definition;
	// a Fargate profile is part of its cluster.
	roles := map[string]string{}
	for _, c := range s.Components {
		for _, m := range c.Members {
			roles[m] = c.Anchor
		}
	}
	if roles["aws:nightly"] != "aws:nightly" || roles["aws:report"] != "aws:nightly" || roles["aws:fp"] != "aws:eks" {
		t.Errorf("components: %v", roles)
	}

	// No web ACL, and the web ACLs were read: said, and a finding, for the
	// application load balancer only.
	_, _, exposure = build(false, facts.CoverageComplete)
	if !strings.Contains(exposure, "Load balancer **alb** (application), listening on nothing, with no web ACL (WAF), sends traffic to") ||
		strings.Count(exposure, "Internet-facing application load balancer has no web ACL (WAF) in front of it") == 0 ||
		strings.Contains(exposure, "**nlb** (network), listening on nothing, with") {
		t.Errorf("the exposure review without a web ACL:\n%s", exposure)
	}
	// A web ACL was read, but not what it stands in front of: "none" is
	// not known, and not said.
	s, _, _ = build(true, facts.CoverageComplete)
	for i := range s.Facts {
		if s.Facts[i].Kind == "aws.wafv2.web_acl" {
			s.Facts[i].Attributes["unread"] = []string{"resources"}
		}
	}
	s.Edges = s.Edges[:0]
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	if exposure = Exposure(newGraph(s), s); strings.Contains(exposure, "no web ACL") {
		t.Errorf("what the web ACL stands in front of was not read, and the review says the load balancer has none:\n%s", exposure)
	}
	// Not read (a role without the permission, or a snapshot made before
	// web ACLs were read): nothing is said either way.
	for _, coverage := range []string{facts.CoverageDenied, facts.CoveragePartial, ""} {
		if _, _, exposure = build(false, coverage); strings.Contains(exposure, "web ACL") {
			t.Errorf("web ACLs %q, and the exposure review speaks of one:\n%s", coverage, exposure)
		}
	}
}
