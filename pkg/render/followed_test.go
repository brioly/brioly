package render

import (
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
)

// A system as a cluster on EKS has it: a load balancer Kubernetes created
// for an Ingress, whose target groups hold pod addresses (not read), two
// workloads behind it, a database one of them was seen to use and a table
// it was only inferred to use.
func followedSnapshot(t *testing.T, change func(s *facts.Snapshot)) *facts.Snapshot {
	t.Helper()
	now := time.Unix(0, 0)
	mk := func(id, kind, connector string, attrs map[string]any) facts.Fact {
		f := facts.NewObserved(id, kind, id[strings.LastIndex(id, ":")+1:], facts.Source{Connector: connector, Scope: "1", Region: "r"},
			facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	obs := func(typ, from, to string) facts.Edge {
		return facts.NewEdge(typ, from, to, facts.Derivation{Type: facts.Observed}, nil)
	}
	s := &facts.Snapshot{Facts: []facts.Fact{
		mk("aws:cluster", "aws.eks.cluster", "aws", map[string]any{"version": "1.37"}),
		mk("aws:front", "aws.elbv2.load_balancer", "aws", map[string]any{"type": "application", "scheme": "internet-facing", "k8s_ingress": "acme/front"}),
		mk("aws:https", "aws.elbv2.listener", "aws", map[string]any{"protocol": "HTTPS", "port": 443, "default_action": "fixed-response"}),
		mk("aws:rule-api", "aws.elbv2.rule", "aws", map[string]any{"priority": "1", "conditions": []string{"host-header=acme.example", "path-pattern=/api OR /api/*"}, "action": "forward"}),
		mk("aws:rule-web", "aws.elbv2.rule", "aws", map[string]any{"priority": "2", "conditions": []string{"path-pattern=/*"}, "action": "forward"}),
		mk("aws:tg-api", "aws.elbv2.target_group", "aws", map[string]any{"protocol": "HTTP", "port": 8080, "target_type": "ip"}),
		mk("aws:tg-web", "aws.elbv2.target_group", "aws", map[string]any{"protocol": "HTTP", "port": 8080, "target_type": "ip"}),
		mk("k8s:front", "k8s.ingress", "kubernetes", map[string]any{"namespace": "acme", "ingress_class": "alb", "hosts": []string{}, "routes": []string{"*/ -> web:80", "*/api -> api:80"}}),
		mk("k8s:websvc", "k8s.service", "kubernetes", map[string]any{"namespace": "acme", "service_type": "ClusterIP"}),
		mk("k8s:apisvc", "k8s.service", "kubernetes", map[string]any{"namespace": "acme", "service_type": "ClusterIP"}),
		mk("k8s:web", "k8s.workload", "kubernetes", map[string]any{"workload_kind": "Deployment", "namespace": "acme"}),
		mk("k8s:api", "k8s.workload", "kubernetes", map[string]any{"workload_kind": "Deployment", "namespace": "acme"}),
		mk("aws:orders", "aws.rds.instance", "aws", map[string]any{"engine": "postgres"}),
		mk("aws:carts", "aws.dynamodb.table", "aws", nil),
		mk("aws:cdn", "aws.cloudfront.distribution", "aws", map[string]any{"enabled": true, "domain_name": "d1.cloudfront.example", "origins": []string{"elsewhere.example"}}),
	}, Edges: []facts.Edge{
		obs(facts.EdgeContains, "aws:front", "aws:https"),
		obs(facts.EdgeContains, "aws:https", "aws:rule-api"), obs(facts.EdgeContains, "aws:https", "aws:rule-web"),
		obs(facts.EdgeRoutesTo, "aws:rule-api", "aws:tg-api"), obs(facts.EdgeRoutesTo, "aws:rule-web", "aws:tg-web"),
		obs(facts.EdgeRoutesTo, "aws:front", "k8s:front"),
		obs(facts.EdgeRoutesTo, "k8s:front", "k8s:websvc"), obs(facts.EdgeRoutesTo, "k8s:front", "k8s:apisvc"),
		obs(facts.EdgeRoutesTo, "k8s:websvc", "k8s:web"), obs(facts.EdgeRoutesTo, "k8s:apisvc", "k8s:api"),
		obs(facts.EdgeRunsOn, "k8s:web", "aws:cluster"), obs(facts.EdgeRunsOn, "k8s:api", "aws:cluster"),
		obs(facts.EdgeDependsOn, "k8s:api", "aws:orders"),
		facts.NewEdge(facts.EdgeDependsOn, "k8s:api", "aws:carts",
			facts.Derivation{Type: facts.Inferred, Evidence: []string{"k8s:api", "aws:carts"}, Producer: components.ProducerTableName}, nil),
	}}
	if change != nil {
		change(s)
	}
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	return s
}

func lineWith(doc string, parts ...string) string {
next:
	for _, line := range strings.Split(doc, "\n") {
		for _, p := range parts {
			if !strings.Contains(line, p) {
				continue next
			}
		}
		return line
	}
	return ""
}

// What is behind a load balancer is one answer (graph.behind): the
// architecture document, the exposure review and the diagram give the same
// one. Before, the review followed only registered targets and said a load
// balancer whose targets are pod addresses "sends traffic to: nothing".
func TestEveryDocumentSaysTheSameAboutWhatALoadBalancerLeadsTo(t *testing.T) {
	s := followedSnapshot(t, nil)
	g := newGraph(s)
	diagram := Diagram(g)
	arch, exposure := Architecture(g, diagram), Exposure(g, s)

	behind := g.behind("aws:front")
	if len(behind) != 2 {
		t.Fatalf("behind the load balancer: %v", behind)
	}
	reach := lineWith(exposure, "- Load balancer **front**")
	entry := arch[strings.Index(arch, "## Entry points"):]
	for _, b := range behind {
		name := displayName(b.fact)
		if !strings.Contains(reach, "Deployment **"+name+"**") {
			t.Errorf("the exposure review does not say the load balancer leads to %s: %s", name, reach)
		}
		if !strings.Contains(entry, "Deployment `"+name+"`") {
			t.Errorf("architecture.md does not say the load balancer leads to %s:\n%s", name, entry)
		}
		if !strings.Contains(diagram, nodeID("aws:front")+" --> "+nodeID(b.fact.ID)) {
			t.Errorf("the diagram draws no line from the load balancer to %s:\n%s", name, diagram)
		}
	}
	if strings.Contains(reach, "nothing") || strings.Contains(reach, "inferred") {
		t.Errorf("a path the cluster itself reported: %s", reach)
	}
	// An Ingress whose rules name no host is not one that serves nothing.
	if in := lineWith(exposure, "- Kubernetes Ingress **front**"); !strings.Contains(in, "serves any host name (its rules name none)") || strings.Contains(in, "nothing") {
		t.Errorf("an Ingress without host names: %q", in)
	}
}

// When nothing was found behind a load balancer, the review says what was
// not followed. "Nothing" is said only where the scan could have seen a
// target and saw none: instances.
func TestNothingIsSaidOnlyWhereNoneWasSeen(t *testing.T) {
	alone := func(s *facts.Snapshot) { // no Ingress, no Service: only AWS was read
		var edges []facts.Edge
		for _, e := range s.Edges {
			if !strings.HasPrefix(e.From, "k8s:") && !strings.HasPrefix(e.To, "k8s:") {
				edges = append(edges, e)
			}
		}
		s.Edges = edges
	}
	targetType := func(typ string) func(s *facts.Snapshot) {
		return func(s *facts.Snapshot) {
			alone(s)
			for i := range s.Facts {
				if s.Facts[i].Kind == "aws.elbv2.target_group" {
					s.Facts[i].Attributes["target_type"] = typ
				}
			}
		}
	}
	for name, c := range map[string]struct {
		change func(s *facts.Snapshot)
		want   string
	}{
		"pod addresses": {alone, "sends traffic to: targets that are not read one by one (IP addresses)"},
		"a function":    {targetType("lambda"), "sends traffic to: targets that are not read one by one (a Lambda function)"},
		"no instance":   {targetType("instance"), "sends traffic to: nothing: no instance is registered"},
		"targets were not read": {func(s *facts.Snapshot) {
			targetType("instance")(s)
			s.Coverage = append(s.Coverage, facts.Coverage{Connector: "aws", Scope: "1", Region: "r", Kind: "aws.elbv2.target_group", Status: facts.CoveragePartial})
		}, "sends traffic to: targets that were not read"},
		"no target group": {func(s *facts.Snapshot) {
			alone(s)
			var edges []facts.Edge
			for _, e := range s.Edges {
				if !strings.HasPrefix(e.To, "aws:tg-") {
					edges = append(edges, e)
				}
			}
			s.Edges = edges
		}, "sends traffic to: no target group that was read"},
	} {
		s := followedSnapshot(t, c.change)
		reach := lineWith(Exposure(newGraph(s), s), "- Load balancer **front**")
		if !strings.Contains(reach, c.want) {
			t.Errorf("%s: want %q in %q", name, c.want, reach)
		}
		if c.want != "sends traffic to: nothing: no instance is registered" && strings.Contains(reach, "nothing") {
			t.Errorf("%s: %q says nothing where none was looked for", name, reach)
		}
	}

	// An origin that matched nothing that was read is still an origin.
	s := followedSnapshot(t, nil)
	cdn := lineWith(Exposure(newGraph(s), s), "- CloudFront distribution **cdn**")
	if !strings.Contains(cdn, "from: origins that are not among what was read (`elsewhere.example`)") || strings.Contains(cdn, "nothing") {
		t.Errorf("a distribution whose origin was not read: %q", cdn)
	}
}

// The values of one condition are alternatives, and conditions all have to
// hold. A snapshot from before the collector kept them together has one
// entry for each value: the fields a rule can have only once are joined.
func TestListenerRuleConditions(t *testing.T) {
	s := followedSnapshot(t, nil)
	arch := Architecture(newGraph(s), "")
	for _, want := range []string{
		"  - Rule 1 when `host-header=acme.example` AND `path-pattern=/api OR /api/*`\n",
		"  - Rule 2 when `path-pattern=/*`\n",
	} {
		if !strings.Contains(arch, want) {
			t.Errorf("architecture.md lacks %q\n%s", want, arch)
		}
	}
	for in, want := range map[string]string{
		"path-pattern=/api|path-pattern=/api/*":                       "`path-pattern=/api OR /api/*`",
		"host-header=a.example|path-pattern=/x|host-header=b.example": "`host-header=a.example OR b.example` AND `path-pattern=/x`",
		"http-header:X-Tier=beta OR gold|http-header:X-Tier=internal": "`http-header:X-Tier=beta OR gold` AND `http-header:X-Tier=internal`",
		"query-string=v=2|query-string=debug|http-request-method=GET": "`query-string=v=2` AND `query-string=debug` AND `http-request-method=GET`",
	} {
		if got := ruleConditions(strings.Split(in, "|")); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

// An inferred link never reads like an observed one, in any sentence of the
// architecture document that names both of its ends.
func TestAnInferredLinkIsSaidToBeInferred(t *testing.T) {
	s := followedSnapshot(t, nil)
	g := newGraph(s)
	arch := Architecture(g, "")
	if got := lineWith(arch, "**api**", "**orders**"); got != "- **api** uses **orders** (aws.rds.instance) — found in the configuration of `k8s:api`" {
		t.Errorf("an observed dependency: %q", got)
	}
	carts := lineWith(arch, "**api**", "**carts**")
	if !strings.HasPrefix(carts, "- **api** appears to use **carts** (aws.dynamodb.table) — inferred: a variable in its configuration holds this table's name") ||
		strings.Contains(carts, "found in the configuration") {
		t.Errorf("an inferred dependency: %q", carts)
	}
	// Any rule's inferred dependency, not only the one known by name.
	other := dependencyLine(g.byID["k8s:api"], g.byID["aws:carts"], facts.NewEdge(facts.EdgeDependsOn, "k8s:api", "aws:carts",
		facts.Derivation{Type: facts.Inferred, Producer: "rule:made-later"}, nil))
	if !strings.Contains(other, "appears to use") || !strings.Contains(other, "inferred") || strings.Contains(other, "found in") {
		t.Errorf("a dependency inferred by another rule: %q", other)
	}

	inferred := 0
	for _, e := range s.Edges {
		if e.Derivation.Type != facts.Inferred {
			continue
		}
		inferred++
		from, to := "**"+displayName(g.byID[e.From])+"**", "**"+displayName(g.byID[e.To])+"**"
		for _, line := range strings.Split(arch, "\n") {
			if strings.Contains(line, from) && strings.Contains(line, to) && !strings.Contains(strings.ToLower(line), "inferred") {
				t.Errorf("%s -> %s is inferred, and this line does not say so: %s", e.From, e.To, line)
			}
		}
	}
	if inferred == 0 {
		t.Fatal("the snapshot has no inferred link to check")
	}
}
