package render

import (
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/facts"
)

func TestEveryKindHasANoun(t *testing.T) {
	for kind := range facts.Kinds {
		if n, ok := kindNouns[kind]; !ok || n[0] == "" || n[1] == "" {
			t.Errorf("kind %s has no noun in kindNouns: a list of members could not say what one is", kind)
		}
	}
	for kind := range kindNouns {
		if _, ok := facts.Kinds[kind]; !ok {
			t.Errorf("kindNouns names %s, which is not a kind", kind)
		}
	}
}

// What a component is made of says what each member is. Members without a
// name of their own are counted, a long list is cut, and the order does
// not depend on the order of the members.
func TestMadeOf(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	g := &graph{byID: map[string]facts.Fact{}}
	add := func(id, kind, name string) string {
		g.byID[id] = facts.NewObserved(id, kind, name, src, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		return id
	}
	c := facts.Component{Anchor: add("lb", "aws.elbv2.load_balancer", "shop/web")}
	c.Members = []string{"lb",
		add("r2", "aws.elbv2.rule", "priority 1"), add("l2", "aws.elbv2.listener", "HTTPS:443"),
		add("svc", "k8s.service", "web"), add("r1", "aws.elbv2.rule", "priority 1"),
		add("l1", "aws.elbv2.listener", "HTTP:80"), add("tg", "aws.elbv2.target_group", "k8s-shop-web"), "gone"}
	want := "shop/web; listeners HTTP:80, HTTPS:443; 2 listener rules; target group k8s-shop-web; Service web"
	if got := madeOf(g, c); got != want {
		t.Errorf("made of:\n got %s\nwant %s", got, want)
	}
	for i, j := 1, len(c.Members)-1; i < j; i, j = i+1, j-1 {
		c.Members[i], c.Members[j] = c.Members[j], c.Members[i]
	}
	if got := madeOf(g, c); got != want {
		t.Errorf("made of depends on the order of the members: %s", got)
	}

	zone := facts.Component{Anchor: add("zone", "cloudflare.zone", "example.com")}
	zone.Members = []string{"zone"}
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		zone.Members = append(zone.Members, add("rec-"+n, "cloudflare.dns_record", n+".example.com"))
	}
	if got := madeOf(g, zone); !strings.HasSuffix(got, "e.example.com and 2 more") || strings.Contains(got, "f.example.com") {
		t.Errorf("a long list is not cut: %s", got)
	}
}

// A target group nothing was linked to says what its targets are by its
// type. Only instances are asked for, so only for them is "none" said.
func TestWhatIsBehindATargetGroupByItsType(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	kube := facts.Source{Connector: "kubernetes", Scope: "c"}
	mk := func(id, kind string, s facts.Source, attrs map[string]any) facts.Fact {
		f := facts.NewObserved("aws:"+id, kind, id, s, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	obs := facts.Derivation{Type: facts.Observed}
	build := func(targetType string, lbAttrs map[string]any, withService, withTarget bool) string {
		s := &facts.Snapshot{Facts: []facts.Fact{
			mk("lb", "aws.elbv2.load_balancer", src, lbAttrs), mk("ln", "aws.elbv2.listener", src, nil),
			mk("tg", "aws.elbv2.target_group", src, map[string]any{"target_type": targetType}),
		}, Edges: []facts.Edge{
			facts.NewEdge(facts.EdgeContains, "aws:lb", "aws:ln", obs, nil), facts.NewEdge(facts.EdgeRoutesTo, "aws:ln", "aws:tg", obs, nil),
		}}
		if withService {
			s.Facts = append(s.Facts, mk("svc", "k8s.service", kube, map[string]any{"namespace": "shop"}))
			s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeRoutesTo, "aws:lb", "aws:svc", obs, nil))
		}
		if withTarget {
			s.Facts = append(s.Facts, mk("ecs", "aws.ecs.service", src, nil))
			s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeRoutesTo, "aws:tg", "aws:ecs", obs, nil))
		}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		doc := Architecture(newGraph(s), "")
		i := strings.Index(doc, "→ target group")
		return doc[i : i+strings.Index(doc[i:], "\n")]
	}
	created := map[string]any{"k8s_ingress": "shop/web"}
	for _, c := range []struct {
		name, targetType string
		lb               map[string]any
		service, target  bool
		want             string
	}{
		{"instances, none registered", "instance", nil, false, false, "→ no registered instance found"},
		{"pods of a cluster that was read", "ip", created, true, false, "→ IP addresses of pods (target type `ip` on a load balancer Kubernetes created), not read one by one: the Kubernetes Service above says what they are"},
		{"pods of a cluster that was read apart, the load balancer untagged", "ip", nil, true, false, "the Kubernetes Service above says what they are"},
		{"pods of a cluster that was not read", "ip", created, false, false, "→ IP addresses of pods (target type `ip` on a load balancer Kubernetes created), not read one by one —"},
		{"addresses of anything else", "ip", nil, false, false, "→ IP addresses (target type `ip`), which are not read"},
		{"a function", "lambda", nil, false, false, "→ a Lambda function (target type `lambda`), which is not read from the target group"},
		{"a load balancer", "alb", nil, false, false, "→ an Application Load Balancer (target type `alb`), which is not read from the target group"},
		{"addresses of a service that was linked", "ip", nil, false, true, "→ ecs —"},
	} {
		line := build(c.targetType, c.lb, c.service, c.target)
		if !strings.Contains(line, c.want) || c.targetType != "instance" && strings.Contains(line, "no ") {
			t.Errorf("%s: %s", c.name, line)
		}
	}
}
