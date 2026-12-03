package render

import (
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
)

// A web ACL is drawn in front of what it protects, and the line from the
// internet goes through it. A table is drawn whether or not anything was
// found to lead to it; a bucket only when something does.
func TestTheDiagramDrawsWebACLsAndEveryTable(t *testing.T) {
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
	s := &facts.Snapshot{Facts: []facts.Fact{
		mk("alb", "aws.elbv2.load_balancer", map[string]any{"scheme": "internet-facing", "type": "application"}),
		mk("open", "aws.elbv2.load_balancer", map[string]any{"scheme": "internet-facing", "type": "application"}),
		mk("edge-acl", "aws.wafv2.web_acl", map[string]any{"scope": "regional", "default_action": "allow"}),
		mk("unused-acl", "aws.wafv2.web_acl", map[string]any{"scope": "regional", "default_action": "allow"}),
		mk("carts", "aws.dynamodb.table", nil),
		mk("assets", "aws.s3.bucket", nil),
	}, Edges: []facts.Edge{facts.NewEdge(facts.EdgeUses, "aws:alb", "aws:edge-acl", obs, nil)}}
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	components.Build(s, nil)
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	alb, open, acl := nodeID("aws:alb"), nodeID("aws:open"), nodeID("aws:edge-acl")
	mermaid := DiagramOf(s).Mermaid()
	for _, want := range []string{
		`subgraph ` + nodeID(webACLArea) + `["AWS WAF"]`,
		acl + `{{"edge-acl<br/><small>WAF web ACL</small>"}}`,
		"internet --> " + acl + "\n",
		acl + " --> " + alb + "\n",
		"internet --> " + open + "\n",
		nodeID("aws:carts") + `[("carts<br/><small>DynamoDB</small>")]`,
	} {
		if !strings.Contains(mermaid, want) {
			t.Errorf("the diagram lacks %q\n%s", want, mermaid)
		}
	}
	for _, not := range []string{"internet --> " + alb + "\n", "unused-acl", "assets"} {
		if strings.Contains(mermaid, not) {
			t.Errorf("the diagram has %q\n%s", not, mermaid)
		}
	}

	// The views brioly Cloud draws: the web ACL is a box of the system view
	// and of the exposure view, on the path from the internet.
	d, err := NewDiagrams(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range []string{"system", "exposure"} {
		l := d.Layout(view, nil, nil)
		boxes := map[string]LayoutBox{}
		for _, b := range l.Boxes {
			boxes[b.ID] = b
		}
		if boxes[acl].Label != "edge-acl" || boxes[alb].ID == "" {
			t.Errorf("%s: the web ACL or the load balancer behind it is not drawn", view)
			continue
		}
		if boxes[acl].X >= boxes[alb].X {
			t.Errorf("%s: the web ACL (x=%d) is not left of its load balancer (x=%d)", view, boxes[acl].X, boxes[alb].X)
		}
		if _, ok := d.Resource(view, acl); !ok {
			t.Errorf("%s: the web ACL has no panel", view)
		}
	}
}

// A fingerprint is not shown beside a resource: it reads as noise, and what
// it stands for is a relation when it matched.
func TestAPanelDoesNotListFingerprints(t *testing.T) {
	got := panelValues(map[string]any{"replicas": 2, "endpoint_refs": []string{facts.RefHash("a.rds.amazonaws.com")}, "table_refs": []string{facts.RefHash("t")}})
	if len(got) != 1 || got[0].Key != "replicas" {
		t.Errorf("panel values = %+v", got)
	}
}

// A web ACL says nothing about the internet of what is not reached from
// it: one that is also on an internal load balancer draws no line there,
// so the exposure view does not show the internal one. A web ACL on an API
// may be on some of its stages only, and the line to the API stays direct.
func TestAWebACLPutsNothingOnAPathFromTheInternet(t *testing.T) {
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
	uses := func(from, to string) facts.Edge {
		return facts.NewEdge(facts.EdgeUses, "aws:"+from, "aws:"+to, obs, nil)
	}
	s := &facts.Snapshot{Facts: []facts.Fact{
		mk("public", "aws.elbv2.load_balancer", map[string]any{"scheme": "internet-facing", "type": "application"}),
		mk("internal", "aws.elbv2.load_balancer", map[string]any{"scheme": "internal", "type": "application"}),
		mk("api", "aws.apigateway.api", map[string]any{"protocol": "REST", "endpoint_type": "REGIONAL"}),
		mk("shared-acl", "aws.wafv2.web_acl", map[string]any{"scope": "regional", "default_action": "allow", "api_stages": []string{"api/prod"}}),
		mk("inside-acl", "aws.wafv2.web_acl", map[string]any{"scope": "regional", "default_action": "allow"}),
	}, Edges: []facts.Edge{uses("public", "shared-acl"), uses("internal", "shared-acl"), uses("api", "shared-acl"), uses("internal", "inside-acl")}}
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	public, internal, api, acl := nodeID("aws:public"), nodeID("aws:internal"), nodeID("aws:api"), nodeID("aws:shared-acl")
	mermaid := DiagramOf(s).Mermaid()
	for _, want := range []string{"internet --> " + acl + "\n", acl + " --> " + public + "\n", "internet --> " + api + "\n"} {
		if !strings.Contains(mermaid, want) {
			t.Errorf("the diagram lacks %q\n%s", want, mermaid)
		}
	}
	for _, not := range []string{"--> " + internal + "\n", acl + " --> " + api, "inside-acl"} {
		if strings.Contains(mermaid, not) {
			t.Errorf("the diagram has %q\n%s", not, mermaid)
		}
	}
	d, err := NewDiagrams(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range d.Layout("exposure", nil, nil).Boxes {
		if b.ID == internal {
			t.Error("the exposure view draws the internal load balancer on a path from the internet")
		}
	}
}

// The view of one cluster keeps the internet when the load balancer that
// leads into the cluster is behind a web ACL: the web ACL comes along.
func TestAClusterViewKeepsTheWebACLInFront(t *testing.T) {
	s := layoutSnapshot(t, shape{aws: true, namespaces: 1, workloads: 1})
	acl := facts.NewObserved("aws:acl", "aws.wafv2.web_acl", "acl", facts.Source{Connector: "aws", Scope: "1", Region: "r"},
		facts.SourceRef{Type: facts.RefARN, Value: "aws:acl"}, time.Unix(0, 0))
	s.Facts = append(s.Facts, acl)
	s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeUses, "aws:lb", "aws:acl", facts.Derivation{Type: facts.Observed}, nil))
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	d := diagramsOf(t, s)
	found := false
	for _, v := range d.Views() {
		if !strings.HasPrefix(v.ID, "k8s_") {
			continue
		}
		found = true
		boxes := map[string]bool{}
		l := d.Layout(v.ID, nil, nil)
		for _, b := range l.Boxes {
			boxes[b.ID] = true
		}
		for _, id := range []string{"internet", nodeID("aws:acl"), nodeID("aws:lb")} {
			if !boxes[id] {
				t.Errorf("the cluster view lacks the box %s", id)
			}
		}
		checkLayout(t, v.ID, l)
	}
	if !found {
		t.Fatal("no cluster view")
	}
}
