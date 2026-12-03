package render

import (
	"fmt"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
)

// under lists the stretches of lines that pass under a resource box other
// than the two the line joins.
func under(l *DiagramLayout) []string {
	var out []string
	byID := map[string]LayoutBox{}
	for _, b := range l.Boxes {
		byID[b.ID] = b
	}
	for _, e := range l.Edges {
		for i := 1; i < len(e.Points); i++ {
			x1, y1, x2, y2 := e.Points[i-1][0], e.Points[i-1][1], e.Points[i][0], e.Points[i][1]
			x1, x2, y1, y2 = min(x1, x2), max(x1, x2), min(y1, y2), max(y1, y2)
			for _, b := range l.Boxes {
				if b.Container || b.ID == e.From || b.ID == e.To {
					continue
				}
				if x1 < b.X+b.W && x2 > b.X && y1 < b.Y+b.H && y2 > b.Y {
					out = append(out, fmt.Sprintf("%s -> %s passes under %s: %v", byID[e.From].Label, byID[e.To].Label, b.Label, e.Points))
				}
			}
		}
	}
	return out
}

// A load balancer whose workload is in a cluster drawn below another box
// of the same column: the line goes down the gap after the load balancer
// with two bends, not over the box and down through it, and the internet's
// line to the first row is straight. In a larger picture of the same
// shape (several load balancers, a grid of instances above two clusters
// with several namespaces) no line passes under a box.
func TestLinesPassUnderNoBox(t *testing.T) {
	now := time.Unix(0, 0)
	mk := func(id, kind, name string, src facts.Source, attrs map[string]any) facts.Fact {
		f := facts.NewObserved(id, kind, name, src, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	aws := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	kube := facts.Source{Connector: "kubernetes", Scope: "c"}
	obs := facts.Derivation{Type: facts.Observed}
	e := func(typ, from, to string) facts.Edge { return facts.NewEdge(typ, from, to, obs, nil) }
	build := func(lbs, instances, clusters, namespaces int) *Diagrams {
		s := &facts.Snapshot{Facts: []facts.Fact{mk("aws:vpc", "aws.ec2.vpc", "shop", aws, nil)}}
		for i := 0; i < instances; i++ {
			id := fmt.Sprintf("aws:instance-%d", i)
			s.Facts = append(s.Facts, mk(id, "aws.ec2.instance", fmt.Sprintf("instance-%d", i), aws, nil))
			s.Edges = append(s.Edges, e(facts.EdgeContains, "aws:vpc", id))
		}
		n := 0
		for c := 0; c < clusters; c++ {
			eks := fmt.Sprintf("aws:eks-%d", c)
			s.Facts = append(s.Facts, mk(eks, "aws.eks.cluster", fmt.Sprintf("cluster-%d", c), aws, map[string]any{"version": "1.36"}))
			s.Edges = append(s.Edges, e(facts.EdgeContains, "aws:vpc", eks))
			for ns := 0; ns < namespaces; ns++ {
				// Each workload behind its own load balancer, while there are any.
				name := fmt.Sprintf("web-%d-%d", c, ns)
				attrs := map[string]any{"namespace": fmt.Sprintf("ns-%d", ns)}
				w, svc := mk("k8s:w:"+name, "k8s.workload", name, kube, attrs), mk("k8s:s:"+name, "k8s.service", name, kube, attrs)
				w.Attributes["workload_kind"] = "Deployment"
				s.Facts = append(s.Facts, w, svc)
				s.Edges = append(s.Edges, e(facts.EdgeRunsOn, w.ID, eks), e(facts.EdgeRunsOn, svc.ID, eks), e(facts.EdgeRoutesTo, svc.ID, w.ID))
				if n < lbs {
					lb := fmt.Sprintf("aws:lb-%d", n)
					s.Facts = append(s.Facts, mk(lb, "aws.elbv2.load_balancer", fmt.Sprintf("lb-%d", n), aws, map[string]any{"type": "application", "scheme": "internet-facing"}))
					s.Edges = append(s.Edges, e(facts.EdgeContains, "aws:vpc", lb), e(facts.EdgeRoutesTo, lb, svc.ID))
					n++
				}
			}
		}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		components.Build(s, nil)
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		d, err := NewDiagrams(s)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	d := build(1, 1, 1, 1)
	for _, open := range []bool{false, true} {
		l := d.Layout("system", nil, nil)
		if open {
			l = d.Layout("system", l.Openable, nil)
		}
		if len(l.Edges) != 2 {
			t.Fatalf("open %v: %d lines, want the internet's and the load balancer's", open, len(l.Edges))
		}
		for _, line := range l.Edges {
			want := 4 // two bends
			if line.From == "internet" {
				want = 2 // straight
			}
			if len(line.Points) != want {
				t.Errorf("open %v: the line from %s has %d points, want %d: %v", open, line.From, len(line.Points), want, line.Points)
			}
		}
		for _, u := range under(l) {
			t.Errorf("open %v: %s", open, u)
		}
	}

	for _, shape := range [][4]int{{3, 5, 2, 4}, {6, 2, 1, 7}, {2, 9, 3, 2}, {8, 1, 2, 5}} {
		d := build(shape[0], shape[1], shape[2], shape[3])
		for _, v := range d.Views() {
			l := d.Layout(v.ID, nil, nil)
			for _, layout := range []*DiagramLayout{l, d.Layout(v.ID, l.Openable, nil)} {
				if v.ID == "system" && len(layout.Edges) == 0 {
					t.Errorf("%v, view %s: no lines", shape, v.ID)
				}
				for _, u := range under(layout) {
					t.Errorf("%v, view %s: %s", shape, v.ID, u)
				}
			}
		}
	}
}
