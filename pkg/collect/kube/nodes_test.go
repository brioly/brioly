package kube

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/brioly/brioly/pkg/facts"
)

// The nodes of a cluster are one fact: what they are made of, and apart
// from that which machines they are. Nothing else of a node is kept, and
// a scale-out is not a change.
func TestNodes(t *testing.T) {
	collectNodes := func(items map[string]string) (facts.Fact, []facts.Edge, string) {
		srv, _ := apiServer(t, items, 0)
		res := Collect(context.Background(), client(t, srv), target(), opts())
		snap := &facts.Snapshot{Facts: res.Facts, Edges: res.Edges, Coverage: res.Coverage}
		// The cluster's fact comes from the cloud scan in this fixture.
		snap.Facts = append(snap.Facts, facts.NewObserved(clusterID, "aws.eks.cluster", "prod", facts.Source{Connector: "aws", Scope: "1", Region: "r"}, facts.SourceRef{Type: facts.RefARN, Value: clusterID}, opts().Now))
		if err := snap.Finalize(); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(snap)
		for _, f := range snap.Facts {
			if f.Kind == "k8s.nodes" {
				return f, snap.Edges, string(raw)
			}
		}
		t.Fatal("no fact for the nodes")
		return facts.Fact{}, nil, ""
	}
	f, edges, raw := collectNodes(cluster)
	if extra := facts.Undeclared(f); len(extra) > 0 {
		t.Errorf("undeclared: %v", extra)
	}
	want := map[string]any{"instance_types": []string{"m5.large"}, "zones": []string{"r-a", "r-b"}, "kubelet_versions": []string{"v1.30.1"}, "architectures": []string{"amd64"}}
	if !reflect.DeepEqual(f.Details, want) || len(f.Attributes) != 0 {
		t.Errorf("details = %v, attributes = %v", f.Details, f.Attributes)
	}
	if !reflect.DeepEqual(f.Volatile, map[string]any{"count": 2, "instance_ids": []string{"i-0aaa", "i-0bbb"}}) {
		t.Errorf("volatile = %v", f.Volatile)
	}
	contained := false
	for _, e := range edges {
		contained = contained || e.Type == facts.EdgeContains && e.From == clusterID && e.To == f.ID
	}
	if !contained {
		t.Error("the nodes are not tied to their cluster")
	}
	for _, kept := range []string{"PLANTED", "10.0.1.11", "compute.internal"} {
		if strings.Contains(raw, kept) {
			t.Errorf("%q of a node is kept", kept)
		}
	}

	// One more node of the same kind, and another replaced.
	scaled := map[string]string{}
	for k, v := range cluster {
		scaled[k] = v
	}
	scaled["/api/v1/nodes"] = strings.Replace(strings.Replace(cluster["/api/v1/nodes"], "i-0bbb", "i-0ccc", 1), "]`", "", 1)
	scaled["/api/v1/nodes"] = strings.TrimSuffix(strings.TrimSpace(scaled["/api/v1/nodes"]), "]") +
		`,{"metadata":{"labels":{"node.kubernetes.io/instance-type":"m5.large","topology.kubernetes.io/zone":"r-a"}},"spec":{"providerID":"aws:///r-a/i-0ddd"},"status":{"nodeInfo":{"kubeletVersion":"v1.30.1","architecture":"amd64"}}}]`
	g, _, _ := collectNodes(scaled)
	if g.StructuralHash != f.StructuralHash || g.DetailHash != f.DetailHash {
		t.Error("a scale-out changes the hash of the nodes")
	}
	if g.Volatile["count"] != 3 {
		t.Errorf("volatile after the scale-out = %v", g.Volatile)
	}
}

// A role made before nodes were read does not allow listing them: that is
// one kind not read, and the rest is read as before.
func TestARoleWithoutNodes(t *testing.T) {
	without := map[string]string{}
	for k, v := range cluster {
		if k != "/api/v1/nodes" {
			without[k] = v
		}
	}
	srv, _ := apiServer(t, without, 0)
	res := Collect(context.Background(), client(t, srv), target(), opts())
	for _, c := range res.Coverage {
		if (c.Kind == "k8s.nodes") == (c.Status == facts.CoverageComplete) {
			t.Errorf("%s is %s", c.Kind, c.Status)
		}
	}
	for _, f := range res.Facts {
		if f.Kind == "k8s.nodes" {
			t.Error("a fact for nodes that were not read")
		}
	}
	if len(res.Facts) == 0 {
		t.Error("nothing else was read")
	}
}
