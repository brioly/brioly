package components

import (
	"reflect"
	"sort"
	"testing"

	"github.com/brioly/brioly/pkg/facts"
)

// A cluster and its AWS account are read by different scans and put
// together: the workload carries fingerprints of what its environment
// names, and the account's scan has the databases and tables.
func TestAWorkloadIsLinkedToWhatItNamesByFingerprint(t *testing.T) {
	aws := func(region string) facts.Source { return facts.Source{Connector: "aws", Scope: "1", Region: region} }
	k8s := facts.Source{Connector: liveConnector, Scope: "prod", Region: "r"}
	w := newWorld(t)
	db := w.fact("aws:db", "aws.rds.instance", "orders", aws("r"), map[string]any{"endpoint": "Orders.abc.r.rds.amazonaws.com", "engine": "postgres"})
	cache := w.fact("aws:cache", "aws.elasticache.cache", "sessions", aws("r"), map[string]any{"endpoint": "sessions.xyz.cache.amazonaws.com"})
	carts := w.fact("aws:carts", "aws.dynamodb.table", "acme-carts", aws("r"), nil)
	w.fact("aws:events-r", "aws.dynamodb.table", "events", aws("r"), nil)
	w.fact("aws:events-s", "aws.dynamodb.table", "events", aws("s"), nil)
	api := w.fact("k8s:api", "k8s.workload", "api", k8s, map[string]any{"namespace": "shop", "workload_kind": "deployment",
		"endpoint_refs": []string{facts.RefHash("orders.abc.r.rds.amazonaws.com"), facts.RefHash("sessions.xyz.cache.amazonaws.com"), facts.RefHash("elsewhere.r.rds.amazonaws.com")},
		"table_refs":    []string{facts.RefHash("acme-carts"), facts.RefHash("events"), facts.RefHash("nothing-read")}})
	// The scan that read the cluster already linked the cache itself.
	w.edge(facts.EdgeDependsOn, api, cache)
	// A manifest in a repository is not what runs: it is linked to nothing.
	manifest := w.fact("gh:acme/shop:k8s/api", "k8s.workload", "api", facts.Source{Connector: "github", Scope: "acme/shop"},
		map[string]any{"table_refs": []string{facts.RefHash("acme-carts")}})
	w.build()

	want := []string{
		"depends_on " + carts + " inferred " + ProducerTableName,
		"depends_on " + db + " observed " + ProducerHostMatch,
	}
	got := w.made(api)
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rule-made links of the workload:\n got %v\nwant %v", got, want)
	}
	if got := w.made(manifest); len(got) != 0 {
		t.Errorf("a manifest was linked: %v", got)
	}
	n := 0
	for _, e := range w.s.Edges {
		if e.From == api && e.To == cache {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d links to the cache, want the one the scan made", n)
	}

	// Built again, as when stored snapshots are put together anew: the
	// same links, once.
	before := len(w.s.Edges)
	var kept []facts.Edge
	for _, e := range w.s.Edges {
		if !Rule(e.Derivation.Producer) {
			kept = append(kept, e)
		}
	}
	w.s.Edges = kept
	w.build()
	if len(w.s.Edges) != before {
		t.Errorf("%d edges after building again, want %d", len(w.s.Edges), before)
	}
}
