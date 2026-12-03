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

// A Vercel project carries fingerprints of the host names its plain-text
// variables hold. It is linked to what a request to such a name reaches:
// the owner of the address, what the name's DNS record leads to, or the
// project the name is assigned to. Not to itself, and not to a name that
// leads to nothing that was read.
func TestAProjectIsLinkedToWhatItsVariablesReach(t *testing.T) {
	aws := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	cf := facts.Source{Connector: "cloudflare", Scope: "acct"}
	vc := facts.Source{Connector: "vercel", Scope: "api.vercel.com", Region: "team_1"}
	w := newWorld(t)
	lb := w.fact("aws:lb", "aws.elbv2.load_balancer", "api", aws, map[string]any{"dns_name": "api-123.r.elb.amazonaws.com", "scheme": "internet-facing"})
	other := w.fact("aws:lb2", "aws.elbv2.load_balancer", "admin", aws, map[string]any{"dns_name": "admin-456.r.elb.amazonaws.com", "scheme": "internet-facing"})
	dist := w.fact("aws:cdn", "aws.cloudfront.distribution", "cdn", facts.Source{Connector: "aws", Scope: "1"}, map[string]any{"domain_name": "d111.cloudfront.net"})
	w.fact("cf:api", "cloudflare.dns_record", "api.example.com", cf, map[string]any{"record_type": "CNAME", "targets": []string{"api-123.r.elb.amazonaws.com"}})
	w.fact("cf:gone", "cloudflare.dns_record", "legacy.example.com", cf, map[string]any{"record_type": "CNAME", "targets": []string{"somewhere.example.net"}})
	// A database is never linked to a project, whatever the project holds.
	db := w.fact("aws:db", "aws.rds.instance", "orders", aws, map[string]any{"endpoint": "orders.abc.r.rds.amazonaws.com", "engine": "postgres"})
	docs := w.fact("vc:docs", "vercel.project", "docs", vc, map[string]any{"domains": []string{"docs.example.com", "docs-acme.vercel.app"}})
	web := w.fact("vc:web", "vercel.project", "web", vc, map[string]any{"domains": []string{"www.example.com", "web-acme.vercel.app"},
		"endpoint_refs": []string{
			facts.RefHash("api.example.com"),     // a record that leads to the load balancer
			facts.RefHash("d111.cloudfront.net"), // the address of the distribution itself
			facts.RefHash("docs.example.com"),    // assigned to another project
			facts.RefHash("www.example.com"),     // its own
			facts.RefHash("legacy.example.com"),  // a record that leads to nothing read
			facts.RefHash("api.stripe.example"),  // nothing that was read
			facts.RefHash("orders.abc.r.rds.amazonaws.com"),
			facts.RefHash("admin-456.r.elb.amazonaws.co"), // not the other load balancer's name
		}})
	w.build()

	want := []string{
		"depends_on " + dist + " observed " + ProducerProjectEndpoint,
		"depends_on " + docs + " observed " + ProducerProjectEndpoint,
		"depends_on " + lb + " observed " + ProducerProjectEndpoint,
	}
	got := w.made(web)
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rule-made links of the project:\n got %v\nwant %v", got, want)
	}
	for _, e := range w.s.Edges {
		if (e.To == other || e.To == db) && e.Type == facts.EdgeDependsOn {
			t.Errorf("linked to a load balancer whose name it does not hold: %+v", e)
		}
	}
}
