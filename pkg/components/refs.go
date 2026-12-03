package components

import (
	"sort"

	"github.com/brioly/brioly/pkg/facts"
)

// ProducerTableName marks a link from a workload to a DynamoDB table: an
// environment variable whose name says it holds a table has the name of
// exactly one table that was read. It is inferred: the name does not say
// which account or region the workload reads the table in, nor that it
// reads it at all.
const ProducerTableName = "rule:table-name"

// linkRefs adds the dependencies a workload's fingerprints stand for
// (facts.RefHash; the collector keeps no host name and no value of an
// environment variable): on a database or a cache whose address the
// workload names, and on a table whose name it names. A scan that reads a
// cluster and its AWS account together links a workload to an address
// itself; this is for the two read apart and put together, and for tables,
// which have no address of their own. It only adds edges; s must be
// finalized again afterwards.
func linkRefs(s *facts.Snapshot) {
	endpoints := map[string][]string{} // fingerprint of an address -> the facts there
	tables := map[string][]string{}    // fingerprint of a table's name -> the tables
	var workloads []facts.Fact
	for _, f := range s.Facts {
		switch f.Kind {
		case "aws.rds.cluster", "aws.rds.instance", "aws.elasticache.cache":
			for _, key := range []string{"endpoint", "reader_endpoint"} {
				if h := hostOnly(attrString(f, key)); h != "" {
					endpoints[facts.RefHash(h)] = append(endpoints[facts.RefHash(h)], f.ID)
				}
			}
		case "aws.dynamodb.table":
			tables[facts.RefHash(f.Name)] = append(tables[facts.RefHash(f.Name)], f.ID)
		case "k8s.workload":
			if f.Source.Connector == liveConnector {
				workloads = append(workloads, f)
			}
		}
	}
	said := map[string]bool{}
	for _, e := range s.Edges {
		if e.Type == facts.EdgeDependsOn {
			said[e.From+"\x00"+e.To] = true
		}
	}
	type link struct{ from, to, producer string }
	var links []link
	add := func(from, to, producer string) {
		if key := from + "\x00" + to; !said[key] {
			said[key] = true
			links = append(links, link{from, to, producer})
		}
	}
	for _, w := range workloads {
		for _, ref := range stringList(attr(w, "endpoint_refs")) {
			for _, to := range endpoints[ref] {
				add(w.ID, to, ProducerHostMatch)
			}
		}
		for _, ref := range stringList(attr(w, "table_refs")) {
			// Tables of the same name in two regions or accounts: the
			// name does not say which, and none is picked.
			if ids := tables[ref]; len(ids) == 1 {
				add(w.ID, ids[0], ProducerTableName)
			}
		}
	}
	sort.Slice(links, func(i, j int) bool {
		return links[i].from+"\x00"+links[i].to < links[j].from+"\x00"+links[j].to
	})
	for _, l := range links {
		typ := facts.Observed
		if l.producer != ProducerHostMatch {
			typ = facts.Inferred
		}
		s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeDependsOn, l.from, l.to,
			facts.Derivation{Type: typ, Evidence: []string{l.from, l.to}, Producer: l.producer}, nil))
	}
}
