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

// ProducerProjectEndpoint marks a link from a Vercel project to what it
// reaches: a plain-text environment variable of the project holds an
// address, and that address is the one of a load balancer, an API, a
// distribution or another project that was read, or a host name whose DNS
// record leads to one. It is observed: the project's
// configuration names the address. That the project calls it is what the
// configuration is for, not something a scan sees.
const ProducerProjectEndpoint = "rule:project-endpoint"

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
	// reached: fingerprint of a host name -> what a request to it reaches,
	// for the addresses in a Vercel project's variables.
	reached := map[string][]string{}
	reach := func(host, id string) {
		if host = hostOnly(host); host != "" {
			reached[facts.RefHash(host)] = append(reached[facts.RefHash(host)], id)
		}
	}
	record := map[string]string{}     // ID of a DNS record that names a host -> the host
	assigned := map[string][]string{} // host name assigned to a Vercel project -> projects
	var workloads, projects []facts.Fact
	for _, f := range s.Facts {
		switch f.Kind {
		case "aws.rds.cluster", "aws.rds.instance", "aws.elasticache.cache":
			for _, key := range []string{"endpoint", "reader_endpoint"} {
				if h := hostOnly(attrString(f, key)); h != "" {
					// Not for a Vercel project: where a project keeps its
					// data is in an encrypted variable, which is not read.
					endpoints[facts.RefHash(h)] = append(endpoints[facts.RefHash(h)], f.ID)
				}
			}
		case "aws.elbv2.load_balancer":
			reach(attrString(f, "dns_name"), f.ID)
		case "aws.cloudfront.distribution":
			reach(attrString(f, "domain_name"), f.ID)
		case "aws.apigateway.api":
			for _, h := range append([]string{attrString(f, "endpoint")}, stringList(attr(f, "domain_targets"))...) {
				reach(h, f.ID)
			}
		case "cloudflare.dns_record", "aws.route53.record":
			if HostRecord(f) {
				record[f.ID] = f.Name
			}
		case "vercel.project":
			projects = append(projects, f)
			for _, d := range stringList(attr(f, "domains")) {
				assigned[hostOnly(d)] = append(assigned[hostOnly(d)], f.ID)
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
		// A host name with a DNS record reaches what the record leads to
		// (linkHosts made those relationships before this runs).
		// Only where that was observed: a record tied to something by its
		// name alone would make a stated dependency out of a guess.
		if host, ok := record[e.From]; ok && e.Type == facts.EdgeExposes && e.Derivation.Type == facts.Observed {
			reach(host, e.To)
		}
	}
	// A host name assigned to one project reaches that project, whatever
	// its DNS says or whether its DNS was read.
	for host, ids := range assigned {
		if len(ids) == 1 {
			reach(host, ids[0])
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
	for _, p := range projects {
		for _, ref := range stringList(attr(p, "endpoint_refs")) {
			for _, to := range reached[ref] {
				if to != p.ID { // a project's own address in its own variables
					add(p.ID, to, ProducerProjectEndpoint)
				}
			}
		}
	}
	sort.Slice(links, func(i, j int) bool {
		return links[i].from+"\x00"+links[i].to < links[j].from+"\x00"+links[j].to
	})
	for _, l := range links {
		typ := facts.Observed
		if l.producer == ProducerTableName {
			typ = facts.Inferred
		}
		s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeDependsOn, l.from, l.to,
			facts.Derivation{Type: typ, Evidence: []string{l.from, l.to}, Producer: l.producer}, nil))
	}
}
