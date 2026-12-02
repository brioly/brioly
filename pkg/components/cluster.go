package components

import (
	"sort"

	"github.com/brioly/brioly/pkg/facts"
)

// ProducerAPIServer links a Kubernetes cluster that was read through its
// API server to the EKS cluster it is: the address the API was read at is
// the endpoint AWS reports for that cluster. One scan that reads both
// gives them one fact. This is for scans made apart and put together, such
// as AWS read with a role and the cluster read from inside the network.
const ProducerAPIServer = "rule:api-server"

// linkClusters adds a runs_on edge from each k8s.cluster to the EKS
// cluster with the same API endpoint. An address two EKS clusters report
// is not linked. It only adds edges; s must be finalized again afterwards.
func linkClusters(s *facts.Snapshot) {
	endpoints := map[string][]string{} // API endpoint host -> EKS clusters
	for _, f := range s.Facts {
		if f.Kind == "aws.eks.cluster" {
			if h := hostOnly(attrString(f, "endpoint_host")); h != "" {
				endpoints[h] = append(endpoints[h], f.ID)
			}
		}
	}
	type link struct{ from, to string }
	var links []link
	for _, f := range s.Facts {
		if f.Kind != "k8s.cluster" {
			continue
		}
		if to := endpoints[hostOnly(attrString(f, "server"))]; len(to) == 1 {
			links = append(links, link{f.ID, to[0]})
		}
	}
	sort.Slice(links, func(i, j int) bool { return links[i].from < links[j].from })
	for _, l := range links {
		s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeRunsOn, l.from, l.to,
			facts.Derivation{Type: facts.Observed, Evidence: []string{l.from, l.to}, Producer: ProducerAPIServer}, nil))
	}
}
