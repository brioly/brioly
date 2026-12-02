package components

import (
	"sort"
	"strings"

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

// ProducerNodeInstances places a Kubernetes cluster that is not an EKS
// cluster in a VPC: its nodes name the EC2 instances they are (their
// provider IDs), and the instances of this scan that they name are all in
// that one VPC.
const ProducerNodeInstances = "rule:node-instances"

// linkNodes adds a contains edge from a VPC to each k8s.cluster whose
// nodes are instances of that VPC. Nodes in two VPCs, or none that the
// scan knows, place the cluster nowhere. The instance IDs are read from
// the volatile part of the cluster's k8s.nodes fact: they change with
// every scale-out, the VPC they are in does not. It only adds edges.
func linkNodes(s *facts.Snapshot) {
	kinds := map[string]string{}
	instances := map[string]string{} // instance ID ("i-...") -> fact ID
	for _, f := range s.Facts {
		kinds[f.ID] = f.Kind
		if f.Kind == "aws.ec2.instance" {
			if i := strings.LastIndex(f.ID, "/"); i >= 0 {
				instances[f.ID[i+1:]] = f.ID
			}
		}
	}
	parents := map[string][]string{} // fact -> what contains it
	isEKS := map[string]bool{}       // k8s.cluster facts that are an EKS cluster
	for _, e := range s.Edges {
		switch {
		case e.Type == facts.EdgeContains:
			parents[e.To] = append(parents[e.To], e.From)
		case e.Type == facts.EdgeRunsOn && kinds[e.From] == "k8s.cluster" && kinds[e.To] == "aws.eks.cluster":
			isEKS[e.From] = true
		}
	}
	vpcOf := func(id string) string {
		for _, p := range parents[id] {
			if kinds[p] == "aws.ec2.vpc" {
				return p
			}
			for _, pp := range parents[p] { // through its subnet
				if kinds[pp] == "aws.ec2.vpc" {
					return pp
				}
			}
		}
		return ""
	}
	type link struct{ vpc, cluster string }
	var links []link
	for _, f := range s.Facts {
		if f.Kind != "k8s.nodes" {
			continue
		}
		vpcs := map[string]bool{}
		for _, id := range stringList(f.Volatile["instance_ids"]) {
			if inst, ok := instances[id]; ok {
				vpcs[vpcOf(inst)] = true
			}
		}
		if len(vpcs) != 1 || vpcs[""] {
			continue
		}
		for _, c := range parents[f.ID] {
			// An EKS cluster is placed by what AWS says of it.
			if kinds[c] != "k8s.cluster" || isEKS[c] {
				continue
			}
			for vpc := range vpcs {
				links = append(links, link{vpc, c})
			}
		}
	}
	sort.Slice(links, func(i, j int) bool { return links[i].cluster < links[j].cluster })
	for _, l := range links {
		s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeContains, l.vpc, l.cluster,
			facts.Derivation{Type: facts.Observed, Evidence: []string{l.vpc, l.cluster}, Producer: ProducerNodeInstances}, nil))
	}
}
