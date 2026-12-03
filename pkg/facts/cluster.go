package facts

// SameClusters returns, for every Kubernetes cluster read through its API
// server (k8s.cluster) that is an EKS cluster, the ID of that EKS cluster.
// The two are one cluster described by two collectors: the link is the
// runs_on edge from the first to the second. This is the one place that
// answers "which cluster is this": whatever asks where a workload runs
// resolves the workload's cluster through it (ClusterOf), so that a
// cluster scanned apart from its cloud account is treated like one
// scanned with it.
func SameClusters(s *Snapshot) map[string]string {
	kinds := map[string]string{}
	for _, f := range s.Facts {
		if f.Kind == "k8s.cluster" || f.Kind == "aws.eks.cluster" {
			kinds[f.ID] = f.Kind
		}
	}
	same := map[string]string{}
	for _, e := range s.Edges {
		if e.Type == EdgeRunsOn && kinds[e.From] == "k8s.cluster" && kinds[e.To] == "aws.eks.cluster" {
			// An address two EKS clusters report is not linked by the
			// rule; should two edges exist all the same, the first in
			// the snapshot's order is kept.
			if _, ok := same[e.From]; !ok {
				same[e.From] = e.To
			}
		}
	}
	return same
}

// ClusterOf returns the cluster a cluster fact is: the EKS cluster for a
// k8s.cluster that is one (same is SameClusters' answer), itself otherwise.
func ClusterOf(same map[string]string, id string) string {
	if eks, ok := same[id]; ok {
		return eks
	}
	return id
}
