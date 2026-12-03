package render

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
)

// graph indexes a finalized snapshot for traversal.
type graph struct {
	snap *facts.Snapshot
	byID map[string]facts.Fact
	out  map[string]map[string][]string // from -> edge type -> to
	in   map[string]map[string][]string // to -> edge type -> from
	// inferred holds the edges that were derived, not observed.
	inferred map[[3]string]bool
	// deploy says, per deploy target, whether what it names was found
	// (components.DeployStatuses). Nil means not worked out yet.
	deploy map[string]components.DeployStatus
	// same says which clusters read through their API server are an EKS
	// cluster (facts.SameClusters). Nil means not worked out yet.
	same map[string]string
	// hosted: the documents are shown by a service, not written as files
	// next to facts.json and a components file (Hosted).
	hosted bool
}

// inFacts completes "… is/are" for something that is collected and not
// shown in the documents: a reader of the files can look in facts.json, a
// reader of a hosted document has no such file.
func (g *graph) inFacts() string {
	if g.hosted {
		return "collected, and not shown in this document"
	}
	return "in facts.json"
}

// liveConnector is the connector of facts read from a cluster's API server;
// k8s.* facts of other connectors come from manifests in a repository.
const liveConnector = "kubernetes"

func live(f facts.Fact) bool { return f.Source.Connector == liveConnector }

// isInferred reports whether the edge from -> to was derived by a rule.
func (g *graph) isInferred(from, edgeType, to string) bool {
	return g.inferred[[3]string{from, edgeType, to}]
}

func newGraph(s *facts.Snapshot) *graph {
	g := &graph{snap: s, byID: map[string]facts.Fact{}, out: map[string]map[string][]string{}, in: map[string]map[string][]string{}, inferred: map[[3]string]bool{}}
	for _, f := range s.Facts {
		g.byID[f.ID] = f
	}
	for _, e := range s.Edges {
		if g.out[e.From] == nil {
			g.out[e.From] = map[string][]string{}
		}
		if g.in[e.To] == nil {
			g.in[e.To] = map[string][]string{}
		}
		if e.Derivation.Type == facts.Inferred {
			g.inferred[[3]string{e.From, e.Type, e.To}] = true
		}
		g.out[e.From][e.Type] = append(g.out[e.From][e.Type], e.To)
		g.in[e.To][e.Type] = append(g.in[e.To][e.Type], e.From)
	}
	for _, m := range []map[string]map[string][]string{g.out, g.in} {
		for _, byType := range m {
			for t := range byType {
				sort.Strings(byType[t])
			}
		}
	}
	return g
}

// kind returns the facts of exactly this kind, sorted by name then ID.
func (g *graph) kind(kind string) []facts.Fact {
	var out []facts.Fact
	for _, f := range g.snap.Facts {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// targets returns the known facts reached from id by edges of edgeType.
func (g *graph) targets(id, edgeType string) []facts.Fact {
	var out []facts.Fact
	for _, to := range g.out[id][edgeType] {
		if f, ok := g.byID[to]; ok {
			out = append(out, f)
		}
	}
	return out
}

// sources returns the known facts that reach id by edges of edgeType.
func (g *graph) sources(id, edgeType string) []facts.Fact {
	var out []facts.Fact
	for _, from := range g.in[id][edgeType] {
		if f, ok := g.byID[from]; ok {
			out = append(out, f)
		}
	}
	return out
}

// vpcOf returns the VPC that contains a fact, if any.
func (g *graph) vpcOf(id string) (facts.Fact, bool) {
	for _, src := range g.sources(id, facts.EdgeContains) {
		if src.Kind == "aws.ec2.vpc" {
			return src, true
		}
	}
	return facts.Fact{}, false
}

// servicesBehind follows listener/rule -> target group -> workload edges
// and returns the facts registered as targets.
func (g *graph) servicesBehind(lbID string) []facts.Fact {
	seen := map[string]bool{}
	var out []facts.Fact
	for _, tg := range g.targetGroups(lbID) {
		for _, w := range g.targets(tg.ID, facts.EdgeRoutesTo) {
			if !seen[w.ID] {
				seen[w.ID] = true
				out = append(out, w)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// targetGroups returns the target groups a load balancer's listeners and
// their rules forward to.
func (g *graph) targetGroups(lbID string) []facts.Fact {
	seen := map[string]bool{}
	var out []facts.Fact
	add := func(from string) {
		for _, tg := range g.targets(from, facts.EdgeRoutesTo) {
			if !seen[tg.ID] {
				seen[tg.ID] = true
				out = append(out, tg)
			}
		}
	}
	for _, l := range g.targets(lbID, facts.EdgeContains) {
		add(l.ID)
		for _, r := range g.targets(l.ID, facts.EdgeContains) {
			add(r.ID)
		}
	}
	return out
}

// behindLB is one thing a load balancer sends traffic to.
type behindLB struct {
	fact facts.Fact
	// kubernetes: a workload found through the Ingress or Service the load
	// balancer was created for, not a registered target.
	kubernetes bool
	// inferred: that path rests on the load balancer's tags and a manifest
	// in a repository, not on what a cluster reported.
	inferred bool
}

// behind is the one answer to "what does this load balancer send traffic
// to", for every document and the diagram: the workloads behind the
// Kubernetes Ingress or Service it serves, then the registered targets
// that were read (instances, Auto Scaling groups, ECS services).
//
// An empty answer does not mean the load balancer leads nowhere: the
// targets of a group may be of a type that is not read (pod addresses, a
// function). notFollowed says which it is.
func (g *graph) behind(lbID string) []behindLB {
	var out []behindLB
	_, ws := g.manifestsBehind(lbID)
	for _, w := range ws {
		out = append(out, behindLB{fact: w, kubernetes: true, inferred: !g.observedPath(lbID, w.ID)})
	}
	for _, w := range g.servicesBehind(lbID) {
		out = append(out, behindLB{fact: w})
	}
	return out
}

// notFollowed says, for a load balancer behind which nothing was found, why
// that is: in words that do not claim more than was read.
func (g *graph) notFollowed(lb facts.Fact) string {
	tgs := g.targetGroups(lb.ID)
	if len(tgs) == 0 {
		return "no target group that was read"
	}
	types := map[string]bool{}
	for _, tg := range tgs {
		if incomplete(g.snap, tg) {
			return "targets that were not read"
		}
		types[strAttr(tg, "target_type")] = true
	}
	var what []string
	for _, t := range []struct{ typ, text string }{{"ip", "IP addresses"}, {"lambda", "a Lambda function"}, {"alb", "another load balancer"}} {
		if types[t.typ] {
			what = append(what, t.text)
			delete(types, t.typ)
		}
	}
	delete(types, "instance")
	switch {
	case len(what) > 0:
		return "targets that are not read one by one (" + strings.Join(what, ", ") + ")"
	case len(types) > 0:
		return "no target that was read" // a type this version does not know
	}
	return "nothing: no instance is registered"
}

// eksOf returns the EKS cluster that a cluster read through its API server
// is: the two have the same API endpoint (components' rule:api-server).
func (g *graph) eksOf(clusterID string) (facts.Fact, bool) {
	if g.same == nil {
		g.same = facts.SameClusters(g.snap)
	}
	eks, ok := g.same[clusterID]
	return g.byID[eks], ok
}

// apisOf returns the clusters read through their API server that are this
// EKS cluster.
func (g *graph) apisOf(eksID string) []facts.Fact {
	var out []facts.Fact
	for _, c := range g.sources(eksID, facts.EdgeRunsOn) {
		if eks, ok := g.eksOf(c.ID); ok && eks.ID == eksID {
			out = append(out, c)
		}
	}
	return out
}

// clusterOf returns the EKS cluster an Auto Scaling group provides nodes
// for, through its node group.
func (g *graph) clusterOf(asgID string) (facts.Fact, bool) {
	for _, ng := range g.sources(asgID, facts.EdgeContains) {
		if ng.Kind != "aws.eks.nodegroup" {
			continue
		}
		for _, c := range g.sources(ng.ID, facts.EdgeContains) {
			if c.Kind == "aws.eks.cluster" {
				return c, true
			}
		}
	}
	return facts.Fact{}, false
}

// manifestsBehind returns the Kubernetes Services a load balancer leads to,
// directly or through an Ingress, and the workloads those select. They are
// read from the cluster when it was scanned; otherwise they are manifests
// in a repository, linked through the load balancer's tags.
func (g *graph) manifestsBehind(lbID string) (services, workloads []facts.Fact) {
	seenSvc, seenW := map[string]bool{}, map[string]bool{}
	addService := func(svc facts.Fact) {
		if svc.Kind != "k8s.service" || seenSvc[svc.ID] {
			return
		}
		seenSvc[svc.ID] = true
		services = append(services, svc)
		for _, w := range g.targets(svc.ID, facts.EdgeRoutesTo) {
			if w.Kind == "k8s.workload" && !seenW[w.ID] {
				seenW[w.ID] = true
				workloads = append(workloads, w)
			}
		}
	}
	for _, t := range g.targets(lbID, facts.EdgeRoutesTo) {
		addService(t)
		if t.Kind == "k8s.ingress" {
			for _, svc := range g.targets(t.ID, facts.EdgeRoutesTo) {
				addService(svc)
			}
		}
	}
	return services, workloads
}

// observedPath reports whether a load balancer reaches a workload only by
// observed links (a cluster's own report), not by inference from tags.
func (g *graph) observedPath(lbID, workloadID string) bool {
	via := func(from string, svc facts.Fact) bool {
		return svc.Kind == "k8s.service" && live(svc) && !g.isInferred(from, facts.EdgeRoutesTo, svc.ID) &&
			contains(g.out[svc.ID][facts.EdgeRoutesTo], workloadID)
	}
	for _, t := range g.targets(lbID, facts.EdgeRoutesTo) {
		if g.isInferred(lbID, facts.EdgeRoutesTo, t.ID) {
			continue
		}
		if via(lbID, t) {
			return true
		}
		if t.Kind == "k8s.ingress" {
			for _, svc := range g.targets(t.ID, facts.EdgeRoutesTo) {
				if via(t.ID, svc) {
					return true
				}
			}
		}
	}
	return false
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// evidence renders a fact's source reference for a document. It prints only
// what the fact's hash covers: the file path or ARN, not the commit or line
// number, which change on every commit while the fact stays the same.
// facts.json keeps the precise location.
func evidence(f facts.Fact) string {
	return code(f.Ref.Value)
}

// nodeID returns a stable Mermaid node ID for a fact.
func nodeID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "n" + hex.EncodeToString(sum[:5])
}

// value returns a structural attribute or, failing that, a detail. Volatile
// values are never rendered.
func value(f facts.Fact, key string) any {
	if v, ok := f.Attributes[key]; ok && v != nil {
		return v
	}
	return f.Details[key]
}

func strAttr(f facts.Fact, key string) string {
	if v := value(f, key); v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

func boolAttr(f facts.Fact, key string) bool {
	b, _ := value(f, key).(bool)
	return b
}

func listAttr(f facts.Fact, key string) []string {
	switch v := value(f, key).(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			out = append(out, fmt.Sprint(e))
		}
		return out
	}
	return nil
}

func displayName(f facts.Fact) string {
	name := f.Name
	if name == "" {
		name = f.ID[strings.LastIndexAny(f.ID, "/:")+1:]
	}
	// Kept from an earlier scan, in whole or in part: wherever it is named,
	// say so.
	switch f.Stale {
	case facts.StaleNotRead:
		name += " (not read in this scan)"
	case facts.StalePartly:
		name += " (partly read in this scan)"
	}
	// AWS refused part of this one resource (kinds.go, "unread").
	if len(listAttr(f, "unread")) > 0 {
		name += " (not fully read)"
	}
	return name
}

// mdEscape keeps table cells on one line and escapes pipes.
func mdEscape(s string) string {
	// For text that is not from the escaped copy (a summary written by a
	// model): it keeps its Markdown, but cannot end a table cell or a line.
	var b strings.Builder
	for i, c := range s {
		switch {
		case c == '\n' || c == '\r':
			c = ' '
		case c == '|' && (i == 0 || s[i-1] != '\\'):
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}
