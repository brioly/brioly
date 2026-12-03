// Package components groups facts into the logical parts of a system
// (workloads, data stores, entry points) by following edges from an anchor
// fact. Grouping is rule-based and needs no LLM and no earlier state, so the
// same environment always yields the same components with the same IDs.
// A registry file lets people rename, merge and annotate them.
//
// See docs/design/fact-schema-v1.md, section 2.
package components

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/brioly/brioly/pkg/facts"
)

// Roles.
const (
	RoleWorkload    = "workload" // refined by the enrich step or the registry
	RoleDataStore   = "data_store"
	RoleNetworkEdge = "network_edge"
	RolePlatform    = "platform"  // a cluster that runs workloads, with its nodes
	RoleMessaging   = "messaging" // a queue or a topic between workloads
	RoleCodeOnly    = "code_only"
)

// WorkloadRoles are the refinements of RoleWorkload.
var WorkloadRoles = []string{"frontend", "backend_api", "worker", "scheduled_job"}

// ProducerNameMatch marks built_from edges added by the name-match rule.
const ProducerNameMatch = "rule:name-match"

// ProducerK8sServiceTag marks routes_to edges from a load balancer to the
// Service manifest named by the tags Kubernetes put on the load balancer.
// It is inferred: the manifest in the repository may not be what is deployed.
const ProducerK8sServiceTag = "rule:k8s-service-tag"

// ProducerK8sManifestMatch marks defines edges from a workload declared in
// a repository to the workload of the same kind, namespace and name that
// runs in a cluster.
const ProducerK8sManifestMatch = "rule:k8s-manifest-match"

// ProducerGitLink marks built_from edges from a Vercel project to the
// repository it is connected to. It is observed: the project's own
// configuration names the repository by its full name on GitHub, and the
// repository that was scanned has that name.
const ProducerGitLink = "rule:git-link"

// Rule reports whether producer is the name of one of this package's
// rules. A snapshot that came from elsewhere can name any producer on an
// edge; code that passes a producer on (to a model, see package enrich)
// passes only these.
func Rule(producer string) bool {
	switch producer {
	case ProducerNameMatch, ProducerK8sServiceTag, ProducerK8sManifestMatch,
		ProducerHostMatch, ProducerIngressHost, ProducerServiceName, ProducerProjectDomain,
		ProducerDeployTarget, ProducerDeployManifest, ProducerImagePush, ProducerDeployPath, ProducerGitLink, ProducerTableName, ProducerProjectEndpoint:
		return true
	}
	return false
}

// liveConnector is the connector of facts read from a cluster's API server
// (kube.Connector); k8s.* facts of other connectors come from manifests.
const liveConnector = "kubernetes"

func workloadKey(f facts.Fact) string {
	return fmt.Sprint(f.Attributes["namespace"]) + "/" + strings.ToLower(fmt.Sprint(f.Attributes["workload_kind"])) + "/" + f.Name
}

var workloadKinds = map[string]bool{
	"aws.ecs.service": true, "aws.ecs.scheduled_task": true, "aws.lambda.function": true, "aws.autoscaling.group": true,
	"aws.ec2.instance": true, "k8s.workload": true,
	"cloudflare.worker": true, "cloudflare.pages_project": true,
	"vercel.project": true,
}

// index is a lookup view of a snapshot.
type index struct {
	byID map[string]facts.Fact
	out  map[string]map[string][]string // from -> type -> to
	in   map[string]map[string][]string // to -> type -> from
}

func newIndex(s *facts.Snapshot) *index {
	ix := &index{byID: map[string]facts.Fact{}, out: map[string]map[string][]string{}, in: map[string]map[string][]string{}}
	for _, f := range s.Facts {
		ix.byID[f.ID] = f
	}
	for _, e := range s.Edges {
		if ix.out[e.From] == nil {
			ix.out[e.From] = map[string][]string{}
		}
		if ix.in[e.To] == nil {
			ix.in[e.To] = map[string][]string{}
		}
		ix.out[e.From][e.Type] = append(ix.out[e.From][e.Type], e.To)
		ix.in[e.To][e.Type] = append(ix.in[e.To][e.Type], e.From)
	}
	return ix
}

// targets returns known facts of the given kind reached from id.
func (ix *index) targets(id, edgeType, kind string) []string {
	return ix.filter(ix.out[id][edgeType], kind)
}

// sources returns known facts of the given kind that reach id.
func (ix *index) sources(id, edgeType, kind string) []string {
	return ix.filter(ix.in[id][edgeType], kind)
}

func (ix *index) filter(ids []string, kind string) []string {
	var out []string
	for _, id := range ids {
		if f, ok := ix.byID[id]; ok && f.Kind == kind {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// connected reports whether a relationship of the request or data flow
// (routes_to, depends_on, exposes) ties id to another fact that was read.
func (ix *index) connected(id string) bool {
	for _, m := range []map[string][]string{ix.out[id], ix.in[id]} {
		for _, t := range []string{facts.EdgeRoutesTo, facts.EdgeDependsOn, facts.EdgeExposes} {
			for _, other := range m[t] {
				if _, ok := ix.byID[other]; ok && other != id {
					return true
				}
			}
		}
	}
	return false
}

// Build groups the snapshot's facts into components, applies the registry
// (which may be nil), and stores the result in s.Components and
// s.Annotations. It may add built_from edges. Call s.Finalize afterwards.
// The returned warnings are meant for the user.
func Build(s *facts.Snapshot, reg *Registry) []string {
	linkClusters(s)
	linkNodes(s)
	linkHosts(s)
	linkRefs(s)
	warnings := linkDeploys(s)
	ix := newIndex(s)
	comps := map[string]*facts.Component{} // by anchor fact ID
	claimed := map[string]bool{}           // listener rules owned by a workload
	claimedTG := map[string]bool{}         // target groups owned by a workload

	add := func(anchor facts.Fact, role string) *facts.Component {
		c := &facts.Component{ID: facts.ComponentID(anchor.ID), Anchor: anchor.ID, Name: nameOf(anchor), Role: role, Members: []string{anchor.ID}}
		comps[anchor.ID] = c
		return c
	}

	// A workload declared in a repository and the workload that runs in a
	// cluster under the same kind, namespace and name are one thing: the
	// running one is the anchor and the manifest joins its component. The
	// link is inferred, and made only when exactly one manifest declares it
	// (overlays repeat the same names per environment).
	running := map[string][]string{}  // key -> live workload fact IDs
	declared := map[string][]string{} // key -> manifest workload fact IDs
	for _, f := range s.Facts {
		if f.Kind != "k8s.workload" {
			continue
		}
		if f.Source.Connector == liveConnector {
			running[workloadKey(f)] = append(running[workloadKey(f)], f.ID)
		} else {
			declared[workloadKey(f)] = append(declared[workloadKey(f)], f.ID)
		}
	}
	manifestOf := map[string][]string{} // live workload fact ID -> manifest fact IDs
	absorbed := map[string]bool{}       // manifest workloads that are not anchors
	keys := make([]string, 0, len(declared))
	for key := range declared {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		live, ms := running[key], declared[key]
		if len(live) == 0 {
			continue
		}
		for _, m := range ms {
			absorbed[m] = true
		}
		if len(ms) > 1 {
			warnings = append(warnings, fmt.Sprintf("workload %s runs in a cluster and %d manifests declare it; brioly cannot tell which one is deployed", key, len(ms)))
			continue
		}
		for _, l := range live {
			manifestOf[l] = append(manifestOf[l], ms[0])
			s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeDefines, ms[0], l,
				facts.Derivation{Type: facts.Inferred, Evidence: []string{ms[0], l}, Producer: ProducerK8sManifestMatch}, nil))
		}
	}

	// Workloads: the anchor, its task definition, the target groups that
	// route to it, and the listener rules that only route to those.
	for _, f := range s.Facts {
		if !workloadKinds[f.Kind] || absorbed[f.ID] {
			continue
		}
		// The Auto Scaling group of a node group is part of its cluster:
		// it runs whatever the cluster schedules, not one workload.
		if len(ix.sources(f.ID, facts.EdgeContains, "aws.eks.nodegroup")) > 0 {
			continue
		}
		c := add(f, RoleWorkload)
		c.Members = append(c.Members, ix.targets(f.ID, facts.EdgeUses, "aws.ecs.task_definition")...)
		// The IAM roles it runs as: the one a function names, and those of
		// a service's task definition.
		c.Members = append(c.Members, ix.targets(f.ID, facts.EdgeUses, "aws.iam.role")...)
		for _, td := range ix.targets(f.ID, facts.EdgeUses, "aws.ecs.task_definition") {
			c.Members = append(c.Members, ix.targets(td, facts.EdgeUses, "aws.iam.role")...)
		}
		c.Members = append(c.Members, ix.sources(f.ID, facts.EdgeRoutesTo, "k8s.service")...)
		for _, m := range manifestOf[f.ID] {
			c.Members = append(c.Members, m)
			c.Members = append(c.Members, ix.sources(m, facts.EdgeRoutesTo, "k8s.service")...)
		}
		tgs := ix.sources(f.ID, facts.EdgeRoutesTo, "aws.elbv2.target_group")
		c.Members = append(c.Members, tgs...)
		own := map[string]bool{}
		for _, tg := range tgs {
			own[tg] = true
			claimedTG[tg] = true
		}
		for _, tg := range tgs {
			for _, rule := range ix.sources(tg, facts.EdgeRoutesTo, "aws.elbv2.rule") {
				all := true
				for _, dest := range ix.out[rule][facts.EdgeRoutesTo] {
					all = all && own[dest]
				}
				if all && !claimed[rule] {
					claimed[rule] = true
					c.Members = append(c.Members, rule)
				}
			}
		}
		// How it is delivered: the workflow targets that deploy it or push
		// its image, with their workflows.
		c.Members = append(c.Members, deliveryMembers(ix, c.Members)...)
	}

	// Data stores: clusters and standalone instances. The instances of a
	// cluster are not members: replica auto scaling adds and removes them,
	// and the cluster fact already describes the data store.
	for _, f := range s.Facts {
		switch f.Kind {
		case "aws.rds.cluster":
			add(f, RoleDataStore)
		case "aws.rds.instance":
			if _, inCluster := f.Attributes["cluster_id"]; !inCluster {
				add(f, RoleDataStore)
			}
		}
	}

	// More data stores, queues and topics. A cache or a table is a data
	// store like a database. Buckets, queues and topics are many in most
	// accounts (logs, build artifacts, one queue per job), and most are part
	// of nothing that is described here: one is a component only when a
	// relationship ties it to something else that was read (a distribution
	// serves it, it notifies or triggers a function, a topic feeds it).
	// The others are still listed in the documents.
	for _, f := range s.Facts {
		switch f.Kind {
		case "aws.elasticache.cache", "aws.dynamodb.table":
			add(f, RoleDataStore)
		case "aws.s3.bucket":
			if ix.connected(f.ID) {
				add(f, RoleDataStore)
			}
		case "aws.sns.topic":
			if ix.connected(f.ID) {
				add(f, RoleMessaging)
			}
		case "aws.sqs.queue":
			// The dead-letter queue of one queue belongs to that queue.
			if len(ix.sources(f.ID, facts.EdgeRoutesTo, "aws.sqs.queue")) == 1 && len(ix.targets(f.ID, facts.EdgeRoutesTo, "aws.sqs.queue")) == 0 {
				continue
			}
			if ix.connected(f.ID) {
				c := add(f, RoleMessaging)
				for _, dlq := range ix.targets(f.ID, facts.EdgeRoutesTo, "aws.sqs.queue") {
					if len(ix.sources(dlq, facts.EdgeRoutesTo, "aws.sqs.queue")) == 1 && len(ix.targets(dlq, facts.EdgeRoutesTo, "aws.sqs.queue")) == 0 {
						c.Members = append(c.Members, dlq)
					}
				}
			}
		}
	}

	// More entry points: a CloudFront distribution, an API Gateway API, and
	// a Route 53 zone with the records that name hosts (like a Cloudflare
	// zone, below).
	for _, f := range s.Facts {
		switch f.Kind {
		case "aws.cloudfront.distribution":
			// With the web ACL that stands in front of it.
			c := add(f, RoleNetworkEdge)
			c.Members = append(c.Members, ix.targets(f.ID, facts.EdgeUses, "aws.wafv2.web_acl")...)
		case "aws.apigateway.api":
			add(f, RoleNetworkEdge)
		case "aws.route53.hosted_zone":
			c := add(f, RoleNetworkEdge)
			for _, r := range ix.targets(f.ID, facts.EdgeContains, "aws.route53.record") {
				if HostRecord(ix.byID[r]) {
					c.Members = append(c.Members, r)
				}
			}
		}
	}

	same := facts.SameClusters(s)
	// Platforms: an EKS cluster, its node groups and their Auto Scaling
	// groups.
	for _, f := range s.Facts {
		// A cluster read through its API server that is an EKS cluster
		// (linkClusters) is part of that cluster's component.
		if _, eks := same[f.ID]; f.Kind == "k8s.cluster" && !eks {
			add(f, RolePlatform)
		}
		if f.Kind != "aws.eks.cluster" {
			continue
		}
		c := add(f, RolePlatform)
		for _, api := range ix.sources(f.ID, facts.EdgeRunsOn, "k8s.cluster") {
			if same[api] == f.ID {
				c.Members = append(c.Members, api)
			}
		}
		c.Members = append(c.Members, ix.targets(f.ID, facts.EdgeContains, "aws.eks.fargate_profile")...)
		for _, ng := range ix.targets(f.ID, facts.EdgeContains, "aws.eks.nodegroup") {
			c.Members = append(c.Members, ng)
			c.Members = append(c.Members, ix.targets(ng, facts.EdgeContains, "aws.autoscaling.group")...)
		}
	}

	// Entry points: a load balancer, its listeners, the rules no workload
	// owns (redirects, fixed responses, rules spanning workloads) and the
	// target groups no workload owns (those that point at cluster nodes).
	servedIngress := map[string]bool{} // Ingresses that belong to a load balancer
	services := map[string][]string{}  // "namespace/name" -> k8s.service fact IDs declared in manifests
	for _, f := range s.Facts {
		if f.Kind == "k8s.service" && f.Source.Connector != liveConnector {
			key := fmt.Sprint(f.Attributes["namespace"]) + "/" + f.Name
			services[key] = append(services[key], f.ID)
		}
	}
	for _, f := range s.Facts {
		if f.Kind != "aws.elbv2.load_balancer" {
			continue
		}
		c := add(f, RoleNetworkEdge)
		// The web ACL that stands in front of it is part of the entry
		// point. One web ACL can stand in front of several: it is a member
		// of each.
		c.Members = append(c.Members, ix.targets(f.ID, facts.EdgeUses, "aws.wafv2.web_acl")...)
		addTGs := func(from string) {
			for _, tg := range ix.targets(from, facts.EdgeRoutesTo, "aws.elbv2.target_group") {
				if !claimedTG[tg] {
					c.Members = append(c.Members, tg)
				}
			}
		}
		for _, l := range ix.targets(f.ID, facts.EdgeContains, "aws.elbv2.listener") {
			c.Members = append(c.Members, l)
			addTGs(l)
			for _, rule := range ix.targets(l, facts.EdgeContains, "aws.elbv2.rule") {
				if !claimed[rule] {
					c.Members = append(c.Members, rule)
					addTGs(rule)
				}
			}
		}
		// The Ingresses a cluster reports this load balancer for.
		readFromCluster := false
		for _, t := range ix.out[f.ID][facts.EdgeRoutesTo] {
			switch o := ix.byID[t]; {
			case o.Kind == "k8s.ingress":
				c.Members = append(c.Members, t)
				servedIngress[t] = true
				readFromCluster = true
			case o.Kind == "k8s.service" && o.Source.Connector == liveConnector:
				readFromCluster = true
			}
		}
		// A load balancer made by Kubernetes is tagged with its Service.
		// When the cluster was not read and exactly one manifest declares
		// that Service, link them by inference.
		if key, _ := f.Attributes["k8s_service"].(string); key != "" && !readFromCluster {
			switch m := services[key]; len(m) {
			case 0:
			case 1:
				s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeRoutesTo, f.ID, m[0],
					facts.Derivation{Type: facts.Inferred, Evidence: []string{f.ID, m[0]}, Producer: ProducerK8sServiceTag}, nil))
				// The tags also name the cluster, so the workloads that
				// Service selects run there.
				for _, cl := range ix.targets(f.ID, facts.EdgeExposes, "aws.eks.cluster") { // tags only exist on AWS
					for _, w := range ix.targets(m[0], facts.EdgeRoutesTo, "k8s.workload") {
						s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeRunsOn, w, cl,
							facts.Derivation{Type: facts.Inferred, Evidence: []string{f.ID, m[0], w}, Producer: ProducerK8sServiceTag}, nil))
					}
				}
			default:
				warnings = append(warnings, fmt.Sprintf("load balancer %q serves Kubernetes service %s, which %d manifests declare; brioly cannot tell which one is deployed", f.Name, key, len(m)))
			}
		}
	}

	// Cloudflare: a zone with the records that name hosts, a tunnel, and a
	// load balancer with its pools are entry points. Mail, delegation,
	// text and validation records are not members: they lead to no workload.
	for _, f := range s.Facts {
		switch f.Kind {
		case "cloudflare.zone":
			c := add(f, RoleNetworkEdge)
			for _, r := range ix.targets(f.ID, facts.EdgeContains, "cloudflare.dns_record") {
				if HostRecord(ix.byID[r]) {
					c.Members = append(c.Members, r)
				}
			}
		case "cloudflare.tunnel":
			add(f, RoleNetworkEdge)
		case "cloudflare.load_balancer":
			c := add(f, RoleNetworkEdge)
			c.Members = append(c.Members, ix.targets(f.ID, facts.EdgeRoutesTo, "cloudflare.lb_pool")...)
		}
	}

	// An Ingress no load balancer fact serves (an in-cluster controller, or
	// a load balancer outside the scan) is an entry point of its own.
	for _, f := range s.Facts {
		if f.Kind == "k8s.ingress" && !servedIngress[f.ID] {
			add(f, RoleNetworkEdge)
		}
	}

	// Repositories: linked to a workload when exactly one repository's name
	// matches the workload's name or one of its image repositories.
	repos := map[string][]string{} // short name -> repo fact IDs
	var scanned []facts.Fact       // every repository
	for _, f := range s.Facts {
		if f.Kind == "code.repository" {
			short := strings.ToLower(path.Base(f.Name))
			repos[short] = append(repos[short], f.ID)
			scanned = append(scanned, f)
		}
	}
	linked := map[string]bool{}
	byImage, byDeploy := deployEvidence(ix, comps)
	for _, anchor := range sortedAnchors(comps) {
		c := comps[anchor]
		if c.Role != RoleWorkload {
			continue
		}
		link := func(r, producer string) {
			c.Members = append(c.Members, r)
			linked[r] = true
			typ := facts.Inferred
			if producer == ProducerGitLink {
				typ = facts.Observed
			}
			s.Edges = append(s.Edges, facts.NewEdge(facts.EdgeBuiltFrom, c.Anchor, r,
				facts.Derivation{Type: typ, Evidence: []string{c.Anchor, r}, Producer: producer}, nil))
		}
		// A Vercel project says which repository it is connected to. When
		// that repository was scanned, it is the project's code, whatever
		// else has a similar name.
		if r := gitLinked(ix.byID[c.Anchor], scanned); r != "" {
			link(r, ProducerGitLink)
			continue
		}
		// The repository a project states is also what a name may not
		// contradict: a repository on GitHub that belongs to someone else
		// is not it, whatever it is called.
		stated := attrString(ix.byID[c.Anchor], "repository")
		if ix.byID[c.Anchor].Kind != "vercel.project" {
			stated = ""
		}
		// The repository whose workflow pushes the image this component
		// alone runs is its code, whatever the two are called.
		if built := byImage[anchor]; len(built) == 1 {
			link(built[0], ProducerDeployPath)
			continue
		} else if len(built) > 1 {
			warnings = append(warnings, fmt.Sprintf("workflows in %d repositories push the image of component %q; link the right one with \"add\" in the components file", len(built), c.Name))
		}
		candidates := map[string]bool{}
		for _, n := range workloadNames(ix, c) {
			for _, r := range repos[n] {
				if owner := githubOwner(ix.byID[r]); stated != "" && owner != "" && !strings.EqualFold(owner, path.Dir(stated)) {
					continue
				}
				candidates[r] = true
			}
		}
		// A repository that only deploys the component (and nothing else)
		// says less than a name that fits exactly one repository: that one
		// may be where deploys are run from. It decides only where names
		// decide nothing, or between repositories of the same name.
		deployer := ""
		if d := byDeploy[anchor]; len(d) == 1 {
			deployer = d[0]
		}
		switch {
		case len(candidates) == 1:
			for r := range candidates {
				link(r, ProducerNameMatch)
			}
		case deployer != "" && (len(candidates) == 0 || candidates[deployer]):
			link(deployer, ProducerDeployPath)
		case len(candidates) > 1:
			warnings = append(warnings, fmt.Sprintf("component %q matches %d repositories by name; link the right one with \"add\" in the components file", c.Name, len(candidates)))
		case len(byDeploy[anchor]) > 1:
			warnings = append(warnings, fmt.Sprintf("workflows in %d repositories deploy component %q; link the right one with \"add\" in the components file", len(byDeploy[anchor]), c.Name))
		}
	}
	for _, f := range s.Facts {
		if f.Kind == "code.repository" && !linked[f.ID] {
			add(f, RoleCodeOnly)
		}
	}

	list := make([]*facts.Component, 0, len(comps))
	for _, anchor := range sortedAnchors(comps) {
		list = append(list, comps[anchor])
	}
	list, notes, regWarnings := applyRegistry(list, reg, ix)
	warnings = append(warnings, regWarnings...)
	s.RegistryKey = reg.structureKey()

	s.Components = s.Components[:0]
	for _, c := range list {
		c.Members = facts.SortedStrings(c.Members)
		s.Components = append(s.Components, *c)
	}
	s.Annotations = notes
	return warnings
}

func nameOf(f facts.Fact) string {
	if f.Name != "" {
		return f.Name
	}
	return f.ID[strings.LastIndexAny(f.ID, "/:")+1:]
}

func sortedAnchors(m map[string]*facts.Component) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// workloadNames returns the lower-case names a repository could share with
// the workload: its own name and the last path element of its images.
func workloadNames(ix *index, c *facts.Component) []string {
	names := map[string]bool{}
	for _, m := range c.Members {
		f := ix.byID[m]
		switch f.Kind {
		case "aws.ecs.service", "aws.lambda.function", "k8s.workload", "cloudflare.worker", "cloudflare.pages_project", "vercel.project":
			names[strings.ToLower(f.Name)] = true
		}
		// A Pages project names the repository it is built from, and so
		// does a Vercel project.
		if repo, _ := f.Attributes["repository"].(string); repo != "" {
			names[strings.ToLower(path.Base(repo))] = true
		}
		for _, img := range stringList(f.Attributes["image_repositories"]) {
			names[strings.ToLower(path.Base(img))] = true
		}
		if cs, ok := f.Attributes["containers"].([]any); ok {
			for _, raw := range cs {
				if m, ok := raw.(map[string]any); ok {
					if img, _ := m["image_repository"].(string); img != "" {
						names[strings.ToLower(path.Base(img))] = true
					}
				}
			}
		}
	}
	delete(names, "")
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// githubRemote matches the address of a repository on GitHub as the remote
// of a checkout has it.
var githubRemote = regexp.MustCompile(`^(?:https://|http://|ssh://git@|git://|git@)(?:www\.)?github\.com[:/]([^/:@\s]+)/([^/\s]+?)(?:\.git)?/?$`)

// onGitHub returns the name ("owner/name") of the repository on GitHub a
// scanned repository is a copy of: what its remote says. The repository's
// ID is not asked: a name given to it in brioly.yaml replaces the name in
// the ID, and is whatever its user chose. Empty when the scan knows no
// GitHub remote for it.
func onGitHub(repo facts.Fact) string {
	if repo.Kind != "code.repository" || repo.Ref.Type != facts.RefURL {
		return ""
	}
	if m := githubRemote.FindStringSubmatch(repo.Ref.Value); m != nil {
		return m[1] + "/" + m[2]
	}
	return ""
}

// githubOwner returns the account on GitHub a scanned repository belongs
// to: by its remote, or else by its ID ("gh:owner/name"). Empty for a
// repository that is not known to be on GitHub.
func githubOwner(repo facts.Fact) string {
	if name := onGitHub(repo); name != "" {
		return path.Dir(name)
	}
	if rest, ok := strings.CutPrefix(repo.ID, "gh:"); ok {
		owner, _, _ := strings.Cut(rest, "/")
		return owner
	}
	return ""
}

// scannedDir returns which directory of its repository on GitHub a scanned
// repository covers ("" for all of it), and whether that is known.
//
//   - A directory of a checkout scanned by itself has it after "//" in its ID.
//   - A scan under a name of the user's choosing has that name for an ID,
//     whatever part of the checkout it covers; the collector records the
//     directory apart (checkout_dir, "." for all of it).
//   - Otherwise the ID is the repository's own name on GitHub, and the scan
//     is of all of it.
//
// A scan under another name that says nothing of its directory (made before
// the directory was recorded) could be any part of the repository: it is
// not known, and nothing is concluded from it.
func scannedDir(repo facts.Fact, github string) (dir string, known bool) {
	if _, sub, ok := strings.Cut(repo.ID, "//"); ok {
		return sub, sub != ""
	}
	if v, ok := repo.Volatile["checkout_dir"].(string); ok {
		if v == "." {
			return "", true
		}
		return v, v != ""
	}
	return "", strings.EqualFold(repo.ID, facts.RepoID(path.Dir(github), path.Base(github)))
}

// gitLinked returns the scanned repository a Vercel project is connected
// to, or "". The project names the repository as GitHub does ("acme/web"),
// and the remote of a scanned repository says which repository on GitHub it
// is. The link is to the scan of what the project is built from: of the
// directory the project names when that directory was scanned by itself,
// otherwise of the whole repository. A scan of another directory, or of a
// part that is not known, is never linked and never stands in the way.
// Names on GitHub do not differ by case alone; paths inside a repository
// do. When two scans fit, neither is linked.
func gitLinked(project facts.Fact, scanned []facts.Fact) string {
	if project.Kind != "vercel.project" || attrString(project, "git_provider") != "github" {
		return ""
	}
	repo, root := attrString(project, "repository"), attrString(project, "root_directory")
	if repo == "" {
		return ""
	}
	var whole, directory []string
	for _, r := range scanned {
		github := onGitHub(r)
		if !strings.EqualFold(github, repo) {
			continue
		}
		switch dir, known := scannedDir(r, github); {
		case !known:
		case dir == "":
			whole = append(whole, r.ID)
		case dir == root:
			directory = append(directory, r.ID)
		}
	}
	switch {
	case len(directory) == 1:
		return directory[0]
	case len(directory) == 0 && len(whole) == 1:
		return whole[0]
	}
	return ""
}

func stringList(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			out = append(out, fmt.Sprint(e))
		}
		return out
	}
	return nil
}

// Relation is a relationship between two components, derived from the edges
// between their members.
type Relation struct {
	From, Type, To string // component IDs and an edge type
}

// Relations returns the depends_on, routes_to and runs_on relationships between
// components, sorted, and the exposes relationships a DNS record makes: the
// zone it is in gives a name to what the record leads to.
func Relations(s *facts.Snapshot) []Relation {
	out, _, _ := relations(s)
	return out
}

// Through returns, for each exposes relation, the DNS records that make
// it, by fact ID, sorted: the names under which the one component is
// reached through the other.
func Through(s *facts.Snapshot) map[Relation][]string {
	_, _, through := relations(s)
	return through
}

// InferredRelations returns the relations that rest on inference alone:
// every edge between the two components' members that makes the relation
// is inferred. The value is the rules that made those edges (such as
// "rule:service-name"), sorted. Only the names of this package's rules are
// in it (see Rule): an edge may say anything about what produced it, and
// the value is passed on to a model. A relation that one observed edge
// supports is not in the map.
func InferredRelations(s *facts.Snapshot) map[Relation][]string {
	_, inferred, _ := relations(s)
	return inferred
}

func relations(s *facts.Snapshot) ([]Relation, map[Relation][]string, map[Relation][]string) {
	record := map[string]bool{}
	for _, f := range s.Facts {
		if f.Kind == "cloudflare.dns_record" || f.Kind == "aws.route53.record" {
			record[f.ID] = true
		}
	}
	through := map[Relation][]string{}
	owner := map[string]string{}
	for _, c := range s.Components {
		for _, m := range c.Members {
			if _, taken := owner[m]; !taken {
				owner[m] = c.ID
			}
		}
	}
	seen := map[Relation]bool{}
	observed := map[Relation]bool{}
	producers := map[Relation]map[string]bool{}
	var out []Relation
	for _, e := range s.Edges {
		// Of exposes, only what a DNS record exposes: a load balancer that
		// Kubernetes tagged with its cluster "exposes" the cluster, which
		// says nothing about how a request travels.
		if e.Type != facts.EdgeDependsOn && e.Type != facts.EdgeRoutesTo && e.Type != facts.EdgeRunsOn && !(e.Type == facts.EdgeExposes && record[e.From]) {
			continue
		}
		from, to := owner[e.From], owner[e.To]
		if from == "" || to == "" || from == to {
			continue
		}
		r := Relation{From: from, Type: e.Type, To: to}
		if e.Type == facts.EdgeExposes {
			through[r] = append(through[r], e.From)
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
		if e.Derivation.Type != facts.Inferred {
			observed[r] = true
			continue
		}
		if producers[r] == nil {
			producers[r] = map[string]bool{}
		}
		if Rule(e.Derivation.Producer) {
			producers[r][e.Derivation.Producer] = true
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.To < b.To
	})
	inferred := map[Relation][]string{}
	for r, ps := range producers {
		if observed[r] {
			continue
		}
		list := make([]string, 0, len(ps))
		for p := range ps {
			list = append(list, p)
		}
		sort.Strings(list)
		inferred[r] = list
	}
	for r := range through {
		through[r] = facts.SortedStrings(through[r])
	}
	return out, inferred, through
}

// expandRepositories adds what says how a member repository's code is built
// and shipped: frameworks, Dockerfiles, CI workflows and the deploy targets
// of those workflows that are linked to no resource. Dependencies stay
// out; there are too many, and they are listed in the tech stack document.
func expandRepositories(c *facts.Component, ix *index) {
	for _, m := range append([]string(nil), c.Members...) {
		if ix.byID[m].Kind != "code.repository" {
			continue
		}
		c.Members = append(c.Members, ix.targets(m, facts.EdgeUses, "code.framework")...)
		c.Members = append(c.Members, ix.targets(m, facts.EdgeContains, "code.dockerfile")...)
		for _, wf := range ix.targets(m, facts.EdgeContains, "code.ci_workflow") {
			c.Members = append(c.Members, wf)
			// What the workflow deploys that is linked to nothing stays
			// with the repository; a target that is linked belongs to the
			// component it deploys.
			for _, t := range ix.targets(wf, facts.EdgeContains, "code.deploy_target") {
				if len(ix.out[t][facts.EdgeDeploys])+len(ix.in[t][facts.EdgeBuiltFrom]) == 0 {
					c.Members = append(c.Members, t)
				}
			}
		}
	}
}
