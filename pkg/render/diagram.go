package render

import (
	"fmt"
	"sort"
	"strings"

	"github.com/brioly/brioly/pkg/facts"
)

// diagramKinds are the resources drawn on the system diagram. Network
// plumbing (subnets, route tables, security groups) is described in text
// instead, to keep the diagram readable: it shows the request flow, and
// marks for security group rules on it made that flow harder to follow.
var diagramKinds = map[string]string{
	"aws.elbv2.load_balancer": "lb", "aws.ecs.service": "svc", "aws.lambda.function": "fn",
	"aws.autoscaling.group": "svc", "aws.ec2.instance": "svc", "aws.rds.cluster": "db",
	"aws.rds.instance": "db", "aws.eks.cluster": "svc", "k8s.cluster": "svc",
	"cloudflare.zone": "lb", "cloudflare.load_balancer": "lb", "cloudflare.tunnel": "lb",
	"cloudflare.worker": "fn", "cloudflare.pages_project": "svc",
	"vercel.project":              "svc",
	"aws.cloudfront.distribution": "lb", "aws.apigateway.api": "lb", "aws.elasticache.cache": "db",
	"aws.dynamodb.table": "db",
	// Drawn only when a line reaches them (see flowKinds).
	"aws.s3.bucket": "db", "aws.sqs.queue": "svc", "aws.sns.topic": "svc",
	// Drawn only in front of something drawn (see webACLArea).
	"aws.wafv2.web_acl": "lb",
}

// flowKinds are drawn only when something leads to them or they lead to
// something: most accounts hold many buckets, queues and topics that are
// part of no flow the diagram shows. A table is always drawn, as a
// database is: it is where a system keeps its data, whether or not the
// scan could tell what reads it.
var flowKinds = map[string]bool{"aws.s3.bucket": true, "aws.sqs.queue": true, "aws.sns.topic": true}

// inFlow reports whether a routes_to or depends_on relationship ties a fact
// to another fact that was read.
func (g *graph) inFlow(id string) bool {
	for _, t := range []string{facts.EdgeRoutesTo, facts.EdgeDependsOn} {
		if len(g.targets(id, t))+len(g.sources(id, t)) > 0 {
			return true
		}
	}
	return false
}

// cloudflareArea is the key of the diagram area that holds what runs on
// Cloudflare. It sorts before every VPC.
const cloudflareArea = "\x00cloudflare"

// vercelArea is the key of the diagram area that holds the projects hosted
// on Vercel. It sorts after Cloudflare and before every VPC.
const vercelArea = "\x00vercel"

// webACLArea is the key of the diagram area that holds the WAF web ACLs
// that stand in front of something drawn: a load balancer, a distribution
// or an API. Requests reach those through the web ACL, so the line from
// the internet goes to the web ACL and on from there. It sorts after
// Cloudflare and Vercel and before every VPC.
const webACLArea = "\x00waf"

// SystemDiagram is the system diagram as data: the boxes and lines Diagram
// draws, for a reader that draws the picture itself; the files the CLI
// writes always show everything. The views brioly Cloud draws
// (NewDiagrams) are made from it.
//
// It is made from the fact graph only, so the same snapshot always gives
// the same value. Every text in it (Name, Kind, Label) is already made safe
// for a quoted Mermaid label, the way Diagram writes it; IDs are Mermaid
// node IDs.
type SystemDiagram struct {
	// Internet is drawn when a load balancer faces the internet or something
	// is served through Cloudflare; its node ID is "internet".
	Internet bool          `json:"internet"`
	Areas    []DiagramArea `json:"areas"`
	// Links are sorted and unique.
	Links []DiagramLink `json:"links"`
}

// DiagramArea is a VPC, Cloudflare, Vercel, or, with an empty ID, what is
// outside all of them.
type DiagramArea struct {
	ID    string        `json:"id"`
	Label string        `json:"label"`
	Nodes []DiagramNode `json:"nodes"`

	fact string // the VPC's fact ID; empty for Cloudflare, for Vercel and for what is outside them
}

// DiagramNode is one resource. A cluster whose workloads are known has
// Namespaces and is drawn as a box around them.
type DiagramNode struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Shape is "box", "db" (a data store), "lb" (a load balancer) or "fn"
	// (a function).
	Shape string `json:"shape"`
	// Stale is the fact's Stale value: the resource was kept from an earlier
	// scan, in whole or in part. Name already says so.
	Stale      string             `json:"stale,omitempty"`
	Namespaces []DiagramNamespace `json:"namespaces,omitempty"`

	fact string // the fact ID, which orders the nodes
}

// DiagramNamespace is a Kubernetes namespace of a cluster and the workloads
// in it, sorted by name; the one with an empty name holds the workloads
// whose namespace is not known (a manifest that does not say), and comes
// last.
type DiagramNamespace struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Workloads []DiagramNode `json:"workloads"`

	name string // the namespace as collected, not made safe for Mermaid
}

// DiagramLink is a line between two node IDs: dotted when inferred or a
// dependency, solid when observed.
type DiagramLink struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Dotted bool   `json:"dotted,omitempty"`

	// dependency: the line stands only for "depends on", not for a path
	// requests take.
	dependency bool
}

// DiagramOf returns the system diagram of a snapshot as data, or nil when
// there is nothing to draw (Diagram is then empty too).
func DiagramOf(s *facts.Snapshot) *SystemDiagram {
	return diagramOf(newGraph(s))
}

// Diagram renders a Mermaid flowchart grouped by VPC. It is derived from
// the fact graph only, never drawn by an LLM.
func Diagram(g *graph) string {
	d := diagramOf(g)
	if d == nil {
		return ""
	}
	return d.Mermaid()
}

// Mermaid writes the whole diagram, every workload shown, the way the CLI's
// files have it: the workloads of a cluster are one list, not grouped by
// namespace.
func (d *SystemDiagram) Mermaid() string {
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	if d.Internet {
		b.WriteString("  internet((Internet))\n")
	}
	for _, a := range d.Areas {
		indent := "  "
		if a.ID != "" {
			fmt.Fprintf(&b, "  subgraph %s[\"%s\"]\n", a.ID, a.Label)
			indent = "    "
		}
		for _, n := range a.Nodes {
			if len(n.Namespaces) == 0 {
				b.WriteString(indent + n.mermaid() + "\n")
				continue
			}
			var ws []DiagramNode
			for _, ns := range n.Namespaces {
				ws = append(ws, ns.Workloads...)
			}
			sort.Slice(ws, func(i, j int) bool { return ws[i].fact < ws[j].fact })
			fmt.Fprintf(&b, "%ssubgraph %s[\"%s · %s\"]\n", indent, n.ID, n.Name, n.Kind)
			for _, w := range ws {
				b.WriteString(indent + "  " + w.mermaid() + "\n")
			}
			b.WriteString(indent + "end\n")
		}
		if a.ID != "" {
			b.WriteString("  end\n")
		}
	}
	for _, l := range d.Links {
		arrow := "-->"
		if l.Dotted {
			arrow = "-.->"
		}
		fmt.Fprintf(&b, "  %s %s %s\n", l.From, arrow, l.To)
	}
	return b.String()
}

func (n DiagramNode) mermaid() string {
	text := n.Name + "<br/><small>" + n.Kind + "</small>"
	switch n.Shape {
	case "db":
		return fmt.Sprintf("%s[(\"%s\")]", n.ID, text)
	case "lb":
		return fmt.Sprintf("%s{{\"%s\"}}", n.ID, text)
	case "fn":
		return fmt.Sprintf("%s>\"%s\"]", n.ID, text)
	default:
		return fmt.Sprintf("%s[\"%s\"]", n.ID, text)
	}
}

func diagramNode(f facts.Fact) DiagramNode {
	shape := diagramKinds[f.Kind]
	if shape != "db" && shape != "lb" && shape != "fn" {
		shape = "box"
	}
	return DiagramNode{ID: nodeID(f.ID), Name: label(displayName(f)), Kind: label(shortKind(f)), Shape: shape, Stale: f.Stale, fact: f.ID}
}

func diagramOf(g *graph) *SystemDiagram {
	var nodes []facts.Fact
	for _, f := range g.snap.Facts {
		if _, ok := diagramKinds[f.Kind]; !ok {
			continue
		}
		if f.Kind == "aws.rds.instance" && strAttr(f, "cluster_id") != "" {
			continue // drawn as its cluster
		}
		if f.Kind == "aws.autoscaling.group" {
			if _, ok := g.clusterOf(f.ID); ok {
				continue // nodes are drawn as their EKS cluster
			}
		}
		if _, ok := g.eksOf(f.ID); ok {
			continue // drawn as the EKS cluster it is
		}
		if flowKinds[f.Kind] && !g.inFlow(f.ID) {
			continue
		}
		if f.Kind == "cloudflare.zone" && !servesHosts(g, f) {
			continue // a zone of mail and text records only is not part of the request flow
		}
		if f.Kind == "aws.wafv2.web_acl" {
			continue // added below, once it is known what is drawn
		}
		nodes = append(nodes, f)
	}
	if len(nodes) == 0 {
		return nil
	}
	// A web ACL is drawn when it stands in front of something drawn that
	// the internet reaches: a load balancer or a distribution. The picture
	// then says "requests from the internet pass the web ACL", and it must
	// not say so of anything else: a web ACL on an internal load balancer
	// is in the document's table only (a line from it would put the
	// internal one on a path from the internet), and so is one on an API,
	// where it may be on some stages and not on others.
	behindACL := map[string][]string{} // web ACL -> the drawn resources behind it
	{
		drawn := map[string]bool{}
		for _, n := range nodes {
			drawn[n.ID] = true
		}
		for _, a := range g.kind("aws.wafv2.web_acl") {
			for _, r := range g.sources(a.ID, facts.EdgeUses) {
				if drawn[r.ID] && r.Kind != "aws.apigateway.api" && facesInternet(r) {
					behindACL[a.ID] = append(behindACL[a.ID], r.ID)
				}
			}
			if len(behindACL[a.ID]) > 0 {
				nodes = append(nodes, a)
			}
		}
	}
	// Kubernetes workloads: every one read from a cluster; one that is only
	// declared in a repository is drawn when a load balancer leads to it.
	manifest := map[string]bool{}
	for _, w := range g.kind("k8s.workload") {
		if live(w) {
			manifest[w.ID] = true
			nodes = append(nodes, w)
		}
	}
	for _, lb := range g.kind("aws.elbv2.load_balancer") {
		_, ws := g.manifestsBehind(lb.ID)
		for _, w := range ws {
			if !manifest[w.ID] {
				manifest[w.ID] = true
				nodes = append(nodes, w)
			}
		}
	}

	// A workload that runs on a drawn cluster is drawn inside it, so the
	// request flow reads as one line: load balancer, cluster, workload.
	inCluster := map[string]string{}    // workload ID -> cluster ID
	hosted := map[string][]facts.Fact{} // cluster ID -> workloads
	for _, n := range nodes {
		if !manifest[n.ID] {
			continue
		}
		for _, c := range g.targets(n.ID, facts.EdgeRunsOn) {
			if eks, ok := g.eksOf(c.ID); ok {
				c = eks
			}
			if (c.Kind == "aws.eks.cluster" || c.Kind == "k8s.cluster") && inCluster[n.ID] == "" {
				inCluster[n.ID] = c.ID
				hosted[c.ID] = append(hosted[c.ID], n)
			}
		}
	}

	byVPC := map[string][]facts.Fact{}
	var vpcIDs []string
	for _, n := range nodes {
		if inCluster[n.ID] != "" {
			continue // drawn with its cluster
		}
		key := ""
		if v, ok := g.vpcOf(n.ID); ok {
			key = v.ID
		}
		if strings.HasPrefix(n.Kind, "cloudflare.") {
			key = cloudflareArea
		}
		if strings.HasPrefix(n.Kind, "vercel.") {
			key = vercelArea
		}
		if n.Kind == "aws.wafv2.web_acl" {
			key = webACLArea
		}
		if _, seen := byVPC[key]; !seen {
			vpcIDs = append(vpcIDs, key)
		}
		byVPC[key] = append(byVPC[key], n)
	}
	sort.Strings(vpcIDs)

	d := &SystemDiagram{}
	for _, lb := range g.kind("aws.elbv2.load_balancer") {
		if strAttr(lb, "scheme") == "internet-facing" {
			d.Internet = true
		}
	}
	for _, vpcID := range vpcIDs {
		area := DiagramArea{}
		switch vpcID {
		case "":
		case cloudflareArea:
			area.ID, area.Label = nodeID(vpcID), "Cloudflare"
		case vercelArea:
			area.ID, area.Label = nodeID(vpcID), "Vercel"
		case webACLArea:
			area.ID, area.Label = nodeID(vpcID), "AWS WAF"
		default:
			area.ID, area.Label, area.fact = nodeID(vpcID), "VPC "+label(displayName(g.byID[vpcID])), vpcID
		}
		group := byVPC[vpcID]
		sort.Slice(group, func(i, j int) bool { return group[i].ID < group[j].ID })
		for _, n := range group {
			dn := diagramNode(n)
			byNS := map[string][]DiagramNode{}
			for _, w := range hosted[n.ID] {
				ns := strAttr(w, "namespace")
				byNS[ns] = append(byNS[ns], diagramNode(w))
			}
			names := make([]string, 0, len(byNS))
			for ns := range byNS {
				names = append(names, ns)
			}
			// By name; the workloads whose namespace is not known last.
			sort.Slice(names, func(i, j int) bool {
				if (names[i] == "") != (names[j] == "") {
					return names[j] == ""
				}
				return names[i] < names[j]
			})
			for _, ns := range names {
				ws := byNS[ns]
				sort.Slice(ws, func(i, j int) bool { return ws[i].fact < ws[j].fact })
				dn.Namespaces = append(dn.Namespaces, DiagramNamespace{ID: nodeID(n.ID + "\x00namespace\x00" + ns), Name: label(ns), Workloads: ws, name: ns})
			}
			area.Nodes = append(area.Nodes, dn)
		}
		d.Areas = append(d.Areas, area)
	}

	type link struct {
		from, arrow, to string
	}
	var links []link
	dependency := map[link]bool{} // lines that are only ever a dependency
	for _, lb := range g.kind("aws.elbv2.load_balancer") {
		if facesInternet(lb) {
			links = append(links, link{"internet", "-->", nodeID(lb.ID)})
		}
		// Solid when the cluster itself reports the path; dotted when it is
		// inferred from the Service tag and a manifest in a repository.
		behind := g.behind(lb.ID)
		through := map[string]bool{} // clusters this load balancer's workloads are drawn in
		for _, t := range behind {
			if !t.kubernetes {
				continue
			}
			arrow := "-->"
			if t.inferred {
				arrow = "-.->"
			}
			links = append(links, link{nodeID(lb.ID), arrow, nodeID(t.fact.ID)})
			through[inCluster[t.fact.ID]] = true
		}
		for _, t := range behind {
			if t.kubernetes {
				continue
			}
			w := t.fact
			if c, ok := g.clusterOf(w.ID); ok {
				w = c
			}
			if through[w.ID] {
				continue // the line to the workload inside the cluster says it
			}
			links = append(links, link{nodeID(lb.ID), "-->", nodeID(w.ID)})
		}
	}
	drawn := map[string]bool{}
	for _, n := range nodes {
		drawn[n.ID] = true
	}
	for _, l := range cloudflareLinks(g, drawn) {
		if l.from == "internet" {
			d.Internet = true
		}
		links = append(links, link(l))
	}
	for _, l := range vercelLinks(g, drawn) {
		d.Internet = true
		links = append(links, link(l))
	}
	moreLinks, events := awsLinks(g, drawn)
	for _, l := range moreLinks {
		if l.from == "internet" {
			d.Internet = true
		}
		links = append(links, link(l))
	}
	// Requests from the internet reach what is behind a web ACL through
	// it: the line from the internet goes to the web ACL, and one line
	// goes on from the web ACL to each resource behind it.
	front := map[string][]string{} // node behind a web ACL -> its web ACLs
	for acl, rs := range behindACL {
		for _, r := range rs {
			front[nodeID(r)] = append(front[nodeID(r)], nodeID(acl))
			links = append(links, link{nodeID(acl), "-->", nodeID(r)})
		}
	}
	for i := 0; i < len(links); i++ {
		l := links[i]
		if l.from != "internet" || len(front[l.to]) == 0 {
			continue
		}
		links[i].to = front[l.to][0]
		for _, acl := range front[l.to][1:] {
			links = append(links, link{"internet", l.arrow, acl})
		}
	}
	path := map[link]bool{}
	for _, l := range links {
		path[l] = true
	}
	// What a notification, a subscription or an event source delivers is
	// not a path a request from outside takes.
	for _, l := range events {
		dependency[link(l)] = true
	}
	for _, e := range g.snap.Edges {
		if e.Type != facts.EdgeDependsOn || !drawn[e.From] {
			continue
		}
		// A dependency on a Kubernetes Service is drawn to the workloads
		// behind it.
		tos := []string{e.To}
		if g.byID[e.To].Kind == "k8s.service" {
			tos = g.out[e.To][facts.EdgeRoutesTo]
		}
		for _, to := range tos {
			if drawn[to] && to != e.From {
				l := link{nodeID(e.From), "-.->", nodeID(to)}
				links = append(links, l)
				dependency[l] = !path[l]
			}
		}
	}
	// In the order of the lines they are written as.
	line := func(l link) string { return l.from + " " + l.arrow + " " + l.to }
	sort.Slice(links, func(i, j int) bool { return line(links[i]) < line(links[j]) })
	for i, l := range links {
		if i > 0 && l == links[i-1] {
			continue
		}
		d.Links = append(d.Links, DiagramLink{From: l.from, To: l.to, Dotted: l.arrow != "-->", dependency: dependency[l]})
	}
	return d
}

// facesInternet reports whether the diagram draws a line from the internet
// to a resource by what the resource itself says: an internet-facing load
// balancer, an enabled distribution, an API that is not private and has an
// address to be called at.
func facesInternet(f facts.Fact) bool {
	switch f.Kind {
	case "aws.elbv2.load_balancer":
		return strAttr(f, "scheme") == "internet-facing"
	case "aws.cloudfront.distribution":
		return boolAttr(f, "enabled")
	case "aws.apigateway.api":
		return strAttr(f, "endpoint_type") != "PRIVATE" && (!boolAttr(f, "default_endpoint_disabled") || len(listAttr(f, "domains")) > 0)
	}
	return false
}

func shortKind(f facts.Fact) string {
	switch f.Kind {
	case "aws.elbv2.load_balancer":
		return strings.ToUpper(map[string]string{"application": "alb", "network": "nlb"}[strAttr(f, "type")])
	case "aws.ecs.service":
		return "ECS " + strAttr(f, "launch_type")
	case "aws.lambda.function":
		return "Lambda " + strAttr(f, "runtime")
	case "aws.rds.cluster", "aws.rds.instance":
		return strAttr(f, "engine")
	case "aws.autoscaling.group":
		return "EC2 ASG"
	case "aws.eks.cluster":
		return "EKS " + strAttr(f, "version")
	case "k8s.cluster":
		return strings.TrimSpace("Kubernetes " + strAttr(f, "version"))
	case "k8s.workload":
		// Only the kind: the box of its cluster already says Kubernetes.
		return strAttr(f, "workload_kind")
	case "aws.cloudfront.distribution":
		return "CloudFront"
	case "aws.apigateway.api":
		return "API Gateway " + strAttr(f, "protocol")
	case "aws.elasticache.cache":
		return "ElastiCache " + strAttr(f, "engine")
	case "aws.s3.bucket":
		return "S3 bucket"
	case "aws.dynamodb.table":
		return "DynamoDB"
	case "aws.wafv2.web_acl":
		return "WAF web ACL"
	case "aws.sqs.queue":
		return "SQS queue"
	case "aws.sns.topic":
		return "SNS topic"
	case "cloudflare.zone":
		return "DNS zone"
	case "cloudflare.load_balancer":
		return "Load balancer"
	case "cloudflare.tunnel":
		return "Tunnel"
	case "cloudflare.worker":
		return "Worker"
	case "cloudflare.pages_project":
		return "Pages"
	case "vercel.project":
		return strings.TrimSpace("Vercel " + strAttr(f, "framework"))
	default:
		return "EC2 " + strAttr(f, "instance_type")
	}
}

// label makes text safe inside a quoted Mermaid label.
func label(s string) string {
	// A label sits inside "…" in the Mermaid source and is laid out as
	// HTML: quotes would end it, angle brackets would be markup, "#…;" is
	// Mermaid's own entity syntax, and a line break would let a value start
	// a line of its own in the diagram (or close the fence around it).
	s = strings.Map(func(c rune) rune {
		if isBreak(c) {
			return ' '
		}
		return c
	}, s)
	return strings.NewReplacer(`"`, "'", "<", "&lt;", ">", "&gt;", "&", "&amp;", "#", "&num;", "`", "'",
		// "%%{…}%%" anywhere in the source, quoted or not, is a directive
		// that sets the diagram's configuration; "$$" starts math.
		"%", "&percnt;", "{", "&lbrace;", "}", "&rbrace;", "$", "&dollar;").Replace(s)
}
