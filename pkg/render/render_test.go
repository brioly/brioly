package render

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
	"github.com/brioly/brioly/pkg/lifecycle"
)

func testSnapshot(t *testing.T) *facts.Snapshot {
	t.Helper()
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "111122223333", Region: "ap-northeast-2"}
	mk := func(id, kind, name string, attrs map[string]any) facts.Fact {
		f := facts.NewObserved(id, kind, name, src, facts.SourceRef{Type: facts.RefARN, Value: strings.TrimPrefix(id, "aws:")}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	vpc := mk("aws:vpc-1", "aws.ec2.vpc", "prod", map[string]any{"cidr_blocks": []string{"10.0.0.0/16"}})
	sub := mk("aws:sub-1", "aws.ec2.subnet", "public-a", map[string]any{"cidr_block": "10.0.0.0/24", "availability_zone": "ap-northeast-2a", "public": true})
	sg := mk("aws:sg-1", "aws.ec2.security_group", "alb", map[string]any{"ingress": []string{"tcp:443:0.0.0.0/0"}})
	lb := mk("aws:lb-1", "aws.elbv2.load_balancer", "api-prod", map[string]any{"type": "application", "scheme": "internet-facing"})
	ln := mk("aws:ln-1", "aws.elbv2.listener", "HTTPS:443", map[string]any{"protocol": "HTTPS", "port": 443, "default_action": "forward"})
	tg := mk("aws:tg-1", "aws.elbv2.target_group", "api", map[string]any{"protocol": "HTTP", "port": 8080, "health_check_path": "/healthz"})
	svc := mk("aws:svc-1", "aws.ecs.service", "api", map[string]any{"launch_type": "FARGATE"})
	td := mk("aws:td-1", "aws.ecs.task_definition", "api", map[string]any{"containers": []any{
		map[string]any{"name": "api", "image_repository": "acme/api", "ports": []int{8080}},
	}})
	db := mk("aws:db-1", "aws.rds.cluster", "main-db", map[string]any{"engine": "aurora-postgresql", "engine_version": "16.4", "multi_az": true})

	e := func(typ, from, to string) facts.Edge {
		return facts.NewEdge(typ, from, to, facts.Derivation{Type: facts.Observed}, nil)
	}
	s := &facts.Snapshot{
		Facts: []facts.Fact{vpc, sub, sg, lb, ln, tg, svc, td, db},
		Edges: []facts.Edge{
			e(facts.EdgeContains, vpc.ID, sub.ID), e(facts.EdgeContains, vpc.ID, lb.ID), e(facts.EdgeContains, vpc.ID, svc.ID),
			e(facts.EdgeContains, vpc.ID, db.ID), e(facts.EdgeAttachedTo, sg.ID, lb.ID), e(facts.EdgeContains, lb.ID, ln.ID),
			e(facts.EdgeRoutesTo, ln.ID, tg.ID), e(facts.EdgeRoutesTo, tg.ID, svc.ID), e(facts.EdgeUses, svc.ID, td.ID),
			e(facts.EdgeDependsOn, svc.ID, db.ID),
		},
		Coverage: []facts.Coverage{{Connector: "aws", Scope: "111122223333", Region: "ap-northeast-2", Kind: "aws.lambda.function", Status: facts.CoverageDenied}},
	}
	s.Components = []facts.Component{{ID: "cmp_api", Anchor: svc.ID, Name: "API", Role: "backend_api", Owner: "platform",
		Summary: "Serves requests.", Members: []string{svc.ID, td.ID, tg.ID}}}
	s.Annotations = []facts.Annotation{{ID: "note_1", Target: "cmp_api", Body: "Moved to Fargate in 2025.", Author: "bee"}}
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCitationsResolveFactsComponentsAndNotes(t *testing.T) {
	s := testSnapshot(t)
	text, unknown := ResolveCitations("Runs on ECS [[aws:svc-1]]. Part of [[cmp_api]], see [[note_1]] and [[aws:svc-1]]. Uses Redis [[aws:redis]].", s, false)
	if unknown != 1 || !strings.Contains(text, Unverified) {
		t.Errorf("unknown = %d\n%s", unknown, text)
	}
	// Labels come from the cited ID, so adding a citation moves no other.
	svc, cmp, note := footnoteLabel("aws:svc-1"), footnoteLabel("cmp_api"), footnoteLabel("note_1")
	for _, want := range []string{"ECS [^" + svc + "]. Part of [^" + cmp + "], see [^" + note + "] and [^" + svc + "].", "[^" + svc + "]: aws.ecs.service **api** — `svc-1`",
		"[^" + cmp + "]: Component **API** (backend_api), identified by `svc-1`", "[^" + note + `]: Team note by bee: "Moved to Fargate in 2025."`} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if jd, _ := ResolveCitations("We use ECS [[aws:svc-1]].", s, true); !strings.Contains(jd, "remove before publishing") {
		t.Error("published documents should mark their sources as internal")
	}
}

// The text code adds to a model-written document follows the language the
// model wrote in; the English one is what it always was.
func TestWrittenFollowsTheLanguage(t *testing.T) {
	s := testSnapshot(t)
	md := "We use ECS [[aws:svc-1]] and Redis [[aws:redis]]."
	en, unknown := Written(s, Document{Markdown: md, Published: true}, "m@v1")
	if unknown != 1 || !strings.HasPrefix(en, "> Written by m@v1 from collected facts. Each statement cites its source; inferences are marked as such. 1 statement(s) cite sources that do not exist and are marked unverified.\n\n") ||
		!strings.Contains(en, "**Sources (internal — remove before publishing)**") || !strings.Contains(en, Unverified) {
		t.Errorf("English:\n%s", en)
	}
	if same, _ := Written(s, Document{Markdown: md, Published: true, Language: "English"}, "m@v1"); same != en {
		t.Error("no language and English should read the same")
	}
	if other, _ := Written(s, Document{Markdown: md, Published: true, Language: "Klingon"}, "m@v1"); other != en {
		t.Error("a language without a wording should read in English")
	}
	for language, want := range map[string][]string{
		"Korean":   {"> 수집된 사실을 바탕으로 작성된 문서입니다(작성: m@v1).", "서술 1개는", "**출처 (내부용 — 게시 전에 삭제하세요)**", "(확인되지 않음)"},
		"Japanese": {"> 収集された事実をもとに作成された文書です(作成: m@v1)。", "記述が1件あり", "**出典(社内用 — 公開前に削除してください)**", "(未確認)"},
	} {
		got, unknown := Written(s, Document{Markdown: md, Published: true, Language: language}, "m@v1")
		if unknown != 1 || strings.Contains(got, "Written by") || strings.Contains(got, "remove before publishing") || strings.Contains(got, "unverified") {
			t.Errorf("%s: English text left in:\n%s", language, got)
		}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %q in:\n%s", language, w, got)
			}
		}
		// The source list is the same in every language.
		if l := "[^" + footnoteLabel("aws:svc-1") + "]: aws.ecs.service **api** — `svc-1`"; !strings.Contains(got, l) {
			t.Errorf("%s: missing source %q", language, l)
		}
	}
}

func TestArchitectureContent(t *testing.T) {
	g := newGraph(testSnapshot(t))
	doc := Architecture(g, Diagram(g))
	for _, want := range []string{
		"## Not read", "`aws.lambda.function` in 111122223333/ap-northeast-2: **denied**",
		"### VPC prod", "| public-a | 10.0.0.0/24 | ap-northeast-2a | public |",
		"target group api (HTTP:8080, health check `/healthz`) → api",
		"| api |  | FARGATE | api (acme/api) ports [8080] |",
		"**api** uses **main-db** (aws.rds.cluster)",
		"Security group **alb** allows `tcp:443:0.0.0.0/0` (attached to: api-prod)",
		"`svc-1`", // evidence link
		"| API | backend_api | api; task definition api; target group api — `svc-1` |",
		"- **API**: Moved to Fargate in 2025. — bee",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("architecture.md is missing %q\n---\n%s", want, doc)
		}
	}
}

func TestDiagramLinks(t *testing.T) {
	g := newGraph(testSnapshot(t))
	d := Diagram(g)
	lb, svc, db := nodeID("aws:lb-1"), nodeID("aws:svc-1"), nodeID("aws:db-1")
	for _, want := range []string{
		"flowchart LR", "internet((Internet))", `subgraph ` + nodeID("aws:vpc-1") + `["VPC prod"]`,
		"internet --> " + lb, lb + " --> " + svc, svc + " -.-> " + db,
	} {
		if !strings.Contains(d, want) {
			t.Errorf("diagram is missing %q\n---\n%s", want, d)
		}
	}
}

func TestWriteIsDeterministic(t *testing.T) {
	s := testSnapshot(t)
	read := func() map[string]string {
		dir := t.TempDir()
		if err := Write(dir, s, testDates); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, rel := range []string{ArchitectureFile, TechStackFile, DiagramFile, FactsFile} {
			b, err := os.ReadFile(filepath.Join(dir, rel))
			if err != nil {
				t.Fatal(err)
			}
			out[rel] = string(b)
		}
		return out
	}
	// Files is the same output without a directory.
	mem, err := Files(s, testDates)
	if err != nil {
		t.Fatal(err)
	}
	for rel, body := range read() {
		if string(mem[rel]) != body {
			t.Errorf("Files and Write disagree on %s", rel)
		}
	}
	a, b := read(), read()
	for rel := range a {
		if a[rel] != b[rel] {
			t.Errorf("%s differs between two renders of the same snapshot", rel)
		}
	}
}

func TestDocumentsIgnoreCommitAndLine(t *testing.T) {
	mk := func(commit string, line int) string {
		repo := facts.NewObserved("repo:x", "code.repository", "x", facts.Source{Connector: "local_repo"},
			facts.SourceRef{Type: facts.RefURL, Value: "file:///x", Commit: commit}, time.Unix(0, 0))
		dep := facts.NewObserved("repo:x:dep:package.json:npm:next", "code.framework", "Next.js", facts.Source{Connector: "local_repo"},
			facts.SourceRef{Type: facts.RefFile, Value: "package.json", LineStart: line, Commit: commit}, time.Unix(0, 0))
		s := &facts.Snapshot{Facts: []facts.Fact{repo, dep},
			Edges: []facts.Edge{facts.NewEdge(facts.EdgeUses, repo.ID, dep.ID, facts.Derivation{Type: facts.Observed}, nil)}}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		return TechStack(newGraph(s))
	}
	if a, b := mk("aaaaaaa1", 3), mk("bbbbbbb2", 9); a != b {
		t.Errorf("tech-stack.md changed although only the commit and line moved:\n%s\n---\n%s", a, b)
	}
}

func TestSlugKeepsNonLatinRoles(t *testing.T) {
	a, b := Slug("백엔드 엔지니어"), Slug("프론트엔드 엔지니어")
	if a == b || a != "백엔드-엔지니어" {
		t.Errorf("slugs = %q, %q", a, b)
	}
	if Slug("Backend Engineer (Go)") != "backend-engineer-go" || Slug("!!!") != "role" {
		t.Error("latin slug changed")
	}
	used := map[string]bool{}
	if p1, p2 := UniquePath(used, "jd/", "role", ".md"), UniquePath(used, "jd/", "role", ".md"); p1 != "jd/role.md" || p2 != "jd/role-2.md" {
		t.Errorf("unique paths = %q, %q", p1, p2)
	}
}

// "attached to: nothing" may only be said when network interfaces were read.
func TestExposureDoesNotClaimUnusedWithoutInterfaces(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	sg := func(id string, details map[string]any) facts.Fact {
		f := facts.NewObserved("aws:"+id, "aws.ec2.security_group", id, src, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		f.Attributes["ingress"] = []string{"tcp:22:0.0.0.0/0"}
		for k, v := range details {
			f.Attributes[k] = v
		}
		return f
	}
	s := &facts.Snapshot{Facts: []facts.Fact{
		sg("sg-unknown", nil),
		sg("sg-unused", map[string]any{"other_interfaces": []string{}}),
		sg("sg-eks", map[string]any{"other_interfaces": []string{"eks_control_plane"}}),
	}}
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	doc := Architecture(newGraph(s), "")
	for _, want := range []string{
		"**sg-unknown** allows `tcp:22:0.0.0.0/0` (no attachment found; network interfaces were not read)",
		"**sg-unused** allows `tcp:22:0.0.0.0/0` (attached to: nothing)",
		"**sg-eks** allows `tcp:22:0.0.0.0/0` (attached to: eks_control_plane)",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing %q in:\n%s", want, doc)
		}
	}
}

// A target group without targets is only "no target found" when targets
// were read.
func TestTargetGroupDoesNotClaimEmptyWhenTargetsWereNotRead(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	mk := func(id, kind string) facts.Fact {
		return facts.NewObserved("aws:"+id, kind, id, src, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
	}
	build := func(cov []facts.Coverage) string {
		lb, ln, tg := mk("lb", "aws.elbv2.load_balancer"), mk("ln", "aws.elbv2.listener"), mk("tg", "aws.elbv2.target_group")
		e := func(typ, from, to string) facts.Edge {
			return facts.NewEdge(typ, from, to, facts.Derivation{Type: facts.Observed}, nil)
		}
		s := &facts.Snapshot{Facts: []facts.Fact{lb, ln, tg}, Coverage: cov,
			Edges: []facts.Edge{e(facts.EdgeContains, lb.ID, ln.ID), e(facts.EdgeRoutesTo, ln.ID, tg.ID)}}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		return Architecture(newGraph(s), "")
	}
	if doc := build(nil); !strings.Contains(doc, "→ no target found") {
		t.Errorf("complete scan should say no target found:\n%s", doc)
	}
	partial := []facts.Coverage{{Connector: "aws", Scope: "1", Region: "r", Kind: "aws.elbv2.target_group", Status: facts.CoveragePartial}}
	if doc := build(partial); !strings.Contains(doc, "→ targets were not read") || strings.Contains(doc, "no target found") {
		t.Errorf("partial scan must not claim there are no targets:\n%s", doc)
	}
}

// The diagram shows the request flow only: security group rules stay in the
// text.
func TestDiagramHasNoSecurityGroupMarks(t *testing.T) {
	d := Diagram(newGraph(testSnapshot(t)))
	if strings.Contains(d, "open to internet") || strings.Contains(d, "classDef") {
		t.Errorf("the diagram marks security group rules:\n%s", d)
	}
}

// Facts kept from an earlier scan are named as such wherever they appear.
func TestStaleFactsAreMarked(t *testing.T) {
	s := testSnapshot(t)
	for i := range s.Facts {
		switch s.Facts[i].ID {
		case "aws:db-1":
			s.Facts[i].Stale = facts.StaleNotRead
		case "aws:lb-1":
			s.Facts[i].Stale = facts.StalePartly
		}
	}
	g := newGraph(s)
	doc := Architecture(g, Diagram(g))
	for _, want := range []string{"main-db (not read in this scan)", "### api-prod (partly read in this scan)", "or \"partly read in this scan\"; anything new in them is missing"} {
		if !strings.Contains(doc, want) {
			t.Errorf("architecture.md is missing %q", want)
		}
	}
	if strings.Contains(doc, "api (not read") || strings.Contains(doc, "api (partly read") {
		t.Error("a fact that was read is marked stale")
	}
}

// A workload that runs on a cluster is drawn inside it, with one line from
// the load balancer; a cluster with no known workload stays a plain node.
func TestDiagramDrawsWorkloadsInsideTheirCluster(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	mk := func(id, kind string, attrs map[string]any) facts.Fact {
		f := facts.NewObserved("aws:"+id, kind, id, src, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	e := func(typ, from, to string) facts.Edge {
		return facts.NewEdge(typ, "aws:"+from, "aws:"+to, facts.Derivation{Type: facts.Observed}, nil)
	}
	build := func(withManifest bool) string {
		s := &facts.Snapshot{
			Facts: []facts.Fact{
				mk("vpc", "aws.ec2.vpc", nil),
				mk("lb", "aws.elbv2.load_balancer", map[string]any{"type": "network", "scheme": "internet-facing"}),
				mk("ln", "aws.elbv2.listener", nil), mk("tg", "aws.elbv2.target_group", nil),
				mk("cluster", "aws.eks.cluster", map[string]any{"version": "1.37"}),
				mk("ng", "aws.eks.nodegroup", nil), mk("asg", "aws.autoscaling.group", nil),
			},
			Edges: []facts.Edge{
				e(facts.EdgeContains, "vpc", "lb"), e(facts.EdgeContains, "vpc", "cluster"),
				e(facts.EdgeContains, "lb", "ln"), e(facts.EdgeRoutesTo, "ln", "tg"), e(facts.EdgeRoutesTo, "tg", "asg"),
				e(facts.EdgeContains, "cluster", "ng"), e(facts.EdgeContains, "ng", "asg"),
			},
		}
		if withManifest {
			s.Facts = append(s.Facts, mk("svc", "k8s.service", nil), mk("web", "k8s.workload", map[string]any{"workload_kind": "Deployment"}))
			s.Edges = append(s.Edges, e(facts.EdgeRoutesTo, "lb", "svc"), e(facts.EdgeRoutesTo, "svc", "web"), e(facts.EdgeRunsOn, "web", "cluster"))
		}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		return Diagram(newGraph(s))
	}
	lb, cluster, web := nodeID("aws:lb"), nodeID("aws:cluster"), nodeID("aws:web")

	d := build(true)
	box := "    subgraph " + cluster + "[\"cluster · EKS 1.37\"]\n      " + web + "[\"web<br/><small>Deployment</small>\"]\n    end\n"
	if !strings.Contains(d, box) {
		t.Errorf("the workload is not drawn inside its cluster:\n%s", d)
	}
	if !strings.Contains(d, lb+" -.-> "+web) || strings.Contains(d, lb+" --> "+cluster) {
		t.Errorf("want one line from the load balancer, to the workload:\n%s", d)
	}

	d = build(false)
	if !strings.Contains(d, cluster+"[\"cluster<br/><small>EKS 1.37</small>\"]") || !strings.Contains(d, lb+" --> "+cluster) {
		t.Errorf("a cluster without a known workload should be a node the load balancer points at:\n%s", d)
	}
}

// A cluster that was read lists its workloads, and the path from the load
// balancer is drawn solid because the cluster itself reports it.
func TestClusterWorkloadsAreRendered(t *testing.T) {
	now := time.Unix(0, 0)
	mk := func(id, kind, connector string, attrs map[string]any) facts.Fact {
		f := facts.NewObserved(id, kind, id[strings.LastIndex(id, ":")+1:], facts.Source{Connector: connector, Scope: "1", Region: "r"},
			facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	e := func(typ, from, to string, inferred bool) facts.Edge {
		d := facts.Derivation{Type: facts.Observed}
		if inferred {
			d.Type = facts.Inferred
		}
		return facts.NewEdge(typ, from, to, d, nil)
	}
	build := func(read bool) (string, string) {
		s := &facts.Snapshot{
			Facts: []facts.Fact{
				mk("aws:cluster", "aws.eks.cluster", "aws", map[string]any{"version": "1.37"}),
				mk("aws:lb", "aws.elbv2.load_balancer", "aws", map[string]any{"type": "network", "scheme": "internet-facing"}),
				mk("repo:dep", "k8s.workload", "github", map[string]any{"workload_kind": "Deployment", "namespace": "default"}),
			},
		}
		if read {
			s.Facts = append(s.Facts,
				mk("k8s:web", "k8s.workload", "kubernetes", map[string]any{"workload_kind": "Deployment", "namespace": "default",
					"image_repositories": []string{"acme/web"}, "ports": []int{8080}, "replicas": 2}),
				mk("k8s:redis", "k8s.workload", "kubernetes", map[string]any{"workload_kind": "StatefulSet", "namespace": "default"}),
				mk("k8s:websvc", "k8s.service", "kubernetes", map[string]any{"namespace": "default", "service_type": "LoadBalancer", "port_mappings": []string{"80->8080"}}),
				mk("k8s:redissvc", "k8s.service", "kubernetes", map[string]any{"namespace": "default", "service_type": "ClusterIP"}),
				mk("k8s:shop", "k8s.ingress", "kubernetes", map[string]any{"namespace": "default", "routes": []string{"shop.example.com/ -> web:80"}}),
			)
			s.Edges = append(s.Edges,
				e(facts.EdgeRunsOn, "k8s:web", "aws:cluster", false), e(facts.EdgeRunsOn, "k8s:redis", "aws:cluster", false),
				e(facts.EdgeRoutesTo, "aws:lb", "k8s:websvc", false), e(facts.EdgeRoutesTo, "k8s:websvc", "k8s:web", false),
				e(facts.EdgeRoutesTo, "k8s:redissvc", "k8s:redis", false), e(facts.EdgeDependsOn, "k8s:web", "k8s:redissvc", false),
				e(facts.EdgeDefines, "repo:dep", "k8s:web", true),
			)
		}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		g := newGraph(s)
		d := Diagram(g)
		return Architecture(g, d), d
	}

	doc, d := build(true)
	for _, want := range []string{
		"Workloads in **cluster**, read from its API server:",
		"| web | Deployment | default | acme/web | 8080 | 2 | Service websvc (LoadBalancer, 80->8080) | `repo:dep` |",
		"| redis | StatefulSet | default |",
		"- Kubernetes Service `default/websvc` (port → container port: 80->8080) selects Deployment `web`",
		"### shop (Kubernetes Ingress)", "  - `shop.example.com/ -> web:80`",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("architecture.md is missing %q\n---\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "was not read") || strings.Contains(doc, "Inferred: that Service") {
		t.Errorf("a cluster that was read is described as inferred:\n%s", doc)
	}
	lb, web, redis := nodeID("aws:lb"), nodeID("k8s:web"), nodeID("k8s:redis")
	for _, want := range []string{lb + " --> " + web, web + " -.-> " + redis, "subgraph " + nodeID("aws:cluster")} {
		if !strings.Contains(d, want) {
			t.Errorf("diagram is missing %q\n---\n%s", want, d)
		}
	}

	doc, _ = build(false)
	if !strings.Contains(doc, "The Kubernetes API of **cluster** was not read") {
		t.Errorf("a cluster that was not read should say so:\n%s", doc)
	}
}

// "Not enabled", "refused" and "nothing runs there" are three different
// statements about a cluster without workloads.
func TestClusterWithoutWorkloadsSaysWhy(t *testing.T) {
	build := func(cov []facts.Coverage) string {
		c := facts.NewObserved("aws:cluster", "aws.eks.cluster", "prod", facts.Source{Connector: "aws", Scope: "1", Region: "r"},
			facts.SourceRef{Type: facts.RefARN, Value: "cluster"}, time.Unix(0, 0))
		s := &facts.Snapshot{Facts: []facts.Fact{c}, Coverage: cov}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		return Architecture(newGraph(s), "")
	}
	k := func(status string) []facts.Coverage {
		return []facts.Coverage{{Connector: "kubernetes", Scope: "prod", Region: "r", Kind: "k8s.workload", Status: status}}
	}
	for want, cov := range map[string][]facts.Coverage{
		"was not read: what runs in it":                              nil,
		"could not be read in this scan":                             k(facts.CoverageDenied),
		"No workloads run in **prod** outside the system namespaces": k(facts.CoverageComplete),
	} {
		if doc := build(cov); !strings.Contains(doc, want) {
			t.Errorf("missing %q in:\n%s", want, doc)
		}
	}
}

// Components that run in different places get a table each; a system on
// one platform keeps its single table. Kubernetes workloads are not in the
// tables: Compute lists them, also the ones known from a manifest alone.
func TestComponentsAreListedByWhereTheyRun(t *testing.T) {
	aws := facts.Fact{ID: "aws:svc", Kind: "aws.ecs.service", Name: "api", Ref: facts.SourceRef{Type: "arn", Value: "arn:aws:ecs:eu-west-1:111122223333:service/prod/api"}}
	repo := facts.Fact{ID: "gh:acme/tools", Kind: "code.repository", Name: "tools", Ref: facts.SourceRef{Type: "url", Value: "https://git.example/acme/tools"}}
	manifest := facts.Fact{ID: "gh:acme/shop:k8s/web", Kind: "k8s.workload", Name: "web",
		Attributes: map[string]any{"workload_kind": "Deployment", "namespace": "shop"},
		Source:     facts.Source{Connector: "github", Scope: "acme/shop"},
		Ref:        facts.SourceRef{Type: "file", Value: "k8s/deployment.yaml"}}
	component := func(id string, f facts.Fact, role string) facts.Component {
		return facts.Component{ID: id, Anchor: f.ID, Name: f.Name, Role: role, Members: []string{f.ID}}
	}

	one := &facts.Snapshot{Facts: []facts.Fact{aws}, Components: []facts.Component{component("c1", aws, "workload")}}
	single := Architecture(newGraph(one), "")
	if strings.Contains(single, "### AWS") || !strings.Contains(single, "## Components\n\n| Component | Role |") || strings.Contains(single, "Kubernetes workloads") {
		t.Errorf("one platform:\n%s", single)
	}

	two := &facts.Snapshot{Facts: []facts.Fact{aws, repo}, Components: []facts.Component{component("c2", repo, "code_only"), component("c1", aws, "workload")}}
	both := Architecture(newGraph(two), "")
	a, c := strings.Index(both, "### AWS\n\n| Component |"), strings.Index(both, "### Code\n\n| Component |")
	if a < 0 || c < a || strings.Index(both, "| api |") > c || strings.Index(both, "| tools |") < c {
		t.Errorf("two platforms:\n%s", both)
	}

	kube := &facts.Snapshot{Facts: []facts.Fact{aws, manifest}, Components: []facts.Component{component("c3", manifest, "workload"), component("c1", aws, "workload")}}
	doc := Architecture(newGraph(kube), "")
	table := doc[strings.Index(doc, "## Components"):strings.Index(doc, "Kubernetes workloads are listed under Compute.")]
	if strings.Contains(table, "| web |") || strings.Contains(table, "###") || !strings.Contains(table, "| api |") {
		t.Errorf("components with a Kubernetes workload:\n%s", doc)
	}
	if !strings.Contains(doc, "### Kubernetes workloads declared in repositories") || !strings.Contains(doc, "| web | Deployment | shop | `k8s/deployment.yaml` |") {
		t.Errorf("the declared workload is not under Compute:\n%s", doc)
	}
}

// AWS read in one scan and the cluster's API in another, put together: the
// Kubernetes cluster whose API was read at the EKS cluster's endpoint is
// that cluster. Its workloads are drawn inside the EKS cluster, in its VPC,
// and listed with it; the cluster is not shown a second time.
func TestAClusterReadThroughItsAPIIsItsEKSCluster(t *testing.T) {
	now := time.Unix(0, 0)
	mk := func(id, kind, name string, src facts.Source, attrs map[string]any) facts.Fact {
		f := facts.NewObserved(id, kind, name, src, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	aws := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	kube := facts.Source{Connector: "kubernetes", Scope: "prod-context"}
	const host = "abc123.gr7.r.eks.amazonaws.com"
	build := func(endpoint string) (*facts.Snapshot, string, string) {
		s := &facts.Snapshot{
			Facts: []facts.Fact{
				mk("aws:vpc", "aws.ec2.vpc", "vpc", aws, nil),
				mk("aws:eks", "aws.eks.cluster", "shop", aws, map[string]any{"version": "1.37", "endpoint_host": endpoint}),
				mk("k8s:cluster:"+host, "k8s.cluster", "prod-context", kube, map[string]any{"version": "1.37", "server": host}),
				mk("k8s:web", "k8s.workload", "web", kube, map[string]any{"workload_kind": "Deployment", "namespace": "shop"}),
			},
			Edges: []facts.Edge{
				facts.NewEdge(facts.EdgeContains, "aws:vpc", "aws:eks", facts.Derivation{Type: facts.Observed}, nil),
				facts.NewEdge(facts.EdgeRunsOn, "k8s:web", "k8s:cluster:"+host, facts.Derivation{Type: facts.Observed}, nil),
			},
			Coverage: []facts.Coverage{{Connector: "kubernetes", Scope: "prod-context", Kind: "k8s.workload", Status: facts.CoverageComplete}},
		}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		components.Build(s, nil)
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		g := newGraph(s)
		return s, Diagram(g), Architecture(g, "")
	}
	eks, api, web := nodeID("aws:eks"), nodeID("k8s:cluster:"+host), nodeID("k8s:web")

	s, d, arch := build(host)
	if !strings.Contains(d, "subgraph "+eks+"[") || strings.Contains(d, api) || strings.Index(d, web) < strings.Index(d, "subgraph "+eks) {
		t.Errorf("the workload is not drawn inside the EKS cluster, or the cluster is drawn twice:\n%s", d)
	}
	if strings.Contains(arch, "### Kubernetes clusters") || !strings.Contains(arch, "Workloads in **shop**, read from its API server") || strings.Contains(arch, "was not read") {
		t.Errorf("the workloads are not listed with the EKS cluster:\n%s", arch)
	}
	platforms := 0
	for _, c := range s.Components {
		if c.Role == components.RolePlatform {
			platforms++
			if c.Anchor != "aws:eks" || !slices.Contains(c.Members, "k8s:cluster:"+host) {
				t.Errorf("platform component = %+v", c)
			}
		}
	}
	if platforms != 1 {
		t.Errorf("%d platform components, want the one cluster", platforms)
	}

	// It is one cluster in the version support document too, with
	// Amazon's dates.
	clusters := 0
	for _, it := range lifecycle.Find(s, now, &lifecycle.Table{}) {
		if strings.Contains(it.What, "cluster") {
			clusters++
			if it.FactID != "aws:eks" {
				t.Errorf("version support lists %+v", it)
			}
		}
	}
	if clusters != 1 {
		t.Errorf("version support lists %d clusters, want the one", clusters)
	}

	// Another endpoint: two clusters, as before.
	_, d, arch = build("other.gr7.r.eks.amazonaws.com")
	if !strings.Contains(d, api) || !strings.Contains(arch, "### Kubernetes clusters") {
		t.Errorf("clusters with different endpoints are taken for one:\n%s", d)
	}
}

// A cluster and its cloud account scanned apart and put together, when the
// cluster is not an EKS cluster: its nodes name the EC2 instances they
// are, which places it in their VPC, and a Service that names its load
// balancer is reached from that load balancer.
func TestAClusterOnInstancesIsPlacedByItsNodes(t *testing.T) {
	now := time.Unix(0, 0)
	mk := func(id, kind, name string, src facts.Source, attrs map[string]any) facts.Fact {
		f := facts.NewObserved(id, kind, name, src, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	aws := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	kube := facts.Source{Connector: "kubernetes", Scope: "onprem"}
	obs := facts.Derivation{Type: facts.Observed}
	build := func(instances ...string) (*facts.Snapshot, string, string) {
		nodes := mk("k8s:c:nodes", "k8s.nodes", "onprem", kube, map[string]any{"instance_types": []string{"m5.large"}, "zones": []string{"r-a"}})
		nodes.Volatile = map[string]any{"count": len(instances), "instance_ids": instances}
		s := &facts.Snapshot{
			Facts: []facts.Fact{
				mk("aws:vpc", "aws.ec2.vpc", "main", aws, nil), mk("aws:vpc2", "aws.ec2.vpc", "other", aws, nil),
				mk("aws:subnet", "aws.ec2.subnet", "a", aws, nil),
				mk("arn:aws:ec2:r:1:instance/i-0aaa", "aws.ec2.instance", "node-a", aws, nil),
				mk("arn:aws:ec2:r:1:instance/i-0bbb", "aws.ec2.instance", "node-b", aws, nil),
				mk("arn:aws:ec2:r:1:instance/i-0zzz", "aws.ec2.instance", "elsewhere", aws, nil),
				mk("aws:lb", "aws.elbv2.load_balancer", "shop", aws, map[string]any{"type": "network", "scheme": "internet-facing", "dns_name": "LB-1.elb.r.amazonaws.com"}),
				mk("k8s:c", "k8s.cluster", "onprem", kube, map[string]any{"version": "1.30", "server": "k8s.internal.example"}),
				nodes,
				mk("k8s:svc", "k8s.service", "web", kube, map[string]any{"namespace": "shop", "service_type": "LoadBalancer", "load_balancer_hostnames": []string{"lb-1.elb.r.amazonaws.com"}}),
				mk("k8s:web", "k8s.workload", "web", kube, map[string]any{"workload_kind": "Deployment", "namespace": "shop"}),
			},
			Edges: []facts.Edge{
				facts.NewEdge(facts.EdgeContains, "aws:vpc", "aws:subnet", obs, nil), facts.NewEdge(facts.EdgeContains, "aws:vpc", "aws:lb", obs, nil),
				facts.NewEdge(facts.EdgeContains, "aws:subnet", "arn:aws:ec2:r:1:instance/i-0aaa", obs, nil),
				facts.NewEdge(facts.EdgeContains, "aws:vpc", "arn:aws:ec2:r:1:instance/i-0bbb", obs, nil),
				facts.NewEdge(facts.EdgeContains, "aws:vpc2", "arn:aws:ec2:r:1:instance/i-0zzz", obs, nil),
				facts.NewEdge(facts.EdgeContains, "k8s:c", "k8s:c:nodes", obs, nil),
				facts.NewEdge(facts.EdgeRunsOn, "k8s:web", "k8s:c", obs, nil), facts.NewEdge(facts.EdgeRunsOn, "k8s:svc", "k8s:c", obs, nil),
				facts.NewEdge(facts.EdgeRoutesTo, "k8s:svc", "k8s:web", obs, nil),
			},
			Coverage: []facts.Coverage{{Connector: "kubernetes", Scope: "onprem", Kind: "k8s.workload", Status: facts.CoverageComplete}},
		}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		components.Build(s, nil)
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		g := newGraph(s)
		return s, Diagram(g), Architecture(g, "")
	}
	has := func(s *facts.Snapshot, typ, from, to string) bool {
		for _, e := range s.Edges {
			if e.Type == typ && e.From == from && e.To == to {
				return true
			}
		}
		return false
	}
	vpc, cluster, web, lb := nodeID("aws:vpc"), nodeID("k8s:c"), nodeID("k8s:web"), nodeID("aws:lb")

	s, d, arch := build("i-0aaa", "i-0bbb", "i-0gone")
	if !has(s, facts.EdgeContains, "aws:vpc", "k8s:c") {
		t.Error("the cluster is not placed in the VPC of its nodes")
	}
	if !has(s, facts.EdgeRoutesTo, "aws:lb", "k8s:svc") {
		t.Error("the load balancer the Service names does not lead to it")
	}
	in := strings.Index(d, "subgraph "+vpc)
	if in < 0 || strings.Index(d, "subgraph "+cluster) < in || !strings.Contains(d, lb+" --> "+web) {
		t.Errorf("the cluster is not drawn inside the VPC with a line from the load balancer to the workload:\n%s", d)
	}
	// Which machines the nodes are is not printed: it changes with every scale-out.
	if !strings.Contains(arch, "  - Nodes: instance types `m5.large`; zones `r-a` — `k8s:c:nodes`\n") {
		t.Errorf("the nodes are not described by what they are made of:\n%s", arch)
	}

	// Nodes in two VPCs, or none the scan knows: the cluster is placed nowhere.
	for name, ids := range map[string][]string{"two VPCs": {"i-0aaa", "i-0zzz"}, "unknown": {"i-0gone"}, "none": {}} {
		if s, _, _ := build(ids...); has(s, facts.EdgeContains, "aws:vpc", "k8s:c") || has(s, facts.EdgeContains, "aws:vpc2", "k8s:c") {
			t.Errorf("%s: the cluster is placed in a VPC", name)
		}
	}
}
