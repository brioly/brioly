package diff

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/facts"
)

// later is a snapshot as a later registry version would have stamped it.
func later(t *testing.T, s *facts.Snapshot, version string) *facts.Snapshot {
	t.Helper()
	parts := strings.SplitN(s.BaselineKey, ":", 3)
	s.BaselineKey = parts[0] + ":" + version + ":" + parts[2]
	return s
}

func declare(t *testing.T, version int, c facts.RegistryChange) {
	t.Helper()
	_, had := facts.RegistryChanges[version]
	if had {
		t.Fatalf("registry version %d is declared: use another for the test", version)
	}
	facts.RegistryChanges[version] = c
	t.Cleanup(func() { delete(facts.RegistryChanges, version) })
}

// Two snapshots of different registry versions are compared in everything
// the versions between them did not change, and what was left out is said.
func TestARegistryChangeLeavesOutOnlyWhatItChanged(t *testing.T) {
	v1, v2 := facts.RegistryVersion+1, facts.RegistryVersion+2
	next := strconv.Itoa(v1)
	changed := base()
	changed.dbVersion = "16.9"                     // an attribute the version rewrote
	changed.ingress = []string{"tcp:22:0.0.0.0/0"} // a change nobody rewrote
	changed.newOpenSG = true

	// A version that does not say what it changed: nothing is compared.
	r := Compare(build(t, base()), later(t, build(t, changed), next))
	if !r.Rebaselined || len(r.Events) != 0 {
		t.Fatalf("an undeclared registry version was compared across: %+v", r)
	}

	declare(t, v1, facts.RegistryChange{Note: "the engine version of a database", Attributes: []string{"aws.rds.cluster.engine_version"}})
	r = Compare(build(t, base()), later(t, build(t, changed), next))
	if r.Rebaselined {
		t.Fatal("a declared registry version was not compared across")
	}
	if _, ok := find(r, DetailChanged, "aws:db"); ok {
		t.Errorf("the attribute the version rewrote is reported as changed: %+v", r.Events)
	}
	if _, ok := find(r, StructuralChanged, "aws:db"); ok {
		t.Errorf("the database is reported as changed: %+v", r.Events)
	}
	if e, ok := find(r, StructuralChanged, "aws:sg"); !ok || e.Severity != High {
		t.Errorf("a security group opened to the internet across the version is not reported as high: %+v", r.Events)
	}
	if _, ok := find(r, FactAdded, "aws:sg-new"); !ok {
		t.Errorf("a fact added across the version is not reported: %+v", r.Events)
	}
	if len(r.NotCompared) != 1 || r.NotCompared[0] != "the engine version of a database" {
		t.Errorf("what was left out is not said: %v", r.NotCompared)
	}
	if len(r.Reclassified) != 1 || r.Reclassified[0] != "aws:db" {
		t.Errorf("the fact that differs only in what was left out: %v", r.Reclassified)
	}
	if out := Format(r, false); !strings.Contains(out, "Not compared, because brioly changed how it reads the engine version of a database") {
		t.Errorf("the report does not say what was left out:\n%s", out)
	}
	// The other attributes of that kind are still compared.
	public := changed
	public.dbPublic = true
	r = Compare(build(t, base()), later(t, build(t, public), next))
	if e, ok := find(r, StructuralChanged, "aws:db"); !ok || e.Severity != High || len(e.Changes) != 1 || e.Changes[0].Attribute != "publicly_accessible" {
		t.Errorf("a database made public across the version: %+v", r.Events)
	}

	// A kind that is new with the version: its facts are not additions,
	// and its coverage entry does not silence the account.
	declare(t, v2, facts.RegistryChange{Note: "Lambda functions", Kinds: []string{"aws.lambda.function"}})
	before := base()
	before.noLambda = true
	old := build(t, before)
	var cov []facts.Coverage
	for _, c := range old.Coverage {
		if c.Kind != "aws.lambda.function" {
			cov = append(cov, c)
		}
	}
	old.Coverage = cov
	r = Compare(old, later(t, build(t, changed), strconv.Itoa(v2)))
	if r.Rebaselined || len(r.NotCompared) != 2 {
		t.Fatalf("two declared versions: %+v", r)
	}
	if _, ok := find(r, FactAdded, "aws:fn"); ok {
		t.Errorf("a fact of a kind that is new with the version is reported as added: %+v", r.Events)
	}
	if _, ok := find(r, FactAdded, "aws:sg-new"); !ok {
		t.Errorf("a new kind's coverage entry silenced the account: %+v", r.Events)
	}

	// A picture put together from two origins: the part that moved on is
	// compared across its versions, the other is as it was.
	a, b := build(t, base()), build(t, changed)
	other := strings.SplitN(a.BaselineKey, ":", 3)
	a.BaselineKey = a.BaselineKey + "+" + other[0] + ":3:" + other[2]
	b.BaselineKey = later(t, b, next).BaselineKey + "+" + other[0] + ":3:" + other[2]
	if r = Compare(a, b); r.Rebaselined || len(r.NotCompared) != 1 {
		t.Errorf("one origin moved to a declared version, the other stayed: %+v", r)
	}
	// A different label allowlist is still another baseline.
	re := base()
	re.allow = []string{"team"}
	if r = Compare(build(t, base()), later(t, build(t, re), next)); !r.Rebaselined {
		t.Error("a different label allowlist was compared across")
	}
}

// What rules make of a fact that came into view (a source was connected) is
// not a change: a component that forms around it and takes in what stood
// alone, a relationship that now ends at it.
func TestRegroupingAroundWhatCameIntoViewIsNoChange(t *testing.T) {
	now := time.Unix(0, 0)
	mk := func(connector, id, kind string) facts.Fact {
		return facts.NewObserved(id, kind, id, facts.Source{Connector: connector, Scope: "1", Region: "r"}, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
	}
	cov := func(connector, kind string) facts.Coverage {
		return facts.Coverage{Connector: connector, Scope: "1", Region: "r", Kind: kind, Status: facts.CoverageComplete}
	}
	exposes := func(from, to string) facts.Edge {
		return facts.NewEdge(facts.EdgeExposes, from, to, facts.Derivation{Type: facts.Observed, Producer: "rule:host-match"}, nil)
	}
	comp := func(anchor string, members ...string) facts.Component {
		return facts.Component{ID: facts.ComponentID(anchor), Anchor: anchor, Name: anchor, Role: "network_edge", Members: members}
	}
	build := func(withLB, awsBefore bool) (*facts.Snapshot, *facts.Snapshot) {
		one := func(lb, aws bool) *facts.Snapshot {
			s := &facts.Snapshot{
				Facts:    []facts.Fact{mk("kubernetes", "k:ing", "k8s.ingress"), mk("cloudflare", "cf:rec", "cloudflare.dns_record")},
				Coverage: []facts.Coverage{cov("kubernetes", "k8s.ingress"), cov("cloudflare", "cloudflare.dns_record")},
			}
			if aws {
				s.Coverage = append(s.Coverage, cov("aws", "aws.elbv2.load_balancer"))
			}
			if lb {
				s.Facts = append(s.Facts, mk("aws", "aws:lb", "aws.elbv2.load_balancer"))
				s.Edges = []facts.Edge{exposes("cf:rec", "aws:lb")}
				s.Components = []facts.Component{comp("aws:lb", "aws:lb", "k:ing")}
			} else {
				s.Edges = []facts.Edge{exposes("cf:rec", "k:ing")}
				s.Components = []facts.Component{comp("k:ing", "k:ing")}
			}
			if err := s.Finalize(); err != nil {
				t.Fatal(err)
			}
			return s
		}
		return one(false, awsBefore), one(withLB, true)
	}

	// AWS was connected between the two: the load balancer came into view.
	old, new := build(true, false)
	if r := Compare(old, new); len(r.Events) != 0 {
		t.Errorf("AWS came into view, and its regrouping is reported as changes: %+v", r.Events)
	}
	// And went out of view again.
	if r := Compare(new, old); len(r.Events) != 0 {
		t.Errorf("AWS went out of view, and its regrouping is reported as changes: %+v", r.Events)
	}
	// AWS was read both times and the load balancer is new: that is a
	// change, and it is reported as the addition it is.
	old, new = build(true, true)
	r := Compare(old, new)
	if _, ok := find(r, FactAdded, "aws:lb"); !ok {
		t.Errorf("a load balancer that was created is not reported: %+v", r.Events)
	}
}

// The first recorded registry version put web ACLs into the component of
// what they stand in front of: across it, a web ACL joining a component is
// not a change, and another member joining is.
func TestAWebACLJoiningItsEntryPointIsNotAChange(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	one := func(version int, members ...string) *facts.Snapshot {
		s := &facts.Snapshot{}
		for _, f := range [][2]string{{"aws:lb", "aws.elbv2.load_balancer"}, {"aws:acl", "aws.wafv2.web_acl"}, {"aws:tg", "aws.elbv2.target_group"}} {
			s.Facts = append(s.Facts, facts.NewObserved(f[0], f[1], f[0], src, facts.SourceRef{Type: facts.RefARN, Value: f[0]}, now))
			s.Coverage = append(s.Coverage, facts.Coverage{Connector: "aws", Scope: "1", Region: "r", Kind: f[1], Status: facts.CoverageComplete})
		}
		s.Components = []facts.Component{{ID: facts.ComponentID("aws:lb"), Anchor: "aws:lb", Name: "web", Role: "network_edge", Members: members}}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		return later(t, s, strconv.Itoa(version))
	}
	r := Compare(one(17, "aws:lb"), one(18, "aws:lb", "aws:acl"))
	if r.Rebaselined || len(r.Events) != 0 || len(r.NotCompared) != 1 {
		t.Errorf("a web ACL joined its load balancer's component across version 18: %+v", r)
	}
	r = Compare(one(17, "aws:lb"), one(18, "aws:lb", "aws:acl", "aws:tg"))
	if e, ok := find(r, MembershipChanged, facts.ComponentID("aws:lb")); !ok || len(e.Changes) != 1 || e.Changes[0].After != "aws:tg" {
		t.Errorf("a target group joined across version 18: %+v", r.Events)
	}
	// Within one version it is a change like any other.
	r = Compare(one(18, "aws:lb"), one(18, "aws:lb", "aws:acl"))
	if _, ok := find(r, MembershipChanged, facts.ComponentID("aws:lb")); !ok {
		t.Errorf("a web ACL put in front of a load balancer is not reported: %+v", r.Events)
	}
}

// What the guards for facts coming into view must not hide: a relationship
// that was read and is gone, and a component that an existing one took in,
// in the same comparison in which another source came into view.
func TestARealChangeBesideWhatCameIntoViewIsReported(t *testing.T) {
	now := time.Unix(0, 0)
	mk := func(connector, id, kind string) facts.Fact {
		return facts.NewObserved(id, kind, id, facts.Source{Connector: connector, Scope: "1", Region: "r"}, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
	}
	cov := func(connector, kind string) facts.Coverage {
		return facts.Coverage{Connector: connector, Scope: "1", Region: "r", Kind: kind, Status: facts.CoverageComplete}
	}
	read := func(from, to string) facts.Edge {
		return facts.NewEdge(facts.EdgeDependsOn, from, to, facts.Derivation{Type: facts.Observed}, nil)
	}
	comp := func(anchor string, members ...string) facts.Component {
		return facts.Component{ID: facts.ComponentID(anchor), Anchor: anchor, Name: anchor, Role: "workload", Members: members}
	}
	one := func(after bool) *facts.Snapshot {
		s := &facts.Snapshot{
			Facts:    []facts.Fact{mk("aws", "aws:svc", "aws.ecs.service"), mk("aws", "aws:db", "aws.rds.instance"), mk("aws", "aws:lb", "aws.elbv2.load_balancer")},
			Coverage: []facts.Coverage{cov("aws", "aws.ecs.service"), cov("aws", "aws.rds.instance"), cov("aws", "aws.elbv2.load_balancer")},
		}
		if after {
			// Kubernetes was connected: a workload that depends on the same
			// database, and an Ingress that joins the load balancer. In the
			// same comparison the service lost its dependency and was
			// taken into the load balancer's component.
			s.Facts = append(s.Facts, mk("kubernetes", "k:w", "k8s.workload"), mk("kubernetes", "k:ing", "k8s.ingress"))
			s.Coverage = append(s.Coverage, cov("kubernetes", "k8s.workload"), cov("kubernetes", "k8s.ingress"))
			s.Edges = []facts.Edge{read("k:w", "aws:db")}
			s.Components = []facts.Component{comp("aws:lb", "aws:lb", "aws:svc", "k:ing"), comp("aws:db", "aws:db")}
		} else {
			s.Edges = []facts.Edge{read("aws:svc", "aws:db")}
			s.Components = []facts.Component{comp("aws:lb", "aws:lb"), comp("aws:svc", "aws:svc"), comp("aws:db", "aws:db")}
		}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	r := Compare(one(false), one(true))
	if _, ok := find(r, EdgeRemoved, facts.EdgeID("aws:svc", facts.EdgeDependsOn, "aws:db")); !ok {
		t.Errorf("a dependency that was read and is gone is hidden by another source coming into view: %+v", r.Events)
	}
	if _, ok := find(r, ComponentRemoved, facts.ComponentID("aws:svc")); !ok {
		t.Errorf("a component taken into one that was there is hidden by another source coming into view: %+v", r.Events)
	}
	r = Compare(one(true), one(false))
	if e, ok := find(r, EdgeAdded, facts.EdgeID("aws:svc", facts.EdgeDependsOn, "aws:db")); !ok || e.Severity != Medium {
		t.Errorf("a new dependency is hidden by another source going out of view: %+v", r.Events)
	}
}

// A member that joined or left a component is named, not only identified.
func TestAMemberIsNamed(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	one := func(members ...string) *facts.Snapshot {
		s := &facts.Snapshot{Coverage: []facts.Coverage{
			{Connector: "aws", Scope: "1", Region: "r", Kind: "aws.sqs.queue", Status: facts.CoverageComplete},
			{Connector: "aws", Scope: "1", Region: "r", Kind: "aws.lambda.function", Status: facts.CoverageComplete}}}
		s.Facts = []facts.Fact{
			facts.NewObserved("aws:fn", "aws.lambda.function", "worker", src, facts.SourceRef{Type: facts.RefARN, Value: "fn"}, now),
			facts.NewObserved("aws:q", "aws.sqs.queue", "jobs", src, facts.SourceRef{Type: facts.RefARN, Value: "q"}, now),
		}
		s.Components = []facts.Component{{ID: facts.ComponentID("aws:fn"), Anchor: "aws:fn", Name: "worker", Role: "worker", Members: members}}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	r := Compare(one("aws:fn"), one("aws:fn", "aws:q"))
	e, ok := find(r, MembershipChanged, facts.ComponentID("aws:fn"))
	if !ok || len(e.Changes) != 1 || e.Changes[0].After != "aws:q" || e.Changes[0].AfterName != "jobs (aws.sqs.queue)" {
		t.Fatalf("membership change: %+v", r.Events)
	}
	if out := Format(r, false); !strings.Contains(out, "member: `—` → `jobs (aws.sqs.queue)`") {
		t.Errorf("the report identifies the member instead of naming it:\n%s", out)
	}
}
