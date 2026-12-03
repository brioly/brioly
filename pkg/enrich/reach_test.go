package enrich

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
)

// reachSnapshot is a load balancer behind a web ACL that a DNS record of a
// zone gives a host name to, and a function and a database of the same name.
func reachSnapshot(t *testing.T) *facts.Snapshot {
	t.Helper()
	now := time.Unix(0, 0)
	mk := func(connector, id, kind, name string, attrs map[string]any) facts.Fact {
		f := facts.NewObserved(id, kind, name, facts.Source{Connector: connector, Scope: "1"}, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	read := func(typ, from, to string) facts.Edge {
		return facts.NewEdge(typ, from, to, facts.Derivation{Type: facts.Observed}, nil)
	}
	s := &facts.Snapshot{
		Facts: []facts.Fact{
			mk("cloudflare", "cf:zone", "cloudflare.zone", "example.com", nil),
			mk("cloudflare", "cf:rec", "cloudflare.dns_record", "shop.example.com", map[string]any{"record_type": "CNAME", "proxied": true}),
			mk("aws", "aws:lb", "aws.elbv2.load_balancer", "web", map[string]any{"scheme": "internet-facing", "type": "application"}),
			mk("aws", "aws:acl", "aws.wafv2.web_acl", "edge", map[string]any{"scope": "regional", "default_action": "allow"}),
			mk("aws", "aws:fn", "aws.lambda.function", "orders", map[string]any{"runtime": "python3.13"}),
			mk("aws", "aws:db", "aws.rds.instance", "orders", map[string]any{"engine": "postgres"}),
		},
		Edges: []facts.Edge{
			read(facts.EdgeContains, "cf:zone", "cf:rec"),
			read(facts.EdgeExposes, "cf:rec", "aws:lb"),
			read(facts.EdgeUses, "aws:lb", "aws:acl"),
		},
	}
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	components.Build(s, nil)
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	return s
}

// What the review of the written documents found missing is in what the
// model is given: the host name the system is reached under, the web ACL in
// front of an entry point, and names that tell two components apart.
func TestTheModelIsToldHowTheSystemIsReached(t *testing.T) {
	s := reachSnapshot(t)
	m := &fakeModel{}
	out, err := Run(context.Background(), m, s, Options{Language: "English", JDRoles: []string{"Platform Engineer"}})
	if err != nil {
		t.Fatal(err)
	}
	var lb, overview, jd string
	for _, p := range m.prompts {
		switch {
		case strings.HasPrefix(p, "COMPONENT:") && strings.Contains(p, `"Anchor"`):
			t.Fatal("unexpected prompt shape")
		case strings.HasPrefix(p, "COMPONENT:") && strings.Contains(p, `"Name":"web"`):
			lb = p
		case strings.Contains(p, "RELATIONS (by component id)"):
			overview = p
		case strings.Contains(p, "job description SOURCE TEXT"):
			jd = p
		}
	}
	for _, want := range []string{
		`"id":"aws:acl","kind":"aws.wafv2.web_acl"`,                                          // the web ACL is one of the load balancer's facts
		`"relation":"it exposes this component"`,                                             // the zone gives it a name
		`"through":[{"id":"cf:rec","kind":"cloudflare.dns_record","name":"shop.example.com"`, // and this is the record, to cite
	} {
		if !strings.Contains(lb, want) {
			t.Errorf("the load balancer's prompt lacks %s:\n%s", want, lb)
		}
	}
	if !strings.Contains(overview, `"type":"exposes"`) || !strings.Contains(overview, `"through":["shop.example.com"]`) {
		t.Errorf("the overview is not told under which host name the system is reached:\n%s", overview)
	}
	// Two components of one name are told apart, to the model and in the
	// headings of the guide.
	for _, p := range []string{overview, jd} {
		if !strings.Contains(p, `"name":"orders (Lambda function)"`) || !strings.Contains(p, `"name":"orders (database instance)"`) {
			t.Errorf("two components named orders are not told apart:\n%s", p)
		}
	}
	// The guide follows a request: the zone, the load balancer, the function,
	// the database.
	at := func(heading string) int {
		i := strings.Index(out.Onboarding, "\n### "+heading+"\n")
		if i < 0 {
			t.Fatalf("no heading %q in\n%s", heading, out.Onboarding)
		}
		return i
	}
	if !(at("example.com") < at("web") && at("web") < at("orders (Lambda function)") && at("orders (Lambda function)") < at("orders (database instance)")) {
		t.Errorf("the components are not in the order a request travels:\n%s", out.Onboarding)
	}
	if strings.Count(out.Onboarding, "\n### orders\n") != 0 {
		t.Errorf("two sections have the same heading:\n%s", out.Onboarding)
	}
}

// Every job description has the same heading over its editor notes, and a
// document in another language keeps the model's translation of it.
func TestEditorNotesHaveOneHeading(t *testing.T) {
	for _, c := range []struct{ notes, language, want string }{
		{"## Remove this section before publishing\n\n- a", "English", EditorNotesHeading + "\n\n- a"},
		{"- a", "English", EditorNotesHeading + "\n\n- a"},
		{"# 편집자 메모: 게시 전에 지우세요\n\n- a", "Korean", "## 편집자 메모: 게시 전에 지우세요\n\n- a"},
		{"- a", "Korean", EditorNotesHeading + "\n\n- a"},
	} {
		if got := editorNotes(c.notes, c.language); got != c.want {
			t.Errorf("editorNotes(%q, %s) = %q, want %q", c.notes, c.language, got, c.want)
		}
	}
	if !strings.Contains(guide, "`"+EditorNotesHeading+"`") {
		t.Error("guide.md does not give the heading of the editor notes")
	}
}

// The rules the review of the written documents led to are in the guide,
// where every request gets them.
func TestGuideHasTheRulesForWhatWasFoundWrong(t *testing.T) {
	for _, want := range []string{
		"An entry of `unknowns` is a question nobody has answered, not a fact",
		"When STACK has `terraform_resource_types`, the repository holds Terraform code",
		"Each job description is written for its own role",
		"How code is built and shipped is told once",
		"is brioly's label for sorting components",
		"says under which public host names the system is reached",
	} {
		if !strings.Contains(guide, want) {
			t.Errorf("guide.md lacks the rule %q", want)
		}
	}
}
