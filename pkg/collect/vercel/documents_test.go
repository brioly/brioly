package vercel_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/collect"
	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
	"github.com/brioly/brioly/pkg/lifecycle"
	"github.com/brioly/brioly/pkg/render"
	"github.com/brioly/brioly/pkg/scan"
)

const (
	cfAccount = "00000000000000000000000000000001"
	cfZone    = "cloudflare:zone/" + cfAccount + "/example.com"
	r53Zone   = "aws:route53:::hostedzone/Z000000000000EXAMPLE"
)

func cfRecord(typ, name string) string {
	return "cloudflare:dns/" + cfAccount + "/example.com/" + typ + "/" + name
}

func r53Record(typ, name string) string { return r53Zone + "/" + typ + "/" + name }

// dns is what two other collectors would have read of the made-up company's
// DNS: a Cloudflare zone and a Route 53 zone with records for the names the
// Vercel projects are served on. A record with a CNAME points at one of the
// names Vercel gives out; the one at the top of the zone points at an IP
// address, which says nothing by itself.
func dns() collect.Result {
	var res collect.Result
	cf := facts.Source{Connector: "cloudflare", Scope: "api.cloudflare.com"}
	aws := facts.Source{Connector: "aws", Scope: "000000000000"}
	add := func(id, kind, name string, src facts.Source, refType string, attrs map[string]any) {
		f := facts.NewObserved(id, kind, name, src, facts.SourceRef{Type: refType, Value: name}, now)
		f.Attributes = attrs
		res.Facts = append(res.Facts, f)
	}
	add(cfZone, "cloudflare.zone", "example.com", cf, facts.RefCloudflare, map[string]any{"zone_type": "full", "active": true, "paused": false, "ssl_mode": "strict"})
	zoneSrc := cf
	zoneSrc.Region = cfAccount + "/example.com"
	rec := func(typ, name string, proxied bool, targets ...string) {
		id := cfRecord(typ, name)
		add(id, "cloudflare.dns_record", name, zoneSrc, facts.RefCloudflare, map[string]any{"zone": "example.com", "record_type": typ, "proxied": proxied, "targets": targets, "ttl": 1, "record_count": 1})
		res.AddEdge(facts.EdgeContains, cfZone, id, nil)
	}
	rec("CNAME", "www.example.com", true, "cname.vercel-dns.com")
	rec("A", "example.com", false, "198.51.100.10")
	rec("CNAME", "docs.example.com", false, "d1d4fc829fe7bc7c.vercel-dns-017.com")
	rec("CNAME", "staging.example.com", false, "cname.vercel-dns.com")
	rec("CNAME", "old.example.com", false, "cname.vercel-dns.com")             // points at Vercel; no project claims the name
	rec("CNAME", "play.example.com", false, "playground-acme-labs.vercel.app") // points at a project's own address
	add(r53Zone, "aws.route53.hosted_zone", "example.org", aws, facts.RefARN, map[string]any{"private": false})
	id := r53Record("CNAME", "admin.example.org")
	add(id, "aws.route53.record", "admin.example.org", aws, facts.RefARN, map[string]any{"zone": "example.org", "record_type": "CNAME", "alias": false, "routing": "simple", "targets": []string{"cname.vercel-dns.com"}})
	res.AddEdge(facts.EdgeContains, r53Zone, id, nil)
	for _, c := range []facts.Coverage{
		{Connector: "cloudflare", Scope: cf.Scope, Kind: "cloudflare.zone"}, {Connector: "cloudflare", Scope: cf.Scope, Region: zoneSrc.Region, Kind: "cloudflare.dns_record"},
		{Connector: "aws", Scope: aws.Scope, Kind: "aws.route53.hosted_zone"}, {Connector: "aws", Scope: aws.Scope, Kind: "aws.route53.record"},
	} {
		c.Status = facts.CoverageComplete
		res.Coverage = append(res.Coverage, c)
	}
	return res
}

// repos writes the made-up company's two repositories: one for the web
// site, and one with several packages, of which docs is deployed from its
// own directory. Each has a workflow that deploys with the Vercel CLI.
func repos(t *testing.T) []scan.Repo {
	t.Helper()
	write := func(root, file, body string) {
		p := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	web, platform := filepath.Join(t.TempDir(), "web"), filepath.Join(t.TempDir(), "platform")
	write(web, "package.json", `{"name":"web","dependencies":{"next":"^15.0.0"}}`)
	write(web, ".github/workflows/deploy.yml", "name: deploy\non:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n"+
		"      - uses: actions/checkout@v4\n      - run: vercel deploy --prod --token=${{ secrets.VERCEL_TOKEN }}\n")
	write(platform, "apps/docs/package.json", `{"name":"docs"}`)
	write(platform, ".github/workflows/docs.yml", "name: docs\non: push\njobs:\n  docs:\n    runs-on: ubuntu-latest\n    steps:\n"+
		"      - uses: actions/checkout@v4\n      - run: vercel deploy --prod\n        working-directory: apps/docs\n")
	return []scan.Repo{{Path: web, Name: "web", Owner: "acme"}, {Path: platform, Name: "platform", Owner: "acme"}}
}

// company is the snapshot of everything: the repositories, the DNS and
// what the fake Vercel API holds.
func company(t *testing.T, f *fake, more ...collect.Result) *facts.Snapshot {
	t.Helper()
	collected := []collect.Result{dns()}
	if f != nil {
		collected = append(collected, collectFrom(t, f))
	}
	s, err := scan.Run(context.Background(), scan.Options{Repos: repos(t), Collected: append(collected, more...), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func edge(s *facts.Snapshot, typ, from, to string) (facts.Edge, bool) {
	for _, e := range s.Edges {
		if e.Type == typ && e.From == from && e.To == to {
			return e, true
		}
	}
	return facts.Edge{}, false
}

var dates = func() *lifecycle.Table {
	t, err := lifecycle.Parse([]byte(`{"updated":"2026-01-01","source":"https://example.test","products":{"nodejs":{"name":"Node.js","cycles":[{"cycle":"22","eol":"2027-04-30","extended":""},{"cycle":"20","eol":"2026-04-30","extended":""}]},"nextjs":{"name":"Next.js","cycles":[{"cycle":"15","eol":"","extended":""}]}}}`))
	if err != nil {
		panic(err)
	}
	return t
}()

func documents(t *testing.T, s *facts.Snapshot) map[string]string {
	t.Helper()
	files, err := render.Files(s, dates)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name, body := range files {
		out[name] = string(body)
	}
	return out
}

func lineWith(doc string, parts ...string) string {
next:
	for _, l := range strings.Split(doc, "\n") {
		for _, p := range parts {
			if !strings.Contains(l, p) {
				continue next
			}
		}
		return l
	}
	return ""
}

// deployTarget returns the deploy target a repository's workflow has.
func deployTarget(t *testing.T, s *facts.Snapshot, repo string) facts.Fact {
	t.Helper()
	for _, f := range s.FactsOfKind("code.deploy_target") {
		if facts.InRepo(repo, f.ID) {
			return f
		}
	}
	t.Fatalf("no deploy target in %s", repo)
	return facts.Fact{}
}

// A project is linked to the repository it is connected to, to the DNS
// records that point at it and to the workflow that deploys it: stated
// where both sides say enough, inferred where only a name is shared.
func TestLinks(t *testing.T) {
	s := company(t, &fake{})
	check := func(what, typ, from, to, derivation, producer string) {
		t.Helper()
		e, ok := edge(s, typ, from, to)
		if !ok {
			t.Errorf("%s: no %s edge %s -> %s", what, typ, from, to)
			return
		}
		if e.Derivation.Type != derivation || e.Derivation.Producer != producer {
			t.Errorf("%s: %s by %s, want %s by %s", what, e.Derivation.Type, e.Derivation.Producer, derivation, producer)
		}
	}
	// The project names its repository as GitHub does.
	check("web and its repository", facts.EdgeBuiltFrom, webID, "gh:acme/web", facts.Observed, components.ProducerGitLink)
	check("docs and the repository it is a directory of", facts.EdgeBuiltFrom, docsID, "gh:acme/platform", facts.Observed, components.ProducerGitLink)
	// A CNAME to a name Vercel gives out, for a name the project is served on.
	check("www", facts.EdgeExposes, cfRecord("CNAME", "www.example.com"), webID, facts.Observed, components.ProducerHostMatch)
	check("docs", facts.EdgeExposes, cfRecord("CNAME", "docs.example.com"), docsID, facts.Observed, components.ProducerHostMatch)
	check("a branch's domain", facts.EdgeExposes, cfRecord("CNAME", "staging.example.com"), webID, facts.Observed, components.ProducerHostMatch)
	check("a Route 53 record", facts.EdgeExposes, r53Record("CNAME", "admin.example.org"), adminID, facts.Observed, components.ProducerHostMatch)
	// A CNAME to the project's own address under vercel.app.
	check("the project's own address", facts.EdgeExposes, cfRecord("CNAME", "play.example.com"), playID, facts.Observed, components.ProducerHostMatch)
	// An A record: only the name says it is the project's.
	check("the top of the zone", facts.EdgeExposes, cfRecord("A", "example.com"), webID, facts.Inferred, components.ProducerProjectDomain)
	// A record that points at Vercel under a name no project claims leads nowhere.
	for _, e := range s.Edges {
		if e.From == cfRecord("CNAME", "old.example.com") {
			t.Errorf("a record no project claims is linked: %+v", e)
		}
	}
	// The workflows name no project: each is linked to the one project
	// connected to its repository.
	check("the deploy of web", facts.EdgeDeploys, deployTarget(t, s, "gh:acme/web").ID, webID, facts.Inferred, components.ProducerDeployTarget)
	check("the deploy of docs", facts.EdgeDeploys, deployTarget(t, s, "gh:acme/platform").ID, docsID, facts.Inferred, components.ProducerDeployTarget)

	// Each project is a component, with its repository, its workflow and
	// the deploy target in it.
	for _, c := range s.Components {
		switch c.Anchor {
		case webID:
			members := strings.Join(c.Members, "\n")
			for _, want := range []string{"gh:acme/web", deployTarget(t, s, "gh:acme/web").ID} {
				if !strings.Contains(members, want) {
					t.Errorf("the component of web lacks %s: %v", want, c.Members)
				}
			}
			if c.Role != components.RoleWorkload || c.Name != "web" {
				t.Errorf("component %+v", c)
			}
		case "gh:acme/web", "gh:acme/platform":
			t.Errorf("a repository a project is built from is a component of its own: %+v", c)
		}
	}
}

func TestDocuments(t *testing.T) {
	s := company(t, &fake{})
	docs := documents(t, s)
	arch := docs[render.ArchitectureFile]
	for _, want := range []string{
		"### Vercel\n\n| Component | Role | Made of |", // the components table of what runs on Vercel
		"## Vercel\n\nProjects hosted on Vercel",
		"### Team acme\n\n- Acme Inc — `teams/acme`",
		"### Team acme-labs",
		"| web | Next.js | 22.x | `example.com`, `web-acme.vercel.app`, `www.example.com` | `acme/web` (github), production branch `main` | Vercel Authentication for preview addresses and the generated addresses of deployments, not the production domains; off: password protection, Trusted IPs, Passport | `projects/web` |",
		// What the API did not report is said, and is not called off.
		"| docs | docusaurus-2 | 20.x | `docs-acme.vercel.app`, `docs.example.com` | `acme/platform` (github), production branch `main`, directory `apps/docs` | off: Vercel Authentication, password protection; not reported by the API: Trusted IPs, Passport | `projects/docs` |",
		"| playground | vite | 22.x | `playground-acme-labs.vercel.app` | — | off: Vercel Authentication, password protection, Trusted IPs, Passport | `projects/playground` |",
		"\"Domains\" lists the verified domains assigned to the project for production at Vercel",
		"| admin | — | 22.x | `admin.example.org` | `acme/tools/admin` (gitlab), production branch `release` |",
		"redirects: `example.com -> www.example.com`",
		"domains of a branch or an environment: `qa.example.com (environment staging)`, `staging.example.com (branch staging)`",
		"added but not verified, so not in use for the project: `pending.example.com`",
		"functions run in `icn1`",
		"DNS record **example.com** (inferred: it has the name of one of the project's domains and points at an IP address)",
		"built from the scanned repository **web** (`https://github.com/acme/web`)",
		"their values are never kept",
		// The zone's table says where each record leads.
		"| www<!-- -->.example.com | CNAME | Cloudflare proxy | `cname.vercel-dns.com` | Vercel project **web** |",
		"Vercel project **web** (inferred: this host name is assigned to the project; the record points at an IP address)",
		"| admin.example.org | CNAME | `cname.vercel-dns.com` | Vercel project **admin** |",
	} {
		if !strings.Contains(arch, want) {
			t.Errorf("architecture.md lacks %q", want)
		}
	}
	// Delivery: which workflow deploys which project, marked as inferred.
	if l := lineWith(arch, "- **web** (Vercel project) is deployed by workflow **deploy** of **web**"); !strings.Contains(l, "Inferred: the workflow does not name the project") {
		t.Errorf("delivery of web: %q", l)
	}
	if l := lineWith(arch, "- **docs** (Vercel project) is deployed by workflow **docs** of **platform**"); l == "" {
		t.Error("no delivery line for docs")
	}
	if strings.Contains(arch, "brioly does not read this kind of resource") {
		t.Error("a deploy with Vercel is still said to be something brioly does not read")
	}

	stack := docs[render.TechStackFile]
	for _, want := range []string{"| Vercel | 4 |", "- Frameworks of Vercel projects: docusaurus-2, nextjs, vite\n", "- Node.js versions of Vercel projects: 20.x, 22.x\n"} {
		if !strings.Contains(stack, want) {
			t.Errorf("tech-stack.md lacks %q", want)
		}
	}

	support := docs[render.LifecycleFile]
	if l := lineWith(support, "| Vercel project | docs |"); !strings.Contains(l, "`Node.js 20.x`") || !strings.Contains(l, "2026-04-30") || !strings.Contains(l, "**Ends soon**") {
		t.Errorf("version support of docs: %q", l)
	}
	if l := lineWith(support, "| Vercel project | web |"); !strings.Contains(l, "`Node.js 22.x`") || !strings.Contains(l, "Supported") {
		t.Errorf("version support of web: %q", l)
	}
	if !strings.Contains(support, "the dates listed for a Vercel project are those of Node.js") {
		t.Error("version-support.md does not say whose dates these are")
	}

	exposure := docs[render.ExposureFile]
	for _, want := range []string{
		"- Vercel project **web** is assigned the domains `example.com`, `web-acme.vercel.app`, `www.example.com`, `qa.example.com (environment staging)`, `staging.example.com (branch staging)`; deployment protection: Vercel Authentication for preview addresses",
		"- Vercel project **docs** is assigned the domains `docs-acme.vercel.app`, `docs.example.com`; deployment protection: off: Vercel Authentication, password protection; not reported by the API: Trusted IPs, Passport — `projects/docs`",
		"- Vercel project **admin** is assigned the domains `admin.example.org`; visitors have to pass deployment protection at every address (",
		// Every kind was reported, and every kind is off.
		"| Low | Vercel project has neither Vercel Authentication nor password protection: its preview deployments and the generated addresses of its deployments answer anyone who has the address | playground | `projects/playground` |",
		// Two kinds were not reported: the finding says which, and does not claim they are off.
		"| Low | Vercel project has neither Vercel Authentication nor password protection: its preview deployments and the generated addresses of its deployments answer anyone who has the address, unless a protection the API did not report for it is on (Trusted IPs, Passport) | docs | `projects/docs` |",
		"a Vercel project whose Vercel Authentication and password protection are both off, with no other protection reported on (Trusted IPs and Passport count only when the API reports them for the project: the finding says when it did not)",
		"- Vercel beyond the domains assigned to a project and the deployment protection the API reports for it:",
		// A proxied record that leads to a project: what can be said of going around the proxy.
		"| www<!-- -->.example.com | Cloudflare proxy | Vercel project **web** | runs on Vercel, which also answers for the project at its other domains |",
	} {
		if !strings.Contains(exposure, want) {
			t.Errorf("internet-exposure.md lacks %q", want)
		}
	}
	if n := strings.Count(exposure, "| Low | Vercel project has neither"); n != 2 {
		t.Errorf("%d findings about deployment protection, want 2 (docs and playground)", n)
	}
	if !strings.Contains(exposure, "\n0 high, 0 medium, 2 low.\n") {
		t.Errorf("findings: %s", lineWith(exposure, " high, "))
	}
	for _, never := range []string{"no deployment protection", "is served at", "Served on"} {
		if strings.Contains(exposure+arch, never) {
			t.Errorf("a document says %q", never)
		}
	}

	diagram := docs[render.DiagramFile]
	for _, want := range []string{`["Vercel"]`, "web<br/><small>Vercel Next.js</small>", "admin<br/><small>Vercel</small>"} {
		if !strings.Contains(diagram, want) {
			t.Errorf("the diagram lacks %q:\n%s", want, diagram)
		}
	}

	// Nothing the API returned beside the configuration is in any document
	// or in facts.json: no value of a variable, no token, no deployment.
	for name, body := range docs {
		for _, secret := range append(append([]string{testToken}, planted...), deployed...) {
			if strings.Contains(body, secret) {
				t.Errorf("%s holds %q", name, secret)
			}
		}
	}
	// The names of variables are kept, in facts.json only.
	if !strings.Contains(docs[render.FactsFile], "STRIPE_SECRET_KEY") {
		t.Error("the names of environment variables are not in facts.json")
	}
	for name, body := range docs {
		if name != render.FactsFile && strings.Contains(body, "STRIPE_SECRET_KEY") {
			t.Errorf("%s lists the names of environment variables", name)
		}
	}
}

// The same account gives the same documents, and a deployment changes none
// of them.
func TestDocumentsDoNotChangeWithADeployment(t *testing.T) {
	before, again, after := documents(t, company(t, &fake{})), documents(t, company(t, &fake{})), documents(t, company(t, &fake{deploy: true}))
	for name := range before {
		if name == render.FactsFile {
			continue // holds where the temporary checkouts are
		}
		if before[name] != again[name] {
			t.Errorf("%s differs between two scans of the same account", name)
		}
		if before[name] != after[name] {
			t.Errorf("%s changed with a deployment", name)
		}
	}
}

// What was not read is said, not left out: a project whose domains were
// refused, and one that was kept from an earlier scan.
func TestDocumentsSayWhatWasNotRead(t *testing.T) {
	prev := company(t, &fake{})
	s, err := scan.Run(context.Background(), scan.Options{Collected: []collect.Result{collectFrom(t, &fake{deny: []string{prjDocs + "/domains", "teamId=" + teamLabs}})},
		Previous: prev, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	docs := documents(t, s)
	arch, exposure := docs[render.ArchitectureFile], docs[render.ExposureFile]
	if l := lineWith(arch, "| docs (not fully read) |"); !strings.Contains(l, "| not read |") {
		t.Errorf("docs: %q", l)
	}
	if !strings.Contains(arch, "- **docs (not fully read)**: not read: domains") && !strings.Contains(arch, "; not read: domains") {
		t.Errorf("architecture.md does not say what of docs was not read:\n%s", lineWith(arch, "**docs"))
	}
	if !strings.Contains(arch, "| playground (not read in this scan) |") {
		t.Error("the project of the team that could not be read is not kept and marked")
	}
	if !strings.Contains(arch, "`vercel.project` in api.vercel.com/"+teamLabs+": **denied**") {
		t.Errorf("the incomplete scan is not announced:\n%s", lineWith(arch, "denied"))
	}
	if !strings.Contains(exposure, "- Vercel project **docs (not fully read)**: its domains were not read") {
		t.Errorf("exposure: %q", lineWith(exposure, "**docs"))
	}
}

// When the teams are refused, the projects are written under their team's
// ID, and the documents say the team itself was not read.
func TestDocumentsWhenTheTeamsAreRefused(t *testing.T) {
	arch := documents(t, company(t, &fake{teamToken: true}))[render.ArchitectureFile]
	if !strings.Contains(arch, "### Team `"+teamAcme+"` (the team itself was not read)") || !strings.Contains(arch, "| web | Next.js |") {
		t.Errorf("architecture.md:\n%s", arch[strings.Index(arch, "## Vercel"):])
	}
}

// What the API did not report about a project's protection is never said
// to be off, and never counted for the finding as if it were: the thin
// shape of the answer has neither Trusted IPs nor Passport.
func TestProtectionThatWasNotReportedIsNotCalledOff(t *testing.T) {
	thin := func(sso, password any, more map[string]any) func(d *data) {
		return func(d *data) {
			p := d.projects[teamLabs][0] // playground
			for _, key := range []string{"ssoProtection", "passwordProtection", "trustedIps", "passport"} {
				delete(p, key)
			}
			if sso != "absent" {
				p["ssoProtection"], p["passwordProtection"] = sso, password
			}
			for k, v := range more {
				p[k] = v
			}
		}
	}
	finding := "| playground | `projects/playground` |"
	cases := []struct {
		name    string
		change  func(d *data)
		finding string // "" for none, else what the finding must say
		line    string // in the list of what the internet can reach
	}{
		{"both reported off, the others not reported", thin(nil, nil, nil),
			"unless a protection the API did not report for it is on (Trusted IPs, Passport)", "off: Vercel Authentication, password protection; not reported by the API: Trusted IPs, Passport"},
		{"both off and Trusted IPs on", thin(nil, nil, map[string]any{"trustedIps": map[string]any{"deploymentType": "all", "addresses": []any{}}}),
			"", "visitors have to pass deployment protection at every address (Trusted IPs for every address, production domains included; off: Vercel Authentication, password protection; not reported by the API: Passport)"},
		{"both off and Passport on for previews", thin(nil, nil, map[string]any{"passport": map[string]any{"deploymentType": "preview", "connectorId": "c1"}}),
			"", "deployment protection: Passport for preview addresses only; off: Vercel Authentication, password protection; not reported by the API: Trusted IPs"},
		{"nothing reported at all", thin("absent", nil, nil), "", "its deployment protection was not reported"},
		{"only Trusted IPs reported, off", thin("absent", nil, map[string]any{"trustedIps": nil}), "", "deployment protection: off: Trusted IPs; not reported by the API: Vercel Authentication, password protection, Passport"},
		{"Vercel Authentication on", thin(map[string]any{"deploymentType": "all_except_custom_domains"}, nil, nil),
			"", "deployment protection: Vercel Authentication for every address except the production domains; off: password protection; not reported by the API: Trusted IPs, Passport"},
	}
	for _, tc := range cases {
		s, err := scan.Run(context.Background(), scan.Options{Collected: []collect.Result{collectFrom(t, &fake{change: tc.change})}, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		exposure := documents(t, s)[render.ExposureFile]
		got := lineWith(exposure, "| Low |", finding)
		switch {
		case tc.finding == "" && got != "":
			t.Errorf("%s: a finding although the rule does not apply: %s", tc.name, got)
		case tc.finding != "" && !strings.Contains(got, tc.finding):
			t.Errorf("%s: finding %q, want it to say %q", tc.name, got, tc.finding)
		}
		if l := lineWith(exposure, "- Vercel project **playground**"); !strings.Contains(l, tc.line) {
			t.Errorf("%s: %q, want it to say %q", tc.name, l, tc.line)
		}
	}
}

// A snapshot without Vercel facts does not mention Vercel in any document,
// apart from the workflows' own deploy steps and the addresses in DNS
// records, and a deploy with the Vercel CLI is described in the words it
// always had. This checks for the word; that the documents of a snapshot
// without Vercel are the same bytes as before the source existed was
// checked by rendering stored snapshots with both versions, which a test in
// this repository cannot do.
func TestWithoutVercelFactsTheDocumentsDoNotMentionVercel(t *testing.T) {
	docs := documents(t, company(t, nil))
	for name, body := range docs {
		if name == render.FactsFile {
			continue // the facts of the workflows, as the code collector makes them
		}
		for _, l := range strings.Split(body, "\n") {
			// The workflows' own steps, and the addresses in DNS records.
			l = strings.NewReplacer("Deploy with Vercel", "", "deploys to: vercel", "", "vercel-dns", "", ".vercel.app", "").Replace(l)
			if strings.Contains(strings.ToLower(l), "vercel") {
				t.Errorf("%s mentions Vercel: %s", name, l)
			}
		}
	}
	if l := lineWith(docs[render.ArchitectureFile], "| Deploy with Vercel at the repository root |"); !strings.Contains(l, "| brioly does not read this kind of resource |") {
		t.Errorf("the deploy target without a Vercel scan: %q", l)
	}
}

// Taking Vercel out of a stored snapshot gives, byte for byte, the documents
// of a scan of the other sources that never had Vercel.
func TestWithoutVercelIsTheScanOfTheOtherSources(t *testing.T) {
	docs := documents(t, company(t, nil))
	full := company(t, &fake{})
	without, removed, err := scan.Without(full, "vercel")
	if err != nil || removed != 6 {
		t.Fatalf("removed %d, err %v", removed, err)
	}
	stripped := documents(t, without)
	for name, body := range docs {
		if name == render.FactsFile {
			continue // snapshot IDs and the paths of temporary checkouts differ
		}
		if stripped[name] != body {
			t.Errorf("%s of a snapshot Vercel was taken out of differs from that of a scan without Vercel", name)
		}
	}
}

// The views a reader draws: the projects are boxes of an area of their own,
// reached from the internet, and a project's panel has the names of its
// variables and no values.
func TestDiagramLayouts(t *testing.T) {
	s := company(t, &fake{})
	d, err := render.NewDiagrams(s)
	if err != nil {
		t.Fatal(err)
	}
	layout := d.Layout("system", nil, nil)
	raw, _ := json.Marshal(layout)
	var area, box string
	for _, b := range layout.Boxes {
		if b.Type == "area" && b.Name == "Vercel" {
			area = b.ID
		}
		if b.Type == "node" && b.Name == "web" && b.Kind == "Vercel Next.js" {
			box = b.ID
		}
	}
	if area == "" || box == "" {
		t.Fatalf("no Vercel area or no box for web: %s", raw)
	}
	if id, ok := d.FactID("system", box); !ok || id != webID {
		t.Errorf("the box of web stands for %q", id)
	}
	internet := false
	for _, e := range layout.Edges {
		internet = internet || e.From == "internet" && e.To == box
	}
	if !internet {
		t.Error("no line from the internet to web")
	}
	panel, ok := d.Resource("system", box)
	if !ok {
		t.Fatal("no panel for web")
	}
	rawPanel, _ := json.Marshal(panel)
	if !strings.Contains(string(rawPanel), "STRIPE_SECRET_KEY") || !strings.Contains(string(rawPanel), "www.example.com") {
		t.Errorf("panel = %s", rawPanel)
	}
	exposure, _ := json.Marshal(d.Layout("exposure", nil, nil))
	for _, body := range []string{string(raw), string(rawPanel), string(exposure)} {
		for _, secret := range append(append([]string{testToken}, planted...), deployed...) {
			if strings.Contains(body, secret) {
				t.Errorf("a view holds %q", secret)
			}
		}
	}
	if !strings.Contains(string(exposure), `"Vercel Next.js"`) {
		t.Error("the exposure view does not draw the projects")
	}
	if a, _ := json.Marshal(d.Layout("system", nil, nil)); string(a) != string(raw) {
		t.Error("the same snapshot gives two layouts")
	}
}

// The links are made over the whole snapshot, so they exist when the two
// sides were read by different scans: the repositories and the DNS by one,
// Vercel by another. The documents are those of one scan of everything.
func TestLinkedWhenTheTwoSidesComeFromDifferentScans(t *testing.T) {
	rest := company(t, nil)
	alone, err := scan.Run(context.Background(), scan.Options{Collected: []collect.Result{collectFrom(t, &fake{})}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, linked := edge(alone, facts.EdgeBuiltFrom, webID, "gh:acme/web"); linked {
		t.Fatal("a scan of Vercel alone links a repository it did not read")
	}
	whole := documents(t, company(t, &fake{}))
	for name, pair := range map[string][2]*facts.Snapshot{"the rest first": {rest, alone}, "Vercel first": {alone, rest}} {
		both, err := scan.Combine(pair[0], pair[1])
		if err != nil {
			t.Fatal(err)
		}
		for what, e := range map[string][3]string{
			"the repository":    {facts.EdgeBuiltFrom, webID, "gh:acme/web"},
			"the DNS record":    {facts.EdgeExposes, cfRecord("CNAME", "www.example.com"), webID},
			"the deploy target": {facts.EdgeDeploys, deployTarget(t, both, "gh:acme/web").ID, webID},
		} {
			if _, ok := edge(both, e[0], e[1], e[2]); !ok {
				t.Errorf("%s: %s is not linked", name, what)
			}
		}
		docs := documents(t, both)
		for _, file := range []string{render.ArchitectureFile, render.ExposureFile, render.TechStackFile, render.LifecycleFile, render.DiagramFile} {
			if docs[file] != whole[file] {
				t.Errorf("%s: %s differs from that of one scan of everything", name, file)
			}
		}
	}
}
