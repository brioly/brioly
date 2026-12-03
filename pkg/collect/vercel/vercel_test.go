package vercel_test

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/collect"
	"github.com/brioly/brioly/pkg/collect/vercel"
	"github.com/brioly/brioly/pkg/diff"
	"github.com/brioly/brioly/pkg/facts"
	"github.com/brioly/brioly/pkg/scan"
)

var now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

var (
	webID   = vercel.ProjectID(teamAcme, prjWeb)
	docsID  = vercel.ProjectID(teamAcme, prjDocs)
	adminID = vercel.ProjectID(teamAcme, prjAdmin)
	playID  = vercel.ProjectID(teamLabs, prjPlay)
)

func collectFrom(t *testing.T, f *fake) collect.Result {
	t.Helper()
	client, err := vercel.NewClient(testToken, vercel.ClientOptions{BaseURL: f.server(t).URL})
	if err != nil {
		t.Fatal(err)
	}
	return vercel.Collect(context.Background(), client, vercel.Options{Now: now})
}

func finalized(t *testing.T, r collect.Result) *facts.Snapshot {
	t.Helper()
	s := &facts.Snapshot{Facts: r.Facts, Edges: r.Edges, Coverage: r.Coverage}
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	return s
}

func byID(t *testing.T, s *facts.Snapshot, id string) facts.Fact {
	t.Helper()
	f, ok := s.FactByID(id)
	if !ok {
		var ids []string
		for _, f := range s.Facts {
			ids = append(ids, f.ID)
		}
		t.Fatalf("no fact %q; have:\n%s", id, strings.Join(ids, "\n"))
	}
	return f
}

func list(v any) []string {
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

// value returns an attribute of a finalized fact, whichever tier it is in.
func value(f facts.Fact, key string) any {
	if v, ok := f.Attributes[key]; ok {
		return v
	}
	return f.Details[key]
}

func has(f facts.Fact, key string) bool {
	_, a := f.Attributes[key]
	_, d := f.Details[key]
	return a || d
}

func hasEdge(s *facts.Snapshot, typ, from, to string) bool {
	for _, e := range s.Edges {
		if e.Type == typ && e.From == from && e.To == to {
			return true
		}
	}
	return false
}

// coverage indexes a snapshot's coverage by "region|kind".
func coverage(s *facts.Snapshot) map[string]facts.Coverage {
	out := map[string]facts.Coverage{}
	for _, c := range s.Coverage {
		out[c.Region+"|"+c.Kind] = c
	}
	return out
}

func TestCollect(t *testing.T) {
	f := &fake{}
	res := collectFrom(t, f)
	for _, fact := range res.Facts {
		if u := facts.Undeclared(fact); len(u) > 0 {
			t.Errorf("%s sets attributes its kind does not declare: %v", fact.ID, u)
		}
		if fact.Source.Connector != "vercel" || fact.Source.Scope != "api.vercel.com" || fact.Ref.Type != facts.RefVercel {
			t.Errorf("%s: source %+v, ref %+v", fact.ID, fact.Source, fact.Ref)
		}
	}
	s := finalized(t, res)
	for key, c := range coverage(s) {
		if c.Status != facts.CoverageComplete {
			t.Errorf("%s: coverage %s (%s)", key, c.Status, c.Detail)
		}
	}
	if got, want := len(s.Coverage), 3; got != want { // the teams, and the projects of each of the two
		t.Errorf("%d coverage entries, want %d: %+v", got, want, s.Coverage)
	}

	team := byID(t, s, vercel.TeamID(teamAcme))
	if team.Name != "acme" || team.Details["team_name"] != "Acme Inc" || team.Source.Region != "" || team.Ref.Value != "teams/acme" {
		t.Errorf("team = %+v", team)
	}

	web := byID(t, s, webID)
	if web.Name != "web" || web.Kind != "vercel.project" || web.Source.Region != teamAcme || web.Ref.Value != "projects/web" {
		t.Errorf("web = %+v", web)
	}
	for key, want := range map[string]any{
		"framework": "nextjs", "node_version": "22.x", "repository": "acme/web", "git_provider": "github", "production_branch": "main",
	} {
		if web.Attributes[key] != want {
			t.Errorf("web %s = %v, want %v", key, web.Attributes[key], want)
		}
	}
	for key, want := range map[string][]string{
		// The domain someone still has to prove is theirs serves nothing;
		// the ones tied to a branch or an environment are not production.
		"domains":            {"example.com", "web-acme.vercel.app", "www.example.com"},
		"redirects":          {"example.com -> www.example.com"},
		"branch_domains":     {"qa.example.com (environment staging)", "staging.example.com (branch staging)"},
		"unverified_domains": {"pending.example.com"},
		// One entry for every kind the answer reports, on or off.
		"deployment_protection": {"vercel_authentication:prod_deployment_urls_and_all_previews", "password:off", "trusted_ips:off", "passport:off"},
		"function_regions":      {"icn1"},
		// Names only, by the target they are set for.
		"env_keys":             {"DATABASE_URL", "LEGACY_BACKEND", "MOTD", "NEXT_PUBLIC_API_URL", "RELEASE", "STRIPE_SECRET_KEY", "UPSTREAMS", "WEBHOOK_SECRET_URL"},
		"preview_env_keys":     {"ASSET_HOST", "DATABASE_URL", "NEXT_PUBLIC_API_URL", "VERCEL_URL"},
		"development_env_keys": {"DEBUG", "NEXT_PUBLIC_API_URL"},
		"custom_env_keys":      {"STAGING_ONLY"},
	} {
		if got := list(value(web, key)); !reflect.DeepEqual(got, want) {
			t.Errorf("web %s = %v, want %v", key, got, want)
		}
	}
	if has(web, "root_directory") || has(web, "unread") {
		t.Errorf("web has a root directory or an unread part: %v", web.Attributes)
	}

	docs := byID(t, s, docsID)
	if docs.Attributes["root_directory"] != "apps/docs" || docs.Attributes["repository"] != "acme/platform" || docs.Attributes["framework"] != "docusaurus-2" || docs.Attributes["node_version"] != "20.x" {
		t.Errorf("docs = %v", docs.Attributes)
	}
	// The thinner answer: the two kinds it has are off, and of Trusted IPs
	// and Passport it says nothing, so neither does the fact.
	if got, want := list(docs.Attributes["deployment_protection"]), []string{"vercel_authentication:off", "password:off"}; !reflect.DeepEqual(got, want) {
		t.Errorf("docs deployment_protection = %v, want %v", got, want)
	}
	// No variables is an empty list too.
	if k, ok := docs.Details["env_keys"]; !ok || len(list(k)) != 0 {
		t.Errorf("docs env_keys = %v (set: %v), want an empty list", k, ok)
	}

	admin := byID(t, s, adminID)
	if admin.Attributes["repository"] != "acme/tools/admin" || admin.Attributes["git_provider"] != "gitlab" || admin.Attributes["production_branch"] != "release" {
		t.Errorf("admin = %v", admin.Attributes)
	}
	if has(admin, "framework") {
		t.Error("a project without a framework has one")
	}
	if got, want := list(admin.Attributes["deployment_protection"]), []string{"vercel_authentication:prod_deployment_urls_and_all_previews", "password:all", "trusted_ips:production"}; !reflect.DeepEqual(got, want) {
		t.Errorf("admin deployment_protection = %v, want %v", got, want)
	}

	play := byID(t, s, playID)
	if got, want := list(play.Attributes["deployment_protection"]), []string{"vercel_authentication:off", "password:off", "trusted_ips:off", "passport:off"}; !reflect.DeepEqual(got, want) {
		t.Errorf("playground deployment_protection = %v, want %v", got, want)
	}
	if play.Source.Region != teamLabs || has(play, "repository") || has(play, "git_provider") || has(play, "production_branch") {
		t.Errorf("playground = %+v", play)
	}
	for _, e := range [][2]string{{vercel.TeamID(teamAcme), webID}, {vercel.TeamID(teamAcme), docsID}, {vercel.TeamID(teamLabs), playID}} {
		if !hasEdge(s, facts.EdgeContains, e[0], e[1]) {
			t.Errorf("no contains edge %s -> %s", e[0], e[1])
		}
	}
	if len(s.Facts) != 6 {
		t.Errorf("%d facts, want 2 teams and 4 projects", len(s.Facts))
	}
}

// The collector sends GET requests to three paths and nothing else: never
// a request that returns or decrypts the value of an environment variable.
// Every shape of request the client can send is seen here: with and without
// a team, with the page size it asks for and without (for an API that does
// not accept one), and with either form of a next page.
func TestOnlyTheListedRequestsAreSent(t *testing.T) {
	allowed := []*regexp.Regexp{
		regexp.MustCompile(`^GET /v2/teams(\?limit=100(&until=\d+)?|\?until=\d+)?$`),
		regexp.MustCompile(`^GET /v10/projects(\?(teamId=team_[0-9]+)?(&?limit=100)?(&?from=[A-Za-z0-9]+)?)?$`),
		regexp.MustCompile(`^GET /v9/projects/prj_[0-9]+/domains(\?(teamId=team_[0-9]+)?(&?limit=100)?(&?until=\d+)?)?$`),
	}
	shapes := map[string]bool{}
	shape := regexp.MustCompile(`(team|prj)_[0-9]+|\d{6,}|TOKEN\d+`)
	for name, f := range map[string]*fake{"whole account": {}, "one project": {projectToken: true}, "one team": {teamToken: true}, "refusals": {deny: []string{"/domains"}},
		"invalid": {invalid: true}, "no page size": {noLimit: true}, "no page size, one team": {noLimit: true, teamToken: true}, "not accepted": {reject: []string{"/domains"}}} {
		collectFrom(t, f)
		calls := f.requests()
		if len(calls) == 0 {
			t.Errorf("%s: no request was sent", name)
		}
		for _, call := range calls {
			ok := false
			for _, re := range allowed {
				ok = ok || re.MatchString(call)
			}
			if !ok {
				t.Errorf("%s: sent %q, which is not one of the requests brioly says it sends", name, call)
			}
			for _, never := range []string{"decrypt", "/env", "deployments", "POST", "PATCH", "PUT", "DELETE", testToken} {
				if strings.Contains(call, never) {
					t.Errorf("%s: sent %q", name, call)
				}
			}
			shapes[shape.ReplaceAllString(call, "*")] = true
		}
	}
	// These are all the shapes there are. A change to the client that adds
	// one fails here until it is listed, and in the README with it.
	want := []string{
		"GET /v2/teams", "GET /v2/teams?limit=100", "GET /v2/teams?limit=100&until=*", "GET /v2/teams?until=*",
		"GET /v10/projects", "GET /v10/projects?limit=100", "GET /v10/projects?limit=100&from=*", "GET /v10/projects?from=*",
		"GET /v10/projects?teamId=*", "GET /v10/projects?teamId=*&limit=100", "GET /v10/projects?teamId=*&limit=100&from=*", "GET /v10/projects?teamId=*&from=*",
		"GET /v9/projects/*/domains", "GET /v9/projects/*/domains?limit=100", "GET /v9/projects/*/domains?limit=100&until=*", "GET /v9/projects/*/domains?until=*",
		"GET /v9/projects/*/domains?teamId=*", "GET /v9/projects/*/domains?teamId=*&limit=100", "GET /v9/projects/*/domains?teamId=*&limit=100&until=*", "GET /v9/projects/*/domains?teamId=*&until=*",
	}
	var got []string
	for sh := range shapes {
		got = append(got, sh)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("request shapes sent:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A token for the whole account: one list of teams (two pages), the
	// projects of each team (two pages and one), the domains of each of the
	// four projects (two pages for the one with six domains).
	f := &fake{}
	collectFrom(t, f)
	if n := len(f.requests()); n != 2+2+1+5 {
		t.Errorf("%d requests, want 10:\n%s", n, strings.Join(f.requests(), "\n"))
	}
	// A token the API does not know is not tried twice.
	f = &fake{invalid: true}
	collectFrom(t, f)
	if n := len(f.requests()); n != 1 {
		t.Errorf("%d requests with a token that is not valid, want 1", n)
	}
}

// The value of an environment variable is in the list of projects, with
// much else that must not be kept. None of it may be in what is collected,
// whatever else goes wrong.
func TestSecretValuesAreNeverKept(t *testing.T) {
	for name, f := range map[string]*fake{
		"complete":             {},
		"after a deployment":   {deploy: true},
		"with refusals":        {deny: []string{prjWeb + "/domains", "teamId=" + teamLabs}},
		"with failures":        {fail: []string{prjDocs + "/domains"}},
		"one project":          {projectToken: true},
		"projects as an array": {bare: true},
		"without variables":    {noEnv: true},
	} {
		res := collectFrom(t, f)
		raw, err := json.Marshal(struct {
			Facts    []facts.Fact
			Edges    []facts.Edge
			Coverage []facts.Coverage
		}{res.Facts, res.Edges, res.Coverage})
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range append(append([]string{testToken}, planted...), deployed...) {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s: %q is in what was collected", name, secret)
			}
		}
		if len(res.Facts) == 0 {
			t.Errorf("%s: nothing was collected, so the check proves nothing", name)
		}
	}
}

// Of the variables Vercel stores as plain text, the host names of the
// addresses in their values leave a fingerprint, and nothing else does: not
// an IP address, not a host name in a sentence, not a version number, not a
// variable whose name says it is a secret, and no variable of another type.
func TestHostNamesInPlainVariablesLeaveAFingerprint(t *testing.T) {
	res := collectFrom(t, &fake{})
	var web facts.Fact
	for _, f := range res.Facts {
		if f.Kind == vercel.KindProject && f.Name == "web" {
			web = f
		}
	}
	want := facts.SortedStrings([]string{facts.RefHash("api.example.com"), facts.RefHash("internal.example.net"), facts.RefHash("cdn.example.com")})
	if got := web.Attributes["endpoint_refs"]; !reflect.DeepEqual(got, want) {
		t.Errorf("endpoint_refs of web = %v, want the fingerprints of the three host names %v", got, want)
	}
	for _, f := range res.Facts {
		if f.Kind == vercel.KindProject && f.Name != "web" {
			// Read and none: an empty list, which is not "not read".
			if refs, ok := f.Attributes["endpoint_refs"].([]string); f.Attributes["env_keys"] != nil && (!ok || len(refs) != 0) {
				t.Errorf("%s has endpoint_refs %v without a plain-text variable that holds an address", f.Name, f.Attributes["endpoint_refs"])
			}
		}
	}
	for _, c := range []struct {
		name, value string
		want        int
	}{
		{"SOME_URL", "https://api.example.com", 1},
		{"BACKEND", "https://api.example.com/v1", 1}, // an address with a scheme, whatever the name
		{"SOME_URL", "postgres://db.example.com:5432/app", 1},
		{"SOME_URL", "https://a.example.com,https://b.example.com", 2},
		{"API_HOST", "api.example.com", 1},
		{"CDN_DOMAIN", "api.example.com:8443/v1", 1},
		// A value with a dot in it is not a host name because it could be.
		{"BACKEND", "api.example.com", 0},
		{"APP_VERSION", "v1.2.beta", 0},
		{"FEATURE", "checkout.enabled", 0},
		{"STRIPE", "sk.live.abcdef123456abcdef", 0},
		// A user, a password or a mail address is never for a fingerprint.
		{"SOME_URL", "postgres://u:p@db.example.com:5432/app", 0},
		{"SOME_URL", "postgres://app.user:pa/ss@db.example.com/app", 0},
		{"SUPPORT_URL", "jane.doe@corp-example.com", 0},
		{"DB_PASS", "hunter.two", 0},
		{"BASIC_PWD_HOST", "my.pw", 0},
		{"DB_USER_URL", "john.smith", 0},
		{"ADMIN_LOGIN_HOST", "john.smith", 0},
		{"SUPPORT_EMAIL_DOMAIN", "corp-example.com", 0},
		{"API_KEY_URL", "https://api.example.com", 0},
		{"AUTH_URL", "https://api.example.com", 0},
		{"SENTRY_DSN", "https://api.example.com", 0},
		{"ACCESS_TOKEN_URL", "https://api.example.com", 0},
		// Not names of hosts.
		{"SOME_URL", "localhost:3000", 0},
		{"SOME_URL", "http://localhost:3000", 0},
		{"SOME_URL", "http://192.0.2.10/x", 0},
		{"SOME_URL", "true", 0},
		{"SOME_URL", "1.2.3", 0},
		{"SOME_URL", "hello world example.com", 0},
		{"SOME_URL", "", 0},
	} {
		if got := len(vercel.HostRefs(c.name, c.value)); got != c.want {
			t.Errorf("hostRefs(%s=%q) makes %d fingerprints, want %d", c.name, c.value, got, c.want)
		}
	}
}

func hashes(s *facts.Snapshot) map[string]string {
	out := map[string]string{}
	for _, f := range s.Facts {
		out[f.ID] = f.StructuralHash + " " + f.DetailHash
	}
	for _, e := range s.Edges {
		out[e.ID] = e.Hash
	}
	return out
}

func TestSameInputSameHashes(t *testing.T) {
	a, b := finalized(t, collectFrom(t, &fake{})), finalized(t, collectFrom(t, &fake{}))
	if !reflect.DeepEqual(hashes(a), hashes(b)) {
		t.Error("two scans of the same account give different hashes")
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Error("two scans of the same account serialise differently")
	}
	// The order in which the API lists things does not matter.
	c := finalized(t, collectFrom(t, &fake{change: func(d *data) {
		for _, list := range [][]map[string]any{d.teams, d.projects[teamAcme], d.domains[prjWeb]} {
			for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
				list[i], list[j] = list[j], list[i]
			}
		}
		env := d.projects[teamAcme][len(d.projects[teamAcme])-1]["env"].([]any)
		for i, j := 0, len(env)-1; i < j; i, j = i+1, j-1 {
			env[i], env[j] = env[j], env[i]
		}
	}}))
	if !reflect.DeepEqual(hashes(a), hashes(c)) {
		t.Error("the order of the API's lists changes hashes")
	}
}

// A deployment changes the project's latest deployments, their addresses
// and commits, modification times and states. None of it may change a hash,
// and none of it is kept in any tier.
func TestDeployDoesNotChangeHashes(t *testing.T) {
	before, after := finalized(t, collectFrom(t, &fake{})), finalized(t, collectFrom(t, &fake{deploy: true}))
	hb, ha := hashes(before), hashes(after)
	if !reflect.DeepEqual(hb, ha) {
		for id := range hb {
			if hb[id] != ha[id] {
				t.Errorf("hash of %s changed with a deployment", id)
			}
		}
		t.Fatalf("hashes differ: %d before, %d after", len(hb), len(ha))
	}
	if ev := diff.Compare(before, after).Events; len(ev) != 0 {
		t.Errorf("a deployment made events: %+v", ev)
	}
	for _, f := range after.Facts {
		raw, _ := json.Marshal([]any{f.Attributes, f.Details, f.Volatile, f.Name, f.Ref, f.ID})
		for _, v := range deployed {
			if strings.Contains(string(raw), v) {
				t.Errorf("%s keeps %q, which changes on a deployment", f.ID, v)
			}
		}
		if len(f.Volatile) != 0 {
			t.Errorf("%s has volatile values: %v", f.ID, f.Volatile)
		}
	}
}

// When the teams are refused, the list of projects is asked for without
// naming a team, and what it holds is taken as what the token sees of the
// team each project says it belongs to. The project's region is its team,
// as with any other token: nothing about a fact depends on the token's
// scope. The teams themselves are "not read".
func TestTeamsRefused(t *testing.T) {
	// A token for one team.
	f := &fake{teamToken: true}
	s := finalized(t, collectFrom(t, f))
	cov := coverage(s)
	if c := cov["|vercel.team"]; c.Status != facts.CoverageDenied || !strings.Contains(c.Detail, "GET /v2/teams: 403 Forbidden") {
		t.Errorf("teams: %+v, want denied with the request and the answer", c)
	}
	// The team the answer shows is read in full. The others were not looked
	// at: an entry for every team says so, so that what an earlier scan saw
	// in them is kept.
	if c := cov["*|vercel.project"]; c.Status != facts.CoverageDenied || !strings.HasPrefix(c.Detail, "the teams could not be listed, so other teams were not read: ") {
		t.Errorf("the other teams: %+v", c)
	}
	if cov[teamAcme+"|vercel.project"].Status != facts.CoverageComplete || len(s.Coverage) != 3 {
		t.Errorf("coverage = %+v", s.Coverage)
	}
	if n := len(s.FactsOfKind("vercel.project")); n != 3 || len(s.FactsOfKind("vercel.team")) != 0 || len(s.Edges) != 0 {
		t.Errorf("%d projects, %d teams, %d edges", n, len(s.FactsOfKind("vercel.team")), len(s.Edges))
	}
	if n := len(f.requests()); n != 1+2+4 { // the teams, two pages of projects, the domains of three projects
		t.Errorf("%d requests:\n%s", n, strings.Join(f.requests(), "\n"))
	}
	// The same projects read with a token for the whole account are the
	// same facts in the same place.
	whole := finalized(t, collectFrom(t, &fake{}))
	for _, id := range []string{webID, docsID, adminID} {
		a, b := byID(t, s, id), byID(t, whole, id)
		if a.StructuralHash != b.StructuralHash || a.DetailHash != b.DetailHash || a.Source != b.Source {
			t.Errorf("%s differs with the token's scope: source %+v and %+v", id, a.Source, b.Source)
		}
	}
	// A project deleted from the team is a deleted project.
	after := finalized(t, collectFrom(t, &fake{teamToken: true, change: func(d *data) { d.projects[teamAcme] = d.projects[teamAcme][:2] }}))
	removed := false
	for _, e := range diff.Compare(s, after).Events {
		removed = removed || e.Type == diff.FactRemoved && e.Subject == adminID
	}
	if !removed {
		t.Error("a deleted project was not reported")
	}
	// Going from the token for the whole account to this one: nothing is
	// reported as removed. The teams, and the other team with its project,
	// are kept and marked as not read; the team this token reads is as it
	// was.
	for _, e := range diff.Compare(whole, s).Events {
		if e.Type != diff.CoverageChanged {
			t.Errorf("event after the teams were refused: %+v", e)
		}
	}
	s.CarryForward(whole)
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{vercel.TeamID(teamAcme), vercel.TeamID(teamLabs), playID} {
		if byID(t, s, id).Stale != facts.StaleNotRead {
			t.Errorf("%s is %q, want kept and marked not read", id, byID(t, s, id).Stale)
		}
	}
	if byID(t, s, webID).Stale != "" || len(s.Facts) != len(whole.Facts) {
		t.Errorf("web %q; %d facts of %d", byID(t, s, webID).Stale, len(s.Facts), len(whole.Facts))
	}
}

// A token for one project, as the documentation describes it and as nobody
// here has tried: refused the teams, and shown its one project when no team
// is named. The project is read like any other. What the token does not
// show of the team is, to this scan, not there: a scan that follows one
// with a wider token reports the rest of the team as removed. That is the
// known cost of narrowing a token, and the README says so.
func TestProjectScopedToken(t *testing.T) {
	f := &fake{projectToken: true}
	s := finalized(t, collectFrom(t, f))
	cov := coverage(s)
	if cov["|vercel.team"].Status != facts.CoverageDenied || cov[teamAcme+"|vercel.project"].Status != facts.CoverageComplete || cov["*|vercel.project"].Status != facts.CoverageDenied || len(s.Coverage) != 3 {
		t.Errorf("coverage = %+v", s.Coverage)
	}
	web := byID(t, s, webID)
	if got := list(web.Attributes["domains"]); len(got) != 3 || web.Source.Region != teamAcme {
		t.Errorf("the project: region %q, domains %v", web.Source.Region, got)
	}
	if len(s.Facts) != 1 || len(s.Edges) != 0 {
		t.Errorf("%d facts and %d edges, want the one project", len(s.Facts), len(s.Edges))
	}
	if n := len(f.requests()); n != 4 { // the teams, the projects, two pages of domains
		t.Errorf("%d requests:\n%s", n, strings.Join(f.requests(), "\n"))
	}
	whole := finalized(t, collectFrom(t, &fake{}))
	if full := byID(t, whole, webID); full.StructuralHash != web.StructuralHash || full.DetailHash != web.DetailHash || full.Source != web.Source {
		t.Error("the project depends on the token's scope")
	}
	// A change to the project is reported from one such scan to the next.
	changed := finalized(t, collectFrom(t, &fake{projectToken: true, change: func(d *data) { d.projects[""][0]["nodeVersion"] = "24.x" }}))
	reported := false
	for _, e := range diff.Compare(s, changed).Events {
		reported = reported || e.Type == diff.StructuralChanged && e.Subject == webID
	}
	if !reported {
		t.Error("a change to the one project a token reads is not reported")
	}
	// The known cost: after a scan of the whole account, the projects the
	// narrower token does not show look removed.
	var removed []string
	for _, e := range diff.Compare(whole, s).Events {
		if e.Type == diff.FactRemoved {
			removed = append(removed, e.Subject)
		}
	}
	sort.Strings(removed)
	if !reflect.DeepEqual(removed, []string{docsID, adminID}) {
		t.Errorf("removed after narrowing the token: %v", removed)
	}
}

// A project that names a team the list of teams did not have: that list is
// then not all of the teams. The teams are partly read, so that the facts
// of teams an earlier scan saw are kept and not reported as removed.
func TestATeamTheListOfTeamsDidNotName(t *testing.T) {
	prev := finalized(t, collectFrom(t, &fake{}))
	for name, f := range map[string]*fake{
		// The list of teams is empty, and the projects are found without it.
		"no team listed": {change: func(d *data) { d.teams = nil }},
		// A project in a team's own list says it belongs to another team.
		"another team's project": {change: func(d *data) { d.projects[teamAcme][0]["accountId"] = "team_000000000000000000000009" }},
	} {
		s := finalized(t, collectFrom(t, f))
		if c := coverage(s)["|vercel.team"]; c.Status != facts.CoveragePartial || !strings.Contains(c.Detail, "a team the list of teams does not name") {
			t.Errorf("%s: teams: %+v", name, c)
		}
		for _, e := range diff.Compare(prev, s).Events {
			if e.Type == diff.FactRemoved && strings.HasPrefix(e.Subject, "vercel:team/") {
				t.Errorf("%s: %s is reported as removed", name, e.Subject)
			}
		}
		s.CarryForward(prev)
		if _, kept := s.FactByID(vercel.TeamID(teamAcme)); !kept {
			t.Errorf("%s: the team an earlier scan saw is gone", name)
		}
		// A project is in the team whose list it was in, or, without one,
		// in the team it names.
		if byID(t, s, webID).Source.Region != teamAcme {
			t.Errorf("%s: region %q", name, byID(t, s, webID).Source.Region)
		}
	}
}

// A request the API does not accept (a 400) is not a refusal of the token:
// it ends as "not read", with what an earlier scan saw kept, never as
// "denied", and never as a part the project itself is marked for.
func TestARequestThatIsNotAccepted(t *testing.T) {
	prev := finalized(t, collectFrom(t, &fake{}))
	// The second page of a team's projects.
	s := finalized(t, collectFrom(t, &fake{reject: []string{"from=TOKEN2"}}))
	cov := coverage(s)
	if c := cov[teamAcme+"|vercel.project"]; c.Status != facts.CoverageError || !strings.Contains(c.Detail, "400 Bad Request") {
		t.Errorf("a list whose second page is not accepted: %+v", c)
	}
	if cov[teamLabs+"|vercel.project"].Status != facts.CoverageComplete || cov["|vercel.team"].Status != facts.CoverageComplete {
		t.Errorf("coverage = %+v", s.Coverage)
	}
	if _, there := s.FactByID(webID); there {
		t.Error("the first page of a list that did not end is taken for the list")
	}
	for _, e := range diff.Compare(prev, s).Events {
		if e.Type == diff.FactRemoved {
			t.Errorf("%s is reported as removed", e.Subject)
		}
	}
	// The domains of one project.
	s = finalized(t, collectFrom(t, &fake{reject: []string{prjDocs + "/domains"}}))
	if c := coverage(s)[teamAcme+"|vercel.project"]; c.Status != facts.CoveragePartial {
		t.Errorf("the domains of one project are not accepted: %+v", c)
	}
	if docs := byID(t, s, docsID); has(docs, "unread") || has(docs, "domains") {
		t.Errorf("docs = %v", docs.Attributes)
	}
	s.CarryForward(prev)
	if got := list(byID(t, s, docsID).Attributes["domains"]); len(got) != 2 {
		t.Errorf("the domains an earlier scan saw are not kept: %v", got)
	}
	// The list of teams: nothing is concluded, and the default team is
	// still read.
	cov = coverage(finalized(t, collectFrom(t, &fake{reject: []string{"/v2/teams"}})))
	if cov["|vercel.team"].Status != facts.CoverageError || cov["*|vercel.project"].Status != facts.CoverageError || cov[teamAcme+"|vercel.project"].Status != facts.CoverageComplete {
		t.Errorf("coverage = %+v", cov)
	}
}

// A token that is wrong, expired or deleted: nothing is collected, both
// kinds say so in words of brioly's own, and what Unread gives a caller
// that found this out itself has the same shape.
func TestInvalidToken(t *testing.T) {
	s := finalized(t, collectFrom(t, &fake{invalid: true}))
	if len(s.Facts) != 0 {
		t.Errorf("%d facts from a token that is not valid", len(s.Facts))
	}
	cov := coverage(s)
	for _, key := range []string{"|vercel.team", "*|vercel.project"} {
		c, ok := cov[key]
		if !ok || c.Status != facts.CoverageDenied || !strings.Contains(c.Detail, "the API says the token is not valid") {
			t.Errorf("%s: %+v", key, c)
		}
		for _, never := range append([]string{testToken}, planted...) {
			if strings.Contains(c.Detail, never) {
				t.Errorf("%s: the reason carries %q", key, never)
			}
		}
	}
	unread := vercel.Unread("the token could not be opened", true)
	if len(unread.Facts) != 0 || len(unread.Coverage) != len(s.Coverage) {
		t.Fatalf("Unread = %+v", unread)
	}
	for i, c := range unread.Coverage {
		got := s.Coverage[i]
		if c.Connector != got.Connector || c.Scope != got.Scope || c.Region != got.Region || c.Kind != got.Kind || c.Status != got.Status {
			t.Errorf("Unread says %+v where Collect says %+v", c, got)
		}
	}
	if c := vercel.Unread("x", false).Coverage[0]; c.Status != facts.CoverageError {
		t.Errorf("a failure that may pass is recorded as %s", c.Status)
	}
}

// One project whose domains the API refuses, in a list that was read: the
// fact says for itself what of it is not known, the values are absent (not
// empty), and the kind stays complete, so that changes elsewhere are still
// reported.
func TestOneProjectRefused(t *testing.T) {
	deny := []string{prjDocs + "/domains"}
	s := finalized(t, collectFrom(t, &fake{deny: deny}))
	for key, c := range coverage(s) {
		if c.Status != facts.CoverageComplete {
			t.Errorf("%s: coverage %s (%s)", key, c.Status, c.Detail)
		}
	}
	docs := byID(t, s, docsID)
	if got := list(docs.Attributes["unread"]); !reflect.DeepEqual(got, []string{"domains"}) {
		t.Errorf("unread = %v", got)
	}
	for _, key := range []string{"domains", "redirects", "branch_domains", "unverified_domains"} {
		if has(docs, key) {
			t.Errorf("%s was not read and must be absent, not %v", key, value(docs, key))
		}
	}
	if docs.Attributes["repository"] != "acme/platform" {
		t.Error("what the list of projects says is still there")
	}
	if len(list(byID(t, s, webID).Attributes["domains"])) != 3 {
		t.Error("the other project's domains were read and must be there")
	}
	// A project deleted elsewhere is still reported, and not kept.
	after := finalized(t, collectFrom(t, &fake{deny: deny, change: func(d *data) { d.projects[teamAcme] = d.projects[teamAcme][:2] }}))
	removed := false
	for _, e := range diff.Compare(s, after).Events {
		removed = removed || e.Type == diff.FactRemoved && e.Subject == adminID
	}
	if !removed {
		t.Error("a deleted project was not reported")
	}
	after.CarryForward(s)
	if _, still := after.FactByID(adminID); still {
		t.Error("a deleted project was kept as not read")
	}
	// When the refusal ends, the mark goes and nothing of it is carried.
	later := finalized(t, collectFrom(t, &fake{}))
	later.CarryForward(s)
	if has(byID(t, later, docsID), "unread") {
		t.Error("the mark outlived the refusal")
	}
}

// A project deleted between the list and the request for its domains is
// absent, and nothing failed. When every project of a list gets "no such
// project", that is not a deletion of everything.
func TestDeletedBetweenCalls(t *testing.T) {
	s := finalized(t, collectFrom(t, &fake{gone: []string{prjDocs + "/domains"}}))
	if _, there := s.FactByID(docsID); there {
		t.Error("a project that was deleted while it was read is still there")
	}
	if c := coverage(s)[teamAcme+"|vercel.project"]; c.Status != facts.CoverageComplete {
		t.Errorf("coverage %s (%s)", c.Status, c.Detail)
	}
	byID(t, s, webID)

	s = finalized(t, collectFrom(t, &fake{gone: []string{"/domains"}}))
	if n := len(s.FactsOfKind("vercel.project")); n != 4 {
		t.Fatalf("%d projects when every request for domains says \"not found\", want all 4", n)
	}
	for _, f := range s.FactsOfKind("vercel.project") {
		if !reflect.DeepEqual(list(f.Attributes["unread"]), []string{"domains"}) || has(f, "domains") {
			t.Errorf("%s: %v", f.ID, f.Attributes)
		}
	}
}

// A failure that may pass (a server error, a block page in between) is
// different: the kind is partly read, and the values an earlier scan saw
// are kept for this one.
func TestAPassingFailureKeepsEarlierValues(t *testing.T) {
	prev := finalized(t, collectFrom(t, &fake{}))
	for name, f := range map[string]*fake{"server error": {fail: []string{prjWeb + "/domains"}}, "block page": {block: []string{prjWeb + "/domains"}}} {
		cur := finalized(t, collectFrom(t, f))
		cov := coverage(cur)
		if c := cov[teamAcme+"|vercel.project"]; c.Status != facts.CoveragePartial || !strings.HasPrefix(c.Detail, "the domains of some projects were not read: ") {
			t.Errorf("%s: coverage %+v", name, c)
		}
		if c := cov[teamLabs+"|vercel.project"]; c.Status != facts.CoverageComplete {
			t.Errorf("%s: the other team: %+v", name, c)
		}
		web := byID(t, cur, webID)
		if has(web, "domains") || has(web, "unread") {
			t.Errorf("%s: the domains were not read: they must be absent, and nothing was refused: %v", name, web.Attributes)
		}
		for _, e := range diff.Compare(prev, cur).Events {
			if e.Type != diff.CoverageChanged {
				t.Errorf("%s: event %+v", name, e)
			}
		}
		cur.CarryForward(prev)
		if err := cur.Finalize(); err != nil {
			t.Fatal(err)
		}
		web = byID(t, cur, webID)
		if was := byID(t, prev, webID); web.Stale != facts.StalePartly || web.StructuralHash != was.StructuralHash || web.DetailHash != was.DetailHash {
			t.Errorf("%s: stale %q, attributes %v; want the earlier values kept", name, web.Stale, web.Attributes)
		}
	}
}

// What a scan could not read is kept from the previous one, marked, and is
// not reported as deleted: when the token is refused outright, when it
// reaches nothing, when the API fails, and when one team is out of reach.
func TestUnreadPartsAreCarriedForward(t *testing.T) {
	prev := finalized(t, collectFrom(t, &fake{}))
	for name, tc := range map[string]struct {
		f     *fake
		stale []string
	}{
		"token not valid":        {&fake{invalid: true}, []string{webID, docsID, adminID, playID, vercel.TeamID(teamAcme)}},
		"token reaches nothing":  {&fake{empty: true}, []string{webID, playID, vercel.TeamID(teamLabs)}},
		"server errors":          {&fake{fail: []string{"/"}}, []string{webID, playID, vercel.TeamID(teamAcme)}},
		"block page":             {&fake{block: []string{"/"}}, []string{webID, playID, vercel.TeamID(teamAcme)}},
		"one team out of reach":  {&fake{deny: []string{"teamId=" + teamLabs}}, []string{playID}},
		"teams fail, default ok": {&fake{fail: []string{"/v2/teams"}}, []string{playID, vercel.TeamID(teamAcme), vercel.TeamID(teamLabs)}},
	} {
		cur := finalized(t, collectFrom(t, tc.f))
		for _, e := range diff.Compare(prev, cur).Events {
			if e.Type == diff.FactRemoved {
				t.Errorf("%s: %s is reported as deleted", name, e.Subject)
			}
		}
		cur.CarryForward(prev)
		if err := cur.Finalize(); err != nil {
			t.Fatal(err)
		}
		for _, id := range tc.stale {
			if f := byID(t, cur, id); f.Stale != facts.StaleNotRead {
				t.Errorf("%s: %s is %q, want kept and marked not read", name, id, f.Stale)
			}
		}
		if len(cur.Facts) != len(prev.Facts) {
			t.Errorf("%s: %d facts after carrying forward, %d before", name, len(cur.Facts), len(prev.Facts))
		}
		for _, f := range cur.Facts {
			if p, _ := prev.FactByID(f.ID); p.StructuralHash != f.StructuralHash {
				t.Errorf("%s: the hash of %s changed although nothing is known to have changed", name, f.ID)
			}
		}
	}
	// The team that is out of reach is its own gap: the other team's
	// projects are read in full, and a refusal is "denied", not an error.
	cov := coverage(finalized(t, collectFrom(t, &fake{deny: []string{"teamId=" + teamLabs}})))
	if cov[teamLabs+"|vercel.project"].Status != facts.CoverageDenied || cov[teamAcme+"|vercel.project"].Status != facts.CoverageComplete || cov["|vercel.team"].Status != facts.CoverageComplete {
		t.Errorf("coverage = %+v", cov)
	}
	// When the list of teams fails for a reason that may pass, the default
	// team is still read, and nothing is concluded about the others.
	cov = coverage(finalized(t, collectFrom(t, &fake{fail: []string{"/v2/teams"}})))
	if cov["|vercel.team"].Status != facts.CoverageError || cov[teamAcme+"|vercel.project"].Status != facts.CoverageComplete || cov["*|vercel.project"].Status != facts.CoverageError {
		t.Errorf("coverage = %+v", cov)
	}
	// A block page in front of the API is not the API refusing the token.
	cov = coverage(finalized(t, collectFrom(t, &fake{block: []string{"/"}})))
	for key, c := range cov {
		if c.Status != facts.CoverageError || !strings.Contains(c.Detail, "without the API's error body") || strings.Contains(c.Detail, "blocked") {
			t.Errorf("%s: %+v", key, c)
		}
	}
}

// A team that a list of teams which was read no longer has: the team is
// reported as removed (the list is what says which teams there are). Its
// projects are neither known to be there nor to be gone: they are not
// reported as removed, the diff says their place was not listed, and they
// are no longer in the snapshot. This is what the README says of it.
func TestATeamThatIsNoLongerListed(t *testing.T) {
	prev := finalized(t, collectFrom(t, &fake{}))
	cur := finalized(t, collectFrom(t, &fake{change: func(d *data) { d.teams = d.teams[:1] }}))
	lost, team := false, false
	for _, e := range diff.Compare(prev, cur).Events {
		if e.Type == diff.FactRemoved && e.Subject == playID {
			t.Errorf("a project of a team that is no longer listed is reported as removed")
		}
		lost = lost || e.RuleID == "coverage-lost" && strings.Contains(e.Subject, teamLabs)
		team = team || e.Type == diff.FactRemoved && e.Subject == vercel.TeamID(teamLabs) && e.Severity == diff.Low
	}
	if !lost {
		t.Error("the diff does not say that the team's projects were not listed")
	}
	if !team {
		t.Error("the team is not reported as removed, with low severity")
	}
	cur.CarryForward(prev)
	if _, kept := cur.FactByID(playID); kept {
		t.Error("the project of a team that is no longer listed is kept")
	}
}

// Limits on what one scan reads are said: a list that stops at one is
// partly read, and a project with more domains or variables than are read
// says so for itself.
func TestLimitsAreRecorded(t *testing.T) {
	defer vercel.Limits(1, 2, 3, 5)()
	s := finalized(t, collectFrom(t, &fake{}))
	cov := coverage(s)
	if c := cov["|vercel.team"]; c.Status != facts.CoveragePartial || c.Detail != "limit: only the first 1 teams are read" {
		t.Errorf("teams: %+v", c)
	}
	if c := cov["*|vercel.project"]; c.Status == facts.CoverageComplete || !strings.Contains(c.Detail, "limit: ") {
		t.Errorf("the teams that were not visited: %+v", c)
	}
	if c := cov[teamAcme+"|vercel.project"]; c.Status != facts.CoveragePartial || c.Detail != "limit: only the first 2 projects are read" {
		t.Errorf("projects: %+v", c)
	}
	if n := len(s.FactsOfKind("vercel.project")); n != 2 {
		t.Errorf("%d projects, want the limit", n)
	}
	web := byID(t, s, webID)
	if got := list(web.Attributes["unread"]); !reflect.DeepEqual(got, []string{"domains (more than 3)", "environment variables (more than 5)"}) {
		t.Errorf("unread = %v", got)
	}
	for _, key := range []string{"domains", "env_keys", "preview_env_keys"} {
		if has(web, key) {
			t.Errorf("%s is read in part", key)
		}
	}
	// The list that is read without naming a team has the same limit, and
	// says so for the team it found.
	if c := coverage(finalized(t, collectFrom(t, &fake{teamToken: true})))[teamAcme+"|vercel.project"]; c.Status != facts.CoveragePartial || c.Detail != "limit: only the first 2 projects are read" {
		t.Errorf("projects read without naming a team: %+v", c)
	}
	// What an earlier scan saw beyond a limit is kept, not deleted.
	vercel.Limits(200, 2000, 300, 2000)
	prev := finalized(t, collectFrom(t, &fake{}))
	vercel.Limits(1, 2, 3, 5)
	for _, e := range diff.Compare(prev, s).Events {
		if e.Type == diff.FactRemoved {
			t.Errorf("%s is reported as deleted", e.Subject)
		}
	}
	s.CarryForward(prev)
	if byID(t, s, playID).Stale != facts.StaleNotRead || byID(t, s, adminID).Stale != facts.StaleNotRead {
		t.Error("what is beyond a limit was not kept")
	}
}

// An answer without a list of variables is "not read" for them, and the
// older answer without pagination is read as the whole list.
func TestOlderAndThinnerAnswers(t *testing.T) {
	s := finalized(t, collectFrom(t, &fake{noEnv: true}))
	web := byID(t, s, webID)
	if !reflect.DeepEqual(list(web.Attributes["unread"]), []string{"environment variables"}) || has(web, "env_keys") {
		t.Errorf("web = %v %v", web.Attributes, web.Details)
	}
	s = finalized(t, collectFrom(t, &fake{bare: true}))
	if n := len(s.FactsOfKind("vercel.project")); n != 4 {
		t.Errorf("%d projects from a list without pagination", n)
	}
	// Protection the answer says nothing about is not "off": a kind
	// without a key has no entry, and neither has one whose object does
	// not say what it covers.
	s = finalized(t, collectFrom(t, &fake{change: func(d *data) {
		for _, key := range []string{"ssoProtection", "passwordProtection", "trustedIps", "passport"} {
			delete(d.projects[teamAcme][0], key)
		}
		d.projects[teamAcme][1]["ssoProtection"] = map[string]any{"enabled": true}
		d.projects[teamAcme][1]["trustedIps"] = map[string]any{"deploymentType": "production", "addresses": []any{map[string]any{"value": "198.51.100.77"}}}
	}}))
	if f := byID(t, s, webID); has(f, "deployment_protection") {
		t.Errorf("web: deployment_protection = %v although the answer does not say", f.Attributes["deployment_protection"])
	}
	if got, want := list(byID(t, s, docsID).Attributes["deployment_protection"]), []string{"password:off", "trusted_ips:production"}; !reflect.DeepEqual(got, want) {
		t.Errorf("docs: deployment_protection = %v, want %v", got, want)
	}
}

// Whatever an answer holds, nothing but an identifier of Vercel's form
// becomes part of a fact's ID, and nothing but a name comes out of an
// environment variable.
func TestOddValuesInAnswers(t *testing.T) {
	const odd = "prj_x/../<script>|`"
	s := finalized(t, collectFrom(t, &fake{change: func(d *data) {
		d.projects[teamAcme][1]["id"] = odd
		d.projects[teamAcme][0]["env"] = []any{
			map[string]any{"key": "GOOD_NAME", "target": []string{"production"}, "value": "PLANTED-ENV-PLAIN-VALUE"},
			map[string]any{"key": "postgres://user:PLANTED-PASSWORD@db.example.com/app", "target": []string{"production"}},
			map[string]any{"key": "WITH SPACE", "target": "production"},
			map[string]any{"key": "ODD_TARGET", "target": map[string]any{"x": 1}},
			map[string]any{"key": "NULL_TARGET", "target": nil},
			map[string]any{"key": "NO_TARGET"},
			map[string]any{"key": "NEW_TARGET", "target": []string{"somewhere-new"}},
			map[string]any{"key": "NOWHERE", "target": []string{}},
			map[string]any{"key": "CUSTOM", "target": []string{}, "customEnvironmentIds": []string{"env_1"}},
			map[string]any{"key": "CUSTOM_NO_TARGET", "customEnvironmentIds": []string{"env_1"}},
			map[string]any{"key": "CUSTOM_NULL_TARGET", "target": nil, "customEnvironmentIds": []string{"env_1"}},
			map[string]any{"key": "CUSTOM_ODD_TARGET", "target": 7, "customEnvironmentIds": []string{"env_1"}},
			map[string]any{"key": "CUSTOM_AND_PRODUCTION", "target": []string{"production"}, "customEnvironmentIds": []string{"env_1"}},
			map[string]any{"target": []string{"production"}},
		}
		d.projects[teamAcme][0]["framework"] = "next js; rm -rf"
		d.projects[teamAcme][0]["rootDirectory"] = "../../etc"
		d.projects[teamAcme][0]["link"].(map[string]any)["repo"] = "web repo"
		d.domains[prjWeb] = append(d.domains[prjWeb], map[string]any{"name": "not a host name", "verified": true}, map[string]any{"name": "<b>.example.com", "verified": true},
			map[string]any{"name": "*.apps.example.com", "verified": true})
		d.teams[1]["id"] = "team with spaces"
		delete(d.projects[teamAcme][2], "id") // a project the answer gives no ID for
	}}))
	for _, f := range s.Facts {
		if strings.ContainsAny(f.ID, " <>|`") || strings.Contains(f.ID, "..") {
			t.Errorf("fact ID %q", f.ID)
		}
	}
	cov := coverage(s)
	if c := cov[teamAcme+"|vercel.project"]; c.Status != facts.CoveragePartial || !strings.Contains(c.Detail, "no usable identifier") {
		t.Errorf("a project without a usable ID: %+v", c)
	}
	if c := cov["|vercel.team"]; c.Status != facts.CoveragePartial {
		t.Errorf("a team without a usable ID: %+v", c)
	}
	if n := len(s.FactsOfKind("vercel.project")); n != 1 {
		t.Errorf("%d projects, want the one with a usable ID", n)
	}
	web := byID(t, s, webID)
	if got := list(web.Details["env_keys"]); !reflect.DeepEqual(got, []string{"CUSTOM_AND_PRODUCTION", "GOOD_NAME"}) {
		t.Errorf("env_keys = %v", got)
	}
	// A variable the answer names a custom environment for is in that
	// list, whatever its targets are: empty, null, absent or unreadable.
	if got := list(web.Details["custom_env_keys"]); !reflect.DeepEqual(got, []string{"CUSTOM", "CUSTOM_AND_PRODUCTION", "CUSTOM_NO_TARGET", "CUSTOM_NULL_TARGET", "CUSTOM_ODD_TARGET"}) {
		t.Errorf("custom_env_keys = %v", got)
	}
	// A variable with no target at all, or one this program has no list
	// for, was read and is in no list. Only targets in a form that cannot
	// be read are something the project says it does not know.
	if got := list(web.Attributes["unread"]); !reflect.DeepEqual(got, []string{"the targets of some environment variables"}) {
		t.Errorf("unread = %v", got)
	}
	for _, name := range []string{`"ODD_TARGET"`, `"NULL_TARGET"`, `"NO_TARGET"`, `"NEW_TARGET"`, `"NOWHERE"`} {
		if raw, _ := json.Marshal(web); strings.Contains(string(raw), name) {
			t.Errorf("%s is in a list although it is set for none of them", name)
		}
	}
	// Without a target that cannot be read, nothing is marked.
	plain := finalized(t, collectFrom(t, &fake{change: func(d *data) {
		d.projects[teamAcme][0]["env"] = []any{
			map[string]any{"key": "NULL_TARGET", "target": nil}, map[string]any{"key": "NO_TARGET"}, map[string]any{"key": "NOWHERE", "target": []string{}},
			map[string]any{"key": "CUSTOM_NO_TARGET", "customEnvironmentIds": []string{"env_1"}}, map[string]any{"key": "NEW_TARGET", "target": []string{"somewhere-new"}},
		}
	}}))
	if f := byID(t, plain, webID); has(f, "unread") || !reflect.DeepEqual(list(f.Details["custom_env_keys"]), []string{"CUSTOM_NO_TARGET"}) || len(list(f.Details["env_keys"])) != 0 {
		t.Errorf("variables without a target: unread %v, custom %v, production %v", f.Attributes["unread"], f.Details["custom_env_keys"], f.Details["env_keys"])
	}
	for _, key := range []string{"framework", "root_directory", "repository", "git_provider"} {
		if has(web, key) {
			t.Errorf("%s = %v", key, value(web, key))
		}
	}
	if got := list(web.Attributes["domains"]); !reflect.DeepEqual(got, []string{"*.apps.example.com", "example.com", "web-acme.vercel.app", "www.example.com"}) {
		t.Errorf("domains = %v", got)
	}
	raw, _ := json.Marshal(s)
	for _, never := range append([]string{"script", "rm -rf", "etc"}, planted...) {
		if strings.Contains(string(raw), never) {
			t.Errorf("%q is in the snapshot", never)
		}
	}
}

// brioly Cloud refuses a snapshot whose identifiers look like secrets, and
// masks values that do. Names of environment variables say "SECRET" and
// "KEY" all the time, and Vercel's own identifiers are long runs of mixed
// letters and digits, which is what a rule for random-looking strings looks
// for. Both must pass, in the form they are sent. The identifiers of the
// second case are made up, in the form Vercel's have.
func TestSnapshotPassesCloudCleaning(t *testing.T) {
	const team, project, other = "team_nR7qKx2WvB9mTzLp4HdYc6Ae", "prj_Zk3Xw8QmN5rVb2Ty7LpHs4Jd9GcF", "prj_m1Qz8RtY4xWv6Kb3NcJ7Lh2PsD5g"
	for name, f := range map[string]*fake{
		"the fixtures": {},
		"identifiers as Vercel makes them": {change: func(d *data) {
			d.teams = d.teams[:1]
			d.teams[0]["id"] = team
			d.projects = map[string][]map[string]any{team: d.projects[teamAcme][:2]}
			d.projects[team][0]["id"], d.projects[team][0]["accountId"] = project, team
			d.projects[team][1]["id"], d.projects[team][1]["accountId"] = other, team
			d.domains = map[string][]map[string]any{project: d.domains[prjWeb], other: d.domains[prjDocs]}
			d.projects[team][0]["env"] = append(d.projects[team][0]["env"].([]any),
				map[string]any{"key": "AWS_SECRET_ACCESS_KEY", "target": []string{"production"}}, map[string]any{"key": "GITHUB_TOKEN", "target": []string{"preview"}},
				map[string]any{"key": "NEXTAUTH_SECRET", "target": []string{"production"}}, map[string]any{"key": "OPENAI_API_KEY", "target": []string{"production"}})
		}},
	} {
		sent := finalized(t, collectFrom(t, f))
		if len(sent.FactsOfKind("vercel.project")) < 2 {
			t.Fatalf("%s: %d projects", name, len(sent.FactsOfKind("vercel.project")))
		}
		before := hashes(sent)
		masked, err := scan.Clean(sent, nil)
		if err != nil {
			t.Fatalf("%s: a Vercel snapshot is refused: %v", name, err)
		}
		var names []string
		for _, f := range sent.Facts {
			names = append(names, f.ID, f.Name)
			names = append(names, list(f.Details["env_keys"])...)
		}
		sort.Strings(names)
		if masked != 0 {
			t.Errorf("%s: %d value(s) of made-up data were masked as secrets; now: %v", name, masked, names)
		}
		for id, h := range hashes(sent) {
			if before[id] != "" && before[id] != h {
				t.Errorf("%s: cleaning changed the hash of %s", name, id)
			}
		}
		// And the whole pipeline, which masks before anything is written.
		whole, err := scan.Run(context.Background(), scan.Options{Collected: []collect.Result{collectFrom(t, f)}, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(whole)
		if strings.Contains(string(raw), "REDACTED") || strings.Contains(string(raw), "***") {
			t.Errorf("%s: something of made-up data was masked by the scan", name)
		}
	}
}

// scan.Run reads Vercel with the token it is given, and takes what a
// caller collected itself the same way. Neither puts the token anywhere.
func TestRunReadsVercel(t *testing.T) {
	f := &fake{}
	var log []string
	opts := scan.Options{
		Vercel: &scan.Vercel{Token: testToken, BaseURL: f.server(t).URL},
		Log:    func(format string, args ...any) { log = append(log, fmt.Sprintf(format, args...)) },
		Now:    func() time.Time { return now },
	}
	direct, err := scan.Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(direct.FactsOfKind("vercel.project")); n != 4 {
		t.Fatalf("%d projects", n)
	}
	// Each project is a component of its own.
	comps := 0
	for _, c := range direct.Components {
		if strings.HasPrefix(c.Anchor, "vercel:project/") {
			comps++
		}
	}
	if comps != 4 {
		t.Errorf("%d components anchored on a project, want 4", comps)
	}
	handed, err := scan.Run(context.Background(), scan.Options{Collected: []collect.Result{collectFrom(t, &fake{})}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(hashes(direct), hashes(handed)) {
		t.Error("what a caller collected itself is not the same snapshot as what Run collects")
	}
	raw, _ := json.Marshal(direct)
	if strings.Contains(string(raw)+strings.Join(log, "\n"), testToken) {
		t.Error("the token is in the snapshot or in the log")
	}

	// A token whose scope does not reach something does not stop the scan,
	// and the log says what was left unread.
	log = nil
	opts.Vercel.BaseURL = (&fake{projectToken: true}).server(t).URL
	if _, err := scan.Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(log, "\n"); !strings.Contains(all, "warning: Vercel: vercel.team was not read in full (denied)") {
		t.Errorf("log = %s", all)
	}

	// A caller that could not use its token at all hands in Unread, and
	// everything an earlier scan saw is kept and marked.
	kept, err := scan.Run(context.Background(), scan.Options{Collected: []collect.Result{vercel.Unread("the token could not be opened", false)},
		Previous: direct, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.Facts) != len(direct.Facts) {
		t.Errorf("%d facts kept of %d", len(kept.Facts), len(direct.Facts))
	}
	for _, f := range kept.Facts {
		if f.Stale != facts.StaleNotRead {
			t.Errorf("%s is %q", f.ID, f.Stale)
		}
	}
	if len(diff.Compare(direct, kept).Events) == 0 {
		t.Error("the diff does not say that Vercel was not read")
	}
	for _, e := range diff.Compare(direct, kept).Events {
		if e.Type != diff.CoverageChanged {
			t.Errorf("event %+v", e)
		}
	}
}

// Without the source a stored snapshot is what the scan of the other
// sources would have been.
func TestWithoutTakesVercelOut(t *testing.T) {
	s, err := scan.Run(context.Background(), scan.Options{Collected: []collect.Result{collectFrom(t, &fake{})}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	out, removed, err := scan.Without(s, vercel.Connector)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 6 || len(out.Facts) != 0 || len(out.Coverage) != 0 || len(out.Edges) != 0 || len(out.Components) != 0 {
		t.Errorf("removed %d; left: %d facts, %d coverage entries, %d edges, %d components", removed, len(out.Facts), len(out.Coverage), len(out.Edges), len(out.Components))
	}
}
