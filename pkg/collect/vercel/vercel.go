// Package vercel collects what a company runs on Vercel from the Vercel
// API: its teams, their projects, the domains assigned to each project,
// the Git repository a project is linked to and the names of its
// environment variables.
//
// It only sends GET requests, and only three of them:
//
//	GET /v2/teams
//	GET /v10/projects
//	GET /v9/projects/{project}/domains
//
// A Vercel access token cannot be made read-only: whatever its scope (the
// whole account, one team or one project), it may also deploy, change
// settings and read the values of environment variables. What the token can
// do and what is asked for and kept here are different things:
//
//   - The list of projects carries every environment variable with its
//     value (plain text or ciphertext). The bytes of that answer are
//     received; a variable's name, the targets it is set for and whether
//     it is set for a custom environment are decoded out of them. No value
//     is kept. Of a variable Vercel stores as plain text (type "plain":
//     not encrypted, not sensitive), the value is looked at for one thing,
//     the host names of the addresses in it, and of each host name only a
//     fingerprint (facts.RefHash) is kept: a rule matches it to the load
//     balancer, API or DNS record of that address when a scan read one
//     (package components). The value of an encrypted or sensitive
//     variable is never decoded, and the endpoints that return or decrypt
//     a value are never called.
//   - The same list carries the project's latest deployments, its deploy
//     hooks (addresses that start a deployment for whoever has them), the
//     secrets that bypass deployment protection, and much else. None of it
//     is decoded.
//   - Of a team only its ID, its slug and its name are decoded: not its
//     members, its billing, its SAML configuration or its invite code.
//   - Of a domain only its name, what it redirects to, the Git branch or
//     custom environment it is tied to and whether it is verified. The
//     values that verify a domain are not decoded.
//   - Not requested at all: deployments, build and runtime logs, source
//     files, the endpoints that return the value of an environment variable,
//     members, tokens, integrations and their stores, webhooks, firewall
//     rules, analytics.
//
// Nothing that changes on a deployment is kept, so a deployment changes no
// hash.
//
// Relationships from a project to its repository, from a DNS record to the
// project it points at and from a workflow to the project it deploys are
// not made here: they are derived by package components, so that they also
// exist when the two sides were read by different scans.
package vercel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/brioly/brioly/pkg/collect"
	"github.com/brioly/brioly/pkg/facts"
	"github.com/brioly/brioly/pkg/redact"
)

// Connector is the Source.Connector of facts read from Vercel.
const Connector = "vercel"

// Scope is the Source.Scope of every fact and coverage entry: what one
// access token reads from the Vercel API. Within it, Source.Region says
// where a fact was listed: empty for teams, the team's ID for projects.
// Coverage is recorded per region, so that a team the token cannot read
// says nothing about the other teams. The region of a project is always its
// team, whatever the scope of the token it was read with.
const Scope = "api.vercel.com"

// AllRegions is the Region of a coverage entry that speaks for every team:
// used when the teams themselves could not be listed, so that what an
// earlier scan saw in any of them is kept (facts.CarryForward).
const AllRegions = facts.AnyRegion

// The fact kinds this collector makes.
const (
	KindTeam    = "vercel.team"
	KindProject = "vercel.project"
)

// Kinds are the fact kinds this collector makes.
var Kinds = []string{KindTeam, KindProject}

// Limits on what one scan reads. Beyond one of the first two, what was read
// is kept and the kind is recorded as partial, with the limit in the
// detail. A project with more domains than maxDomains (a platform that
// serves its customers' domains from one project can have thousands) is
// marked as not read for its domains rather than read in part: which ones a
// part holds is not something to rely on.
var (
	maxTeams    = 200
	maxProjects = 2000 // per team
	maxDomains  = 300  // per project
)

// maxEnvKeys is how many environment variables of one project are read. A
// project with more is marked as not read for them, like one with more
// domains than maxDomains.
var maxEnvKeys = 2000

// maxText bounds a name that is kept: the length of the longest host name.
const maxText = 253

// Options configures a scan.
type Options struct {
	Now time.Time
}

// team decodes what is kept of a team, and nothing else: its members,
// billing, SAML configuration and invite code are not read from the answer.
type team struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// project decodes the configuration that is kept of a project. The answer
// holds far more (see the package comment); a field that is not here is
// never read out of it.
type project struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	AccountID     string `json:"accountId"`
	Framework     string `json:"framework"`
	NodeVersion   string `json:"nodeVersion"`
	RootDirectory string `json:"rootDirectory"`
	// Where functions run: the newer answers have a list, the older ones
	// one region.
	ServerlessFunctionRegion string `json:"serverlessFunctionRegion"`
	ResourceConfig           struct {
		FunctionDefaultRegions []string `json:"functionDefaultRegions"`
	} `json:"resourceConfig"`
	Link *link `json:"link"`
	// Env is nil when the answer has no list of variables for the project,
	// which is not the same as an empty list.
	Env                *[]envVar  `json:"env"`
	SSOProtection      protection `json:"ssoProtection"`
	PasswordProtection protection `json:"passwordProtection"`
	TrustedIPs         protection `json:"trustedIps"`
	Passport           protection `json:"passport"`
	CustomEnvironments []struct {
		ID   string `json:"id"`
		Slug string `json:"slug"`
	} `json:"customEnvironments"`
}

// link decodes which repository a project is connected to. The deploy hooks
// in the same object are addresses that start a deployment for whoever has
// them: they are deliberately not a field here, nor is the credential the
// connection uses.
type link struct {
	Type string `json:"type"`
	// GitHub, and the providers that name a repository the same way.
	Org  string `json:"org"`
	Repo string `json:"repo"`
	// Bitbucket.
	Owner string `json:"owner"`
	Slug  string `json:"slug"`
	// GitLab.
	ProjectNameWithNamespace string `json:"projectNameWithNamespace"`
	ProductionBranch         string `json:"productionBranch"`
}

// envVar is what is kept of an environment variable: its name, the targets
// it is set for, the custom environments it is set for, and the
// fingerprints of the host names in its value when Vercel stores the value
// as plain text. The value itself is in the same object, as plain text or
// as ciphertext ("value", and in some answers "vsmValue", "legacyValue"
// and an encrypted copy inside "internalContentHint"), and so is a comment
// someone wrote about it. None of them is a field here: nothing that is
// decoded can carry a value further.
type envVar struct {
	Key    string
	Target targets
	// The custom environments the variable is set for, by their IDs. Only
	// whether there is one is used.
	CustomEnvironmentIDs []string
	// hostRefs are fingerprints (facts.RefHash) of host names: see hostRefs.
	hostRefs []string
}

// UnmarshalJSON reads a variable out of the API's answer. The value of a
// variable of type "plain" is read here and nowhere else, for the host
// names in it; it does not leave this function. The value of any other
// type (ciphertext, or empty for a sensitive one) is not decoded at all.
func (v *envVar) UnmarshalJSON(b []byte) error {
	var raw struct {
		Key                  string   `json:"key"`
		Target               targets  `json:"target"`
		CustomEnvironmentIDs []string `json:"customEnvironmentIds"`
		// Raw, so that a type in a form this program does not know is
		// simply not "plain", and fails nothing.
		Type  json.RawMessage `json:"type"`
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*v = envVar{Key: raw.Key, Target: raw.Target, CustomEnvironmentIDs: raw.CustomEnvironmentIDs}
	if string(raw.Type) == `"plain"` && len(raw.Value) <= maxEnvValue {
		var value string
		if json.Unmarshal(raw.Value, &value) == nil {
			v.hostRefs = hostRefs(raw.Key, value)
		}
	}
	return nil
}

// namesAddress reports whether the upper-case name of a variable says its
// value is an address.
func namesAddress(name string) bool {
	for _, part := range []string{"HOST", "URL", "URI", "ENDPOINT", "DOMAIN", "ORIGIN", "ADDR"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// maxEnvValue bounds the value that is looked at for host names, and
// maxHostRefs the fingerprints kept of one project.
const (
	maxEnvValue = 4096
	maxHostRefs = 200
)

// hostShape is what a host name looks like, and hostAddress the host of an
// address written with a scheme ("https://api.example.com/v1").
var (
	hostShape   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)
	hostAddress = regexp.MustCompile(`://([^/?#\s"'<>,;]+)`)
	hasLetter   = regexp.MustCompile(`[a-z]`)
)

// hostRefs returns the fingerprints of the host names in the value of a
// plain-text variable: the host of every address written with a scheme
// (https://api.example.com/v1), and, for a variable whose own name says it
// holds an address (API_HOST, BACKEND_URL, CDN_DOMAIN), the value itself
// when it is nothing but a host name with an optional port and path. A
// value that merely has a dot in it (a version, a flag, a person's name)
// is not a host name because it could be one. The names are not kept;
// the scans that read a load balancer, an API, a distribution or a DNS
// record keep its address, and a rule matches the two by fingerprint
// (package components). Nothing else in a value leaves a trace.
//
// A fingerprint of a name can be confirmed by someone who guesses the
// name, so this errs on the side of making none: a variable whose own name
// says it is a secret is not looked at, nor a value that the masking rules
// take for a credential, nor a value with an "@" in it (an address that
// carries a user, or a mail address: what stands before the "@" is not
// for a fingerprint, and telling the two sides apart is not left to a
// pattern). Of an address only the host is used, never the path or query.
func hostRefs(name, value string) []string {
	n := strings.ToUpper(name)
	for _, part := range []string{"PASS", "PWD", "SECRET", "TOKEN", "KEY", "CREDENTIAL", "PRIVATE", "AUTH", "CERT", "SIGNATURE", "SALT", "DSN", "USER", "LOGIN", "MAIL"} {
		if strings.Contains(n, part) {
			return nil
		}
	}
	if strings.Contains(value, "@") {
		return nil
	}
	red, err := redact.Shared()
	if err != nil || red.Masks(name, value) {
		return nil // without the masker nothing is taken on trust
	}
	value = strings.ToLower(strings.TrimSpace(value))
	var candidates []string
	for _, m := range hostAddress.FindAllStringSubmatch(value, -1) {
		candidates = append(candidates, m[1])
	}
	if !strings.Contains(value, "://") && !strings.ContainsAny(value, " \t\n") && namesAddress(n) {
		host, _, _ := strings.Cut(value, "/")
		candidates = append(candidates, host)
	}
	var out []string
	for _, c := range candidates {
		c, _, _ = strings.Cut(c, ":")
		c = strings.TrimSuffix(c, ".")
		// A host name, and not an IP address or a version number: its last
		// label has a letter.
		if len(c) > maxText || !hostShape.MatchString(c) || !hasLetter.MatchString(c[strings.LastIndex(c, ".")+1:]) {
			continue
		}
		out = append(out, facts.RefHash(c))
	}
	return out
}

// targets is the list of targets a variable is set for. The API writes it
// as a list or, for a single one, as a string; a variable set for no target
// has an empty list, null, or no targets at all.
type targets struct {
	list []string
	// unreadable: the answer has the targets in a form that is none of
	// those, so what the variable is set for is not known.
	unreadable bool
}

func (t *targets) UnmarshalJSON(b []byte) error {
	*t = targets{}
	if strings.TrimSpace(string(b)) == "null" {
		return nil
	}
	var list []string
	if json.Unmarshal(b, &list) == nil {
		t.list = list
		return nil
	}
	var one string
	if json.Unmarshal(b, &one) == nil {
		if one != "" {
			t.list = []string{one}
		}
		return nil
	}
	t.unreadable = true
	return nil
}

// protection decodes one kind of deployment protection: whether the answer
// has it at all, and the deployments it covers. Whatever else the object
// holds (the addresses of trusted IPs among it) is not read. The API has
// more than one shape for a project, and not every shape has every kind: a
// kind the answer does not have is not known, which is not "off".
type protection struct {
	// known: the answer said whether it is on.
	known bool
	// scope is the deployments it covers ("all", "preview", ...); empty
	// when it is off.
	scope string
}

func (p *protection) UnmarshalJSON(b []byte) error {
	*p = protection{}
	if strings.TrimSpace(string(b)) == "null" {
		p.known = true // the API writes null for "off"
		return nil
	}
	var v struct {
		DeploymentType string `json:"deploymentType"`
	}
	if json.Unmarshal(b, &v) == nil && protectionScope.MatchString(v.DeploymentType) {
		p.known, p.scope = true, v.DeploymentType
	}
	return nil // an object that does not say what it covers: not known
}

// domain decodes what is kept of a project's domain. The challenges that
// verify it ("verification") hold values to be put into DNS and are not
// read from the answer.
type domain struct {
	Name                string `json:"name"`
	Redirect            string `json:"redirect"`
	GitBranch           string `json:"gitBranch"`
	CustomEnvironmentID string `json:"customEnvironmentId"`
	Verified            *bool  `json:"verified"`
}

var (
	// identifier is the form of the IDs Vercel gives teams and projects.
	// An ID becomes part of a fact's ID, which is never masked or escaped:
	// one that is not of this form is not used.
	identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// word is the form of the short values that are kept as they are: a
	// framework's slug, a Git provider, a region.
	word            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	protectionScope = regexp.MustCompile(`^[a-z_]{1,64}$`)
	// repoPart is the form of an owner's or a repository's name at a Git
	// provider.
	repoPart = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	// envName is the form of an environment variable's name.
	envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)
)

// reading records how the requests behind one coverage entry went.
type reading struct {
	err  error
	note string // what is missing
	// read says something was read; with an error that is "partial".
	read bool
	// transient says an error was not a refusal: it may be gone next time.
	transient bool
}

func (r *reading) ok() { r.read = true }

func (r *reading) fail(err error, note string) {
	if r.err == nil || !stable(err) && !r.transient {
		r.err, r.note = err, note
	}
	r.transient = r.transient || !stable(err)
}

// stable reports whether an error is an answer that stays the same until
// someone changes the token or its scope: the API refuses, or says there is
// no such thing. A request the API does not accept (ErrRejected) is not
// one: it says nothing about what the token may read.
func stable(err error) bool {
	return errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, errSkipped)
}

// errSkipped is why something was not read when what it lives in could not
// be listed.
var errSkipped = errors.New("skipped")

var (
	errNothing  = errors.New("the token sees no team and no project: nothing was read")
	errShape    = errors.New("a team or a project in the answer has no usable identifier")
	errUnlisted = errors.New("a project belongs to a team the list of teams does not name")
)

type covKey struct{ region, kind string }

type scan struct {
	ctx  context.Context
	api  API
	opts Options
	res  collect.Result
	cov  map[covKey]*reading
	// seen holds the fact IDs made so far.
	seen map[string]bool
	// teamsListed says the list of teams was read: a team that is not in
	// it is then one the list should have named.
	teamsListed bool
}

// at returns the coverage entry of a kind in a region, making it.
func (s *scan) at(region, kind string) *reading {
	k := covKey{region, kind}
	if s.cov[k] == nil {
		s.cov[k] = &reading{}
	}
	return s.cov[k]
}

// Collect reads what the token can see. Errors are recorded as coverage,
// not returned: a token whose scope does not reach something, or one that
// is not accepted at all, must not hide the rest of the scan, and what an
// earlier scan saw is kept (facts.CarryForward).
func Collect(ctx context.Context, api API, opts Options) collect.Result {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	s := &scan{ctx: ctx, api: api, opts: opts, cov: map[covKey]*reading{}, seen: map[string]bool{}}

	teams, teamsErr := list(ctx, api, "/v2/teams", "/v2/teams", "teams", maxTeams, func(t team) string { return t.ID })
	var limit error
	if isLimit(teamsErr) {
		// The first teams are read; the rest are not visited.
		limit, teamsErr = teamsErr, nil
	}
	cov := s.at("", KindTeam)
	if teamsErr != nil {
		cov.fail(teamsErr, "")
	} else {
		cov.ok()
		s.teamsListed = true
		if limit != nil {
			cov.fail(limit, "")
			s.at(AllRegions, KindProject).fail(limit, "the projects of the other teams were not read")
		}
	}
	sort.Slice(teams, func(i, j int) bool { return teams[i].ID < teams[j].ID })

	visited := 0
	for _, t := range teams {
		if !identifier.MatchString(t.ID) {
			cov.fail(errShape, "")
			continue
		}
		visited++
		s.team(t)
	}
	for _, t := range teams {
		if s.seen[TeamID(t.ID)] {
			s.projects(t.ID)
		}
	}
	switch {
	case errors.Is(teamsErr, ErrInvalidToken):
		// A token the API does not know gets this answer to every request.
		s.at(AllRegions, KindProject).fail(teamsErr, "")
	case visited == 0:
		// No team is known: the teams could not be listed, or the list
		// named none. Vercel then takes the team from the token, and each
		// project says which team it belongs to.
		s.fromToken(teamsErr)
	}

	keys := make([]covKey, 0, len(s.cov))
	for k := range s.cov {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].region != keys[j].region {
			return keys[i].region < keys[j].region
		}
		return keys[i].kind < keys[j].kind
	})
	for _, k := range keys {
		s.cover(k)
	}
	sort.SliceStable(s.res.Facts, func(i, j int) bool { return s.res.Facts[i].ID < s.res.Facts[j].ID })
	return s.res
}

func isLimit(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "limit: ")
}

// Unread is the result of a scan that could not use its access token at
// all: the caller found the token refused, or could not get to it, before a
// single request of Collect was made. It says of everything Collect reads
// that it was not read, so that what an earlier scan saw is kept and marked
// (facts.CarryForward) instead of counting as deleted.
//
// detail is shown in documents: it must not name anything that is not
// already there. refused says the answer stays the same until someone
// changes the token ("denied"); otherwise the failure may pass ("error").
func Unread(detail string, refused bool) collect.Result {
	status := facts.CoverageError
	if refused {
		status = facts.CoverageDenied
	}
	// As Collect records it when neither the teams nor the projects can be
	// listed: teams have no region, projects are in some team this scan
	// never learned of.
	return collect.Result{Coverage: []facts.Coverage{
		{Connector: Connector, Scope: Scope, Region: "", Kind: KindTeam, Status: status, Detail: detail},
		{Connector: Connector, Scope: Scope, Region: AllRegions, Kind: KindProject, Status: status, Detail: detail},
	}}
}

func (s *scan) cover(k covKey) {
	r := s.cov[k]
	c := facts.Coverage{Connector: Connector, Scope: Scope, Region: k.region, Kind: k.kind, Status: facts.CoverageComplete}
	if r.err != nil {
		c.Detail = r.err.Error()
		if r.note != "" {
			c.Detail = r.note + ": " + c.Detail
		}
		switch {
		case r.read:
			c.Status = facts.CoveragePartial
		case errors.Is(r.err, errSkipped):
			c.Status = facts.CoverageSkipped
		case stable(r.err):
			c.Status = facts.CoverageDenied
		default:
			c.Status = facts.CoverageError
		}
	}
	s.res.Coverage = append(s.res.Coverage, c)
}

func (s *scan) fact(region, id, kind, name, ref string) facts.Fact {
	src := facts.Source{Connector: Connector, Scope: Scope, Region: region}
	return facts.NewObserved(id, kind, name, src, facts.SourceRef{Type: facts.RefVercel, Value: ref}, s.opts.Now)
}

// Fact IDs are made of the identifiers Vercel gives a team and a project,
// which stay the same when either is renamed.

// TeamID is the fact ID of a team.
func TeamID(teamID string) string { return "vercel:team/" + teamID }

// ProjectID is the fact ID of a project of a team.
func ProjectID(teamID, projectID string) string {
	return "vercel:project/" + teamID + "/" + projectID
}

func lower(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

// text bounds a name an answer holds: one line of at most maxText
// characters. A name that does not fit is not kept.
func text(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len([]rune(s)) > maxText || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ""
	}
	return s
}

func (s *scan) team(t team) {
	name := text(t.Slug)
	if name == "" {
		name = t.ID
	}
	f := s.fact("", TeamID(t.ID), KindTeam, name, "teams/"+name)
	if n := text(t.Name); n != "" {
		f.Attributes["team_name"] = n
	}
	s.seen[f.ID] = true
	s.res.Facts = append(s.res.Facts, f)
}

// projects reads the projects of a team the list of teams named.
func (s *scan) projects(teamID string) {
	cov := s.at(teamID, KindProject)
	ps, err := list(s.ctx, s.api, "/v10/projects", "/v10/projects?teamId="+url.QueryEscape(teamID), "projects", maxProjects, func(p project) string { return p.ID })
	if err != nil && !isLimit(err) {
		cov.fail(err, "")
		return
	}
	cov.ok()
	if err != nil {
		cov.fail(err, "")
	}
	s.read(teamID, teamID, ps)
}

// fromToken reads the projects the token reaches when no team is named:
// Vercel then takes the team from the token. teamsErr is why the teams are
// not known, or nil when the list of teams named none.
//
// Each project says which team it belongs to, and that team is its region,
// as it is for a project read through the list of teams. What the answer
// holds of a team is taken as that team's projects: it is what this token
// sees of the team, and brioly has no way to ask the token what its scope
// is. A token that is narrowed therefore makes what fell out of its scope
// look removed at the next scan.
func (s *scan) fromToken(teamsErr error) {
	// The entry for every team is made only when something is to be said
	// of the teams this scan did not visit: it is never "complete".
	all := func(err error, note string) { s.at(AllRegions, KindProject).fail(err, note) }
	ps, err := list(s.ctx, s.api, "/v10/projects", "/v10/projects", "projects", maxProjects, func(p project) string { return p.ID })
	if err != nil && !isLimit(err) {
		all(err, "")
		return
	}
	byTeam := map[string][]project{}
	odd := false
	for _, p := range ps {
		if !identifier.MatchString(p.AccountID) {
			odd = true
			all(errShape, "")
			continue
		}
		byTeam[p.AccountID] = append(byTeam[p.AccountID], p)
	}
	if len(byTeam) == 0 && !odd {
		// Empty lists from a token that reaches nothing are not the same
		// as everything having been deleted.
		if teamsErr == nil {
			s.at("", KindTeam).fail(errNothing, "")
		}
		all(errNothing, "")
		return
	}
	ids := make([]string, 0, len(byTeam))
	for id := range byTeam {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		cov := s.at(id, KindProject)
		cov.ok()
		if err != nil {
			// The list stopped at its limit: which team the rest is in is
			// not known, so every team in it is partly read.
			cov.fail(err, "")
		}
		s.read(id, "", byTeam[id])
	}
	if err != nil {
		all(err, "")
	}
	// Without the list of teams, the teams this answer does not show were
	// not looked at: whether the list failed for a reason that may pass or
	// was refused, that is not the same as those teams being gone. What an
	// earlier scan saw in them is kept.
	if teamsErr != nil {
		all(teamsErr, "the teams could not be listed, so other teams were not read")
	}
}

// domainRead is how reading the domains of one project went.
type domainRead struct {
	domains []domain
	err     error
}

// read makes the facts of a team's projects. teamParam is the team to name
// in the requests for their domains, empty when Vercel takes it from the
// token. A team whose own fact exists holds its projects.
func (s *scan) read(team, teamParam string, ps []project) {
	listed := s.seen[TeamID(team)]
	cov := s.at(team, KindProject)
	var kept []project
	for _, p := range ps {
		if !identifier.MatchString(p.ID) || text(p.Name) == "" {
			cov.fail(errShape, "")
			continue
		}
		// A project of a team the list of teams did not name: that list is
		// then not all of the teams, and a team missing from it is not a
		// team that was deleted.
		for _, t := range []string{team, p.AccountID} {
			if s.teamsListed && identifier.MatchString(t) && !s.seen[TeamID(t)] {
				s.at("", KindTeam).fail(errUnlisted, "")
			}
		}
		if id := ProjectID(team, p.ID); !s.seen[id] {
			s.seen[id] = true
			kept = append(kept, p)
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].ID < kept[j].ID })

	reads := make([]domainRead, len(kept))
	gone := 0
	for i, p := range kept {
		path := "/v9/projects/" + url.PathEscape(p.ID) + "/domains"
		if teamParam != "" {
			path += "?teamId=" + url.QueryEscape(teamParam)
		}
		reads[i].domains, reads[i].err = list(s.ctx, s.api, "/v9/projects/{project}/domains", path, "domains", maxDomains, func(d domain) string { return lower(d.Name) })
		if errors.Is(reads[i].err, ErrNotFound) {
			gone++
		}
	}
	// "No such project" for one that was just listed: it was deleted in
	// between, and is left out. When every project of the list gets that
	// answer it says something else (the request is not what the API
	// expects), and nothing is taken for deleted.
	deleted := gone > 0 && gone < len(kept)

	for i, p := range kept {
		r := reads[i]
		if deleted && errors.Is(r.err, ErrNotFound) {
			continue
		}
		id := ProjectID(team, p.ID)
		f := s.fact(team, id, KindProject, text(p.Name), "projects/"+text(p.Name))
		s.describe(&f, p)
		switch {
		case r.err == nil:
			s.domains(&f, p, r.domains)
		case isLimit(r.err):
			unread(&f, fmt.Sprintf("domains (more than %d)", maxDomains))
		case stable(r.err) && !errors.Is(r.err, ErrInvalidToken):
			// Refused for this project alone: the fact says for itself what
			// of it is not known, and the kind stays complete.
			unread(&f, "domains")
		default:
			// A failure that may pass: what an earlier scan knew is kept.
			cov.fail(r.err, "the domains of some projects were not read")
		}
		s.res.Facts = append(s.res.Facts, f)
		if listed {
			s.res.AddEdge(facts.EdgeContains, TeamID(team), id, nil)
		}
	}
}

// unread marks on f a part that was not read for this project alone. The
// attributes that part would have set are absent.
func unread(f *facts.Fact, part string) {
	list, _ := f.Attributes["unread"].([]string)
	f.Attributes["unread"] = facts.SortedStrings(append(list, part))
}

// describe sets what the list of projects says about one.
func (s *scan) describe(f *facts.Fact, p project) {
	if word.MatchString(p.Framework) {
		f.Attributes["framework"] = p.Framework
	}
	if word.MatchString(p.NodeVersion) {
		f.Attributes["node_version"] = p.NodeVersion
	}
	if dir := rootDirectory(p.RootDirectory); dir != "" {
		f.Attributes["root_directory"] = dir
	}
	regions := p.ResourceConfig.FunctionDefaultRegions
	if len(regions) == 0 && p.ServerlessFunctionRegion != "" {
		regions = []string{p.ServerlessFunctionRegion}
	}
	var kept []string
	for _, r := range regions {
		if word.MatchString(r) {
			kept = append(kept, r)
		}
	}
	if kept = facts.SortedStrings(kept); len(kept) > 0 {
		f.Attributes["function_regions"] = kept
	}
	if l := p.Link; l != nil {
		provider, repo := repository(*l)
		if repo != "" {
			f.Attributes["repository"] = repo
			f.Attributes["git_provider"] = provider
			if b := text(l.ProductionBranch); b != "" {
				f.Attributes["production_branch"] = b
			}
		}
	}
	// One entry for every kind of protection the answer reports, on or
	// off. A kind the answer does not have is in no entry: it is not known,
	// and nothing is said of it.
	var reported []string
	for _, k := range []struct {
		name string
		p    protection
	}{{"vercel_authentication", p.SSOProtection}, {"password", p.PasswordProtection}, {"trusted_ips", p.TrustedIPs}, {"passport", p.Passport}} {
		switch {
		case !k.p.known:
		case k.p.scope == "":
			reported = append(reported, k.name+":"+ProtectionOff)
		default:
			reported = append(reported, k.name+":"+k.p.scope)
		}
	}
	if len(reported) > 0 {
		f.Attributes["deployment_protection"] = reported
	}
	switch {
	case p.Env == nil:
		unread(f, "environment variables")
		return
	case len(*p.Env) > maxEnvKeys:
		unread(f, fmt.Sprintf("environment variables (more than %d)", maxEnvKeys))
		return
	}
	// Read, so each of the three targets has a list, empty or not: "none"
	// and "not read" are different things.
	byTarget := map[string][]string{"env_keys": {}, "preview_env_keys": {}, "development_env_keys": {}}
	unreadable := false
	var refs []string
	for _, v := range *p.Env {
		refs = append(refs, v.hostRefs...)
		// A name that is not a variable's name is not kept: nothing but a
		// name may come out of this object.
		if !envName.MatchString(v.Key) {
			continue
		}
		for _, t := range v.Target.list {
			if a, ok := envTargets[t]; ok {
				byTarget[a] = append(byTarget[a], v.Key)
			}
		}
		// The answer names a custom environment the variable is set for:
		// that places it, whatever its targets are.
		if len(v.CustomEnvironmentIDs) > 0 {
			byTarget["custom_env_keys"] = append(byTarget["custom_env_keys"], v.Key)
		}
		// Targets in a form this program cannot read: which of the three
		// the variable is set for is not known, and the project says so. A
		// variable that simply has no target was read, and is in no list.
		unreadable = unreadable || v.Target.unreadable
	}
	for attr, names := range byTarget {
		f.Attributes[attr] = facts.SortedStrings(names)
	}
	// Whatever target a variable is set for: an address a preview
	// deployment uses is as much something the project reaches.
	// Read, so the list is there, empty or not (as the lists of names
	// are): a project that no longer holds an address must not be taken
	// for one whose variables were not read.
	if refs = facts.SortedStrings(refs); len(refs) <= maxHostRefs {
		f.Attributes["endpoint_refs"] = refs
	} else {
		unread(f, fmt.Sprintf("the addresses in environment variables (more than %d)", maxHostRefs))
	}
	if unreadable {
		unread(f, "the targets of some environment variables")
	}
}

// ProtectionOff is the scope written for a kind of deployment protection
// the API reports as off ("password:off").
const ProtectionOff = "off"

// envTargets are the attributes the names of a target's variables go to.
var envTargets = map[string]string{"production": "env_keys", "preview": "preview_env_keys", "development": "development_env_keys"}

// rootDirectory brings a project's root directory into the form of a path
// inside a repository: no leading "./", no trailing "/", empty for the
// repository's root. A path that leaves the repository is not kept.
func rootDirectory(dir string) string {
	dir = strings.Trim(strings.TrimPrefix(text(dir), "./"), "/")
	if dir == "." || dir == ".." || strings.HasPrefix(dir, "../") || strings.Contains(dir, "/../") || strings.HasSuffix(dir, "/..") {
		return ""
	}
	return dir
}

// repository returns the Git provider and the repository a link names, as
// the provider writes it ("acme/web"), or "" when the link names none.
func repository(l link) (provider, repo string) {
	if !word.MatchString(l.Type) {
		return "", ""
	}
	provider = l.Type
	owner, name := l.Org, l.Repo
	switch l.Type {
	case "github-limited":
		provider = "github"
	case "gitlab":
		// A project inside a group, and groups inside groups.
		parts := strings.Split(l.ProjectNameWithNamespace, "/")
		for _, part := range parts {
			if !repoName(part) {
				return "", ""
			}
		}
		if len(parts) < 2 || len(l.ProjectNameWithNamespace) > maxText {
			return "", ""
		}
		return provider, l.ProjectNameWithNamespace
	case "bitbucket":
		owner, name = l.Owner, l.Slug
	}
	if owner == "" {
		owner = l.Owner
	}
	if !repoName(owner) || !repoName(name) {
		return "", ""
	}
	return provider, owner + "/" + name
}

func repoName(s string) bool { return repoPart.MatchString(s) && s != "." && s != ".." }

// domains sets what the list of a project's domains says.
func (s *scan) domains(f *facts.Fact, p project, ds []domain) {
	environments := map[string]string{}
	for _, e := range p.CustomEnvironments {
		if slug := text(e.Slug); e.ID != "" && slug != "" {
			environments[e.ID] = slug
		}
	}
	var production, redirects, branches, unverified []string
	for _, d := range ds {
		name := hostName(d.Name)
		if name == "" {
			continue
		}
		switch {
		case d.Verified != nil && !*d.Verified:
			// Not used for the project until someone proves the domain is
			// theirs: it serves nothing yet.
			unverified = append(unverified, name)
		case d.GitBranch != "" && text(d.GitBranch) != "":
			branches = append(branches, name+" (branch "+text(d.GitBranch)+")")
		case d.GitBranch != "":
			branches = append(branches, name+" (a branch)")
		case d.CustomEnvironmentID != "":
			if slug := environments[d.CustomEnvironmentID]; slug != "" {
				branches = append(branches, name+" (environment "+slug+")")
			} else {
				branches = append(branches, name+" (a custom environment)")
			}
		default:
			production = append(production, name)
			if to := hostName(d.Redirect); to != "" {
				redirects = append(redirects, name+" -> "+to)
			}
		}
	}
	f.Attributes["domains"] = facts.SortedStrings(production)
	f.Attributes["redirects"] = facts.SortedStrings(redirects)
	f.Attributes["branch_domains"] = facts.SortedStrings(branches)
	if unverified = facts.SortedStrings(unverified); len(unverified) > 0 {
		f.Attributes["unverified_domains"] = unverified
	}
}

// hostForm is the form of a host name, a wildcard label in front allowed.
var hostForm = regexp.MustCompile(`^(\*\.)?[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?)*$`)

// hostName returns a domain's name in lower case, or "" when it is not a
// host name.
func hostName(s string) string {
	s = lower(s)
	if len(s) > maxText || !hostForm.MatchString(s) {
		return ""
	}
	return s
}
