package vercel_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Everything below is made up: example domains, documentation addresses
// (198.51.100.0/24) and identifiers that belong to nobody.
const (
	testToken = "vercel-test-token-0000000000"
	teamAcme  = "team_000000000000000000000001"
	teamLabs  = "team_000000000000000000000002"
	prjWeb    = "prj_00000000000000000000000001"
	prjDocs   = "prj_00000000000000000000000002"
	prjAdmin  = "prj_00000000000000000000000003"
	prjPlay   = "prj_00000000000000000000000004"
)

// planted are values the fake API returns in places brioly must never keep.
// A test fails if any of them shows up in what is collected or written.
var planted = []string{
	"PLANTED-ENV-PLAIN-VALUE", "PLANTED-ENV-CIPHERTEXT", "PLANTED-ENV-VSM-VALUE", "PLANTED-ENV-LEGACY-VALUE", "PLANTED-ENV-HINT-VALUE",
	"PLANTED-ENV-COMMENT", "PLANTED-SYSTEM-VALUE", "PLANTED-DEPLOY-HOOK", "PLANTED-BYPASS-SECRET", "PLANTED-GIT-CREDENTIAL",
	"PLANTED-VERIFY-TOKEN", "PLANTED-INVITE-CODE", "PLANTED-BILLING-EMAIL", "PLANTED-MEMBER-EMAIL", "PLANTED-SAML", "PLANTED-TRUSTED-IP-NOTE",
	"PLANTED-COMMIT-MESSAGE", "PLANTED-CREATOR", "PLANTED-OIDC", "PLANTED-ERROR-MESSAGE", "PLANTED-PASSWORD",
	"198.51.100.77",
	// In the plain-text variables whose host names are fingerprinted: the
	// names themselves and everything around them.
	"api.example.com", "PLANTED-URL-USER", "PLANTED-URL-PASSWORD", "PLANTED-URL-PATH", "PLANTED-URL-QUERY", "internal.example.net",
	"hooks.example.org", "PLANTED-BARE-PATH", "cdn.example.com", "backend.example.org",
}

// plainValues are the values of the fake's plain-text variables, by name.
// One without an entry has a value with no address in it.
var plainValues = map[string]string{
	"NEXT_PUBLIC_API_URL": "https://API.example.com:8443/PLANTED-URL-PATH?q=PLANTED-URL-QUERY",
	// An address with a user and a password in it is a credential to the
	// masking rules: nothing of it is used, not even its host name.
	"LEGACY_BACKEND": "https://PLANTED-URL-USER:PLANTED-URL-PASSWORD@backend.example.org/x",
	"UPSTREAMS":      "https://internal.example.net/a, http://10.0.0.7:9000/b",
	"ASSET_HOST":     "cdn.example.com/PLANTED-BARE-PATH",
	// Its name says it is a secret: not looked at, whatever it holds.
	"WEBHOOK_SECRET_URL": "https://hooks.example.org/PLANTED-URL-PATH",
	// Not addresses.
	"RELEASE": "v1.2.3",
	"MOTD":    "see docs.example.com for more",
}

// deployed are values that differ between the fake's answers before and
// after a deployment. None of them may be kept anywhere.
var deployed = []string{"dpl_AFTER", "after.vercel.app", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "1790000000000", "BUILDING"}

// fake is a stand-in for the Vercel API.
type fake struct {
	// deny answers 403 with the API's error body for every request whose
	// path and query contain one of these.
	deny []string
	// gone answers 404 with the API's error body likewise.
	gone []string
	// fail answers 500 likewise, with a message that repeats the address
	// and the Authorization header.
	fail []string
	// block answers 403 with an HTML page, not the API's error body:
	// something in between refused the request, not the API.
	block []string
	// invalid answers every request as the API answers a token that is
	// wrong, expired or deleted.
	invalid bool
	// projectToken answers as for a token scoped to one project (web): the
	// teams are refused, a request that names a team is refused, and the
	// list of projects holds that project alone.
	projectToken bool
	// teamToken answers as for a token scoped to one team (acme) that may
	// not list teams: the teams are refused, the other team is refused, and
	// a request that names no team is about acme.
	teamToken bool
	// reject answers 400 with the API's error body for every request whose
	// path and query contain one of these: the request is not accepted,
	// which is not a refusal of the token.
	reject []string
	// noLimit does not accept a page size: a request with "limit" is
	// answered 400, and lists are served in the fake's own pages.
	noLimit bool
	// deploy changes everything a deployment changes.
	deploy bool
	// empty answers every list with nothing.
	empty bool
	// noEnv leaves the list of environment variables out of every project.
	noEnv bool
	// bare answers the list of projects as an array, without pagination.
	bare bool
	// change edits the data a test wants different, after it is built.
	change func(d *data)

	mu    sync.Mutex
	calls []string // "METHOD path?query"
}

// data is what the fake API holds.
type data struct {
	teams    []map[string]any
	projects map[string][]map[string]any // by team ID
	domains  map[string][]map[string]any // by project ID
}

func (f *fake) stamp() int64 {
	if f.deploy {
		return 1790000000000
	}
	return 1780000000000
}

// deployment is what a project says about one of its deployments.
func (f *fake) deployment(project string) map[string]any {
	id, host, sha, state := "dpl_BEFORE", project+"-before.vercel.app", strings.Repeat("a", 40), "READY"
	if f.deploy {
		id, host, sha, state = "dpl_AFTER", project+"-after.vercel.app", strings.Repeat("b", 40), "BUILDING"
	}
	return map[string]any{"id": id, "url": host, "deploymentHostname": host, "readyState": state, "createdAt": f.stamp(), "buildingAt": f.stamp(),
		"alias": []string{host}, "creator": map[string]any{"uid": "u1", "email": "PLANTED-CREATOR@example.com"},
		"meta":            map[string]any{"githubCommitSha": sha, "githubCommitMessage": "fix: PLANTED-COMMIT-MESSAGE"},
		"oidcTokenClaims": map[string]any{"sub": "PLANTED-OIDC"}}
}

// env is one environment variable as the list of projects carries it: its
// value is in the answer, in more than one place.
func (f *fake) env(key, typ string, target any) map[string]any {
	value := "PLANTED-ENV-CIPHERTEXT"
	switch typ {
	case "plain":
		value = "PLANTED-ENV-PLAIN-VALUE"
		if v, ok := plainValues[key]; ok {
			value = v
		}
	case "system":
		value = "PLANTED-SYSTEM-VALUE"
	}
	return map[string]any{"id": "env_" + key, "key": key, "type": typ, "target": target, "value": value, "vsmValue": "PLANTED-ENV-VSM-VALUE",
		"legacyValue": "PLANTED-ENV-LEGACY-VALUE", "comment": "rotate: PLANTED-ENV-COMMENT", "decrypted": false,
		"internalContentHint": map[string]any{"type": "flags-secret", "encryptedValue": "PLANTED-ENV-HINT-VALUE"},
		"contentHint":         map[string]any{"type": "redis-url", "storeId": "store_1"},
		"createdAt":           1700000000000, "updatedAt": f.stamp(), "createdBy": "u1", "updatedBy": "PLANTED-CREATOR"}
}

// project is a project as the list of projects has it, in the thinner of
// the shapes the API documents: Vercel Authentication and password
// protection are in every answer, Trusted IPs, Passport and the custom
// environments are not. full adds those.
func (f *fake) project(team, id, name string, more map[string]any) map[string]any {
	p := map[string]any{
		"id": id, "name": name, "accountId": team, "createdAt": 1700000000000, "updatedAt": f.stamp(),
		"nodeVersion": "22.x", "framework": "nextjs", "rootDirectory": nil, "serverlessFunctionRegion": "icn1",
		"resourceConfig":   map[string]any{"functionDefaultRegions": []string{"icn1"}, "fluid": true},
		"directoryListing": false, "live": !f.deploy, "paused": false,
		"latestDeployments": []any{f.deployment(name)},
		"targets":           map[string]any{"production": f.deployment(name)},
		"alias": []any{map[string]any{"domain": name + ".example.com", "environment": "production", "target": "PRODUCTION",
			"configuredChangedAt": f.stamp(), "deployment": f.deployment(name)}},
		"protectionBypass":   map[string]any{"PLANTED-BYPASS-SECRET": map[string]any{"scope": "automation-bypass", "createdAt": 1700000000000}},
		"ssoProtection":      map[string]any{"deploymentType": "prod_deployment_urls_and_all_previews"},
		"passwordProtection": nil,
		"env":                []any{},
		"security":           map[string]any{"firewallEnabled": true, "firewallUpdatedAt": f.stamp()},
		"crons":              map[string]any{"deploymentId": f.deployment(name)["id"], "updatedAt": f.stamp(), "definitions": []any{}},
		"analytics":          map[string]any{"id": "an_1", "enabledAt": 1700000000000},
		"oidcTokenConfig":    map[string]any{"enabled": true},
		"transferStartedAt":  nil,
	}
	for k, v := range more {
		p[k] = v
	}
	if f.noEnv {
		delete(p, "env")
	}
	return p
}

// custom marks a variable as set for custom environments.
func custom(env map[string]any, ids ...string) map[string]any {
	env["customEnvironmentIds"] = ids
	return env
}

func github(org, repo string, f *fake) map[string]any {
	return map[string]any{"type": "github", "org": org, "repo": repo, "repoId": 4242, "productionBranch": "main", "gitCredentialId": "PLANTED-GIT-CREDENTIAL",
		"createdAt": 1700000000000, "updatedAt": f.stamp(),
		"deployHooks": []any{map[string]any{"id": "hook1", "name": "cms", "ref": "main", "url": "https://api.vercel.com/v1/integrations/deploy/prj_x/PLANTED-DEPLOY-HOOK"}}}
}

func (f *fake) domain(project, name string, more map[string]any) map[string]any {
	d := map[string]any{"name": name, "apexName": name[strings.Index(name, ".")+1:], "projectId": project, "verified": true,
		"redirect": nil, "gitBranch": nil, "customEnvironmentId": nil, "createdAt": 1700000000000, "updatedAt": f.stamp()}
	for k, v := range more {
		d[k] = v
	}
	return d
}

func (f *fake) data() *data {
	team := func(id, slug, name string) map[string]any {
		return map[string]any{"id": id, "slug": slug, "name": name, "limited": false, "createdAt": 1700000000000, "updatedAt": f.stamp(),
			"creatorId": "u1", "avatar": nil, "description": nil, "stagingPrefix": "x", "inviteCode": "PLANTED-INVITE-CODE",
			"billing":     map[string]any{"plan": "pro", "email": "PLANTED-BILLING-EMAIL@example.com", "status": "active"},
			"membership":  map[string]any{"role": "OWNER", "confirmed": true, "created": 1700000000000, "uid": "u1", "email": "PLANTED-MEMBER-EMAIL@example.com"},
			"saml":        map[string]any{"connection": map[string]any{"type": "OktaSAML", "status": "linked", "state": "PLANTED-SAML"}, "enforced": true},
			"emailDomain": "example.com", "defaultDeploymentProtection": map[string]any{"ssoProtection": map[string]any{"deploymentType": "preview"}}}
	}
	d := &data{
		teams: []map[string]any{team(teamAcme, "acme", "Acme Inc"), team(teamLabs, "acme-labs", "Acme Labs")},
		projects: map[string][]map[string]any{
			teamAcme: {
				f.project(teamAcme, prjWeb, "web", map[string]any{
					"link": github("acme", "web", f),
					"env": []any{
						f.env("DATABASE_URL", "encrypted", []string{"production", "preview"}),
						f.env("STRIPE_SECRET_KEY", "sensitive", []string{"production"}),
						f.env("NEXT_PUBLIC_API_URL", "plain", []string{"production", "preview", "development"}),
						f.env("DEBUG", "plain", "development"),
						f.env("UPSTREAMS", "plain", []string{"production"}),
						f.env("ASSET_HOST", "plain", []string{"preview"}),
						f.env("WEBHOOK_SECRET_URL", "plain", []string{"production"}),
						f.env("RELEASE", "plain", []string{"production"}),
						f.env("MOTD", "plain", []string{"production"}),
						f.env("LEGACY_BACKEND", "plain", []string{"production"}),
						f.env("VERCEL_URL", "system", []string{"preview"}),
						custom(f.env("STAGING_ONLY", "encrypted", []string{}), "env_staging"),
					},
					"customEnvironments": []any{map[string]any{"id": "env_staging", "slug": "staging", "type": "preview", "updatedAt": f.stamp()}},
					"trustedIps":         nil, "passport": nil,
				}),
				f.project(teamAcme, prjDocs, "docs", map[string]any{
					"link": github("acme", "platform", f), "rootDirectory": "apps/docs", "framework": "docusaurus-2", "nodeVersion": "20.x",
					"ssoProtection": nil,
				}),
				f.project(teamAcme, prjAdmin, "admin", map[string]any{
					"link": map[string]any{"type": "gitlab", "projectNameWithNamespace": "acme/tools/admin", "projectNamespace": "acme/tools", "projectName": "admin",
						"projectUrl": "https://gitlab.example.com/acme/tools/admin", "productionBranch": "release", "gitCredentialId": "PLANTED-GIT-CREDENTIAL", "deployHooks": []any{}},
					"framework":          nil,
					"passwordProtection": map[string]any{"deploymentType": "all", "password": "PLANTED-PASSWORD"},
					"trustedIps": map[string]any{"deploymentType": "production", "protectionMode": "additional",
						"addresses": []any{map[string]any{"value": "198.51.100.77", "note": "office: PLANTED-TRUSTED-IP-NOTE"}}},
				}),
			},
			// The fuller shape, with every kind of protection reported off.
			teamLabs: {f.project(teamLabs, prjPlay, "playground", map[string]any{"ssoProtection": nil, "framework": "vite", "trustedIps": nil, "passport": nil})},
		},
		domains: map[string][]map[string]any{
			prjWeb: {
				f.domain(prjWeb, "www.example.com", nil),
				f.domain(prjWeb, "Example.com", map[string]any{"redirect": "www.example.com", "redirectStatusCode": 308}),
				f.domain(prjWeb, "web-acme.vercel.app", nil),
				f.domain(prjWeb, "staging.example.com", map[string]any{"gitBranch": "staging"}),
				f.domain(prjWeb, "qa.example.com", map[string]any{"customEnvironmentId": "env_staging"}),
				f.domain(prjWeb, "pending.example.com", map[string]any{"verified": false, "verification": []any{
					map[string]any{"type": "TXT", "domain": "_vercel.example.com", "value": "vc-domain-verify=pending.example.com,PLANTED-VERIFY-TOKEN", "reason": "pending_domain_verification"}}}),
			},
			prjDocs:  {f.domain(prjDocs, "docs.example.com", nil), f.domain(prjDocs, "docs-acme.vercel.app", nil)},
			prjAdmin: {f.domain(prjAdmin, "admin.example.org", nil)},
			prjPlay:  {f.domain(prjPlay, "playground-acme-labs.vercel.app", nil)},
		},
	}
	if f.projectToken {
		d.projects = map[string][]map[string]any{"": {d.projects[teamAcme][0]}}
	}
	if f.empty {
		d.teams, d.projects, d.domains = nil, map[string][]map[string]any{}, map[string][]map[string]any{}
	}
	if f.change != nil {
		f.change(d)
	}
	return d
}

// pageSizes are the lists the fake answers in pages smaller than asked for,
// so that every scan follows the pagination.
var pageSizes = map[string]int{"teams": 1, "projects": 2, "domains": 4}

func (f *fake) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fake) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	refuse := func(status int, code string, more map[string]any) {
		e := map[string]any{"code": code, "message": "PLANTED-ERROR-MESSAGE for " + r.URL.RequestURI() + " with " + r.Header.Get("Authorization")}
		for k, v := range more {
			e[k] = v
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]any{"error": e})
	}
	uri := r.URL.RequestURI()
	has := func(parts []string) bool {
		for _, p := range parts {
			if strings.Contains(uri, p) {
				return true
			}
		}
		return false
	}
	switch {
	case r.Method != http.MethodGet:
		refuse(http.StatusMethodNotAllowed, "method_not_allowed", nil)
		return
	case has(f.block):
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<html><title>Blocked</title><body>Sorry, you have been blocked: PLANTED-ERROR-MESSAGE</body></html>"))
		return
	case r.Header.Get("Authorization") == "":
		refuse(http.StatusForbidden, "forbidden", map[string]any{"missingToken": true})
		return
	case f.invalid || r.Header.Get("Authorization") != "Bearer "+testToken:
		refuse(http.StatusForbidden, "forbidden", map[string]any{"invalidToken": true})
		return
	case has(f.deny):
		refuse(http.StatusForbidden, "forbidden", nil)
		return
	case has(f.gone):
		refuse(http.StatusNotFound, "not_found", nil)
		return
	case has(f.reject), f.noLimit && r.URL.Query().Has("limit"):
		refuse(http.StatusBadRequest, "bad_request", nil)
		return
	case has(f.fail):
		refuse(http.StatusInternalServerError, "internal_server_error", nil)
		return
	}
	q := r.URL.Query()
	// A request that asks for a value is one brioly must never send.
	if q.Has("decrypt") || strings.Contains(r.URL.Path, "/env") {
		refuse(http.StatusTeapot, "never_requested", nil)
		return
	}
	d := f.data()
	var items []map[string]any
	key, tokens := "", false
	switch {
	case r.URL.Path == "/v2/teams":
		if f.projectToken || f.teamToken {
			refuse(http.StatusForbidden, "forbidden", nil)
			return
		}
		key, items = "teams", d.teams
	case r.URL.Path == "/v10/projects":
		if f.projectToken && q.Get("teamId") != "" || f.teamToken && q.Get("teamId") == teamLabs {
			refuse(http.StatusForbidden, "forbidden", nil)
			return
		}
		team := q.Get("teamId")
		if team == "" && !f.projectToken {
			team = teamAcme // a token for the whole account: its default team
		}
		key, items, tokens = "projects", d.projects[team], true
	case strings.HasPrefix(r.URL.Path, "/v9/projects/") && strings.HasSuffix(r.URL.Path, "/domains"):
		if f.projectToken && q.Get("teamId") != "" {
			refuse(http.StatusForbidden, "forbidden", nil)
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v9/projects/"), "/domains")
		list, ok := d.domains[id]
		if !ok {
			refuse(http.StatusNotFound, "not_found", nil)
			return
		}
		key, items = "domains", list
	default:
		refuse(http.StatusNotFound, "not_found", nil)
		return
	}
	if items == nil {
		items = []map[string]any{}
	}
	if f.bare && key == "projects" {
		json.NewEncoder(w).Encode(items)
		return
	}
	// Pages: a continuation token for projects ("from"), a time for the
	// rest ("until"), as the API has them.
	const base = 1700000000000
	offset := 0
	if v := q.Get("from"); v != "" {
		offset, _ = strconv.Atoi(strings.TrimPrefix(v, "TOKEN"))
	}
	if v := q.Get("until"); v != "" {
		n, _ := strconv.Atoi(v)
		offset = n - base
	}
	size := pageSizes[key]
	if limit, _ := strconv.Atoi(q.Get("limit")); limit > 0 && limit < size {
		size = limit
	}
	if offset < 0 || offset > len(items) {
		offset = len(items)
	}
	end := offset + size
	if end > len(items) {
		end = len(items)
	}
	var next any
	if end < len(items) {
		next = base + end
		if tokens {
			next = "TOKEN" + strconv.Itoa(end)
		}
	}
	pagination := map[string]any{"count": end - offset, "next": next}
	if !tokens {
		pagination["prev"] = nil
	}
	json.NewEncoder(w).Encode(map[string]any{key: items[offset:end], "pagination": pagination})
}
