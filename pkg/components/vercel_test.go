package components

import (
	"strings"
	"testing"

	"github.com/brioly/brioly/pkg/facts"
)

// The names and addresses below are made up.

func vercelSource(team string) facts.Source {
	return facts.Source{Connector: "vercel", Scope: "api.vercel.com", Region: team}
}

// project adds a Vercel project.
func (w *world) project(name string, attrs map[string]any) string {
	return w.fact("vercel:project/team_1/prj_"+name, "vercel.project", name, vercelSource("team_1"), attrs)
}

// record adds a DNS record of a Cloudflare zone.
func (w *world) record(typ, name string, targets ...string) string {
	src := facts.Source{Connector: "cloudflare", Scope: "api.cloudflare.com", Region: "acct/example.com"}
	return w.fact("cloudflare:dns/acct/example.com/"+typ+"/"+name, "cloudflare.dns_record", name, src,
		map[string]any{"zone": "example.com", "record_type": typ, "proxied": false, "targets": targets})
}

// checkout adds a repository as a scan of a checkout makes it: its ID, and
// the remote the checkout has.
func (w *world) checkout(id, name, remote string) string {
	w.fact(id, "code.repository", name, facts.Source{Connector: "github", Scope: strings.TrimPrefix(id, "gh:")}, nil)
	w.s.Facts[len(w.s.Facts)-1].Ref = facts.SourceRef{Type: facts.RefURL, Value: remote}
	return id
}

// named adds a repository as a scan under a name of the user's choosing
// makes it: the name is in the ID, and the directory of the checkout the
// scan covers ("." for all of it) is recorded apart.
func (w *world) named(id, name, remote, dir string) string {
	w.checkout(id, name, remote)
	w.s.Facts[len(w.s.Facts)-1].Volatile = map[string]any{"checkout_dir": dir}
	return id
}

// githubRepo adds a repository of acme with one workflow, checked out from
// GitHub, and returns their IDs.
func (w *world) githubRepo(name string) (repoID, workflowID string) {
	repoID, workflowID = w.repo(name)
	for i := range w.s.Facts {
		if w.s.Facts[i].ID == repoID {
			w.s.Facts[i].Ref = facts.SourceRef{Type: facts.RefURL, Value: "git@github.com:acme/" + name + ".git"}
		}
	}
	return repoID, workflowID
}

// made returns "type to derivation producer" of the rule-made edges from a fact.
func (w *world) made(from string) []string {
	var out []string
	for _, e := range w.s.Edges {
		if e.From == from && strings.HasPrefix(e.Derivation.Producer, "rule:") {
			out = append(out, strings.Join([]string{e.Type, e.To, e.Derivation.Type, e.Derivation.Producer}, " "))
		}
	}
	return out
}

func one(t *testing.T, what string, got []string, want string) {
	t.Helper()
	if len(got) != 1 || got[0] != want {
		t.Errorf("%s: %v, want [%s]", what, got, want)
	}
}

func none(t *testing.T, what string, got []string) {
	t.Helper()
	if len(got) != 0 {
		t.Errorf("%s: %v, want no link", what, got)
	}
}

func TestVercelAddress(t *testing.T) {
	for target, want := range map[string]bool{
		"cname.vercel-dns.com": true, "CNAME.vercel-dns.com.": true, "d1d4fc829fe7bc7c.vercel-dns-017.com": true, "web-acme.vercel.app": true,
		"vercel-dns.com.example.com": false, "notvercel-dns.com": false, "vercel-dns-x.com": false, "vercel.app": false, "evilvercel.app": false,
		"198.51.100.10": false, "shop-alb-123.eu-west-1.elb.amazonaws.com": false, "": false,
	} {
		if got := VercelAddress(target); got != want {
			t.Errorf("VercelAddress(%q) = %v", target, got)
		}
	}
}

// A project names the repository it is connected to in full. That repository,
// when it was scanned, is the project's code: stated, not inferred, and
// whatever else is called the same. Which repository on GitHub a scanned
// one is, is what its remote says, not what it was named in brioly.yaml.
func TestVercelProjectIsLinkedToTheRepositoryItNames(t *testing.T) {
	w := newWorld(t)
	web := w.project("web", map[string]any{"repository": "Acme/Web", "git_provider": "github"})
	docs := w.project("docs", map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/docs"})
	blog := w.project("blog", map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/blog"})
	upper := w.project("upper", map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/Docs"})
	tools := w.project("tools", map[string]any{"repository": "acme/tools", "git_provider": "gitlab"})
	away := w.project("away", map[string]any{"repository": "acme/elsewhere", "git_provider": "github"})
	renamed := w.project("shop", map[string]any{"repository": "acme/storefront", "git_provider": "github"})
	claimed := w.project("api", map[string]any{"repository": "acme/api", "git_provider": "github"})

	repoWeb := w.checkout("gh:acme/web", "web", "https://github.com/acme/web.git")
	// The same short name, somebody else's: a match by name alone would
	// not know which, and must not take this one for acme's.
	w.checkout("gh:other/web", "web", "https://github.com/other/web")
	platform := w.checkout("gh:acme/platform", "platform", "git@github.com:acme/platform.git")
	platformDocs := w.checkout("gh:acme/platform//apps/docs", "platform/apps/docs", "git@github.com:acme/platform.git")
	// A checkout of GitLab has no owner brioly knows: only its name.
	repoTools := w.fact("repo:tools", "code.repository", "tools", facts.Source{Connector: "local_repo", Scope: "tools"}, nil)
	// Named in brioly.yaml: the ID has the chosen name, the remote has the
	// repository's own.
	storefront := w.named("gh:acme/shop-frontend", "shop-frontend", "https://github.com/acme/storefront", ".")
	// Named "api" in brioly.yaml while its remote is another repository:
	// the name the user chose is not what the project's statement is
	// matched against.
	w.checkout("gh:acme/api", "api", "https://github.com/acme/legacy-backend")

	comps, _ := w.build()
	one(t, "web", w.made(web), "built_from "+repoWeb+" observed "+ProducerGitLink)
	// A directory of the repository that was scanned by itself is the closer match.
	one(t, "docs", w.made(docs), "built_from "+platformDocs+" observed "+ProducerGitLink)
	one(t, "blog", w.made(blog), "built_from "+platform+" observed "+ProducerGitLink)
	// Paths differ by case: apps/Docs is not the directory that was scanned.
	one(t, "upper", w.made(upper), "built_from "+platform+" observed "+ProducerGitLink)
	// Not on GitHub: the name is all there is, and that is inferred.
	one(t, "tools", w.made(tools), "built_from "+repoTools+" inferred "+ProducerNameMatch)
	none(t, "a project whose repository was not scanned", w.made(away))
	one(t, "a repository that was given another name", w.made(renamed), "built_from "+storefront+" observed "+ProducerGitLink)
	// Not stated: the remote is another repository. The name still
	// matches, which is an inference and is marked as one.
	one(t, "a repository that was only named like the project's", w.made(claimed), "built_from gh:acme/api inferred "+ProducerNameMatch)
	if c := comps[web]; c.Role != RoleWorkload || !strings.Contains(members(c), repoWeb) {
		t.Errorf("the component of web: %+v", c)
	}
	if _, own := comps[repoWeb]; own {
		t.Error("the repository of web is a component of its own")
	}
	if _, own := comps["gh:other/web"]; !own {
		t.Error("the repository nothing is built from is not a component")
	}

	// Two scanned repositories whose names differ by case alone are not
	// told apart, and neither is linked by what the project says.
	w = newWorld(t)
	web = w.project("site", map[string]any{"repository": "acme/web", "git_provider": "github"})
	w.checkout("gh:acme/web", "web", "https://github.com/acme/web")
	w.checkout("gh:Acme/Web", "Web", "https://github.com/Acme/Web")
	w.build()
	for _, l := range w.made(web) {
		if strings.Contains(l, ProducerGitLink) {
			t.Errorf("linked to one of two repositories that differ by case: %s", l)
		}
	}
}

// A scan under a name has the name for an ID, whatever part of the checkout
// it covers. The stated link is made only to a scan whose directory is
// known and is what the project is built from: a named scan of another
// directory is not the project's code, and a named scan that does not say
// its directory (as scans made before the directory was recorded) is
// neither linked nor in the way of the scan of the whole repository.
func TestNamedScansAndTheStatedRepository(t *testing.T) {
	const remote = "git@github.com:acme/platform.git"
	docsProject := map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/docs"}
	siteProject := map[string]any{"repository": "acme/platform", "git_provider": "github"}

	// apps/blog scanned as "blog": not what a project built from apps/docs
	// is built from, with or without its directory on record.
	for name, add := range map[string]func(w *world){
		"directory recorded":     func(w *world) { w.named("gh:acme/blog", "blog", remote, "apps/blog") },
		"directory not recorded": func(w *world) { w.checkout("gh:acme/blog", "blog", remote) },
	} {
		w := newWorld(t)
		docs, site := w.project("docs", docsProject), w.project("site", siteProject)
		add(w)
		if _, warnings := w.build(); len(warnings) != 0 {
			t.Errorf("%s: warnings: %v", name, warnings)
		}
		none(t, name+": a project built from another directory", w.made(docs))
		none(t, name+": a project built from the repository's root", w.made(site))
	}

	// The root and apps/docs scanned as "docs".
	w := newWorld(t)
	docs, site, blog := w.project("docs", docsProject), w.project("site", siteProject), w.project("blog", map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/blog"})
	root := w.checkout("gh:acme/platform", "platform", remote)
	named := w.named("gh:acme/docs", "docs", remote, "apps/docs")
	if _, warnings := w.build(); len(warnings) != 0 {
		t.Errorf("warnings: %v", warnings)
	}
	one(t, "the directory scanned under a name", w.made(docs), "built_from "+named+" observed "+ProducerGitLink)
	one(t, "the root", w.made(site), "built_from "+root+" observed "+ProducerGitLink)
	one(t, "a directory that was not scanned by itself", w.made(blog), "built_from "+root+" observed "+ProducerGitLink)

	// The same, from a scan that did not record the directory: the named
	// scan is not known to be apps/docs, so it is not linked, and it does
	// not make the root one of two.
	w = newWorld(t)
	docs, site = w.project("docs", docsProject), w.project("site", siteProject)
	root = w.checkout("gh:acme/platform", "platform", remote)
	w.checkout("gh:acme/docs", "docs", remote)
	if _, warnings := w.build(); len(warnings) != 0 {
		t.Errorf("warnings: %v", warnings)
	}
	one(t, "docs, when the named scan does not say its directory", w.made(docs), "built_from "+root+" observed "+ProducerGitLink)
	one(t, "the root, when the named scan does not say its directory", w.made(site), "built_from "+root+" observed "+ProducerGitLink)

	// A directory scanned under the repository's own name says so, and is
	// not taken for the whole repository.
	w = newWorld(t)
	site = w.project("site", siteProject)
	w.named("gh:acme/platform", "platform", remote, "apps/docs")
	w.build()
	for _, l := range w.made(site) {
		if strings.Contains(l, ProducerGitLink) {
			t.Errorf("a directory scanned under the repository's name is linked as the repository: %s", l)
		}
	}
}

// A project that states its repository is not linked by name to a
// repository on GitHub that belongs to someone else.
func TestNameMatchDoesNotContradictTheStatedRepository(t *testing.T) {
	w := newWorld(t)
	web := w.project("web", map[string]any{"repository": "acme/web", "git_provider": "github"})
	admin := w.project("admin", map[string]any{"repository": "acme/tools/admin", "git_provider": "gitlab"})
	w.checkout("gh:other/web", "web", "https://github.com/other/web")
	// No remote is known for this one: its ID says whose it is.
	w.fact("gh:other/admin", "code.repository", "admin", facts.Source{Connector: "github", Scope: "other/admin"}, nil)
	if _, warnings := w.build(); len(warnings) != 0 {
		t.Errorf("warnings: %v", warnings)
	}
	none(t, "a repository of the same name with another owner", w.made(web))
	none(t, "a repository on GitHub for a project on GitLab under another owner", w.made(admin))

	// The same owner, and only the name to go by: inferred.
	w = newWorld(t)
	web = w.project("web", map[string]any{"repository": "acme/web", "git_provider": "bitbucket"})
	w.fact("gh:acme/web", "code.repository", "web", facts.Source{Connector: "github", Scope: "acme/web"}, nil)
	w.build()
	one(t, "the same owner", w.made(web), "built_from gh:acme/web inferred "+ProducerNameMatch)
}

// A DNS record leads to the project its name is assigned to: stated when
// the record points at Vercel, inferred when it points at an IP address,
// and not at all when the name does not settle which project.
func TestRecordsLeadToVercelProjects(t *testing.T) {
	w := newWorld(t)
	web := w.project("web", map[string]any{"domains": []string{"example.com", "www.example.com", "web-acme.vercel.app"}, "branch_domains": []string{"staging.example.com (branch staging)"}})
	a := w.project("a", map[string]any{"domains": []string{"twice.example.com", "both.example.com", "portal.example.com", "shop.example.com", "lb.example.com", "*.apps.example.com", "cdn.example.com", "a-acme.vercel.app"}})
	b := w.project("b", map[string]any{"domains": []string{"twice.example.com", "both.example.com", "b-acme.vercel.app"}})
	kube := facts.Source{Connector: "kubernetes", Scope: "prod"}
	ingress := w.fact("k8s:prod:shop/ingress/shop", "k8s.ingress", "shop", kube, map[string]any{"namespace": "shop", "hosts": []string{"shop.example.com"}})
	lb := w.fact("aws:arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/shop/0123", "aws.elbv2.load_balancer", "shop", aws("111122223333", "eu-west-1"),
		map[string]any{"dns_name": "shop-123.eu-west-1.elb.amazonaws.com", "scheme": "internet-facing"})

	www := w.record("CNAME", "www.example.com", "cname.vercel-dns.com")
	apex := w.record("A", "example.com", "198.51.100.10")
	staging := w.record("CNAME", "staging.example.com", "0123456789abcdef.vercel-dns-016.com")
	own := w.record("CNAME", "app.example.com", "web-acme.vercel.app")
	portal := w.record("CNAME", "portal.example.com", "b-acme.vercel.app")
	wildcard := w.record("CNAME", "*.apps.example.com", "cname.vercel-dns.com")
	unclaimed := w.record("CNAME", "old.example.com", "cname.vercel-dns.com")
	twice := w.record("A", "twice.example.com", "198.51.100.11")
	twiceCNAME := w.record("CNAME", "twice.example.com", "cname.vercel-dns.com")
	both := w.record("CNAME", "both.example.com", "a-acme.vercel.app")
	shop := w.record("A", "shop.example.com", "198.51.100.12")
	behindLB := w.record("CNAME", "lb.example.com", "shop-123.eu-west-1.elb.amazonaws.com")
	elsewhere := w.record("CNAME", "cdn.example.com", "acme.cdn.example.net")
	mail := w.record("MX", "example.com", "mx.example.net")
	w.build()

	one(t, "a CNAME to Vercel", w.made(www), "exposes "+web+" observed "+ProducerHostMatch)
	one(t, "a CNAME to a project's own Vercel name", w.made(staging), "exposes "+web+" observed "+ProducerHostMatch)
	one(t, "a wildcard", w.made(wildcard), "exposes "+a+" observed "+ProducerHostMatch)
	one(t, "an A record", w.made(apex), "exposes "+web+" inferred "+ProducerProjectDomain)
	none(t, "a record whose name is assigned to no project", w.made(unclaimed))
	// A name no project is assigned, pointing at a project's own address
	// under vercel.app: that project.
	one(t, "a CNAME to the project's vercel.app address", w.made(own), "exposes "+web+" observed "+ProducerHostMatch)
	// A name assigned to one project, pointing at the address of another:
	// Vercel answers by the name it is asked for, so the record leads to
	// the project the name is assigned to, and not to the other one.
	one(t, "a name of one project pointing at the address of another", w.made(portal), "exposes "+a+" observed "+ProducerHostMatch)
	// A name assigned to two projects does not say which: none is linked,
	// whether the record points at an IP address, at Vercel, or at the
	// address of one of the two.
	none(t, "an A record under a name two projects are assigned", w.made(twice))
	none(t, "a CNAME to Vercel under a name two projects are assigned", w.made(twiceCNAME))
	none(t, "a CNAME to one project's address under a name two projects are assigned", w.made(both))
	// An Ingress serves the name too: the rule for Ingresses decides, as it
	// did before, and the project is not added on a name alone.
	one(t, "an A record an Ingress also serves", w.made(shop), "exposes "+ingress+" inferred "+ProducerIngressHost)
	// The record says where it points, and that is not Vercel.
	one(t, "a record that points at a load balancer", w.made(behindLB), "exposes "+lb+" observed "+ProducerHostMatch)
	none(t, "a record that points at a name that is not Vercel's", w.made(elsewhere))
	none(t, "a mail record", w.made(mail))
	for _, e := range w.s.Edges {
		if e.To == b {
			t.Errorf("a record leads to the project whose address it points at, under a name assigned elsewhere: %+v", e)
		}
	}
}

// A deploy with the Vercel CLI names no project. It is linked to the one
// project connected to the workflow's repository, by inference; with
// several, to the one built from the directory the deploy runs in; and when
// that does not settle it, to none.
func TestVercelDeployTarget(t *testing.T) {
	// Without Vercel in the snapshot the target is what it always was:
	// something brioly did not read.
	w := newWorld(t)
	_, wf := w.githubRepo("web")
	target := w.target(wf, "vercel", ".", map[string]any{"path": "."})
	if st := DeployStatuses(w.s)[target]; st.State != DeployNotRead {
		t.Errorf("without a Vercel project: %+v", st)
	}

	w = newWorld(t)
	_, wf = w.githubRepo("web")
	target = w.target(wf, "vercel", ".", map[string]any{"path": "."})
	web := w.project("web", map[string]any{"repository": "acme/web", "git_provider": "github"})
	w.project("other", map[string]any{"repository": "acme/other", "git_provider": "github"})
	w.project("gitlab", map[string]any{"repository": "acme/web", "git_provider": "gitlab"})
	if _, warnings := w.build(); len(warnings) != 0 {
		t.Errorf("warnings: %v", warnings)
	}
	one(t, "the one project of the repository", w.made(target), "deploys "+web+" inferred "+ProducerDeployTarget)

	// Several projects of one repository.
	w = newWorld(t)
	_, wf = w.githubRepo("platform")
	root := w.target(wf, "vercel", ".", map[string]any{"path": "."})
	inDocs := w.target(wf, "vercel", "apps/docs", map[string]any{"path": "apps/docs"})
	inNone := w.target(wf, "vercel", "apps/none", map[string]any{"path": "apps/none"})
	docs := w.project("docs", map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/docs"})
	blog := w.project("blog", map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/blog"})
	_, warnings := w.build()
	one(t, "the project of that directory", w.made(inDocs), "deploys "+docs+" inferred "+ProducerDeployTarget)
	none(t, "a deploy from the root of a repository with two projects", w.made(root))
	none(t, "a deploy from a directory no project is built from", w.made(inNone))
	statuses := DeployStatuses(w.s)
	for _, id := range []string{root, inNone} {
		if st := statuses[id]; st.State != DeployAmbiguous || strings.Join(st.Matches, " ") != blog+" "+docs {
			t.Errorf("%s: %+v, want ambiguous between the two projects", id, st)
		}
	}
	if len(warnings) != 2 {
		t.Errorf("warnings: %v, want one for each target that fits two projects", warnings)
	}

	// A repository without a known owner, and one no project is connected to.
	w = newWorld(t)
	local := w.fact("repo:web", "code.repository", "web", facts.Source{Connector: "local_repo", Scope: "web"}, nil)
	wfLocal := w.fact(local+":file:.github/workflows/deploy.yml", "code.ci_workflow", "Deploy", facts.Source{Connector: "local_repo", Scope: "web"}, nil)
	w.edge(facts.EdgeContains, local, wfLocal)
	fromLocal := w.fact(local+":deploy:x", "code.deploy_target", "vercel .", facts.Source{Connector: "local_repo", Scope: "web"}, map[string]any{"target_type": "vercel", "path": "."})
	w.edge(facts.EdgeContains, wfLocal, fromLocal)
	_, wf = w.githubRepo("api")
	fromAPI := w.target(wf, "vercel", ".", map[string]any{"path": "."})
	// A repository that was named "web" in brioly.yaml and is another
	// repository by its remote: the name the user chose links nothing.
	_, wf = w.repo("web")
	for i := range w.s.Facts {
		if w.s.Facts[i].ID == "gh:acme/web" {
			w.s.Facts[i].Ref = facts.SourceRef{Type: facts.RefURL, Value: "https://github.com/acme/monolith"}
		}
	}
	fromNamed := w.target(wf, "vercel", ".", map[string]any{"path": "."})
	w.project("web", map[string]any{"repository": "acme/web", "git_provider": "github"})
	w.build()
	for _, id := range []string{fromLocal, fromAPI, fromNamed} {
		if st := DeployStatuses(w.s)[id]; st.State != DeployNotFound {
			t.Errorf("%s: %+v, want not found", id, st)
		}
		none(t, id, w.made(id))
	}
}
