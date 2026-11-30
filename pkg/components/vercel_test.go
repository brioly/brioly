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
// whatever else is called the same.
func TestVercelProjectIsLinkedToTheRepositoryItNames(t *testing.T) {
	w := newWorld(t)
	web := w.project("web", map[string]any{"repository": "Acme/Web", "git_provider": "github"})
	docs := w.project("docs", map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/docs"})
	blog := w.project("blog", map[string]any{"repository": "acme/platform", "git_provider": "github", "root_directory": "apps/blog"})
	tools := w.project("tools", map[string]any{"repository": "acme/tools", "git_provider": "gitlab"})
	away := w.project("away", map[string]any{"repository": "acme/elsewhere", "git_provider": "github"})
	github := func(owner, name string) string {
		return w.fact("gh:"+owner+"/"+name, "code.repository", name, facts.Source{Connector: "github", Scope: owner + "/" + name}, nil)
	}
	repoWeb := github("acme", "web")
	github("other", "web") // the same short name: a match by name alone would not know which
	platform := github("acme", "platform")
	platformDocs := w.fact("gh:acme/platform//apps/docs", "code.repository", "platform/apps/docs", facts.Source{Connector: "github", Scope: "acme/platform/apps/docs"}, nil)
	// A checkout of GitLab has no owner brioly knows: only its name.
	repoTools := w.fact("repo:tools", "code.repository", "tools", facts.Source{Connector: "local_repo", Scope: "tools"}, nil)

	comps, warnings := w.build()
	if len(warnings) != 0 {
		t.Errorf("warnings: %v", warnings)
	}
	one(t, "web", w.made(web), "built_from "+repoWeb+" observed "+ProducerGitLink)
	// A directory of the repository that was scanned by itself is the closer match.
	one(t, "docs", w.made(docs), "built_from "+platformDocs+" observed "+ProducerGitLink)
	one(t, "blog", w.made(blog), "built_from "+platform+" observed "+ProducerGitLink)
	// Not on GitHub: the name is all there is, and that is inferred.
	one(t, "tools", w.made(tools), "built_from "+repoTools+" inferred "+ProducerNameMatch)
	none(t, "a project whose repository was not scanned", w.made(away))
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
	w.fact("gh:acme/web", "code.repository", "web", facts.Source{Connector: "github", Scope: "acme/web"}, nil)
	w.fact("gh:Acme/Web", "code.repository", "Web", facts.Source{Connector: "github", Scope: "Acme/Web"}, nil)
	w.build()
	for _, l := range w.made(web) {
		if strings.Contains(l, ProducerGitLink) {
			t.Errorf("linked to one of two repositories that differ by case: %s", l)
		}
	}
}

// A DNS record leads to the project that is served on its name: stated when
// the record points at Vercel, inferred when it points at an IP address, and
// not at all when the name does not settle it.
func TestRecordsLeadToVercelProjects(t *testing.T) {
	w := newWorld(t)
	web := w.project("web", map[string]any{"domains": []string{"example.com", "www.example.com", "web-acme.vercel.app"}, "branch_domains": []string{"staging.example.com (branch staging)"}})
	a := w.project("a", map[string]any{"domains": []string{"twice.example.com", "shop.example.com", "lb.example.com", "*.apps.example.com", "cdn.example.com"}})
	w.project("b", map[string]any{"domains": []string{"twice.example.com"}})
	kube := facts.Source{Connector: "kubernetes", Scope: "prod"}
	ingress := w.fact("k8s:prod:shop/ingress/shop", "k8s.ingress", "shop", kube, map[string]any{"namespace": "shop", "hosts": []string{"shop.example.com"}})
	lb := w.fact("aws:arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/shop/0123", "aws.elbv2.load_balancer", "shop", aws("111122223333", "eu-west-1"),
		map[string]any{"dns_name": "shop-123.eu-west-1.elb.amazonaws.com", "scheme": "internet-facing"})

	www := w.record("CNAME", "www.example.com", "cname.vercel-dns.com")
	apex := w.record("A", "example.com", "198.51.100.10")
	staging := w.record("CNAME", "staging.example.com", "0123456789abcdef.vercel-dns-016.com")
	own := w.record("CNAME", "app.example.com", "web-acme.vercel.app")
	wildcard := w.record("CNAME", "*.apps.example.com", "cname.vercel-dns.com")
	unclaimed := w.record("CNAME", "old.example.com", "cname.vercel-dns.com")
	twice := w.record("A", "twice.example.com", "198.51.100.11")
	twiceCNAME := w.record("CNAME", "twice.example.com", "cname.vercel-dns.com")
	shop := w.record("A", "shop.example.com", "198.51.100.12")
	behindLB := w.record("CNAME", "lb.example.com", "shop-123.eu-west-1.elb.amazonaws.com")
	elsewhere := w.record("CNAME", "cdn.example.com", "acme.cdn.example.net")
	mail := w.record("MX", "example.com", "mx.example.net")
	w.build()

	one(t, "a CNAME to Vercel", w.made(www), "exposes "+web+" observed "+ProducerHostMatch)
	one(t, "a CNAME to a project's own Vercel name", w.made(staging), "exposes "+web+" observed "+ProducerHostMatch)
	one(t, "a CNAME to the project's vercel.app address", w.made(own), "exposes "+web+" observed "+ProducerHostMatch)
	one(t, "a wildcard", w.made(wildcard), "exposes "+a+" observed "+ProducerHostMatch)
	one(t, "an A record", w.made(apex), "exposes "+web+" inferred "+ProducerProjectDomain)
	none(t, "a record no project claims", w.made(unclaimed))
	// Two projects claim the name and the record does not say which.
	none(t, "an A record two projects claim", w.made(twice))
	if got := w.made(twiceCNAME); len(got) != 2 {
		t.Errorf("a CNAME to Vercel under a name two projects claim: %v, want both, as stated", got)
	}
	// An Ingress serves the name too: the rule for Ingresses decides, as it
	// did before, and the project is not added on a name alone.
	one(t, "an A record an Ingress also serves", w.made(shop), "exposes "+ingress+" inferred "+ProducerIngressHost)
	// The record says where it points, and that is not Vercel.
	one(t, "a record that points at a load balancer", w.made(behindLB), "exposes "+lb+" observed "+ProducerHostMatch)
	none(t, "a record that points at a name that is not Vercel's", w.made(elsewhere))
	none(t, "a mail record", w.made(mail))
}

// A deploy with the Vercel CLI names no project. It is linked to the one
// project connected to the workflow's repository, by inference; with
// several, to the one built from the directory the deploy runs in; and when
// that does not settle it, to none.
func TestVercelDeployTarget(t *testing.T) {
	// Without Vercel in the snapshot the target is what it always was:
	// something brioly did not read.
	w := newWorld(t)
	_, wf := w.repo("web")
	target := w.target(wf, "vercel", ".", map[string]any{"path": "."})
	if st := DeployStatuses(w.s)[target]; st.State != DeployNotRead {
		t.Errorf("without a Vercel project: %+v", st)
	}

	w = newWorld(t)
	_, wf = w.repo("web")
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
	_, wf = w.repo("platform")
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
	_, wf = w.repo("api")
	fromAPI := w.target(wf, "vercel", ".", map[string]any{"path": "."})
	w.project("web", map[string]any{"repository": "acme/web", "git_provider": "github"})
	w.build()
	for _, id := range []string{fromLocal, fromAPI} {
		if st := DeployStatuses(w.s)[id]; st.State != DeployNotFound {
			t.Errorf("%s: %+v, want not found", id, st)
		}
		none(t, id, w.made(id))
	}
}
