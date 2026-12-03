package render

import (
	"fmt"
	"sort"
	"strings"

	"github.com/brioly/brioly/pkg/facts"
)

// What is written about Vercel. Every part is written only when the
// snapshot has Vercel facts: a snapshot without them renders as it always
// did.

// protectionKinds are the kinds of deployment protection a project can
// report in deployment_protection, in the order they are written.
var protectionKinds = []struct{ key, name string }{
	{"vercel_authentication", "Vercel Authentication"}, {"password", "password protection"}, {"trusted_ips", "Trusted IPs"}, {"passport", "Passport"},
}

// protectionScopes says in words which addresses a protection covers, by
// Vercel's own value for the scope.
var protectionScopes = map[string]string{
	"all":                                   "every address, production domains included",
	"all_except_custom_domains":             "every address except the production domains",
	"prod_deployment_urls_and_all_previews": "preview addresses and the generated addresses of deployments, not the production domains",
	"preview":                               "preview addresses only",
	"production":                            "production only",
}

// protectionOff is the scope a project writes for a kind of protection the
// API reports as off.
const protectionOff = "off"

// protected is what a project's deployment_protection says, kind by kind.
// The API does not report every kind in every answer: a kind it did not
// report is not known, and is never counted as off.
type protected struct {
	on          []string // "Vercel Authentication for …", per kind that is on
	off         []string // names of the kinds reported off
	notReported []string // names of the kinds the answer did not have
	// everywhere: a kind that is on covers every address, the production
	// domains among them.
	everywhere bool
	// open: Vercel Authentication and password protection are both
	// reported off, and no kind is reported on.
	open bool
}

func protectionOf(p facts.Fact) protected {
	var out protected
	scopes := map[string]string{}
	for _, entry := range listAttr(p, "deployment_protection") {
		kind, scope, _ := strings.Cut(unescape(entry), ":")
		scopes[kind] = scope
	}
	for _, k := range protectionKinds {
		scope, reported := scopes[k.key]
		switch {
		case !reported:
			out.notReported = append(out.notReported, k.name)
		case scope == protectionOff:
			out.off = append(out.off, k.name)
		default:
			words, ok := protectionScopes[scope]
			if !ok {
				words = "scope " + code(Escape(scope))
			}
			out.everywhere = out.everywhere || scope == "all"
			out.on = append(out.on, k.name+" for "+words)
		}
	}
	out.open = len(out.on) == 0 && scopes["vercel_authentication"] == protectionOff && scopes["password"] == protectionOff
	return out
}

// text writes what is known of a project's protection, and what is not.
func (p protected) text() string {
	var parts []string
	if len(p.on) > 0 {
		parts = append(parts, strings.Join(p.on, "; "))
	}
	if len(p.off) > 0 {
		parts = append(parts, "off: "+strings.Join(p.off, ", "))
	}
	if len(p.notReported) > 0 {
		parts = append(parts, "not reported by the API: "+strings.Join(p.notReported, ", "))
	}
	return strings.Join(parts, "; ")
}

// builtFrom says where a project's code is: the repository its own
// configuration names, with the branch and the directory, and whether that
// repository is among the scanned ones.
func builtFrom(p facts.Fact) string {
	repo := strAttr(p, "repository")
	if repo == "" {
		return "—"
	}
	s := code(repo)
	if provider := strAttr(p, "git_provider"); provider != "" {
		s += " (" + provider + ")"
	}
	if branch := strAttr(p, "production_branch"); branch != "" {
		s += ", production branch " + code(branch)
	}
	if dir := strAttr(p, "root_directory"); dir != "" {
		s += ", directory " + code(dir)
	}
	return s
}

// vercelGroups returns the projects by the team they are in, the teams in
// the order of their names. A team whose fact is missing (the token could
// not list teams) is named by its ID.
func vercelGroups(g *graph) (titles []string, groups map[string][]facts.Fact, teams map[string]facts.Fact) {
	groups, teams = map[string][]facts.Fact{}, map[string]facts.Fact{}
	title := map[string]string{} // region -> heading
	for _, t := range g.kind("vercel.team") {
		id := t.ID[strings.LastIndex(t.ID, "/")+1:]
		title[id] = "Team " + displayName(t)
		teams[title[id]] = t
		groups[title[id]] = nil
	}
	for _, p := range g.kind("vercel.project") {
		// A project read by itself has "<team ID>/<project ID>" for a region.
		team, _, _ := strings.Cut(unescape(p.Source.Region), "/")
		h, ok := title[team]
		if !ok {
			h = "Team " + code(Escape(team)) + " (the team itself was not read)"
		}
		groups[h] = append(groups[h], p)
	}
	for h := range groups {
		titles = append(titles, h)
	}
	sort.Strings(titles)
	return titles, groups, teams
}

// writeVercel renders the Vercel part of architecture.md: per team its
// projects, what each is configured to be and the domains assigned to it.
func writeVercel(b *strings.Builder, g *graph) {
	if len(g.kind("vercel.team"))+len(g.kind("vercel.project")) == 0 {
		return
	}
	b.WriteString("## Vercel\n\n" +
		"Projects hosted on Vercel, as each is configured. Deployments are not read: nothing here changes when one is made.\n\n")
	titles, groups, teams := vercelGroups(g)
	for _, title := range titles {
		fmt.Fprintf(b, "### %s\n\n", title)
		if t, ok := teams[title]; ok {
			line := "- Source: " + evidence(t)
			if n := strAttr(t, "team_name"); n != "" {
				line = "- " + n + " — " + evidence(t)
			}
			b.WriteString(line + "\n\n")
		}
		projects := groups[title]
		if len(projects) == 0 {
			b.WriteString("No project was read in this team.\n\n")
			continue
		}
		b.WriteString("| Project | Framework | Node.js | Domains | Repository | Deployment protection | Source |\n|---|---|---|---|---|---|---|\n")
		var notes []string
		for _, p := range projects {
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s |\n", mdEscape(displayName(p)), dash(vercelFramework(p)), dash(strAttr(p, "node_version")),
				readList(p, "domains"), mdEscape(builtFrom(p)), mdEscape(protectionOf(p).text()), evidence(p))
			var more []string
			if r := listAttr(p, "redirects"); len(r) > 0 {
				more = append(more, "redirects: "+codeList(r))
			}
			if d := listAttr(p, "branch_domains"); len(d) > 0 {
				more = append(more, "domains of a branch or an environment: "+codeList(d))
			}
			if d := listAttr(p, "unverified_domains"); len(d) > 0 {
				more = append(more, "added but not verified, so not in use for the project: "+codeList(d))
			}
			if r := listAttr(p, "function_regions"); len(r) > 0 {
				more = append(more, "functions run in "+codeList(r))
			}
			var records []string
			for _, src := range g.sources(p.ID, facts.EdgeExposes) {
				s := "DNS record **" + mdEscape(displayName(src)) + "**"
				if g.isInferred(src.ID, facts.EdgeExposes, p.ID) {
					s += " (inferred: it has the name of one of the project's domains and points at an IP address)"
				}
				records = append(records, s)
			}
			if len(records) > 0 {
				more = append(more, "reached through "+strings.Join(records, ", "))
			}
			for _, r := range g.targets(p.ID, facts.EdgeBuiltFrom) {
				if r.Kind != "code.repository" {
					continue
				}
				s := "built from the scanned repository **" + mdEscape(displayName(r)) + "**"
				if g.isInferred(p.ID, facts.EdgeBuiltFrom, r.ID) {
					s += " (inferred from its name)"
				}
				more = append(more, s+" ("+evidence(r)+")")
			}
			for _, u := range listAttr(p, "unread") {
				more = append(more, "not read: "+u)
			}
			if len(more) > 0 {
				notes = append(notes, fmt.Sprintf("- **%s**: %s", mdEscape(displayName(p)), strings.Join(more, "; ")))
			}
		}
		b.WriteString("\n")
		if len(notes) > 0 {
			b.WriteString(strings.Join(notes, "\n") + "\n\n")
		}
	}
	b.WriteString("\"Domains\" lists the verified domains assigned to the project for production at Vercel, the project's `vercel.app` address among them. " +
		"That is what Vercel answers for; whether a domain's DNS points at Vercel is known only where a DNS record that was read says so. " +
		"The API does not report every kind of deployment protection for every project: a kind it did not report is listed as such, and is not taken to be off. " +
		"The names of a project's environment variables are " + g.inFacts() + ", by the target they are set for; their values are never kept. Of a variable Vercel stores as plain text, the host names of the addresses in its value are matched to the load balancers, APIs, distributions and projects that were read (see Runtime dependencies), and only a fingerprint of each host name is kept; an encrypted or sensitive variable's value is never looked at.\n\n")
}

// hasVercel reports whether a snapshot says anything about Vercel.
func hasVercel(s *facts.Snapshot) bool {
	for _, f := range s.Facts {
		if strings.HasPrefix(f.Kind, "vercel.") {
			return true
		}
	}
	for _, c := range s.Coverage {
		if strings.HasPrefix(c.Kind, "vercel.") {
			return true
		}
	}
	return false
}

// vercelExposure renders the lines of the exposure review's "What the
// internet can reach" for Vercel projects, and reports the one finding
// there is a rule for: a project whose Vercel Authentication and password
// protection are both reported off, with no other kind reported on.
func vercelExposure(g *graph, add func(level, what string, f facts.Fact), reached func(f facts.Fact, how string)) string {
	var r strings.Builder
	for _, p := range g.kind("vercel.project") {
		prot := protectionOf(p)
		if value(p, "domains") == nil {
			fmt.Fprintf(&r, "- Vercel project **%s**: its domains were not read — %s\n", displayName(p), evidence(p))
		} else {
			at := append(append([]string{}, listAttr(p, "domains")...), listAttr(p, "branch_domains")...)
			line := fmt.Sprintf("- Vercel project **%s** is assigned the domains %s", displayName(p), orNone(codeEach(at)))
			switch {
			case value(p, "deployment_protection") == nil:
				line += "; its deployment protection was not reported"
			case prot.everywhere:
				line += "; visitors have to pass deployment protection at every address (" + prot.text() + ")"
			default:
				line += "; deployment protection: " + prot.text()
			}
			fmt.Fprintf(&r, "%s — %s\n", line, evidence(p))
			if len(at) > 0 {
				reached(p, "Vercel project with domains assigned")
			}
		}
		if prot.open {
			what := "Vercel project has neither Vercel Authentication nor password protection: its preview deployments and the generated addresses of its deployments answer anyone who has the address"
			if len(prot.notReported) > 0 {
				what += ", unless a protection the API did not report for it is on (" + strings.Join(prot.notReported, ", ") + ")"
			}
			add(levelLow, what, p)
		}
	}
	return r.String()
}

// vercelLinks returns the lines the system diagram draws for Vercel: the
// internet to every project that has a production domain assigned. The
// line from a DNS zone to a project comes from the record that points at it
// (cloudflareLinks). g must hold the snapshot as collected.
func vercelLinks(g *graph, drawn map[string]bool) []diagramLink {
	var links []diagramLink
	for _, p := range g.kind("vercel.project") {
		if drawn[p.ID] && len(listAttr(p, "domains")) > 0 {
			links = append(links, diagramLink{"internet", "-->", nodeID(p.ID)})
		}
	}
	return links
}

// vercelFrameworks are the frameworks Vercel names by an identifier, as
// each is written: the documents say "Next.js" where a repository's own
// framework is "Flask", not "nextjs". An identifier that is not here is
// shown as Vercel gives it.
var vercelFrameworks = map[string]string{
	"nextjs": "Next.js", "nuxtjs": "Nuxt", "remix": "Remix", "react-router": "React Router",
	"astro": "Astro", "gatsby": "Gatsby", "sveltekit": "SvelteKit", "sveltekit-1": "SvelteKit",
	"svelte": "Svelte", "vue": "Vue", "angular": "Angular", "vite": "Vite",
	"create-react-app": "Create React App", "solidstart": "SolidStart", "solidstart-1": "SolidStart",
	"tanstack-start": "TanStack Start", "docusaurus": "Docusaurus", "docusaurus-2": "Docusaurus",
	"vitepress": "VitePress", "hugo": "Hugo", "jekyll": "Jekyll", "eleventy": "Eleventy",
	"nitro": "Nitro", "hono": "Hono", "express": "Express", "nestjs": "NestJS", "fastify": "Fastify",
	"fastapi": "FastAPI", "flask": "Flask", "django": "Django", "storybook": "Storybook",
}

// vercelFramework is a project's framework as a reader is told of it.
func vercelFramework(p facts.Fact) string {
	id := strAttr(p, "framework")
	if name, ok := vercelFrameworks[id]; ok {
		return name
	}
	return id
}
