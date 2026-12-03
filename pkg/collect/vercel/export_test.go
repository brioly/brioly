package vercel

// Limits lowers the limits of a scan for a test and returns what restores
// them.
func Limits(teams, projects, domains, envKeys int) (restore func()) {
	t, p, d, e := maxTeams, maxProjects, maxDomains, maxEnvKeys
	maxTeams, maxProjects, maxDomains, maxEnvKeys = teams, projects, domains, envKeys
	return func() { maxTeams, maxProjects, maxDomains, maxEnvKeys = t, p, d, e }
}

// HostRefs is hostRefs, for a test.
func HostRefs(name, value string) []string { return hostRefs(name, value) }
