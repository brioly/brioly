package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// generate reads Vercel with the token brioly.yaml refers to, writes the
// projects into the documents, and keeps neither the token nor the value of
// a variable anywhere. When the token stops working, the scan still ends
// and what was read before stays in the documents, marked.
func TestGenerateReadsVercel(t *testing.T) {
	const token, value = "made-up-vercel-token-123456", "PLANTED-VARIABLE-VALUE"
	t.Setenv("HOME", t.TempDir())
	var revoked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method != http.MethodGet:
			t.Errorf("a %s request was sent", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
		case revoked.Load() || r.Header.Get("Authorization") != "Bearer "+token:
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":{"code":"forbidden","message":"Not authorized","invalidToken":true}}`))
		case r.URL.Path == "/v2/teams":
			w.Write([]byte(`{"teams":[{"id":"team_0001","slug":"acme","name":"Acme Inc"}],"pagination":{"count":1,"next":null,"prev":null}}`))
		case r.URL.Path == "/v10/projects" && r.URL.Query().Get("teamId") == "team_0001":
			w.Write([]byte(`{"projects":[{"id":"prj_0001","name":"web","accountId":"team_0001","framework":"nextjs","nodeVersion":"22.x",
				"ssoProtection":{"deploymentType":"all_except_custom_domains"},"passwordProtection":null,
				"env":[{"key":"DATABASE_URL","target":["production"],"type":"encrypted","value":"` + value + `"}],
				"latestDeployments":[{"id":"dpl_1","url":"web-abc123.vercel.app"}]}],"pagination":{"count":1,"next":null}}`))
		case r.URL.Path == "/v9/projects/prj_0001/domains":
			w.Write([]byte(`{"domains":[{"name":"www.example.com","verified":true}],"pagination":{"count":1,"next":null,"prev":null}}`))
		default:
			t.Errorf("an unexpected request was sent: %s", r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("VERCEL_TOKEN", token)
	t.Setenv(vercelURLEnv, srv.URL)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "brioly.yaml")
	if err := os.WriteFile(cfg, []byte("sources:\n  vercel:\n    api_token: ${VERCEL_TOKEN}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		t.Helper()
		body, err := os.ReadFile(filepath.Join(dir, "brioly-docs", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	everything := func(output string) string {
		return output + read("architecture.md") + read("tech-stack.md") + read("version-support.md") + read("internet-exposure.md") + read("diagrams/system.mmd") + read("facts.json")
	}

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"generate", "-c", cfg}, &stdout, &stderr); err != nil {
		t.Fatalf("generate failed: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "reading Vercel from the address in "+vercelURLEnv) {
		t.Errorf("no note that the address was replaced: %s", stderr.String())
	}
	arch := read("architecture.md")
	for _, want := range []string{"## Vercel", "### Team acme", "| web | nextjs | 22.x | `www.example.com` |", "Vercel Authentication for every address except the production domains"} {
		if !strings.Contains(arch, want) {
			t.Errorf("architecture.md lacks %q:\n%s", want, arch)
		}
	}
	if !strings.Contains(read("facts.json"), "DATABASE_URL") {
		t.Error("the name of the variable is not in facts.json")
	}
	all := everything(stdout.String() + stderr.String())
	for _, never := range []string{token, value, "dpl_1", "web-abc123"} {
		if strings.Contains(all, never) {
			t.Errorf("%q is in the output or in a document", never)
		}
	}

	// The token is deleted at Vercel: the scan ends, says so, and keeps
	// what it knew.
	revoked.Store(true)
	stdout.Reset()
	stderr.Reset()
	if err := run(context.Background(), []string{"generate", "-c", cfg}, &stdout, &stderr); err != nil {
		t.Fatalf("generate with a token that stopped working: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning: Vercel: vercel.team was not read in full (denied)") || !strings.Contains(stderr.String(), "the API says the token is not valid") {
		t.Errorf("stderr: %s", stderr.String())
	}
	arch = read("architecture.md")
	if !strings.Contains(arch, "| web (not read in this scan) | nextjs |") || !strings.Contains(arch, "**Incomplete scan.**") {
		t.Errorf("architecture.md after the token stopped working:\n%s", arch)
	}
	if all := everything(stdout.String() + stderr.String()); strings.Contains(all, token) || strings.Contains(all, value) {
		t.Error("the token or the value is in the output or in a document")
	}
}
