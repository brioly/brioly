package lifecycle

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/facts"
)

// What an address returns is used only when it is a table: the shape and
// every date are checked, and each failure says what was wrong.
func TestFetchAndParse(t *testing.T) {
	good := `{"updated":"2030-01-01","source":"https://example.test","products":{"nodejs":{"name":"Node.js","cycles":[{"cycle":"22","eol":"2031-04-30","extended":""},{"cycle":"23","eol":"","extended":""},{"cycle":"18","eol":"ended","extended":""}]}}}`
	body, status := good, http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer srv.Close()

	table, err := Fetch(context.Background(), srv.URL)
	if err != nil || table.Updated != "2030-01-01" || table.Products["nodejs"].Cycles[0].EOL != "2031-04-30" {
		t.Fatalf("fetch: %+v %v", table, err)
	}
	for name, c := range map[string]struct {
		body   string
		status int
		want   string
	}{
		"not found":      {good, http.StatusNotFound, "answered 404"},
		"not JSON":       {"<html>", http.StatusOK, "not a table of dates"},
		"no update day":  {`{"products":{"a":{"name":"A","cycles":[{"cycle":"1"}]}}}`, http.StatusOK, "no day it was updated"},
		"no products":    {`{"updated":"2030-01-01","products":{}}`, http.StatusOK, "no products"},
		"a bad date":     {`{"updated":"2030-01-01","products":{"a":{"name":"A","cycles":[{"cycle":"1","eol":"soon"}]}}}`, http.StatusOK, `"soon" of a 1 is not a day`},
		"an empty cycle": {`{"updated":"2030-01-01","products":{"a":{"name":"A","cycles":[]}}}`, http.StatusOK, "no name or no versions"},
	} {
		body, status = c.body, c.status
		if _, err := Fetch(context.Background(), srv.URL); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), srv.URL) {
			t.Errorf("%s: %v", name, err)
		}
	}
	srv.Close()
	if _, err := Fetch(context.Background(), srv.URL); err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Errorf("unreachable: %v", err)
	}
	t.Setenv(URLEnv, "")
	if URL() != DefaultURL {
		t.Errorf("default address = %s", URL())
	}
	t.Setenv(URLEnv, srv.URL)
	if URL() != srv.URL {
		t.Errorf("address from the environment = %s", URL())
	}
}

func TestBaseImage(t *testing.T) {
	for ref, want := range map[string][2]string{
		"node:22-alpine":                            {"nodejs", "22"},
		"python:3.12.4-slim":                        {"python", "3.12.4"},
		"public.ecr.aws/docker/library/golang:1.23": {"go", "1.23"},
		"docker.io/library/nginx":                   {"nginx", ""},
		"node:lts":                                  {"nodejs", ""},
		"acme/node:22":                              {"", ""},
		"registry.example:5000/library/redis:7.2@sha256:abc": {"redis", "7.2"},
		"gcr.io/distroless/static":                           {"", ""},
	} {
		if p, v := baseImage(ref); p != want[0] || v != want[1] {
			t.Errorf("%s = (%q, %q), want %v", ref, p, v, want)
		}
	}
}

// Versions are matched against a fixed table and rated against the time of
// the scan, so the same snapshot always gives the same answer.
func TestFindRatesVersionsAsOfTheScan(t *testing.T) {
	table := &Table{Updated: "2030-01-01", Products: map[string]Product{
		"amazon-eks":            {Name: "Amazon EKS", Cycles: []Cycle{{Cycle: "1.30", EOL: "2030-03-01", Extended: "2031-03-01"}, {Cycle: "1.28", EOL: "2029-06-01"}}},
		"aws-lambda":            {Name: "AWS Lambda runtime", Cycles: []Cycle{{Cycle: "python3.13", EOL: "2032-01-01"}}},
		"amazon-rds-mysql":      {Name: "Amazon RDS for MySQL", Cycles: []Cycle{{Cycle: "8.0.44", EOL: "2030-07-31"}, {Cycle: "8.0.45", EOL: "2030-07-31"}, {Cycle: "8.4.1", EOL: "2033-01-01"}, {Cycle: "8.4.2", EOL: "2034-01-01"}}},
		"amazon-aurora-mysql":   {Name: "Amazon Aurora MySQL", Cycles: []Cycle{{Cycle: "3", EOL: "2032-04-30"}}},
		"nodejs":                {Name: "Node.js", Cycles: []Cycle{{Cycle: "22", EOL: ""}}},
		"nextjs":                {Name: "Next.js", Cycles: []Cycle{{Cycle: "14", EOL: "ended"}}},
		"amazon-rds-postgresql": {Name: "Amazon RDS for PostgreSQL", Cycles: []Cycle{{Cycle: "16", EOL: "2033-01-01"}}},
	}}
	fact := func(id, kind, name string, attrs, details map[string]any) facts.Fact {
		return facts.Fact{ID: id, Kind: kind, Name: name, Attributes: attrs, Details: details}
	}
	s := &facts.Snapshot{Facts: []facts.Fact{
		fact("eks-new", "aws.eks.cluster", "new", map[string]any{"version": "1.30"}, nil),
		fact("eks-old", "aws.eks.cluster", "old", map[string]any{"version": "1.28"}, nil),
		fact("eks-odd", "aws.eks.cluster", "odd", map[string]any{"version": "1.12"}, nil),
		fact("fn", "aws.lambda.function", "fn", map[string]any{"runtime": "python3.13"}, nil),
		fact("fn-image", "aws.lambda.function", "img", map[string]any{"package_type": "Image"}, nil),
		fact("mysql80", "aws.rds.instance", "a", map[string]any{"engine": "mysql", "engine_major": "8.0"}, map[string]any{"engine_version": "8.0.39"}),
		fact("mysql84", "aws.rds.instance", "b", map[string]any{"engine": "mysql", "engine_major": "8.4"}, map[string]any{"engine_version": "8.4.0"}),
		fact("aurora", "aws.rds.cluster", "c", map[string]any{"engine": "aurora-mysql", "engine_major": "8.0"}, map[string]any{"engine_version": "8.0.mysql_aurora.3.05.2"}),
		fact("member", "aws.rds.instance", "c-1", map[string]any{"engine": "aurora-mysql", "engine_major": "8.0", "cluster_id": "c"}, nil),
		fact("pg", "aws.rds.instance", "d", map[string]any{"engine": "postgres", "engine_major": "16"}, nil),
		fact("oracle", "aws.rds.instance", "e", map[string]any{"engine": "oracle-ee", "engine_major": "19"}, nil),
		fact("docker", "code.dockerfile", "Dockerfile", map[string]any{"final_base_image": "node"}, map[string]any{"final_base_image_version": "22.11.0"}),
		fact("untagged", "code.dockerfile", "Dockerfile", map[string]any{"final_base_image": "node"}, nil),
		fact("staged", "code.dockerfile", "Dockerfile", map[string]any{"final_base_image": "stage:build"}, nil),
		fact("own", "code.dockerfile", "Dockerfile", map[string]any{"final_base_image": "acme/base"}, map[string]any{"final_base_image_version": "3"}),
		fact("scratch", "code.dockerfile", "Dockerfile", map[string]any{"final_base_image": "scratch"}, nil),
		fact("next", "code.dependency", "next", map[string]any{"ecosystem": "npm", "major": "14", "dev": false}, nil),
		fact("jest", "code.dependency", "jest", map[string]any{"ecosystem": "npm", "major": "29", "dev": true}, nil),
		fact("lodash", "code.dependency", "lodash", map[string]any{"ecosystem": "npm", "major": "4", "dev": false}, nil),
		fact("vercel22", "vercel.project", "web", map[string]any{"node_version": "22.x", "framework": "nextjs"}, nil),
		fact("vercel16", "vercel.project", "old", map[string]any{"node_version": "16.x"}, nil),
		fact("vercel-unread", "vercel.project", "bare", map[string]any{"framework": "nextjs"}, nil),
	}}
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	got := map[string]Item{}
	var order []string
	for _, it := range Find(s, at, table) {
		got[it.FactID] = it
		order = append(order, it.FactID)
	}
	for id, want := range map[string]string{
		"eks-old": Ended, "next": Ended, "eks-new": EndsSoon, "mysql80": Supported, "aurora": Supported, "pg": Supported, "fn": Supported,
		"docker": NoEndDate, "eks-odd": Unknown, "mysql84": Unknown, "oracle": Unknown, "own": Unknown, "untagged": Unknown,
		"vercel22": NoEndDate, "vercel16": Unknown,
	} {
		if got[id].State != want {
			t.Errorf("%s: %s, want %s (%+v)", id, got[id].State, want, got[id])
		}
	}
	// Things without a version, members of a cluster, dev and unknown
	// dependencies are not listed.
	for _, id := range []string{"fn-image", "member", "scratch", "staged", "jest", "lodash", "vercel-unread"} {
		if _, ok := got[id]; ok {
			t.Errorf("%s is listed: %+v", id, got[id])
		}
	}
	if got["docker"].Version != "node:22.11.0" || got["docker"].Cycle != "22" || got["eks-new"].Extended != "2031-03-01" || got["mysql80"].EOL != "2030-07-31" || got["aurora"].Cycle != "3" || got["oracle"].Product != "" {
		t.Errorf("details: %+v %+v %+v %+v", got["eks-new"], got["mysql80"], got["aurora"], got["oracle"])
	}
	// A Vercel project's Node.js line is looked up as Node.js; a line the
	// table does not have is not known, and the framework, which Vercel
	// gives no version of, is not listed at all.
	if v := got["vercel22"]; v.What != "Vercel project" || v.Version != "Node.js 22.x" || v.Cycle != "22" || v.Product != "Node.js" || got["vercel16"].Product != "Node.js" || got["vercel16"].Cycle != "" {
		t.Errorf("vercel: %+v %+v", v, got["vercel16"])
	}
	// What ended comes first, then what ends soon.
	if len(order) < 3 || got[order[0]].State != Ended || got[order[1]].State != Ended || order[2] != "eks-new" {
		t.Errorf("order: %v", order)
	}
	// A later scan of the same system rates the same versions differently.
	later := Find(s, time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC), table)
	for _, it := range later {
		if it.FactID == "eks-new" && it.State != Ended {
			t.Errorf("five months later: %+v", it)
		}
	}
}
