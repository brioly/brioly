package render

import (
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/components"
	"github.com/brioly/brioly/pkg/facts"
)

func wordingSnapshot(t *testing.T) *facts.Snapshot {
	t.Helper()
	now := time.Unix(0, 0)
	mk := func(connector, id, kind, name string, attrs map[string]any) facts.Fact {
		f := facts.NewObserved(id, kind, name, facts.Source{Connector: connector, Scope: "1", Region: "r"}, facts.SourceRef{Type: facts.RefARN, Value: id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	contains := func(from, to string) facts.Edge {
		return facts.NewEdge(facts.EdgeContains, from, to, facts.Derivation{Type: facts.Observed}, nil)
	}
	s := &facts.Snapshot{Facts: []facts.Fact{
		mk("code", "gh:shop", "code.repository", "shop", map[string]any{"primary_language": "HCL", "languages": map[string]int{"HCL": 70, "Python": 30}}),
		mk("code", "gh:shop:tf:1", "iac.terraform.resource", "a", map[string]any{"resource_type": "aws_eks_cluster"}),
		mk("code", "gh:shop:tf:2", "iac.terraform.resource", "b", map[string]any{"resource_type": "aws_eks_node_group"}),
		mk("code", "gh:shop:tf:3", "iac.terraform.resource", "c", map[string]any{"resource_type": "aws_sqs_queue"}),
		mk("aws", "aws:fn", "aws.lambda.function", "orders", map[string]any{"runtime": "python3.13"}),
		mk("aws", "aws:db", "aws.rds.instance", "orders", map[string]any{"engine": "postgres", "multi_az": false, "storage_encrypted": true, "publicly_accessible": false}),
		mk("aws", "aws:zone", "aws.route53.hosted_zone", "example.com", nil),
		mk("aws", "aws:mx", "aws.route53.record", "example.com", map[string]any{"record_type": "MX"}),
		mk("aws", "aws:sg", "aws.ec2.security_group", "web", map[string]any{"ingress": []string{"tcp:80:0.0.0.0/0", "tcp:443:0.0.0.0/0", "tcp:443:::/0"}}),
	}, Edges: []facts.Edge{contains("gh:shop", "gh:shop:tf:1"), contains("gh:shop", "gh:shop:tf:2"), contains("gh:shop", "gh:shop:tf:3"), contains("aws:zone", "aws:mx")}}
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	components.Build(s, nil)
	if err := s.Finalize(); err != nil {
		t.Fatal(err)
	}
	return s
}

// What the review of the generated documents found: each is said once
// here, as the document now reads.
func TestWordingOfTheGeneratedDocuments(t *testing.T) {
	s := wordingSnapshot(t)
	files, err := Files(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	arch, stack, exposure := string(files[ArchitectureFile]), string(files[TechStackFile]), string(files[ExposureFile])

	for _, c := range []struct{ doc, name, want string }{
		// A repository's languages are a detail, and were not found among
		// its structural attributes.
		{stack, "tech-stack.md", "- Languages: HCL ~70%, Python ~30%"},
		// Terraform: what is declared by service, the long list folded.
		{stack, "tech-stack.md", "- 3 resources declared, by provider and service: aws_eks × 2, aws_sqs × 1"},
		{stack, "tech-stack.md", "<details><summary>Resource types (3)</summary>\n\n`aws_eks_cluster` × 1, `aws_eks_node_group` × 1, `aws_sqs_queue` × 1\n\n</details>"},
		// One way to write a yes or a no in every table.
		{arch, "architecture.md", "| orders | postgres  | no | yes | no |"},
		{exposure, "internet-exposure.md", "| orders | postgres | no | yes | no |"},
		// Two components of one name are told apart.
		{arch, "architecture.md", "| orders (Lambda function) | workload |"},
		{arch, "architecture.md", "| orders (database instance) | data_store |"},
		// A finding about a rule says which port.
		{exposure, "internet-exposure.md", "| Low | Security group open to the internet on a web port (80) | web |"},
		{exposure, "internet-exposure.md", "| Low | Security group open to the internet on a web port (443) | web |"},
	} {
		if !strings.Contains(c.doc, c.want) {
			t.Errorf("%s lacks %q\n%s", c.name, c.want, c.doc)
		}
	}
	// The rule for IPv4 and the one for IPv6 on one port are one finding.
	if n := strings.Count(exposure, "on a web port (443) | web |"); n != 1 {
		t.Errorf("the finding about port 443 is listed %d times", n)
	}
	if strings.Contains(arch+exposure, "| false |") || strings.Contains(arch+exposure, "| true |") {
		t.Error("a table says true or false where the others say yes or no")
	}

	// Written as files, the documents point to the components file and to
	// facts.json; shown by a service, they do not: neither is there.
	if !strings.Contains(arch, "in the components file") || !strings.Contains(arch, "is in facts.json") {
		t.Errorf("the files do not point to the components file and facts.json:\n%s", arch)
	}
	hosted, err := Files(s, nil, Hosted())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range hosted {
		if name == FactsFile || name == DiagramFile {
			continue
		}
		if strings.Contains(string(body), "components file") || strings.Contains(string(body), "facts.json") {
			t.Errorf("hosted %s points to a file its reader does not have:\n%s", name, body)
		}
	}
	if h := string(hosted[ArchitectureFile]); !strings.Contains(h, "made again at every sync") || !strings.Contains(h, "is collected, and not shown in this document") {
		t.Errorf("hosted architecture.md:\n%s", h)
	}
}
