package render

import (
	"strings"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/facts"
)

// The exposure review lists DynamoDB tables under Data stores with what
// their settings say, says that who reaches a table was not read, and
// makes no finding about one. A snapshot without tables reads as before.
func TestExposureListsTablesWithoutJudgingThem(t *testing.T) {
	now := time.Unix(0, 0)
	src := facts.Source{Connector: "aws", Scope: "1", Region: "r"}
	mk := func(id, kind string, attrs map[string]any) facts.Fact {
		f := facts.NewObserved("aws:"+id, kind, id, src, facts.SourceRef{Type: facts.RefARN, Value: "arn:" + id}, now)
		for k, v := range attrs {
			f.Attributes[k] = v
		}
		return f
	}
	db := mk("orders", "aws.rds.instance", map[string]any{"engine": "postgres", "publicly_accessible": false, "storage_encrypted": true, "multi_az": true})
	review := func(fs ...facts.Fact) (string, *exposureReview) {
		s := &facts.Snapshot{Facts: fs}
		if err := s.Finalize(); err != nil {
			t.Fatal(err)
		}
		return reviewExposure(newGraph(s), s)
	}
	before, _ := review(db)
	doc, r := review(db,
		mk("carts", "aws.dynamodb.table", map[string]any{"encryption": "aws_owned_key", "deletion_protection": false, "stream": "", "replica_regions": []string{}}),
		mk("events", "aws.dynamodb.table", map[string]any{"encryption": "KMS", "deletion_protection": true, "stream": "NEW_IMAGE", "replica_regions": []string{"s", "t"}}),
		mk("hidden", "aws.dynamodb.table", map[string]any{"unread": []string{"description"}}))
	for _, want := range []string{
		"## Data stores\n\n| Database | Engine | Public address | Encrypted | Multi-AZ | Source |",
		"### DynamoDB tables\n\nA table has no address in a network",
		"brioly reads neither, so this review does not say who can reach a table",
		"| carts | AWS owned key | no | — | — | `arn:carts` |",
		"| events | KMS key | yes | NEW_IMAGE | s, t | `arn:events` |",
		"| hidden (not fully read) | not read | not read | not read | not read | `arn:hidden` |",
		"- DynamoDB: who may read or write a table (IAM policies and the table's resource policy are not read)",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the review lacks %q\n%s", want, doc)
		}
	}
	for _, f := range r.findings {
		if f.fact.Kind == "aws.dynamodb.table" {
			t.Errorf("a finding about a table: %s", f.what)
		}
	}
	if strings.Contains(before, "DynamoDB") {
		t.Errorf("a review of an account without tables speaks of DynamoDB:\n%s", before)
	}
	// Tables alone still get the section.
	only, _ := review(mk("carts", "aws.dynamodb.table", map[string]any{"encryption": "aws_owned_key"}))
	if !strings.Contains(only, "## Data stores\n\n### DynamoDB tables\n") {
		t.Errorf("tables without a database:\n%s", only)
	}
}
