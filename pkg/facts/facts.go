// Package facts defines the brioly fact model (schema v0): the Facts, Edges and
// Snapshots that every collector produces and every document is rendered from.
//
// See docs/design/fact-schema-v0.md for the design rationale.
package facts

import "time"

// SchemaVersion is written into every Fact, Edge and Snapshot.
const SchemaVersion = "v1"

// Derivation types.
const (
	Observed = "observed" // collected directly from a source
	Inferred = "inferred" // produced by the enrich step (LLM) from other facts
)

// Source reference types.
const (
	RefARN  = "arn"
	RefFile = "file"
	RefURL  = "url"
	// RefKubernetes points at an object in a cluster: cluster/namespace/Kind/name.
	RefKubernetes = "kubernetes"
	// RefCloudflare points at something in a Cloudflare account, by name:
	// zones/example.com/dns_records/CNAME/api.example.com.
	RefCloudflare = "cloudflare"
	// RefVercel points at something in a Vercel account, by name:
	// projects/web.
	RefVercel = "vercel"
)

// Coverage statuses. Only CoverageComplete allows a missing fact to be treated
// as deleted when diffing snapshots.
const (
	CoverageComplete = "complete"
	CoveragePartial  = "partial"
	CoverageDenied   = "denied"
	CoverageError    = "error"
	CoverageSkipped  = "skipped"
)

// AnyRegion is the Region of a coverage entry that speaks for every region
// of its connector and scope. A collector whose regions are found by
// listing (the zones of a DNS provider) uses it when the listing itself
// failed: it cannot name the regions it did not read. Such an entry is
// never complete.
const AnyRegion = "*"

// Values of Fact.Stale.
const (
	StaleNotRead = "not_read"
	StalePartly  = "partly_read"
)

// Fact is one thing brioly knows about: a resource, a file, a dependency, or
// an inferred component.
type Fact struct {
	SchemaVersion string    `json:"schema_version"`
	ID            string    `json:"id"`
	Kind          string    `json:"kind"`
	Name          string    `json:"name,omitempty"`
	Source        Source    `json:"source"`
	Ref           SourceRef `json:"source_ref"`
	// Attributes are structural: a change is a change event. Details only
	// fill table cells. Volatile is live state. Collectors may put every
	// value into Attributes or Volatile; Finalize moves each value to the
	// tier its kind declares (see kinds.go).
	Attributes map[string]any `json:"attributes"`
	Details    map[string]any `json:"details,omitempty"`
	Volatile   map[string]any `json:"volatile,omitempty"`
	// Labels are the allow-listed tags; other tags are in Details["tags"].
	Labels         map[string]string `json:"labels,omitempty"`
	Derivation     Derivation        `json:"derivation"`
	ObservedAt     time.Time         `json:"observed_at"`
	StructuralHash string            `json:"structural_hash"`
	DetailHash     string            `json:"detail_hash"`
	// Stale marks a fact that this scan could not read (see CarryForward):
	// StaleNotRead when all of it is what an earlier scan saw, StalePartly
	// when this scan read it but some values are from an earlier one. It
	// is not part of either hash.
	Stale string `json:"stale,omitempty"`
}

// Component is a logical part of the system: a workload, a data store, an
// entry point. Its identity comes from one anchor fact, so members can come
// and go without changing the ID.
type Component struct {
	ID      string   `json:"id"`
	Anchor  string   `json:"anchor"`
	Name    string   `json:"name"`
	Role    string   `json:"role"`
	Owner   string   `json:"owner,omitempty"`
	Members []string `json:"members"`
	// Summary is written by the enrich step; it is not part of Hash.
	Summary string `json:"summary,omitempty"`
	// Hash covers the member IDs and their structural hashes.
	Hash string `json:"hash"`
}

// Annotation is a note written by a person about a component or a fact.
type Annotation struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	// TargetName is set for a note whose component was not found in this
	// scan, so the note can still be shown with a name.
	TargetName string `json:"target_name,omitempty"`
	Body       string `json:"body"`
	Author     string `json:"author,omitempty"`
}

// Source says where a fact was collected.
type Source struct {
	Connector string `json:"connector"`        // "aws" | "github" | "local_repo" | "brioly"
	Scope     string `json:"scope"`            // AWS account ID, repo name, ...
	Region    string `json:"region,omitempty"` // AWS region; empty for global services
}

// SourceRef is the evidence link shown next to every statement in a document.
type SourceRef struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	LineStart int    `json:"line_start,omitempty"`
	LineEnd   int    `json:"line_end,omitempty"`
	Commit    string `json:"commit,omitempty"`
}

// Derivation records whether a fact or edge was observed or inferred.
type Derivation struct {
	Type     string   `json:"type"`
	Evidence []string `json:"evidence,omitempty"`
	Producer string   `json:"producer,omitempty"`
}

// Edge is a relationship between two facts.
type Edge struct {
	SchemaVersion string     `json:"schema_version"`
	ID            string     `json:"id"`
	Type          string     `json:"type"`
	From          string     `json:"from"`
	To            string     `json:"to"`
	Derivation    Derivation `json:"derivation"`
	Ref           *SourceRef `json:"source_ref,omitempty"`
	Hash          string     `json:"hash"`
	// Stale marks an edge kept from an earlier scan (see CarryForward).
	Stale bool `json:"stale,omitempty"`
}

// Edge types (schema v0).
const (
	EdgeContains   = "contains"
	EdgeAttachedTo = "attached_to"
	EdgeRoutesTo   = "routes_to"
	EdgeDependsOn  = "depends_on"
	EdgeExposes    = "exposes"
	EdgeDefines    = "defines"
	EdgeBuiltFrom  = "built_from"
	EdgeDeploys    = "deploys"
	EdgeUses       = "uses"
	// EdgeRunsOn links a workload to the platform (a cluster) it runs on.
	EdgeRunsOn = "runs_on"
)

// DetailNotGiven is the Detail of a coverage entry that is not complete
// for one reason only: the source's credential was not given the place
// (a Cloudflare API token made for some zones is refused everything in
// the account's other zones). The status is the refusal as it is, so that
// nothing in such a place counts as deleted and what was read of it before
// is kept; documents list these apart from what failed.
const DetailNotGiven = "not given to the token"

// Coverage records what a collector managed to read for one
// (connector, scope, region, kind). Missing facts are only "deleted" when
// the matching coverage is complete.
type Coverage struct {
	Connector string `json:"connector"`
	Scope     string `json:"scope"`
	Region    string `json:"region,omitempty"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	// Outside names what was listed and left out on purpose, because all
	// it serves is in places the credential was not given (a Cloudflare
	// Worker, Pages project or Tunnel whose host names are all in zones
	// outside the token). No
	// fact is kept of these; documents name them as out of scope.
	Outside []string `json:"outside,omitempty"`
}

// NewObserved returns an observed fact with the schema version set and empty
// maps initialised.
func NewObserved(id, kind, name string, src Source, ref SourceRef, observedAt time.Time) Fact {
	return Fact{
		SchemaVersion: SchemaVersion,
		ID:            id,
		Kind:          kind,
		Name:          name,
		Source:        src,
		Ref:           ref,
		Attributes:    map[string]any{},
		Derivation:    Derivation{Type: Observed},
		ObservedAt:    observedAt.UTC(),
	}
}

// NewEdge returns an edge with a deterministic ID.
func NewEdge(edgeType, from, to string, d Derivation, ref *SourceRef) Edge {
	return Edge{
		SchemaVersion: SchemaVersion,
		ID:            EdgeID(from, edgeType, to),
		Type:          edgeType,
		From:          from,
		To:            to,
		Derivation:    d,
		Ref:           ref,
	}
}
