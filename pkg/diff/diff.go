// Package diff compares two snapshots and reports what changed as events
// with a severity. Severity comes from fixed rules, never from an LLM, so
// the same change always gets the same severity.
//
// See docs/design/fact-schema-v1.md, sections 4 and 5.
package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/brioly/brioly/pkg/facts"
	"github.com/brioly/brioly/pkg/render"
)

// Severities, from most to least important.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
	Info   = "info"
)

var severityRank = map[string]int{High: 0, Medium: 1, Low: 2, Info: 3}

// Event types.
const (
	FactAdded         = "fact_added"
	FactRemoved       = "fact_removed"
	StructuralChanged = "structural_changed"
	DetailChanged     = "detail_changed"
	EdgeAdded         = "edge_added"
	EdgeRemoved       = "edge_removed"
	ComponentAdded    = "component_added"
	ComponentRemoved  = "component_removed"
	MembershipChanged = "membership_changed"
	CoverageChanged   = "coverage_changed"
	// CoverageRestored: a list that was not read in full before is read in
	// full now. Without it a reader of the changes sees a list stop being
	// read and never sees that it is read again.
	CoverageRestored = "coverage_restored"
	AnnotationStale  = "annotation_stale"
)

// Change is one attribute's before and after value.
type Change struct {
	Attribute string `json:"attribute"`
	Before    any    `json:"before,omitempty"`
	After     any    `json:"after,omitempty"`
	// BeforeName and AfterName name the fact when Before or After is a
	// fact's identifier (a member that left or joined a component): an
	// identifier is made for comparing, not for reading.
	BeforeName string `json:"before_name,omitempty"`
	AfterName  string `json:"after_name,omitempty"`
}

// Event is one thing that changed between two snapshots.
type Event struct {
	ID          string   `json:"id"`
	Type        string   `json:"type"`
	Severity    string   `json:"severity"`
	RuleID      string   `json:"rule_id"`
	Subject     string   `json:"subject"` // fact, edge or component ID
	Kind        string   `json:"kind,omitempty"`
	Name        string   `json:"name,omitempty"`
	ComponentID string   `json:"component_id,omitempty"`
	Changes     []Change `json:"changes,omitempty"`
}

// Result is the outcome of comparing two snapshots.
type Result struct {
	// Rebaselined is true when the snapshots were classified differently
	// (schema or label allowlist changed, the components file was
	// restructured, or the kind registry changed in a way that is not
	// recorded). Their hashes are not comparable, so no events are reported.
	Rebaselined bool `json:"rebaselined"`
	// NotCompared says what was left out of the comparison because the
	// kind registry changed between the snapshots (facts.RegistryChanges):
	// one note per version, each completing "brioly changed how it reads
	// …". Everything else was compared.
	NotCompared []string `json:"not_compared,omitempty"`
	// Reclassified lists the facts that are written differently in the two
	// snapshots only in what was left out: the same thing, not a change.
	Reclassified []string `json:"reclassified,omitempty"`
	Events       []Event  `json:"events"`
}

// Counts returns the number of events per severity.
func (r Result) Counts() map[string]int {
	out := map[string]int{}
	for _, e := range r.Events {
		out[e.Severity]++
	}
	return out
}

// Compare reports what changed from old to new. Both must be finalized.
func Compare(old, new *facts.Snapshot) Result {
	m, ok := across(old.BaselineKey, new.BaselineKey)
	if !ok {
		return Result{Rebaselined: true}
	}
	d := &differ{old: index(old), new: index(new), stability: map[string]bool{}, mask: m}
	d.coverage()
	d.facts()
	d.edges()
	d.components()
	for i := range d.events {
		e := &d.events[i]
		// Of a change, what it is: not the names given for reading it.
		var changes []string
		for _, c := range e.Changes {
			changes = append(changes, fmt.Sprintf("{%s %v %v}", c.Attribute, c.Before, c.After))
		}
		sum := sha256.Sum256([]byte(e.Type + "\x00" + e.Subject + "\x00" + e.RuleID + "\x00[" + strings.Join(changes, " ") + "]"))
		e.ID = "evt_" + hex.EncodeToString(sum[:6])
	}
	sort.SliceStable(d.events, func(i, j int) bool {
		a, b := d.events[i], d.events[j]
		if severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] < severityRank[b.Severity]
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Subject < b.Subject
	})
	res := Result{Events: d.events}
	if m != nil {
		res.NotCompared = m.notes
		res.Reclassified = facts.SortedStrings(d.reclassified)
	}
	return res
}

// mask is what a comparison leaves out because the kind registry changed
// between the two snapshots.
type mask struct {
	kinds, attributes, producers, members map[string]bool
	grouping                              bool
	notes                                 []string
}

func (m *mask) kind(k string) bool { return m != nil && m.kinds[k] }

func (m *mask) attribute(kind, attr string) bool { return m != nil && m.attributes[kind+"."+attr] }

// partly reports whether some attribute of the kind is left out.
func (m *mask) partly(kind string) bool {
	if m == nil {
		return false
	}
	for a := range m.attributes {
		if strings.HasPrefix(a, kind+".") {
			return true
		}
	}
	return false
}

// across says whether two baseline keys can be compared, and what a
// comparison has to leave out (nil: nothing).
//
// A key is "schema:registry version:label allowlist:components file key",
// and a snapshot put together from stored ones of different keys has them
// all, joined by "+" (scan.Combine). Everything but the registry version
// must be the same. Where the versions differ, every version between them
// must say what it changed (facts.RegistryChanges): what they changed is
// left out. Keys with the same number of parts are compared part by part
// (the scan of one origin moved on, the other did not); otherwise from the
// lowest version of either to the highest.
func across(old, new string) (*mask, bool) {
	if old == new {
		return nil, true
	}
	type key struct {
		version int
		rest    string
	}
	parse := func(k string) ([]key, bool) {
		var out []key
		for _, part := range strings.Split(k, "+") {
			p := strings.SplitN(part, ":", 3)
			if len(p) < 3 {
				return nil, false
			}
			v, err := strconv.Atoi(p[1])
			if err != nil {
				return nil, false
			}
			out = append(out, key{v, p[0] + ":" + p[2]})
		}
		return out, true
	}
	o, ok1 := parse(old)
	n, ok2 := parse(new)
	if !ok1 || !ok2 {
		return nil, false
	}
	for _, k := range append(append([]key{}, o...), n...) {
		if k.rest != o[0].rest {
			return nil, false
		}
	}
	crossed := map[int]bool{}
	span := func(a, b int) {
		if a > b {
			a, b = b, a
		}
		for v := a + 1; v <= b; v++ {
			crossed[v] = true
		}
	}
	if len(o) == len(n) {
		for i := range o {
			span(o[i].version, n[i].version)
		}
	} else {
		lo, hi := o[0].version, o[0].version
		for _, k := range append(append([]key{}, o...), n...) {
			lo, hi = min(lo, k.version), max(hi, k.version)
		}
		span(lo, hi)
	}
	if len(crossed) == 0 {
		// The same versions, put together in another order.
		return nil, false
	}
	versions := make([]int, 0, len(crossed))
	for v := range crossed {
		versions = append(versions, v)
	}
	sort.Ints(versions)
	m := &mask{kinds: map[string]bool{}, attributes: map[string]bool{}, producers: map[string]bool{}, members: map[string]bool{}}
	for _, v := range versions {
		c, ok := facts.RegistryChanges[v]
		if !ok {
			return nil, false
		}
		for _, k := range c.Kinds {
			m.kinds[k] = true
		}
		for _, a := range c.Attributes {
			m.attributes[a] = true
		}
		for _, p := range c.Producers {
			m.producers[p] = true
		}
		for _, k := range c.Members {
			m.members[k] = true
		}
		m.grouping = m.grouping || c.Grouping
		if c.Note != "" {
			m.notes = append(m.notes, c.Note)
		}
	}
	return m, true
}

type view struct {
	snap     *facts.Snapshot
	facts    map[string]facts.Fact
	edges    map[string]facts.Edge
	comps    map[string]facts.Component
	owner    map[string]string // fact ID -> component ID
	coverage map[string]string // coverage key -> status
	notes    map[string]bool   // component IDs that have notes
}

func index(s *facts.Snapshot) *view {
	v := &view{snap: s, facts: map[string]facts.Fact{}, edges: map[string]facts.Edge{}, comps: map[string]facts.Component{},
		owner: map[string]string{}, coverage: map[string]string{}, notes: map[string]bool{}}
	for _, f := range s.Facts {
		v.facts[f.ID] = f
	}
	for _, e := range s.Edges {
		v.edges[e.ID] = e
	}
	for _, c := range s.Components {
		v.comps[c.ID] = c
		for _, m := range c.Members {
			if _, taken := v.owner[m]; !taken {
				v.owner[m] = c.ID
			}
		}
	}
	for _, c := range s.Coverage {
		v.coverage[coverageKey(c.Connector, c.Scope, c.Region, c.Kind)] = c.Status
	}
	for _, a := range s.Annotations {
		v.notes[a.Target] = true
	}
	return v
}

func coverageKey(connector, scope, region, kind string) string {
	return strings.Join([]string{connector, scope, region, kind}, "\x00")
}

// covered reports whether the snapshot fully read the place a fact lives
// in. Only then does a missing fact mean it was deleted.
func (v *view) covered(f facts.Fact) bool {
	if st, ok := v.coverage[coverageKey(f.Source.Connector, f.Source.Scope, f.Source.Region, f.Kind)]; ok {
		return st == facts.CoverageComplete
	}
	// Code collectors report one coverage entry per repository.
	return v.coverage[coverageKey(f.Source.Connector, f.Source.Scope, "", "code")] == facts.CoverageComplete
}

// stable reports whether the place a fact lives in (its account and region,
// or its repository) was read the same way in both snapshots. When any
// listing there failed in one of them, or the scan scope changed, facts,
// attributes, edges and memberships can appear or vanish without anything
// having changed, so no event may be derived from them. A gap that is the
// same in both snapshots (a permission that is always denied) is stable.
func (d *differ) stable(f facts.Fact) bool {
	prefix := coverageKey(f.Source.Connector, f.Source.Scope, f.Source.Region, "")
	if v, ok := d.stability[prefix]; ok {
		return v
	}
	ok, seen := true, false
	check := func(a, b map[string]string) {
		for key, st := range a {
			if !strings.HasPrefix(key, prefix) || d.mask.kind(key[strings.LastIndex(key, "\x00")+1:]) {
				continue // a kind that is left out is not what makes a place unstable
			}
			seen = true
			other, present := b[key]
			if !present || other != st || st == facts.CoverageError || st == facts.CoveragePartial {
				ok = false
			}
		}
	}
	check(d.old.coverage, d.new.coverage)
	check(d.new.coverage, d.old.coverage)
	ok = ok && seen
	d.stability[prefix] = ok
	return ok
}

type differ struct {
	old, new  *view
	stability map[string]bool
	// mask is what is left out because the registry changed; nil when the
	// snapshots were classified alike.
	mask         *mask
	reclassified []string
	events       []Event
	// touched holds facts that were added or removed; their edges are not
	// reported separately.
	touched map[string]bool
}

func (d *differ) emit(e Event) { d.events = append(d.events, e) }

func (d *differ) coverage() {
	for key, was := range d.old.coverage {
		if d.mask.kind(key[strings.LastIndex(key, "\x00")+1:]) {
			continue
		}
		now, ok := d.new.coverage[key]
		// A place a collector finds by listing (a Cloudflare account or
		// zone, a Vercel team) that the new scan has no entry for was not
		// read at all: what was in it is neither known to be there nor to
		// be gone.
		if !ok && was == facts.CoverageComplete && (strings.HasPrefix(key, "cloudflare\x00") || strings.HasPrefix(key, "vercel\x00")) && strings.Split(key, "\x00")[2] != "" {
			now, ok = "not listed", true
		}
		if ok && was == facts.CoverageComplete && now != facts.CoverageComplete {
			parts := strings.Split(key, "\x00")
			d.emit(Event{Type: CoverageChanged, Severity: Medium, RuleID: "coverage-lost", Subject: strings.Join(parts, "/"), Kind: parts[3],
				Changes: []Change{{Attribute: "status", Before: was, After: now}}})
		}
		if ok && was != facts.CoverageComplete && now == facts.CoverageComplete {
			parts := strings.Split(key, "\x00")
			d.emit(Event{Type: CoverageRestored, Severity: Info, RuleID: "coverage-restored", Subject: strings.Join(parts, "/"), Kind: parts[3],
				Changes: []Change{{Attribute: "status", Before: was, After: now}}})
		}
	}
}

func (d *differ) facts() {
	d.touched = map[string]bool{}
	for id, f := range d.new.facts {
		o, existed := d.old.facts[id]
		if d.mask.kind(f.Kind) {
			// Left out as a whole. Its relationships are left out with it.
			d.touched[id] = true
			if existed && (o.StructuralHash != f.StructuralHash || o.DetailHash != f.DetailHash) {
				d.reclassified = append(d.reclassified, id)
			}
			continue
		}
		if !existed {
			d.touched[id] = true
			if !d.stable(f) {
				continue // may simply have become readable again
			}
			sev, rule := addedSeverity(f)
			if s, r := d.publicBuckets(f); s != "" {
				sev, rule = s, r
			}
			d.emit(Event{Type: FactAdded, Severity: sev, RuleID: rule, Subject: id, Kind: f.Kind, Name: f.Name, ComponentID: d.new.owner[id]})
			continue
		}
		unknown := !d.stable(f) // attributes derived from an unreadable listing are unknown, not changed
		if d.mask.partly(f.Kind) {
			// Some attributes are left out: the hashes cover them, so the
			// rest is compared value by value. An attribute that moved
			// between tiers is in neither list.
			structural, detail := d.unmasked(f.Kind, attributeChanges(o, f)), d.unmasked(f.Kind, mapChanges("", o.Details, f.Details))
			if len(structural)+len(detail) == 0 && (o.StructuralHash != f.StructuralHash || o.DetailHash != f.DetailHash) {
				// Written differently only in what is left out: said
				// wherever the fact lives, so that its history follows.
				d.reclassified = append(d.reclassified, id)
			}
			if unknown {
				continue
			}
			if len(structural) > 0 {
				sev, rule := structuralSeverity(f, structural)
				if s, r := d.publicBuckets(f); s != "" {
					sev, rule = s, r
				}
				d.emit(Event{Type: StructuralChanged, Severity: sev, RuleID: rule, Subject: id, Kind: f.Kind, Name: f.Name, ComponentID: d.new.owner[id], Changes: structural})
			}
			if len(detail) > 0 {
				d.emit(Event{Type: DetailChanged, Severity: Info, RuleID: "detail", Subject: id, Kind: f.Kind, Name: f.Name, ComponentID: d.new.owner[id], Changes: detail})
			}
			continue
		}
		if unknown {
			continue
		}
		if o.StructuralHash != f.StructuralHash {
			changes := attributeChanges(o, f)
			sev, rule := structuralSeverity(f, changes)
			if s, r := d.publicBuckets(f); s != "" {
				sev, rule = s, r
			}
			d.emit(Event{Type: StructuralChanged, Severity: sev, RuleID: rule, Subject: id, Kind: f.Kind, Name: f.Name, ComponentID: d.new.owner[id], Changes: changes})
		}
		if o.DetailHash != f.DetailHash {
			d.emit(Event{Type: DetailChanged, Severity: Info, RuleID: "detail", Subject: id, Kind: f.Kind, Name: f.Name, ComponentID: d.new.owner[id],
				Changes: mapChanges("", o.Details, f.Details)})
		}
	}
	for id, f := range d.old.facts {
		if _, still := d.new.facts[id]; still {
			continue
		}
		d.touched[id] = true
		if d.mask.kind(f.Kind) {
			continue
		}
		if !d.new.covered(f) {
			continue // could not be read this time: unknown, not deleted
		}
		sev, rule := removedSeverity(f)
		d.emit(Event{Type: FactRemoved, Severity: sev, RuleID: rule, Subject: id, Kind: f.Kind, Name: f.Name, ComponentID: d.old.owner[id]})
	}
}

// unmasked drops the changes to attributes that are left out.
func (d *differ) unmasked(kind string, changes []Change) []Change {
	var out []Change
	for _, c := range changes {
		if !d.mask.attribute(kind, c.Attribute) {
			out = append(out, c)
		}
	}
	return out
}

// cameIntoView reports whether a fact is in the new snapshot only, without
// that being reported as an addition: it came into view (a source was
// connected, a listing became readable), or its kind is left out. What
// rules make of such a fact (a relationship that now ends at it instead of
// at something else, a component that now forms around it) is not a change
// in what was scanned either.
func (d *differ) cameIntoView(id string) bool {
	f, now := d.new.facts[id]
	if _, before := d.old.facts[id]; before || !now {
		return false
	}
	return d.mask.kind(f.Kind) || !d.stable(f)
}

// wentOutOfView is cameIntoView for a fact only the old snapshot has: it
// is gone without having been seen to be deleted.
func (d *differ) wentOutOfView(id string) bool {
	f, before := d.old.facts[id]
	if _, now := d.new.facts[id]; now || !before {
		return false
	}
	return d.mask.kind(f.Kind) || !d.new.covered(f) || !d.stable(f)
}

// replaced reports whether a relationship a rule made, which one snapshot
// has and the other lacks, stands in the other as one a rule made too, of
// the same type from the same fact (or to the same fact), whose other end
// is a fact that came into view or went out of it: a rule that linked a
// record to an Ingress links it to the load balancer once the load balancer
// is read. Nothing changed. Only rules decide again when more is in view: a
// relationship that was read (a dependency in a task definition) is not
// replaced by anything, and its going is reported.
func (d *differ) replaced(e facts.Edge, other *view, outOfView func(string) bool) bool {
	byRule := func(x facts.Edge) bool { return strings.HasPrefix(x.Derivation.Producer, "rule:") }
	if !byRule(e) {
		return false
	}
	for _, x := range other.snap.Edges {
		if x.Type != e.Type || !byRule(x) {
			continue
		}
		if (x.From == e.From && x.To != e.To && outOfView(x.To)) || (x.To == e.To && x.From != e.From && outOfView(x.From)) {
			return true
		}
	}
	return false
}

func (d *differ) edges() {
	report := func(typ string, e facts.Edge, v *view) {
		if d.touched[e.From] || d.touched[e.To] {
			return
		}
		if d.mask != nil && (d.mask.producers[e.Derivation.Producer] || d.mask.kind(v.facts[e.From].Kind) || d.mask.kind(v.facts[e.To].Kind)) {
			return
		}
		if typ == EdgeRemoved && d.replaced(e, d.new, d.cameIntoView) || typ == EdgeAdded && d.replaced(e, d.old, d.wentOutOfView) {
			return
		}
		// Edges are derived from several listings (a dependency comes from
		// a task definition, a VPC link from subnets).
		if !d.stable(v.facts[e.From]) || !d.stable(v.facts[e.To]) {
			return
		}
		sev, rule := Low, "edge"
		if e.Type == facts.EdgeDependsOn && typ == EdgeAdded {
			sev, rule = Medium, "new-dependency"
		}
		from, to := v.facts[e.From], v.facts[e.To]
		d.emit(Event{Type: typ, Severity: sev, RuleID: rule, Subject: e.ID, Kind: e.Type, Name: label(from) + " → " + label(to), ComponentID: v.owner[e.From],
			Changes: []Change{{Attribute: e.Type, Before: e.From, After: e.To}}})
	}
	for id, e := range d.new.edges {
		if _, ok := d.old.edges[id]; !ok {
			report(EdgeAdded, e, d.new)
		}
	}
	for id, e := range d.old.edges {
		if _, ok := d.new.edges[id]; !ok {
			report(EdgeRemoved, e, d.old)
		}
	}
}

func (d *differ) components() {
	sevOf := func(c facts.Component) string {
		if c.Role == "code_only" {
			return Low
		}
		return Medium
	}
	if d.mask != nil && d.mask.grouping {
		return // components are put together differently: not compared
	}
	// regrouped reports whether a component of one snapshot is one whose
	// anchor is out of view in the other: it formed around what was read,
	// not around something that was made. A component whose anchor is in
	// both snapshots and that took another in is a merge, and is reported,
	// whatever else came into view with it.
	regrouped := func(c facts.Component, ok bool, outOfView func(string) bool) bool {
		return ok && outOfView(c.Anchor)
	}
	for id, c := range d.new.comps {
		o, existed := d.old.comps[id]
		anchor := d.new.facts[c.Anchor]
		if !d.stable(anchor) {
			continue
		}
		if !existed {
			if d.touched[c.Anchor] {
				continue // already reported as the anchor's fact_added
			}
			// Its anchor was part of another component, some of which
			// went out of view: what is left stands by itself.
			if was, ok := d.old.comps[d.old.owner[c.Anchor]]; regrouped(was, ok, d.wentOutOfView) {
				continue
			}
			d.emit(Event{Type: ComponentAdded, Severity: sevOf(c), RuleID: "component-added", Subject: id, Kind: c.Role, Name: c.Name, ComponentID: id})
			continue
		}
		added, removed := setDiff(o.Members, c.Members)
		added, removed = d.compared(added, d.new), d.compared(removed, d.old)
		if len(added)+len(removed) > 0 && d.membersStable(added, removed) {
			var changes []Change
			for _, m := range added {
				changes = append(changes, Change{Attribute: "member", After: m, AfterName: named(d.new.facts[m])})
			}
			for _, m := range removed {
				changes = append(changes, Change{Attribute: "member", Before: m, BeforeName: named(d.old.facts[m])})
			}
			d.emit(Event{Type: MembershipChanged, Severity: Low, RuleID: "membership", Subject: id, Kind: c.Role, Name: c.Name, ComponentID: id, Changes: changes})
		}
		// Across registry versions a component's hash differs for what was
		// left out too: whether a note went stale is not known.
		if d.mask == nil && o.Hash != c.Hash && d.new.notes[id] {
			d.emit(Event{Type: AnnotationStale, Severity: Low, RuleID: "annotation-stale", Subject: id, Kind: c.Role, Name: c.Name, ComponentID: id})
		}
	}
	for id, c := range d.old.comps {
		if _, still := d.new.comps[id]; still {
			continue
		}
		// Only when the anchor is still there (the component was merged
		// away or ignored). A removed anchor is reported as fact_removed,
		// and an unreadable one does not mean anything was removed.
		if _, present := d.new.facts[c.Anchor]; !present {
			continue
		}
		// Its anchor is part of a component that formed around something
		// that came into view (a cluster's own API, read alone, becomes
		// part of the EKS cluster once AWS is read): nothing was removed.
		if now, ok := d.new.comps[d.new.owner[c.Anchor]]; regrouped(now, ok, d.cameIntoView) || !d.stable(d.new.facts[c.Anchor]) {
			continue
		}
		d.emit(Event{Type: ComponentRemoved, Severity: sevOf(c), RuleID: "component-removed", Subject: id, Kind: c.Role, Name: c.Name, ComponentID: id})
	}
}

func (d *differ) membersStable(added, removed []string) bool {
	for _, id := range added {
		if !d.stable(d.new.facts[id]) {
			return false
		}
	}
	for _, id := range removed {
		if !d.stable(d.old.facts[id]) {
			return false
		}
	}
	return true
}

// compared drops the members whose kind, or whose joining of components,
// is left out of the comparison.
func (d *differ) compared(ids []string, v *view) []string {
	if d.mask == nil {
		return ids
	}
	var out []string
	for _, id := range ids {
		if k := v.facts[id].Kind; !d.mask.kind(k) && !d.mask.members[k] {
			out = append(out, id)
		}
	}
	return out
}

// named is a fact as a reader is told of it: its name and what it is, in
// the words the documents use ("DNS record"), or its kind when the
// documents have no word for it.
func named(f facts.Fact) string {
	if f.ID == "" {
		return ""
	}
	what := render.KindNoun(f.Kind)
	if what == "" {
		what = f.Kind
	}
	return label(f) + " (" + what + ")"
}

func label(f facts.Fact) string {
	if f.Name != "" {
		return f.Name
	}
	return f.ID
}

func setDiff(old, new []string) (added, removed []string) {
	o, n := map[string]bool{}, map[string]bool{}
	for _, x := range old {
		o[x] = true
	}
	for _, x := range new {
		n[x] = true
		if !o[x] {
			added = append(added, x)
		}
	}
	for _, x := range old {
		if !n[x] {
			removed = append(removed, x)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// attributeChanges lists the structural differences between two versions
// of a fact: name, attributes and labels.
func attributeChanges(o, n facts.Fact) []Change {
	var out []Change
	if o.Name != n.Name {
		out = append(out, Change{Attribute: "name", Before: o.Name, After: n.Name})
	}
	out = append(out, mapChanges("", o.Attributes, n.Attributes)...)
	ol, nl := map[string]any{}, map[string]any{}
	for k, v := range o.Labels {
		ol[k] = v
	}
	for k, v := range n.Labels {
		nl[k] = v
	}
	return append(out, mapChanges("label:", ol, nl)...)
}

func mapChanges(prefix string, o, n map[string]any) []Change {
	keys := map[string]bool{}
	for k := range o {
		keys[k] = true
	}
	for k := range n {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var out []Change
	for _, k := range sorted {
		if !equalJSON(o[k], n[k]) {
			out = append(out, Change{Attribute: prefix + k, Before: o[k], After: n[k]})
		}
	}
	return out
}

// equalJSON compares values by their JSON form, so a value loaded from
// facts.json equals the same value collected in memory.
func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
