package facts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// registryDigest is the kind registry as of RegistryVersion. A change to
// the registry (a kind, an attribute, a tier) makes snapshots of before and
// after differ for a reason that is not a change in what was scanned, so it
// takes three steps, and this test fails until all are done:
//
//  1. raise RegistryVersion;
//  2. add the version to RegistryChanges with everything it changed (new
//     kinds, new or rewritten attributes, rules that decide differently,
//     grouping): what is listed is left out of the one comparison across
//     the version, what is forgotten shows up as changes nobody made;
//  3. put the new digest here.
//
// A collector or a rule that writes the same attributes differently
// changes no digest: the first two steps apply to it all the same.
const registryDigest = "13b689bc9734a589"

func TestARegistryChangeIsDeclared(t *testing.T) {
	raw, err := json.Marshal(Kinds)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:8]); got != registryDigest {
		t.Fatalf("the kind registry changed (digest %s, recorded %s): raise RegistryVersion, say what changed in RegistryChanges, then record the digest", got, registryDigest)
	}
	for v := range RegistryChanges {
		if v > RegistryVersion {
			t.Errorf("RegistryChanges has version %d, later than RegistryVersion %d", v, RegistryVersion)
		}
	}
	// Every version from the first recorded one on says what it changed.
	for v := firstRecordedVersion; v <= RegistryVersion; v++ {
		if c, ok := RegistryChanges[v]; !ok || c.Note == "" {
			t.Errorf("registry version %d does not say what it changed (RegistryChanges, with a Note)", v)
		}
	}
}
