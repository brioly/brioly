package facts

import (
	"crypto/sha256"
	"encoding/hex"
)

// RefHash is the fingerprint kept of a name that a workload's configuration
// mentions (the host name of a database, the name of a table) when the name
// itself is not kept: two scans that each saw the name can be matched on
// it, and the name is not written down. It is not a secret-grade hash: a
// reader who knows or guesses the name can confirm the guess, and a short
// name can be found by trying. A collector therefore makes one only of
// what is a name by where it stands (an AWS host name, the value of a
// variable that names a table, the host of an address in a variable that
// is stored as plain text), never of values in general.
func RefHash(name string) string {
	sum := sha256.Sum256([]byte("brioly.ref\x00" + name))
	return hex.EncodeToString(sum[:16])
}
