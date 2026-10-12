package hash

// Closed-finding probe for L-10: Compare must fail closed on nil/empty Algos.

import "testing"

func TestSecCompareFailOpen(t *testing.T) {
	empty := FileDigest{Path: "x", Bytes: 1, Algos: map[string]string{}}
	nilMap := FileDigest{Path: "x", Bytes: 1, Algos: nil}
	real := FileDigest{Path: "x", Bytes: 1, Algos: map[string]string{"sha256": "dead"}}

	if err := Compare(nilMap, real); err == nil {
		t.Fatal("Compare(nil Algos) must fail closed")
	}
	if err := Compare(empty, real); err == nil {
		t.Fatal("Compare(empty Algos) must fail closed")
	}
}
