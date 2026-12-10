// The shared signature-layer vectors (vectors/jws.json), which the Rust crate must pass too: the same tokens, the same key set, the same verdicts.

package verifier

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

// vectorFile is the shape of vectors/jws.json.
type vectorFile struct {
	// Keys is the published key set the tokens are checked against.
	Keys []JWK `json:"keys"`
	// Vectors are the cases.
	Vectors []struct {
		// Name identifies the case.
		Name string `json:"name"`
		// Token is the compact JWS under test.
		Token string `json:"token"`
		// Algorithms is the caller's allow-list.
		Algorithms []string `json:"algorithms"`
		// Verdict is ok or reject.
		Verdict string `json:"verdict"`
		// Code is the shared refusal code for a reject.
		Code string `json:"code"`
	} `json:"vectors"`
}

// TestSharedVectors runs every shared vector through the signature layer and compares the verdict and the refusal code.
func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../vectors/jws.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) < 20 {
		t.Fatalf("only %d vectors", len(f.Vectors))
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			// A fresh cache per case, so one case's fetch never feeds another.
			keys := NewKeySet(func(context.Context) ([]JWK, error) { return f.Keys, nil })
			algs := make([]Algorithm, len(v.Algorithms))
			for i, a := range v.Algorithms {
				algs[i] = Algorithm(a)
			}
			_, err := openSigned(context.Background(), v.Token, keys, algs)
			switch {
			case v.Verdict == "ok" && err != nil:
				t.Fatalf("refused (%v), want ok", CodeOf(err))
			case v.Verdict == "reject" && err == nil:
				t.Fatalf("accepted, want reject with %q", v.Code)
			case v.Verdict == "reject" && string(CodeOf(err)) != v.Code:
				t.Fatalf("refused with %q, want %q", CodeOf(err), v.Code)
			}
		})
	}
}
