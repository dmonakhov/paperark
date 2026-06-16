package main

import "testing"

// CI smoke: the rig must pass clean conditions, discriminate harsh ones, and prove the erasure
// budget absorbs physical damage. The full sweep runs via `go run ./testrig` (or make rig).
func TestNominalConditionsDecodeFully(t *testing.T) {
	d, blob := testDocument()
	r := Run(d, blob, Channel{ModulePx: 5, DotGain: 1, Sigma: 0.8})
	if r.Decoded != r.Symbols || !r.Restored {
		t.Fatalf("nominal: %d/%d decoded, restored=%v", r.Decoded, r.Symbols, r.Restored)
	}
}

func TestHarshConditionsDegrade(t *testing.T) {
	d, blob := testDocument()
	r := Run(d, blob, Channel{ModulePx: 2, DotGain: 2, Sigma: 2.4, Phase: 2})
	if r.Decoded == r.Symbols {
		t.Fatalf("harsh channel decoded everything - the rig does not degrade")
	}
}

func TestOcclusionAbsorbedByParity(t *testing.T) {
	d, blob := testDocument()
	r := Run(d, blob, Channel{ModulePx: 5, DotGain: 1, Sigma: 0.8, Occlude: 2})
	if r.Decoded == r.Symbols {
		t.Fatalf("occlusion destroyed no symbols - damage model inert")
	}
	if !r.Restored {
		t.Fatalf("document not restored: %d/%d symbols survived, M=%d budget should absorb this",
			r.Decoded, r.Symbols, d.M)
	}
}
