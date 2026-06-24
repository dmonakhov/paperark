package layout

import "testing"

// TestModuleSizesFrozen freezes the on-paper QR module size for each supported version.
//
// The module size is NOT a constant: grid() scales it up to fill the usable page area, so it moves
// whenever the page geometry changes (margins, footer height, row count). Those sizes were validated by
// real print+scan experiments - the README states 0.51mm is the floor that "reads cleanly on a real USB
// barcode scanner". A layout tweak silently dropped V13 below that floor once already, which
// is exactly what this test exists to prevent: any change that moves a module size now fails here, forcing
// a conscious decision (and re-validation) before the numbers are updated.
func TestModuleSizesFrozen(t *testing.T) {
	const (
		mmFloor = 0.509  // validated clean-read floor for a real USB barcode scanner (V15 sits at ~0.51)
		tol     = 0.0015 // mm; module sizes are deterministic, so the tolerance is tiny
	)
	cases := []struct {
		version int
		wantMM  float64 // frozen, validated module size
	}{
		{13, 0.5253}, // height-constrained (4x6 grid); sensitive to the footer/top-margin geometry
		{15, 0.5097}, // width-constrained (4x5 grid); set by the column width
	}
	for _, c := range cases {
		p := Default()
		p.Version = c.version
		_, _, _, modPt, _, _, err := grid(p)
		if err != nil {
			t.Fatalf("V%d: grid: %v", c.version, err)
		}
		mm := modPt / 72 * 25.4
		if mm < mmFloor {
			t.Errorf("V%d module %.4fmm is BELOW the validated %.2fmm scanner floor - DO NOT SHIP", c.version, mm, mmFloor)
		}
		if d := mm - c.wantMM; d < -tol || d > tol {
			t.Errorf("V%d module %.4fmm != frozen %.4fmm (delta %+.4f). A layout change moved it; "+
				"re-validate by print+scan before updating this frozen value.", c.version, mm, c.wantMM, d)
		}
	}
}
