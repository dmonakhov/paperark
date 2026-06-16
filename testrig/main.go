package main

import (
	"flag"
	"fmt"
)

// The core factorial (module px x dot gain x MTF blur) plus one-at-a-time perturbation rows.
// Output: a GitHub markdown table of per-symbol decode rate; FAIL marks cells where the document
// did not restore. This data freezes the physical defaults (module size, EC level) before v0.1.
func main() {
	quick := flag.Bool("quick", false, "core factorial only, single phase")
	qrv := flag.Int("qr-version", 13, "QR symbol version axis (10..16)")
	flag.Parse()
	qrVersion = *qrv

	d, blob := testDocument()
	fmt.Printf("paperark print-scan rig: V%d-%c, %d symbols (K=%d M=%d), shipped decoder (gozxing)\n\n",
		qrVersion, "LMQH"[qrLevel], len(d.Shards), d.K, d.M)

	modules := []float64{2, 2.5, 3, 4, 5, 6}
	gains := []int{0, 1, 2}
	sigmas := []float64{0, 0.8, 1.6, 2.4}
	phases := []int{0, 2}
	if *quick {
		phases = []int{0}
	}

	fmt.Println("## Core factorial: worst-phase decode rate, shipped decoder / zbar reference")
	fmt.Println()
	fmt.Println("Cell format: shipped% / zbar% (FAIL = shipped decoder could not restore the document).")
	fmt.Println("The zbar column is the FORMAT's margin (any-era decoder); shipped is the binary's margin.")
	fmt.Println()
	fmt.Print("| module px | dot gain |")
	for _, s := range sigmas {
		fmt.Printf(" sigma %.1f |", s)
	}
	fmt.Println()
	fmt.Print("|-----------|----------|")
	for range sigmas {
		fmt.Print("-----------|")
	}
	fmt.Println()
	for _, px := range modules {
		for _, dg := range gains {
			fmt.Printf("| %9.1f | %8d |", px, dg)
			for _, sg := range sigmas {
				worst, worstZbar := 1.0, 1.0
				zbarSeen := false
				restored := true
				for _, ph := range phases {
					r := Run(d, blob, Channel{ModulePx: px, DotGain: dg, Sigma: sg, Phase: ph})
					if rate := float64(r.Decoded) / float64(r.Symbols); rate < worst {
						worst = rate
					}
					if r.ZbarDecoded >= 0 {
						zbarSeen = true
						if zr := float64(r.ZbarDecoded) / float64(r.Symbols); zr < worstZbar {
							worstZbar = zr
						}
					}
					restored = restored && r.Restored
				}
				mark := ""
				if !restored {
					mark = " FAIL"
				}
				if zbarSeen {
					fmt.Printf(" %3.0f/%3.0f%%%s |", worst*100, worstZbar*100, mark)
				} else {
					fmt.Printf(" %3.0f%%%s |", worst*100, mark)
				}
			}
			fmt.Println()
		}
	}

	if *quick {
		return
	}
	fmt.Println()
	fmt.Println("## One-at-a-time at the operating point (6 px ~ 0.5 mm at 300 DPI, dot gain 1, sigma 0.8)")
	fmt.Println()
	base := Channel{ModulePx: 6, DotGain: 1, Sigma: 0.8}
	perturb := []struct {
		name string
		ch   Channel
	}{
		{"baseline", base},
		{"skew 1 deg", with(base, func(c *Channel) { c.SkewDeg = 1 })},
		{"skew 3 deg", with(base, func(c *Channel) { c.SkewDeg = 3 })},
		{"noise 8", with(base, func(c *Channel) { c.Noise = 8 })},
		{"jpeg q85", with(base, func(c *Channel) { c.JPEGQ = 85 })},
		{"jpeg q70", with(base, func(c *Channel) { c.JPEGQ = 70 })},
		{"occlude 2 blobs", with(base, func(c *Channel) { c.Occlude = 2 })},
		{"occlude 4 blobs", with(base, func(c *Channel) { c.Occlude = 4 })},
	}
	fmt.Println("| perturbation | decode rate | restored |")
	fmt.Println("|--------------|-------------|----------|")
	for _, p := range perturb {
		r := Run(d, blob, p.ch)
		fmt.Printf("| %s | %d/%d | %v |\n", p.name, r.Decoded, r.Symbols, r.Restored)
	}

	fmt.Println()
	fmt.Println("## Reading the data")
	fmt.Println()
	fmt.Println("- The zbar column is the FORMAT margin: any competent decoder reads 0.5 mm modules with")
	fmt.Println("  large headroom (>= 3 px through sigma 0.8, >= 4 px through sigma 1.6); only sigma 2.4")
	fmt.Println("  (MTF50 below the decode threshold) is genuinely out of reach. Recovery tiers 2-4 enjoy")
	fmt.Println("  this margin.")
	fmt.Println("- The shipped decoder (gozxing + preprocessing cascade) is the weakest reader: it needs")
	fmt.Println("  ~6 px/module at worst-case subpixel phase. Deployment math: 0.5 mm at 300 DPI = 5.9 px")
	fmt.Println("  (adequate); at 600 DPI = 11.8 px (deep margin - the cover sheet recommends 600 DPI).")
	fmt.Println("  For marginal scans, --decoder-cmd 'zbarimg --raw -q' applies the reference margin.")
	fmt.Println("- Worst-phase numbers model a pathological case (uniform half-pixel sampling alignment")
	fmt.Println("  across a whole page); real scans land between the phase-0 and worst-phase rows.")
}

func with(c Channel, f func(*Channel)) Channel {
	f(&c)
	return c
}
