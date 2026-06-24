package doc

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/dmonakhov/paperark/internal/shard"
)

func testBlob(n int) []byte {
	r := rand.New(rand.NewSource(42))
	b := make([]byte, n)
	r.Read(b)
	return b
}

func build(t *testing.T, n int) (*Document, []byte) {
	t.Helper()
	blob := testBlob(n)
	d, err := Build(blob, Params{Name: "test.bin", PayloadSize: 200, LossFrac: 0.34})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return d, blob
}

func lines(t *testing.T, shards []shard.Shard) string {
	t.Helper()
	var b strings.Builder
	for _, s := range shards {
		line, err := s.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

func TestGeometry(t *testing.T) {
	d, _ := build(t, 2000) // 2000/200 = 10 blob shards + 1 meta = K 11; M = ceil(11*0.34/0.66) = 6
	if d.K != 11 || d.M != 6 {
		t.Fatalf("geometry: K=%d M=%d, want 11/6", d.K, d.M)
	}
	if len(d.Shards) != 17 {
		t.Fatalf("shard count %d", len(d.Shards))
	}
}

func TestFillTo(t *testing.T) {
	blob := testBlob(2000) // K=11, base M=6 -> total 17
	d, err := Build(blob, Params{Name: "x", PayloadSize: 200, LossFrac: 0.34, FillTo: 12})
	if err != nil {
		t.Fatal(err)
	}
	if d.K != 11 || d.M != 13 || (d.K+d.M)%12 != 0 {
		t.Fatalf("fill: K=%d M=%d, want 11/13 (total 24)", d.K, d.M)
	}
	// filled set must still round-trip through erasure recovery
	var kept []shard.Shard
	for i, s := range d.Shards {
		if i%3 != 0 { // drop every third shard: 8 losses < M=13
			kept = append(kept, s)
		}
	}
	got, _, err := Assemble(kept)
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("filled-set recovery: %v", err)
	}

	// exact multiple: no padding added
	d2, _ := Build(blob, Params{Name: "x", PayloadSize: 200, LossFrac: 0.34, FillTo: 17})
	if d2.M != 6 {
		t.Fatalf("exact multiple padded: M=%d", d2.M)
	}

	ok := testBlob(30000) // K=151, base M=78 -> 229; fill to 240, leaving M=89; single group
	d3, err := Build(ok, Params{Name: "x", PayloadSize: 200, LossFrac: 0.34, FillTo: 12})
	if err != nil {
		t.Fatal(err)
	}
	if d3.K+d3.M != 240 || d3.M != 89 || len(d3.Groups) != 1 {
		t.Fatalf("fill near limit: K=%d M=%d groups=%d", d3.K, d3.M, len(d3.Groups))
	}
}

func TestMultiGroupRoundTrip(t *testing.T) {
	blob := testBlob(131072) // 128 KiB: dTotal=657 -> 4 groups at kCap 168
	d, err := Build(blob, Params{Name: "big.bin", PayloadSize: 200, LossFrac: 0.34, FillTo: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Groups) != 4 {
		t.Fatalf("groups: %d, want 4 (K=%d M=%d)", len(d.Groups), d.K, d.M)
	}
	// drop every 4th shard (25% loss spread over all groups) plus the metadata shard
	var kept []shard.Shard
	for i, s := range d.Shards {
		if i%4 != 0 {
			kept = append(kept, s)
		}
	}
	// go through ParseLines: same (Type, Idx) exists in several groups and must NOT collide
	// in the dedup (regression: the key once omitted the group)
	shards, errs := ParseLines(strings.NewReader(lines(t, kept)))
	if len(errs) != 0 {
		t.Fatalf("parse errors: %v", errs[0])
	}
	if len(shards) != len(kept) {
		t.Fatalf("dedup dropped cross-group shards: %d of %d", len(shards), len(kept))
	}
	got, meta, err := Assemble(shards)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if !bytes.Equal(got, blob) || meta.Len != len(blob) {
		t.Fatal("multi-group restore mismatch")
	}

	// an entirely missing group must fail with a clear report
	var noG2 []shard.Shard
	for _, s := range d.Shards {
		if s.Grp != 2 {
			noG2 = append(noG2, s)
		}
	}
	if _, _, err := Assemble(noG2); err == nil || !strings.Contains(err.Error(), "group 2") {
		t.Fatalf("missing group not reported: %v", err)
	}
}

func TestRoundTripClean(t *testing.T) {
	d, blob := build(t, 2000)
	shards, errs := ParseLines(strings.NewReader(lines(t, d.Shards)))
	if len(errs) != 0 {
		t.Fatalf("parse errors: %v", errs)
	}
	got, meta, err := Assemble(shards)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("blob mismatch")
	}
	if meta.Name != "test.bin" || meta.Len != 2000 {
		t.Fatalf("meta: %+v", meta)
	}
}

func TestRoundTripWithLoss(t *testing.T) {
	d, blob := build(t, 2000) // K=11 M=6: any 6 losses recoverable
	// drop the metadata shard, 3 more data shards, and 2 parity shards
	drop := map[int]bool{0: true, 3: true, 7: true, 10: true, 11: true, 16: true}
	var kept []shard.Shard
	for i, s := range d.Shards {
		if !drop[i] {
			kept = append(kept, s)
		}
	}
	shards, _ := ParseLines(strings.NewReader(lines(t, kept)))
	got, _, err := Assemble(shards)
	if err != nil {
		t.Fatalf("Assemble with 6 losses: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("blob mismatch after erasure recovery")
	}
}

func TestTooManyLosses(t *testing.T) {
	d, _ := build(t, 2000)
	shards, _ := ParseLines(strings.NewReader(lines(t, d.Shards[:10]))) // 10 < K=11
	_, _, err := Assemble(shards)
	if err == nil || !strings.Contains(err.Error(), "missing data") {
		t.Fatalf("want missing-data report, got %v", err)
	}
}

func TestDuplicatesAndJunkTolerated(t *testing.T) {
	d, blob := build(t, 500)
	text := "garbage line\n" + lines(t, d.Shards) + lines(t, d.Shards[:3]) // full set + dup prefix
	shards, errs := ParseLines(strings.NewReader(text))
	if len(errs) != 1 { // only the garbage line
		t.Fatalf("errs: %v", errs)
	}
	got, _, err := Assemble(shards)
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("Assemble: %v", err)
	}
}

func TestMixedDocumentsRejected(t *testing.T) {
	d1, _ := build(t, 300)
	blob2 := testBlob(301)
	d2, err := Build(blob2, Params{Name: "x", PayloadSize: 200, LossFrac: 0.34})
	if err != nil {
		t.Fatal(err)
	}
	shards, _ := ParseLines(strings.NewReader(lines(t, d1.Shards) + lines(t, d2.Shards)))
	if _, _, err := Assemble(shards); err == nil || !strings.Contains(err.Error(), "mixed documents") {
		t.Fatalf("want mixed-documents error, got %v", err)
	}
}

// A file name too long to fit the metadata block must NOT fail the build: NAME is advisory, so it is
// shortened to fit (extension preserved, cut marked '~') while LEN/SHA256/DOCID stay intact.
func TestLongNameTruncated(t *testing.T) {
	blob := testBlob(2000)
	long := strings.Repeat("all-", 60) + "archive.tar.gz" // ~254 bytes, far over a 195-byte payload
	d, err := Build(blob, Params{Name: long, PayloadSize: 195, LossFrac: 0.34, KeyFPR: "61715A4E"})
	if err != nil {
		t.Fatalf("long name rejected instead of truncated: %v", err)
	}
	if d.Meta.Name == long {
		t.Fatal("name was not shortened")
	}
	if !strings.HasSuffix(d.Meta.Name, ".gz") || !strings.Contains(d.Meta.Name, "~") {
		t.Fatalf("expected extension-preserving '~'-marked truncation, got %q", d.Meta.Name)
	}
	// the shortened name must still round-trip through encode/parse, and integrity is unaffected
	shards, _ := ParseLines(strings.NewReader(lines(t, d.Shards)))
	got, meta, err := Assemble(shards)
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("round-trip with truncated name: %v", err)
	}
	if meta.Name != d.Meta.Name || meta.Len != 2000 {
		t.Fatalf("meta mismatch after restore: %+v", meta)
	}
}

func TestLimits(t *testing.T) {
	if _, err := Build(testBlob(100), Params{PayloadSize: 100, LossFrac: 0.3, Name: "x"}); err == nil {
		t.Error("payload below minimum accepted")
	}
	if _, err := Build(testBlob(100), Params{PayloadSize: 200, LossFrac: 0.51, Name: "x"}); err == nil {
		t.Error("loss fraction > 0.5 accepted")
	}
	if _, err := Build(testBlob(4*1024*1024), Params{PayloadSize: 200, LossFrac: 0.34, Name: "x"}); err == nil {
		t.Error("4MB input accepted (needs more than 99 groups)")
	}
}

// Every shard's Base32 payload (data AND parity) must be a whole number of 8-char groups so it decodes
// with stock `base32 -d` during a manual recovery - the payload byte count must be a multiple of 5.
// (PayloadSize rounds to a multiple of 5; this guards it for a real multi-group document end to end.)
func TestShardBase32PaddingFree(t *testing.T) {
	const p = 195 // V13's real payload size (a multiple of 5)
	d, err := Build(testBlob(60000), Params{Name: "b32.bin", PayloadSize: p, LossFrac: 0.34})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Groups) < 2 {
		t.Fatalf("want multi-group, got %d", len(d.Groups))
	}
	for _, s := range d.Shards {
		line, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Split(line, ":")
		if len(f) != 6 {
			t.Fatalf("want 6 fields, got %d: %q", len(f), line)
		}
		if b32 := f[5]; len(b32)%8 != 0 {
			t.Fatalf("G%d %c%d base32 len %d not a multiple of 8 - 'base32 -d' would reject it: %q",
				s.Grp, s.Type, s.Idx, len(b32), b32)
		}
	}
}

// f = 0.5 (M = K, 1:1 data:parity) is the allowed maximum: it must build and round-trip.
func TestLossHalf(t *testing.T) {
	blob := testBlob(3000)
	d, err := Build(blob, Params{Name: "half.bin", PayloadSize: 200, LossFrac: 0.5})
	if err != nil {
		t.Fatalf("loss 0.5 rejected: %v", err)
	}
	if d.M < d.K {
		t.Fatalf("at f=0.5 want M>=K, got K=%d M=%d", d.K, d.M)
	}
	var lines []string
	for _, s := range d.Shards {
		l, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	shards, _ := ParseLines(strings.NewReader(strings.Join(lines, "\n")))
	got, _, err := Assemble(shards)
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("f=0.5 round-trip failed: err=%v equal=%v", err, bytes.Equal(got, blob))
	}
}
