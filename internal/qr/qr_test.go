package qr

import (
	"reflect"
	"strings"
	"testing"

	qrcode "github.com/skip2/go-qrcode"
)

// qrEncodeRaw bypasses our Capacity guard so skip2's own limit check is exercised.
func qrEncodeRaw(line string, v int, lv EC) error {
	_, err := qrcode.NewWithForcedVersion(line, v, levels[lv])
	return err
}

// shard-charset test content (subset of QR alphanumeric set)
func alnumLine(n int) string {
	const cs = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567:.-0189"
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(cs[i%len(cs)])
	}
	return b.String()
}

// TestCapacityTable proves both the table and that skip2 encodes our charset in ALPHANUMERIC mode:
// a string of exactly the table capacity must fit at the forced version (in byte mode it would
// overflow by ~45%), and capacity+1 must be rejected by skip2 itself.
func TestCapacityTable(t *testing.T) {
	for v := 1; v <= 20; v++ {
		for _, lv := range []EC{L, M, Q, H} {
			max, err := Capacity(v, lv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Encode(alnumLine(max), v, lv); err != nil {
				t.Errorf("V%d-%c: capacity %d does not fit: %v", v, "LMQH"[lv], max, err)
			}
			long := alnumLine(max + 1)
			if err := qrEncodeRaw(long, v, lv); err == nil {
				t.Errorf("V%d-%c: capacity+1 accepted - table too small", v, "LMQH"[lv])
			}
		}
	}
}

func TestMatrixShapeAndDeterminism(t *testing.T) {
	line := "PA1:298D37CB:G1.1:D007.120:71A45061:" + alnumLine(100)
	a, err := Encode(line, 13, Q)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 69 {
		t.Fatalf("V13 size: got %d want 69", len(a))
	}
	b, _ := Encode(line, 13, Q)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("two encodes differ")
	}
}

func TestOversizeRejected(t *testing.T) {
	if _, err := Encode(alnumLine(500), 13, Q); err == nil {
		t.Fatal("oversize line accepted")
	}
}
