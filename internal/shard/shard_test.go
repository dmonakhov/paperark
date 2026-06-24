package shard

import (
	"strings"
	"testing"
)

func mk(t *testing.T, typ Type, idx, cnt int, payload []byte) (Shard, string) {
	t.Helper()
	s := Shard{DocID: DocID([]byte("test blob")), Grp: 1, GrpCnt: 1, Type: typ, Idx: idx, Cnt: cnt, Payload: payload}
	line, err := s.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return s, line
}

func binPayload() []byte {
	b := []byte{0, 1, 255, 13, 10, 127}
	return append(b, []byte("binary")...)
}

func TestGoldenLine(t *testing.T) {
	// Pins the wire format forever. If this test breaks, the format changed.
	if id := DocID([]byte("test blob")); id != "298D37CB" {
		t.Fatalf("DocID golden: got %s", id)
	}
	_, line := mk(t, Data, 7, 120, []byte("hello paperark"))
	want := "PA1:298D37CB:G1.1:D007.120:38BDEAAD:NBSWY3DPEBYGC4DFOJQXE2Y"
	if line != want {
		t.Fatalf("golden line:\n got %s\nwant %s", line, want)
	}
}

func TestRoundTrip(t *testing.T) {
	s, line := mk(t, Parity, 3, 42, binPayload())
	got, err := Parse(line)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.DocID != s.DocID || got.Type != s.Type || got.Idx != s.Idx || got.Cnt != s.Cnt ||
		string(got.Payload) != string(s.Payload) {
		t.Fatalf("round trip mismatch: %+v vs %+v", got, s)
	}
}

func TestCaseFoldAndJunkPrefix(t *testing.T) {
	_, line := mk(t, Data, 1, 9, []byte("case test"))
	mangled := "]Q1 junk " + strings.ToLower(line)
	got, err := Parse(mangled)
	if err != nil {
		t.Fatalf("Parse lowered+prefixed: %v", err)
	}
	if string(got.Payload) != "case test" {
		t.Fatalf("payload mismatch after fold: %q", got.Payload)
	}
}

func TestCorruptionDetected(t *testing.T) {
	_, line := mk(t, Data, 7, 120, []byte("hello paperark"))
	docid := DocID([]byte("test blob"))
	cases := map[string]string{
		"payload tail": line[:len(line)-1] + flipLast(line),
		"index":        strings.Replace(line, "D007", "D008", 1),
		"group":        strings.Replace(line, "G1.1", "G2.2", 1),
		"type":         strings.Replace(line, ":D007", ":P007", 1),
		"docid":        strings.Replace(line, docid, "00000000", 1),
		"cnt":          strings.Replace(line, ".120:", ".121:", 1),
	}
	for name, bad := range cases {
		if bad == line {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := Parse(bad); err == nil {
			t.Errorf("%s corruption not detected", name)
		}
	}
}

// flipLast returns a different valid Base32 char than the line's last char.
func flipLast(line string) string {
	if line[len(line)-1] == 'A' {
		return "B"
	}
	return "A"
}

func TestScannerSafeCharset(t *testing.T) {
	_, line := mk(t, Data, 12, 254, binPayload())
	for _, c := range line {
		ok := (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '.' || c == '-'
		if !ok {
			t.Fatalf("line contains non-scanner-safe char %q", c)
		}
	}
}
