package woothee

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"os"
	"testing"
)

type rustResult struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	OS          string `json:"os"`
	OSVersion   string `json:"os_version"`
	BrowserType string `json:"browser_type"`
	Version     string `json:"version"`
	Vendor      string `json:"vendor"`
}

type corpusLine struct {
	UA     string      `json:"ua"`
	Result *rustResult `json:"result"`
}

func loadCorpus(t testing.TB) []corpusLine {
	t.Helper()
	f, err := os.Open("testdata/rust_corpus.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var lines []corpusLine
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var l corpusLine
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("line %d: %v", len(lines)+1, err)
		}
		lines = append(lines, l)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 {
		t.Fatal("empty corpus")
	}
	return lines
}

func TestRustCorpus(t *testing.T) {
	const maxReported = 20
	lines := loadCorpus(t)
	mismatches := 0
	for _, l := range lines {
		got, ok := Parse(l.UA)
		var want Result
		if l.Result != nil {
			want = Result(*l.Result)
		}
		if ok == (l.Result != nil) && got == want {
			continue
		}
		mismatches++
		if mismatches <= maxReported {
			t.Errorf("ua %q\n got  %+v ok=%v\n want %+v ok=%v", l.UA, got, ok, want, l.Result != nil)
		}
	}
	if mismatches > 0 {
		t.Errorf("%d of %d user agents differ from Rust woothee", mismatches, len(lines))
	}
	t.Logf("%d user agents checked", len(lines))
}

func BenchmarkParse(b *testing.B) {
	lines := loadCorpus(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Parse(lines[i%len(lines)].UA)
	}
}
