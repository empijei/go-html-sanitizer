package main

import (
	"encoding/xml"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseGoVersion(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
		wantErr bool
	}{
		{
			name:    "standard go.mod",
			content: "module example.com/foo\n\ngo 1.26.0\n",
			want:    "v1.26.0+",
		},
		{
			name:    "with comment and v prefix",
			content: "module example.com/foo\ngo v1.27.1 // pinned\n",
			want:    "v1.27.1+",
		},
		{
			name:    "commented out directive ignored",
			content: "// go 1.20.0\ngo 1.26\n",
			want:    "v1.26+",
		},
		{
			name:    "missing directive",
			content: "module example.com/foo\n",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseGoVersion(tc.content)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseCoverFunc(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		want    float64
		wantErr bool
	}{
		{
			name: "typical output",
			output: strings.Join([]string{
				"github.com/example/pkg/a.go:10:\tFoo\t\t100.0%",
				"github.com/example/pkg/b.go:20:\tBar\t\t88.2%",
				"total:\t\t\t\t\t(statements)\t94.1%",
			}, "\n"),
			want: 94.1,
		},
		{
			name:   "zero percent",
			output: "total:\t\t(statements)\t0.0%\n",
			want:   0.0,
		},
		{
			name:   "hundred percent",
			output: "total:\t\t(statements)\t100.0%\n",
			want:   100.0,
		},
		{
			name:    "missing total line",
			output:  "github.com/example/pkg/a.go:10:\tFoo\t\t100.0%\n",
			wantErr: true,
		},
		{
			name:    "malformed percentage",
			output:  "total:\t\t(statements)\tNaN%\n",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCoverFunc(tc.output)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %f", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if math.Abs(got-tc.want) > 1e-9 {
				t.Fatalf("got %f, want %f", got, tc.want)
			}
		})
	}
}

func TestCoverageColor(t *testing.T) {
	tests := []struct {
		pct  float64
		want string
	}{
		{95.0, "#4c1"},
		{90.0, "#4c1"},
		{85.0, "#97ca00"},
		{75.0, "#a4a61d"},
		{65.0, "#dfb317"},
		{55.0, "#fe7d37"},
		{49.9, "#e05d44"},
	}
	for _, tc := range tests {
		if got := coverageColor(tc.pct); got != tc.want {
			t.Errorf("coverageColor(%v) = %q, want %q", tc.pct, got, tc.want)
		}
	}
}

func TestRenderBadge(t *testing.T) {
	svg := renderBadge("Go", "v1.26.0+", "#007d9c")

	var doc any
	if err := xml.Unmarshal([]byte(svg), &doc); err != nil {
		t.Fatalf("rendered SVG is not valid XML: %v\n%s", err, svg)
	}
	for _, want := range []string{`aria-label="Go: v1.26.0+"`, `<title>Go: v1.26.0+</title>`, `fill="#007d9c"`, ">Go<", ">v1.26.0+<"} {
		if !strings.Contains(svg, want) {
			t.Errorf("SVG missing %q:\n%s", want, svg)
		}
	}

	// Verify XML escaping on special characters.
	esc := renderBadge("a<b", "c&d", "#4c1")
	if err := xml.Unmarshal([]byte(esc), &doc); err != nil {
		t.Fatalf("escaped SVG is not valid XML: %v\n%s", err, esc)
	}
	if !strings.Contains(esc, "a&lt;b") || !strings.Contains(esc, "c&amp;d") {
		t.Errorf("SVG did not escape special characters:\n%s", esc)
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	goMod := filepath.Join(dir, "go.mod")
	cov := filepath.Join(dir, "coverage.out")
	out := filepath.Join(dir, "badges")

	if err := os.WriteFile(goMod, []byte("module example.com/test\n\ngo 1.26.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cov, []byte("mode: atomic\nexample.com/test/a.go:1.1,2.2 10 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runWith(goMod, cov, out, func(string) (float64, error) { return 100.0, nil }); err != nil {
		t.Fatalf("runWith failed: %v", err)
	}

	checks := map[string]string{
		"go-version.svg": "v1.26.0+",
		"license.svg":    "Apache-2.0",
		"coverage.svg":   "100.0%",
	}
	for name, substr := range checks {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var doc any
		if err := xml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s is not valid XML: %v", name, err)
		}
		if !strings.Contains(string(data), substr) {
			t.Errorf("%s missing %q", name, substr)
		}
	}
}
