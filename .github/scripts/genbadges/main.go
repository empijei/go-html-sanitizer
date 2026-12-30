package main

import (
	"bufio"
	"flag"
	"fmt"
	"html"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func main() {
	goModPath := flag.String("go-mod", "go.mod", "path to go.mod")
	coveragePath := flag.String("coverage", "coverage.out", "path to Go coverage profile")
	outDir := flag.String("out", "badges", "output directory for SVG badges")
	flag.Parse()

	if err := run(*goModPath, *coveragePath, *outDir); err != nil {
		fmt.Fprintf(os.Stderr, "genbadges: %v\n", err)
		os.Exit(1)
	}
}

func run(goModPath, coveragePath, outDir string) error {
	return runWith(goModPath, coveragePath, outDir, readCoverage)
}

func runWith(goModPath, coveragePath, outDir string, getCoverage func(string) (float64, error)) error {
	goModData, err := os.ReadFile(goModPath)
	if err != nil {
		return fmt.Errorf("read go.mod: %w", err)
	}
	goVer, err := parseGoVersion(string(goModData))
	if err != nil {
		return fmt.Errorf("parse go.mod: %w", err)
	}

	covPct, err := getCoverage(coveragePath)
	if err != nil {
		return fmt.Errorf("read coverage: %w", err)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	badges := map[string]string{
		"go-version.svg": renderBadge("Go", goVer, "#007d9c"),
		"license.svg":    renderBadge("license", "Apache-2.0", "#007ec6"),
		"coverage.svg":   renderBadge("coverage", fmt.Sprintf("%.1f%%", covPct), coverageColor(covPct)),
	}
	for name, svg := range badges {
		path := filepath.Join(outDir, name)
		if err := os.WriteFile(path, []byte(svg), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	return nil
}

func parseGoVersion(content string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "go" {
			ver := strings.TrimPrefix(fields[1], "v")
			if ver == "" {
				return "", fmt.Errorf("empty go directive version")
			}
			return "v" + ver + "+", nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("missing go directive")
}

func readCoverage(coveragePath string) (float64, error) {
	out, err := exec.Command("go", "tool", "cover", "-func="+coveragePath).CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("go tool cover -func: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return parseCoverFunc(string(out))
}

func parseCoverFunc(output string) (float64, error) {
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "total:" {
			raw := strings.TrimSuffix(fields[len(fields)-1], "%")
			pct, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(pct) || math.IsInf(pct, 0) {
				return 0, fmt.Errorf("invalid coverage percentage %q", fields[len(fields)-1])
			}
			return pct, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("missing total line in go tool cover output")
}

func coverageColor(pct float64) string {
	switch {
	case pct >= 90:
		return "#4c1"
	case pct >= 80:
		return "#97ca00"
	case pct >= 70:
		return "#a4a61d"
	case pct >= 60:
		return "#dfb317"
	case pct >= 50:
		return "#fe7d37"
	default:
		return "#e05d44"
	}
}

// verdanaWidths stores approximate glyph widths for Verdana 11px in tenths of a pixel.
var verdanaWidths = map[rune]int{
	' ': 39, '!': 43, '"': 51, '#': 90, '$': 70, '%': 118, '&': 80, '\'': 30,
	'(': 50, ')': 50, '*': 70, '+': 90, ',': 40, '-': 50, '.': 40, '/': 50,
	'0': 70, '1': 70, '2': 70, '3': 70, '4': 70, '5': 70, '6': 70, '7': 70,
	'8': 70, '9': 70, ':': 50, ';': 50, '<': 90, '=': 90, '>': 90, '?': 60,
	'@': 110, 'A': 75, 'B': 75, 'C': 77, 'D': 85, 'E': 70, 'F': 63, 'G': 85,
	'H': 83, 'I': 46, 'J': 50, 'K': 76, 'L': 61, 'M': 93, 'N': 82, 'O': 87,
	'P': 66, 'Q': 87, 'R': 76, 'S': 75, 'T': 68, 'U': 81, 'V': 75, 'W': 109,
	'X': 75, 'Y': 68, 'Z': 75, '[': 50, '\\': 50, ']': 50, '^': 90, '_': 70,
	'`': 70, 'a': 66, 'b': 69, 'c': 57, 'd': 69, 'e': 66, 'f': 39, 'g': 69,
	'h': 70, 'i': 30, 'j': 38, 'k': 65, 'l': 30, 'm': 107, 'n': 70, 'o': 67,
	'p': 69, 'q': 69, 'r': 47, 's': 57, 't': 43, 'u': 70, 'v': 65, 'w': 90,
	'x': 65, 'y': 65, 'z': 58, '{': 70, '|': 50, '}': 70, '~': 90,
}

func textWidthTenths(s string) int {
	w := 0
	for _, r := range s {
		if gw, ok := verdanaWidths[r]; ok {
			w += gw
		} else {
			w += 70
		}
	}
	return w
}

func renderBadge(label, value, color string) string {
	labelTextWidth := textWidthTenths(label)
	valueTextWidth := textWidthTenths(value)

	// 5px padding on each side of each segment (100 tenths total per segment).
	leftWidth := int(math.Ceil(float64(labelTextWidth+100) / 10.0))
	rightWidth := int(math.Ceil(float64(valueTextWidth+100) / 10.0))
	totalWidth := leftWidth + rightWidth

	labelX := leftWidth * 5
	valueX := leftWidth*10 + rightWidth*5

	alt := html.EscapeString(label + ": " + value)
	escLabel := html.EscapeString(label)
	escValue := html.EscapeString(value)
	escColor := html.EscapeString(color)

	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s">`+
			`<title>%s</title>`+
			`<linearGradient id="s" x2="0" y2="100%%">`+
			`<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>`+
			`<stop offset="1" stop-opacity=".1"/>`+
			`</linearGradient>`+
			`<clipPath id="r">`+
			`<rect width="%d" height="20" rx="3" fill="#fff"/>`+
			`</clipPath>`+
			`<g clip-path="url(#r)">`+
			`<rect width="%d" height="20" fill="#555"/>`+
			`<rect x="%d" width="%d" height="20" fill="%s"/>`+
			`<rect width="%d" height="20" fill="url(#s)"/>`+
			`</g>`+
			`<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">`+
			`<text aria-hidden="true" x="%d" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="%d">%s</text>`+
			`<text x="%d" y="140" transform="scale(.1)" fill="#fff" textLength="%d">%s</text>`+
			`<text aria-hidden="true" x="%d" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="%d">%s</text>`+
			`<text x="%d" y="140" transform="scale(.1)" fill="#fff" textLength="%d">%s</text>`+
			`</g>`+
			`</svg>`+"\n",
		totalWidth, alt,
		alt,
		totalWidth,
		leftWidth,
		leftWidth, rightWidth, escColor,
		totalWidth,
		labelX, labelTextWidth, escLabel,
		labelX, labelTextWidth, escLabel,
		valueX, valueTextWidth, escValue,
		valueX, valueTextWidth, escValue,
	)
}
