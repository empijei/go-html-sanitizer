package attr

import (
	"slices"
	"strings"
	"testing"
	"unicode"
)

func TestProp_AttrMatchersSafety(t *testing.T) {
	t.Parallel()

	// All ASCII 0x00..0x7f verified against explicit SafeRune/ID/Name/SpaceSeparatedTokens rules.
	bidiRunes := []rune{'\u061c', '\u200e', '\u200f', '\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069'}
	htmlMeta := []rune{'"', '\'', '&', '<', '>'}

	for b := range 128 {
		r := rune(b)
		s := string(r)
		wantSafe := !slices.Contains(htmlMeta, r) && r != 0x7f && (r >= 0x20 || r == '\t' || r == '\n' || r == '\r')
		if SafeRune(r) != wantSafe {
			t.Fatalf("SafeRune(0x%02x)=%v want %v", b, SafeRune(r), wantSafe)
		}
		wantFreeText := r != '<' && r != '>' && r != 0x7f && (r >= 0x20 || r == '\t' || r == '\n' || r == '\r')
		if FreeText(s) != wantFreeText {
			t.Fatalf("FreeText(0x%02x)=%v want %v", b, FreeText(s), wantFreeText)
		}
		wantID := wantSafe && !unicode.IsSpace(r)
		if ID(s) != wantID {
			t.Fatalf("ID(0x%02x)=%v want %v", b, ID(s), wantID)
		}
		if UseMap("#"+s) != wantID {
			t.Fatalf("UseMap(#0x%02x)=%v want %v", b, UseMap("#"+s), wantID)
		}
		wantName := unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.Is(unicode.Dash, r) || r == '_'
		if Name(s) != wantName {
			t.Fatalf("Name(0x%02x)=%v want %v", b, Name(s), wantName)
		}
		wantTok := wantName || unicode.IsSpace(r)
		if SpaceSeparatedTokens(s) != wantTok {
			t.Fatalf("SpaceSeparatedTokens(0x%02x)=%v want %v", b, SpaceSeparatedTokens(s), wantTok)
		}
	}

	for _, r := range bidiRunes {
		s := string(r)
		if SafeRune(r) || FreeText(s) || ID(s) || UseMap("#"+s) {
			t.Fatalf("BiDi rune U+%04X was accepted", r)
		}
	}

	// Empty strings must be rejected by non-empty matchers.
	for name, ok := range map[string]bool{
		"ID":                   ID(""),
		"UseMap":               UseMap(""),
		"UseMap(#)":            UseMap("#"),
		"Name":                 Name(""),
		"SpaceSeparatedTokens": SpaceSeparatedTokens(""),
		"Rel":                  Rel(""),
		"Dir":                  Dir(""),
		"Lang":                 Lang(""),
		"Coords":               Coords(""),
		"TimeISO8601":          TimeISO8601(""),
		"NumberOrPercent":      NumberOrPercent(""),
	} {
		if ok {
			t.Fatalf("%s accepted empty string", name)
		}
	}

	// Unicode numerals and signs rejected by NumberOrPercent.
	for _, bad := range []string{"Ⅻ", "١٢", "+10", "-10", "10.5", "10%%", "10px", "10 "} {
		if NumberOrPercent(bad) {
			t.Fatalf("NumberOrPercent accepted %q", bad)
		}
	}
	for _, good := range []string{"0", "10", "100%", "0%"} {
		if !NumberOrPercent(good) {
			t.Fatalf("NumberOrPercent rejected %q", good)
		}
	}

	// Rel must reject dangerous tokens (opener, stylesheet, preload, icon, etc.).
	for _, bad := range []string{"opener", "stylesheet", "preload", "modulepreload", "prefetch", "preconnect", "prerender", "manifest", "icon", "nofollow stylesheet"} {
		if Rel(bad) {
			t.Fatalf("Rel accepted disallowed token %q", bad)
		}
	}
	if !Rel("nofollow noreferrer ugc") {
		t.Fatalf("Rel rejected default safe rel")
	}

	// Lang length cutoff (35).
	if !Lang("en-US") || Lang(strings.Repeat("a", 36)) || Lang("en-") || Lang("a") {
		t.Fatalf("Lang boundary check failed")
	}

	// Dir / Shapes / Open / NoWrap sanity.
	if !Dir("LTR") || !Dir("rtl") || !Dir("auto") || Dir("up") {
		t.Fatalf("Dir check failed")
	}
	if !Open("") || !Open("OPEN") || Open("true") {
		t.Fatalf("Open check failed")
	}
	if !NoWrap("") || !NoWrap("NOWRAP") || NoWrap("yes") {
		t.Fatalf("NoWrap check failed")
	}
}
