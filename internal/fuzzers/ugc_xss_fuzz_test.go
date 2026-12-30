package fuzzers

import (
	"slices"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/policies"
	"golang.org/x/net/html"
)

var (
	ugcBuilder    = policies.UserGeneratedContent()
	ugcPolicy     = mustBuildFuzz(ugcBuilder)
	strictBuilder = policies.Strict()
	strictPolicy  = mustBuildFuzz(strictBuilder)
)

// FuzzUGCNoXSS fuzzes policies.UserGeneratedContent with arbitrary HTML inputs
// and verifies that no unwanted tags, scripts, event handlers, comments,
// foreign namespaces, unsafe URIs, container breakouts, or mXSS mutations
// survive sanitization.
func FuzzUGCNoXSS(f *testing.F) {
	for _, seed := range xssSeedCorpus {
		f.Add(seed)
	}

	opts := oracleOptions{
		allowRelative: true,
	}

	f.Fuzz(func(t *testing.T, in string) {
		out := sanitizeChecked(t, ugcPolicy, in)

		verifySanitized(t, ugcBuilder, in, out, opts)
		verifyHostContainerIsolation(t, ugcBuilder, in, out, "div", opts)
		verifyUGCHardeningAttrs(t, in, out)

		// Second pass must also satisfy every security invariant.
		out2 := sanitizeChecked(t, ugcPolicy, out)
		verifySanitized(t, ugcBuilder, in, out2, opts)
		verifyUGCHardeningAttrs(t, in, out2)
	})
}

// verifyUGCHardeningAttrs asserts that UGC's security/privacy modifiers
// (crossorigin=anonymous on <img>, rel containing nofollow/noreferrer/ugc on
// <a>) cannot be bypassed by malformed HTML or duplicate attributes.
func verifyUGCHardeningAttrs(t *testing.T, rawInput, sanitized string) {
	t.Helper()
	nodes, err := html.ParseFragmentWithOptions(
		strings.NewReader(sanitized),
		bodyContextNode,
		html.ParseOptionEnableScripting(true),
	)
	if err != nil {
		t.Fatalf("failed to parse sanitized output: %v", err)
	}
	for _, root := range nodes {
		for n := range root.Descendants() {
			if n.Type != html.ElementNode {
				continue
			}
			switch n.Data {
			case "img":
				if got := getAttr(n, "crossorigin"); got != "anonymous" {
					t.Fatalf("<img> missing crossorigin=anonymous (got %q)!\ninput: %q\nsanitized: %q",
						got, rawInput, sanitized)
				}
			case "a":
				relTokens := strings.Fields(strings.ToLower(getAttr(n, "rel")))
				for _, required := range []string{"nofollow", "noreferrer", "ugc"} {
					if !slices.Contains(relTokens, required) {
						t.Fatalf("<a> missing required rel token %q (rel=%q)!\ninput: %q\nsanitized: %q",
							required, getAttr(n, "rel"), rawInput, sanitized)
					}
				}
			}
		}
	}
}

// FuzzStrictNoMarkup fuzzes policies.Strict() (empty Policy) and verifies that
// zero HTML elements, tags, attributes, comments, doctypes, scripts, or event
// handlers ever appear in the output across all parser modes and round-trips.
func FuzzStrictNoMarkup(f *testing.F) {
	for _, seed := range xssSeedCorpus {
		f.Add(seed)
	}

	opts := oracleOptions{
		checkStrictTextOnly: true,
		checkNoURIs:         true,
	}

	f.Fuzz(func(t *testing.T, in string) {
		out := sanitizeChecked(t, strictPolicy, in)

		verifySanitized(t, strictBuilder, in, out, opts)
		verifyHostContainerIsolation(t, strictBuilder, in, out, "div", opts)
		verifyHostContainerIsolation(t, strictBuilder, in, out, "td", opts)

		out2 := sanitizeChecked(t, strictPolicy, out)
		verifySanitized(t, strictBuilder, in, out2, opts)
	})
}
