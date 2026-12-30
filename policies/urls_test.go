package policies

import (
	"strings"
	"testing"

	"github.com/empijei/tst"
)

func TestMatchWXDescriptor(t *testing.T) {
	tst.Go(t)

	tst.Is(true, matchWidthOrDensityDescriptor("10w"), t)
	tst.Is(true, matchWidthOrDensityDescriptor("10x"), t)
	tst.Is(true, matchWidthOrDensityDescriptor("10.2x"), t)

	tst.Is(false, matchWidthOrDensityDescriptor("10.2w"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("-10.2x"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("-1w"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("+1w"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("+1x"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("0x"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("10r"), t)
}

func TestURIsValid(t *testing.T) {
	tst.Go(t)
	u := NewURIs()

	tst.Is(true, u.valid("https://example.com/path"), t)
	tst.Is(true, u.valid("/relative/path"), t)
	tst.Is(true, u.valid("#fragment"), t)
	tst.Is(true, u.validForType("mailto:user@example.com", uriExternal), t)
	tst.Is(false, u.validForType("mailto:user@example.com", uriImageResource), t)
	tst.Is(true, u.validForType("data:image/png;base64,iVBORw0KGgo=", uriImageResource), t)
	tst.Is(false, u.validForType("data:image/png;base64,iVBORw0KGgo=", uriExternal), t)

	// data: URIs require ;base64, and valid non-empty base64 payload.
	tst.Is(false, u.valid("data:image/png;notbase64,AAAA"), t)
	tst.Is(false, u.valid("data:image/png,rawdata"), t)
	tst.Is(false, u.valid("data:image/png;base64"), t)
	tst.Is(false, u.valid("data:image/png;base64,"), t)
	tst.Is(false, u.valid("data:image/png;base64,not!valid!base64"), t)

	// iframe.srcdoc is blocked and xlink:href is validated.
	v, ok := u.Validator("iframe", "srcdoc")
	tst.Is(true, ok, t)
	tst.Is(false, v("<b>hi</b>"), t)

	v, ok = u.Validator("a", "xlink:href")
	tst.Is(true, ok, t)
	tst.Is(true, v("https://example.com"), t)
	tst.Is(false, v("javascript:void(0)"), t)

	// Protocol-relative URLs must be rejected even when BlockRelative is false.
	tst.Is(false, u.valid("//example.com/path"), t)
	tst.Is(false, u.valid("///example.com/path"), t)
	tst.Is(false, u.valid("//example.com"), t)

	// Leading/trailing whitespace must be rejected.
	tst.Is(false, u.valid(" https://example.com"), t)
	tst.Is(false, u.valid("https://example.com "), t)
	tst.Is(false, u.valid("\thttps://example.com"), t)
	tst.Is(false, u.valid(" data:image/png;base64,iVBORw0KGgo="), t)
	tst.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo= "), t)

	// Disallowed schemes.
	tst.Is(false, u.valid("http://example.com"), t)
	tst.Is(false, u.valid("javascript:void(0)"), t)
	tst.Is(false, u.valid("data:image/svg+xml,<svg/>"), t)

	// Authority-less / opaque https URLs and embedded userinfo credentials must be rejected.
	tst.Is(false, u.valid("https:"), t)
	tst.Is(false, u.valid("https://"), t)
	tst.Is(false, u.valid("https:///"), t)
	tst.Is(false, u.valid("https://:443"), t)
	tst.Is(false, u.valid("https:evil.com"), t)
	tst.Is(false, u.valid("https://trusted.example@evil.example/"), t)
	tst.Is(false, u.valid("https://user:pass@example.com/"), t)

	// data: URIs must reject query and fragment components (including trailing bare "?").
	tst.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo=?extra"), t)
	tst.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo=?"), t)
	tst.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo=#frag"), t)

	// Extended URI-bearing attributes are governed.
	for _, tc := range []struct{ tag, attr string }{
		{"meta", "content"},
		{"param", "value"},
		{"img", "dynsrc"},
		{"img", "lowsrc"},
		{"div", "xml:base"},
	} {
		fn, ok := u.Validator(tc.tag, tc.attr)
		tst.Is(true, ok, t)
		tst.Is(false, fn("https://example.com"), t)
	}
	for _, tc := range []struct{ tag, attr string }{
		{"portal", "src"},
		{"fencedframe", "src"},
		{"model", "src"},
		{"a", "attributionsrc"},
		{"area", "attributionsrc"},
		{"img", "attributionsrc"},
		{"script", "attributionsrc"},
	} {
		fn, ok := u.Validator(tc.tag, tc.attr)
		tst.Is(true, ok, t)
		tst.Is(true, fn("https://example.com"), t)
		tst.Is(false, fn("javascript:void(0)"), t)
		tst.Is(false, fn("https://good.example https://evil.example"), t)
	}

	// Typed-nil *URIs must fail closed without panicking.
	var nilURIs *URIs
	fn, ok := nilURIs.Validator("a", "href")
	tst.Is(true, ok, t)
	tst.Is(false, fn("https://example.com"), t)
	tst.Is(false, nilURIs.validSet("https://example.com/a.png 1x"), t)
	tst.Be(nilURIs.Clone() == nil, t)
	tst.Be(nilURIs.CloneURIs() == nil, t)

	// Clone must deep-copy AllowSchemes and BlockRelative independently.
	orig := NewURIs()
	cloned := orig.Clone()
	cloned.BlockRelative = true
	cloned.AllowSchemes["http"] = nil
	tst.Is(false, orig.BlockRelative, t)
	_, origHasHTTP := orig.AllowSchemes["http"]
	tst.Is(false, origHasHTTP, t)
	tst.Is(true, cloned.valid("http://example.com"), t)
	tst.Is(false, orig.valid("http://example.com"), t)

	u.BlockRelative = true
	tst.Is(false, u.valid("/relative/path"), t)
	tst.Is(false, u.valid("//example.com/path"), t)
	tst.Is(true, u.valid("https://example.com/path"), t)
}

func TestURIsValidSet(t *testing.T) {
	tst.Go(t)
	u := NewURIs()

	tst.Is(true, u.validSet("https://example.com/a.png 1x, https://example.com/b.png 2x"), t)
	tst.Is(true, u.validSet("https://example.com/a.png, https://example.com/b.png"), t)
	tst.Is(true, u.validSet("data:image/png;base64,iVBORw0KGgo= 1x, https://example.com/b.png 2x"), t)
	tst.Is(true, u.validSet("https://example.com/a.png 100w"), t)

	tst.Is(false, u.validSet(""), t)
	tst.Is(false, u.validSet(",https://example.com/a.png"), t)
	tst.Is(false, u.validSet("https://example.com/a.png,"), t)
	tst.Is(false, u.validSet("https://example.com/a.png 0w"), t)
	tst.Is(false, u.validSet("https://example.com/a.png 0x"), t)
	tst.Is(false, u.validSet("https://example.com/a.png +1w"), t)
	tst.Is(false, u.validSet("https://example.com/a.png 1x\u00a0, https://example.com/b.png"), t)
	tst.Is(false, u.validSet("https://example.com/a.png 1x, javascript:void(0) 2x"), t)
	tst.Is(false, u.validSet("//example.com/a.png 1x"), t)
}

func TestURIsExplainURI(t *testing.T) {
	tst.Go(t)
	u := NewURIs()

	cases := []struct {
		tag, attr, val string
		wantSubstr     string
	}{
		{"a", "href", "javascript:alert(1)", `scheme "javascript" is not allowed`},
		{"a", "href", "//example.com/x", "protocol-relative"},
		{"a", "href", "https://user:pass@example.com/", "userinfo credentials"},
		{"a", "href", "https://:443", "missing hostname"},
		{"a", "href", "https:evil.com", "must include authority"},
		{"a", "href", "data:image/png;base64,iVBORw0KGgo=", "only allowed on image attributes"},
		{"img", "src", "data:image/svg+xml,<svg/>", "unsupported data: URI media type"},
		{"img", "src", "data:image/png;base64,iVBORw0KGgo=?", "query and fragment components are not allowed"},
		{"img", "src", "data:image/png;base64,not!valid!", "invalid base64"},
		{"img", "srcset", "https://example.com/a.png 0x", "invalid srcset descriptor"},
		{"iframe", "srcdoc", "<b>x</b>", "always blocked"},
		{"div", "xml:base", "https://example.com", "xml:base attribute is always blocked"},
	}
	for _, tc := range cases {
		applies, ok, reason := u.ExplainURI(tc.tag, tc.attr, tc.val)
		tst.Is(true, applies, t)
		tst.Is(false, ok, t)
		tst.Be(strings.Contains(reason, tc.wantSubstr), t)
	}
}

func TestURIsFastPathMatchesSlowPath(t *testing.T) {
	tst.Go(t)
	samples := []string{
		"", "#", "#a", "#a?b=1&c=2", "#a'b(c)d!e$f*g+h,i;j=k:l@m/n",
		"/", "/a", "/a/b-c_d.e~f", "//example.com", "///example.com", "/\\evil.com",
		"LICENSE.txt", "js/jquery-3.5.1.min.js", "./a/b", "../a/b", "a/b:c", "a:b", ":foo",
		"http://example.com", "http://example.com/path?a=1#b", "HTTP://example.com",
		"javascript:alert(1)", "JAVASCRIPT:alert(1)", "ftp://example.com/file", "vbscript:msgbox(1)",
		"mailto:user@example.com", "data:image/png;base64,iVBORw0KGgo=", "data:image/png;base64,iVBORw0KGgo=?",
		"https://", "https://example.com", "https://example.com:", "https://example.com:443/a?b=1#c",
		"https://example.com#", "https://example.com?", "https://example.com/?a=1&b=2#frag",
		"https://example.com/a'b!c$d&e(f)g*h+i,j;k=l:m@n",
		"https://user@example.com/", "https://:443", "https:evil.com",
		"https://example.com/foo bar", "https://example.com/%20", "https://[::1]/a",
	}
	for _, allowHTTP := range []bool{false, true} {
		for _, blockRel := range []bool{false, true} {
			u := NewURIs()
			u.BlockRelative = blockRel
			if allowHTTP {
				u.AllowSchemes["http"] = nil
			}
			for _, s := range samples {
				for _, kind := range []uriType{uriExternal, uriImageResource} {
					fast := u.validForType(s, kind)
					slow, _ := u.explainForType(s, kind)
					if fast != slow {
						t.Errorf("allowHTTP=%v BlockRelative=%v kind=%v url=%q: fast=%v != slow=%v", allowHTTP, blockRel, kind, s, fast, slow)
					}
				}
			}
		}
	}
}
