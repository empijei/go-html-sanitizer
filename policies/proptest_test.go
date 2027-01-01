package policies

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/empijei/go-html-sanitizer/internal/uriattrs"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

func refIsValidURI(u *URIs, kind uriattrs.Kind, raw string) bool {
	if u == nil || raw == "" {
		return false
	}
	if containsForbiddenNonASCII(raw) {
		return false
	}
	if strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		if len(raw) < 5 || !strings.EqualFold(raw[:5], "data:") {
			return false
		}
		if raw != strings.TrimSpace(raw) {
			return false
		}
		raw = newLineStripper.Replace(raw)
	}
	pu, err := url.Parse(raw)
	if err != nil || !canonicalURLMatches(raw, pu) {
		return false
	}
	if kind == uriattrs.Fragment {
		return strings.HasPrefix(raw, "#") && pu.Scheme == "" && pu.Host == "" && pu.User == nil && pu.Path == "" && !pu.ForceQuery && pu.RawQuery == "" && pu.Fragment != ""
	}
	if pu.Scheme == "" {
		if pu.Host != "" || strings.HasPrefix(raw, "//") {
			return false
		}
		return !u.BlockRelative
	}
	switch pu.Scheme {
	case "http", "https":
		if pu.Opaque != "" || pu.Hostname() == "" || pu.User != nil {
			return false
		}
	case "data":
		if kind != uriattrs.ImageResource && kind != uriattrs.ResourceSet {
			return false
		}
	case "mailto":
		if kind != uriattrs.External {
			return false
		}
	}
	check, ok := u.AllowSchemes[pu.Scheme]
	if !ok {
		return false
	}
	if check == nil {
		return true
	}
	return check(pu)
}

func TestProp_URIsMcKeemanDifferential(t *testing.T) {
	t.Parallel()

	samples := []string{
		"", "#", "#a", "#a?b=1", "#a b", "#a/b:c",
		"/", "/a", "/a/b-c_d.e~f", "/a?b=1", "//example.com", "///example.com", "/\\evil.com",
		"rel/path", "./a:b", "../a", "a:b", ":foo", "foo",
		"http://example.com", "http://example.com:80/a?b=1#c", "HTTP://example.com",
		"https://", "https://example.com", "https://example.com:", "https://example.com:443/a?b=1#c",
		"https://example.com:abc", "https://user@example.com/", "https://user@", "https://@",
		"https://[::1]/a", "https://[::1", "https://bad host/a", "https://:443", "https:evil.com",
		"https://example.com#", "https://example.com?", "https://example.com/a%20b",
		"https://example.com/a b", " https://example.com", "https://example.com ",
		"javascript:alert(1)", "JAVASCRIPT:alert(1)", "java\tscript:alert(1)", "vbscript:msgbox(1)",
		"mailto:user@example.com", "mailto://user@example.com",
		"data:image/png;base64,iVBORw0KGgo=", "data:image/png;base64,iVBORw0KGgo=?",
		"data:image/png;base64,iVBORw0KGgo=#f", "data:image/png;base64,not!valid",
		"data:image/png;base64,\niVBORw0KGgo=", "data:image/svg+xml,<svg/>",
		"data:text/html,<script>alert(1)</script>", " data:image/png;base64,iVBORw0KGgo=",
		"data:image/png;base64,iVBORw0KGgo= ", "ftp://example.com/a",
		"https://example.com/a'b!c$d&e(f)g*h+i,j;k=l:m@n",
		"https://example.com/a?b=1&c=2#d?e=3",
		"https://en.wikipedia.org/wiki/Café",
		"HTTPS://example.com/wiki/Café?q=über#sección",
		"/wiki/München",
		"#sección",
		"MAILTO:user@example.com",
		"DATA:image/png;base64,iVBORw0KGgo=",
		"DATA:image/png;base64,\niVBORw0KGgo=",
		"https://example.com/\xff",
		"https://example.com/a\u00a0b",
		"https://example.com/a\u0085b",
		"https://example.com/a\u202eb",
		"https://example.com/?q=\u202e",
		"#\u202e",
		"//00000000@#00",
	}

	targets := uriattrs.AllTargets()
	targets = append(targets,
		uriattrs.Target{Tag: "div", Attr: "xml:base", Kind: uriattrs.Blocked},
		uriattrs.Target{Tag: "a", Attr: "xlink:href", Kind: uriattrs.External},
		uriattrs.Target{Tag: "div", Attr: "title", Kind: 0},
	)

	var nilURIs *URIs
	configs := []*URIs{nilURIs}
	for _, allowHTTP := range []bool{false, true} {
		for _, blockRel := range []bool{false, true} {
			u := NewURIs()
			u.BlockRelative = blockRel
			if allowHTTP {
				u.AllowSchemes["http"] = nil
			}
			configs = append(configs, u)
		}
	}

	// Tier-1 deterministic grid.
	for ci, u := range configs {
		for _, tg := range targets {
			for _, s := range samples {
				ap1, ok1 := u.ValidateURI(tg.Tag, tg.Attr, s)
				ap2, ok2, _ := u.ExplainURI(tg.Tag, tg.Attr, s)
				if ap1 != ap2 || ok1 != ok2 {
					t.Fatalf("cfg=%d (%s.%s) url=%q: mismatch Validate=(%v,%v) Explain=(%v,%v)",
						ci, tg.Tag, tg.Attr, s, ap1, ok1, ap2, ok2)
				}
				if ap1 && tg.Attr != "xml:base" {
					k, _ := uriattrs.Lookup(tg.Tag, tg.Attr)
					if k != uriattrs.Blocked && k != uriattrs.ResourceSet {
						fast := u.validForType(s, k)
						slow, _ := u.explainForType(s, k)
						ref := refIsValidURI(u, k, s)
						if fast != slow || fast != ref {
							t.Fatalf("cfg=%d (%s.%s) kind=%v url=%q: fast=%v slow=%v ref=%v",
								ci, tg.Tag, tg.Attr, k, s, fast, slow, ref)
						}
					}
				}
			}
		}
	}

	// Tier-2 raw-wire URI generator.
	rng := rand.New(rand.NewPCG(0x11223344, 0x55667788))
	alpha := "abAB09:/?#[]@!$&'()*+,;=.-_~%\\ \t\n\r\f\x00é中\u00a0\u202e\xff"
	prefixes := []string{"", "https://", "HTTPS://", "http://", "https:", "//", "/", "#", "mailto:", "MAILTO:", "data:", "DATA:", "javascript:", "HTTP://", "./"}
	kinds := []uriattrs.Kind{uriattrs.External, uriattrs.Resource, uriattrs.ImageResource, uriattrs.Fragment}
	for trial := range 2500 {
		p := prefixes[rng.IntN(len(prefixes))]
		n := rng.IntN(28)
		var sb strings.Builder
		sb.WriteString(p)
		for range n {
			sb.WriteByte(alpha[rng.IntN(len(alpha))])
		}
		s := sb.String()
		u := configs[1+rng.IntN(len(configs)-1)]
		k := kinds[rng.IntN(len(kinds))]
		fast := u.validForType(s, k)
		slow, _ := u.explainForType(s, k)
		ref := refIsValidURI(u, k, s)
		if fast != slow || fast != ref {
			t.Fatalf("trial %d kind=%v url=%q: fast=%v slow=%v ref=%v", trial, k, s, fast, slow, ref)
		}
	}
}

func TestProp_SrcsetWHATWGDifferential(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(0x99887766, 0x55443322))

	u := NewURIs()
	uNoRel := NewURIs()
	uNoRel.BlockRelative = true

	edgeCases := []string{
		"", "   ", ",", ",,",
		"https://example.com/a.png",
		"https://example.com/a.png,",
		",https://example.com/a.png",
		"https://example.com/a.png,,https://example.com/b.png",
		"https://example.com/a.png 1x, https://example.com/b.png 2x",
		"https://example.com/a.png 0w",
		"https://example.com/a.png 1w",
		"https://example.com/a.png -1w",
		"https://example.com/a.png +1w",
		fmt.Sprintf("https://example.com/a.png %dw", math.MaxInt64),
		"https://example.com/a.png 9999999999999999999999w",
		"https://example.com/a.png 0x",
		"https://example.com/a.png 0.0x",
		"https://example.com/a.png -1.0x",
		"https://example.com/a.png +1.0x",
		"https://example.com/a.png 1e400x",
		"https://example.com/a.png 1.5x",
		"https://example.com/a.png 1x\u00a0, https://example.com/b.png",
		"https://example.com/a.png,javascript:alert(1)",
		"https://example.com/a,b.png 1x",
		"data:image/png;base64,iVBORw0KGgo= 1x, https://example.com/b.png 2x",
		"data:image/svg+xml,<svg/> 1x",
		"//example.com/a.png 1x",
	}

	urls := []string{
		"https://example.com/a.png", "https://example.com/a,b.png", "/rel.png",
		"//evil.com/a.png", "javascript:alert(1)", "data:image/png;base64,iVBORw0KGgo=",
		"data:image/svg+xml,<svg/>", "",
	}
	descs := []string{"", "1x", "2x", "0x", "-1x", "+1x", "1e400x", "100w", "0w", "-1w", "1.5w", "bad", "1x\u00a0"}
	seps := []string{" ", "\t", "\n", "\r", "\f", "  ", ""}

	check := func(pol *URIs, label, s string) {
		got := pol.validSet(s)
		exp, _ := pol.explainSet(s)
		if got != exp {
			t.Fatalf("[%s] validSet(%q)=%v != explainSet=%v", label, s, got, exp)
		}
		if got {
			// Independent WHATWG candidate extraction check: every extracted candidate must pass validForType.
			rem := s
			nCand := 0
			for {
				rem = strings.TrimLeft(rem, asciiWhitespace)
				if rem == "" {
					break
				}
				if rem[0] == ',' {
					t.Fatalf("[%s] accepted srcset with leading/consecutive comma: %q", label, s)
				}
				end := strings.IndexAny(rem, asciiWhitespace)
				var urlPart string
				if end < 0 {
					urlPart, rem = rem, ""
				} else {
					urlPart, rem = rem[:end], rem[end:]
				}
				if strings.HasSuffix(urlPart, ",") {
					urlPart = strings.TrimSuffix(urlPart, ",")
					if !pol.validForType(urlPart, uriattrs.ResourceSet) {
						t.Fatalf("[%s] accepted srcset with invalid URL %q in %q", label, urlPart, s)
					}
					nCand++
					continue
				}
				if !pol.validForType(urlPart, uriattrs.ResourceSet) {
					t.Fatalf("[%s] accepted srcset with invalid URL %q in %q", label, urlPart, s)
				}
				nCand++
				rem = strings.TrimLeft(rem, asciiWhitespace)
				if rem == "" {
					break
				}
				if ci := strings.IndexByte(rem, ','); ci >= 0 {
					desc := strings.Trim(rem[:ci], asciiWhitespace)
					if desc != "" && !matchWidthOrDensityDescriptor(desc) {
						t.Fatalf("[%s] accepted srcset with invalid desc %q in %q", label, desc, s)
					}
					rem = rem[ci+1:]
				} else {
					desc := strings.Trim(rem, asciiWhitespace)
					if desc != "" && !matchWidthOrDensityDescriptor(desc) {
						t.Fatalf("[%s] accepted srcset with invalid desc %q in %q", label, desc, s)
					}
					break
				}
			}
			if nCand == 0 {
				t.Fatalf("[%s] accepted empty srcset %q", label, s)
			}
		}
	}

	for i, s := range edgeCases {
		check(u, fmt.Sprintf("edge-rel[%d]", i), s)
		check(uNoRel, fmt.Sprintf("edge-norel[%d]", i), s)
	}
	for trial := range 1500 {
		var sb strings.Builder
		n := rng.IntN(4)
		for i := range n {
			if i > 0 {
				sb.WriteString(",")
				sb.WriteString(seps[rng.IntN(len(seps))])
			}
			sb.WriteString(urls[rng.IntN(len(urls))])
			if rng.IntN(2) == 0 {
				sb.WriteString(seps[rng.IntN(len(seps))])
				sb.WriteString(descs[rng.IntN(len(descs))])
			}
		}
		if rng.IntN(5) == 0 {
			sb.WriteByte(',')
		}
		s := sb.String()
		check(u, fmt.Sprintf("rand-rel[%d]", trial), s)
		check(uNoRel, fmt.Sprintf("rand-norel[%d]", trial), s)
	}
}

func slowHasNetworkHost(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Host != ""
}

func TestProp_HasNetworkHostDifferential(t *testing.T) {
	t.Parallel()
	samples := []string{
		"", "   ", "#", "#frag", "/", "/rel", "//example.com", "///example.com",
		"http://", "https://", "http://example.com", "https://example.com",
		"https://example.com/a?b=1#c", "https://example.com:443/a",
		"https://user@", "https://@", "https://[::1", "https://example.com:abc",
		"https://bad host", "https://bad host/a", "https://example.com/\x00",
		"https://example.com/%20", "mailto:user@example.com", "mailto://example.com",
		"https://a:b@example.com", "https://:443", "http:///a", "https://?q=1",
		"https://#f", "HTTPS://example.com", "  https://example.com  ",
		"https://example.com\t/a", "https://example.com\n/a",
	}

	var mismatches []string
	for _, s := range samples {
		got := hasNetworkHost(s)
		want := slowHasNetworkHost(s)
		if got != want {
			mismatches = append(mismatches, fmt.Sprintf("%q: got=%v want=%v", s, got, want))
		}
	}

	rng := rand.New(rand.NewPCG(0xfeedface, 0x12345678))
	prefixes := []string{"https://", "http://", "//", "mailto:", ""}
	alpha := "ab09:/?#[]@ .-%\t\n\x00"
	for range 2000 {
		var sb strings.Builder
		sb.WriteString(prefixes[rng.IntN(len(prefixes))])
		for range rng.IntN(20) {
			sb.WriteByte(alpha[rng.IntN(len(alpha))])
		}
		s := sb.String()
		got := hasNetworkHost(s)
		want := slowHasNetworkHost(s)
		if got != want && len(mismatches) < 15 {
			mismatches = append(mismatches, fmt.Sprintf("%q: got=%v want=%v", s, got, want))
		}
	}
	if len(mismatches) > 0 {
		t.Fatalf("hasNetworkHost mismatches (%d shown):\n%s", len(mismatches), strings.Join(mismatches, "\n"))
	}
}

func TestProp_ModifierCallOrderAndHardeningInvariants(t *testing.T) {
	t.Parallel()

	// Tier-1: AddCrossOrigin, AddIFrameSandbox, and PrefixIDs work identically
	// before vs after configuring Allow/Must; AddRel and AddTarget are applied
	// after configuring Allow.
	build := func(modsFirst bool) *sanitize.Policy {
		b := Base()
		applyOrderIndependentMods := func() {
			AddCrossOrigin(b)
			AddIFrameSandbox(b, SandboxAllowForms)
			PrefixIDs(b, DefaultIDPrefix)
		}
		setAllow := func() {
			b.Allow["a"] = sanitize.Attributes{"href": sanitize.AnyValue, "rel": sanitize.AnyValue, "target": sanitize.AnyValue, "id": sanitize.AnyValue}
			b.Allow["img"] = sanitize.Attributes{"src": sanitize.AnyValue, "name": sanitize.AnyValue, "usemap": sanitize.AnyValue, "id": sanitize.AnyValue}
			b.Allow["iframe"] = sanitize.Attributes{"src": sanitize.AnyValue, "sandbox": sanitize.AnyValue, "name": sanitize.AnyValue}
			b.Allow["map"] = sanitize.Attributes{"name": sanitize.AnyValue}
			b.Allow["td"] = sanitize.Attributes{"headers": sanitize.AnyValue}
			b.Allow["table"] = sanitize.NoAttributes
			b.Allow["tbody"] = sanitize.NoAttributes
			b.Allow["tr"] = sanitize.NoAttributes
		}
		if modsFirst {
			applyOrderIndependentMods()
			setAllow()
		} else {
			setAllow()
			applyOrderIndependentMods()
		}
		AddRel(b)
		AddTarget(b)
		// Repeated Build() and Clone() must be stable and isolated.
		_ = b.Clone().MustBuild()
		return b.MustBuild()
	}

	pBefore := build(true)
	pAfter := build(false)
	inputs := []string{
		`<a id="x" href="https://example.com" rel="opener external" target="_top">l</a>`,
		`<a id="x" href="/local" target="_blank">l</a>`,
		`<img id="i" name="n" src="https://example.com/a.png" usemap="#m1">`,
		`<map name="m1"></map>`,
		`<iframe name="f" src="https://example.com" sandbox="allow-scripts allow-same-origin"></iframe>`,
		`<table><tbody><tr><td headers="h1 h2">c</td></tr></tbody></table>`,
		// >64 rel tokens (relAddPool maxPooledMapSize=64 cutoff).
		`<a href="https://example.com" rel="` + strings.Repeat("external author ", 40) + `">many-rel</a>`,
	}
	for _, in := range inputs {
		g1 := pBefore.SanitizeString(in)
		g2 := pAfter.SanitizeString(in)
		if g1 != g2 {
			t.Fatalf("call-order mismatch for %q:\nbefore: %q\nafter:  %q", in, g1, g2)
		}
	}

	// Verify PrefixIDs covers all 13 clobberable name tags + id + usemap + headers and is idempotent.
	bPref := &sanitize.PolicyBuilder{
		Allow: sanitize.Filter{
			sanitize.AllTags: {"id": sanitize.AnyValue},
		},
		URIs: NewURIs(),
	}
	nameTags := []string{"map", "img", "form", "iframe", "object", "embed", "a", "input", "button", "select", "textarea", "fieldset", "output"}
	for _, tag := range nameTags {
		am := sanitize.Attributes{"name": sanitize.AnyValue}
		if tag == "img" || tag == "iframe" || tag == "input" {
			am["src"] = sanitize.AnyValue
		}
		if tag == "img" || tag == "input" || tag == "object" {
			am["usemap"] = sanitize.AnyValue
		}
		bPref.Allow[tag] = am
	}
	bPref.Allow["table"] = sanitize.NoAttributes
	bPref.Allow["tbody"] = sanitize.NoAttributes
	bPref.Allow["tr"] = sanitize.NoAttributes
	bPref.Allow["td"] = sanitize.Attributes{"headers": sanitize.AnyValue}
	bPref.Allow["th"] = sanitize.Attributes{"headers": sanitize.AnyValue}
	PrefixIDs(bPref, DefaultIDPrefix)
	pPref := bPref.MustBuild()

	var doc strings.Builder
	for _, tag := range nameTags {
		doc.WriteString("<" + tag + ` id="x" name="y"`)
		if tag == "img" || tag == "iframe" || tag == "input" {
			doc.WriteString(` src="https://example.com/a"`)
		}
		if tag == "img" || tag == "input" || tag == "object" {
			doc.WriteString(` usemap="#m"`)
		}
		doc.WriteString("></" + tag + ">")
	}
	doc.WriteString(`<table><tbody><tr><th id="h1" headers="a b">H</th><td headers="h1">D</td></tr></tbody></table>`)

	out1 := pPref.SanitizeString(doc.String())
	out2 := pPref.SanitizeString(out1)
	if out1 != out2 {
		t.Fatalf("PrefixIDs not idempotent:\nout1: %q\nout2: %q", out1, out2)
	}
	nodes, err := html.ParseFragment(strings.NewReader(out1), &html.Node{Type: html.ElementNode, DataAtom: atom.Body, Data: "body"})
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	for _, root := range nodes {
		for n := range root.Descendants() {
			if n.Type != html.ElementNode {
				continue
			}
			for _, a := range n.Attr {
				switch a.Key {
				case "id":
					if !strings.HasPrefix(a.Val, DefaultIDPrefix) {
						t.Fatalf("<%s id=%q> missing prefix", n.Data, a.Val)
					}
				case "name":
					if slices.Contains(nameTags, n.Data) && !strings.HasPrefix(a.Val, DefaultIDPrefix) {
						t.Fatalf("<%s name=%q> missing prefix", n.Data, a.Val)
					}
				case "usemap":
					if !strings.HasPrefix(a.Val, "#"+DefaultIDPrefix) {
						t.Fatalf("<%s usemap=%q> missing prefix", n.Data, a.Val)
					}
				case "headers":
					for _, tok := range strings.Fields(a.Val) {
						if !strings.HasPrefix(tok, DefaultIDPrefix) {
							t.Fatalf("<%s headers=%q> token %q missing prefix", n.Data, a.Val, tok)
						}
					}
				}
			}
		}
	}
}
