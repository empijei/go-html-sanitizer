package benchmarks

import (
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"github.com/microcosm-cc/bluemonday"
	"golang.org/x/net/html"
)

var (
	diffPayloads = []string{
		`<a onblur="alert(secret)" href="http://www.google.com">Google</a>`,
		`<noscript><p title="</noscript><img src='http://evil.com/tracking.gif'>">text</p></noscript>`,
		`<noscript><p title="</noscript><img src='data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+'>">text</p></noscript>`,
		`<img src='data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+'>`,
		`"><script>alert(document.cookie)</script>`,
		`<script>alert(document.cookie)</script>`,
	}
	bm          = bluemonday.UGCPolicy()
	ugcModified *sanitize.Policy
)

func init() {
	b := policies.UserGeneratedContent()
	uris := policies.NewURIs()
	uris.AllowSchemes["http"] = nil
	b.URIs = uris
	b.ModifyAttributes = sanitize.Modifier{}
	policies.AddCrossOrigin(b)
	policies.AddRel(b, "nofollow", "noreferrer")
	ugcModified = b.MustBuild()

	bm.RequireNoReferrerOnLinks(true)
	bm.RequireNoFollowOnLinks(true)
	bm.RequireCrossOriginAnonymous(true)
}

func FuzzDifferential(f *testing.F) {
	f.Skip("These do two things that are too different to compare")
	for _, p := range diffPayloads {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, data string) {
		if strings.Contains(data, "<noscript>") {
			return
		}
		t.Logf("Input: %q", data)
		gotBM := bm.Sanitize(parseRoundTrip(data))
		t.Logf("BM result: %q", gotBM)
		gotMPJ := ugcModified.SanitizeString(data)
		t.Logf("MP result: %q", gotMPJ)
		gotBMDOM, err := html.Parse(strings.NewReader(gotBM))
		if err != nil {
			t.Errorf("BM produced invalid HTML: %v", err)
		}
		gotMPJDOM, err := html.Parse(strings.NewReader(gotMPJ))
		if err != nil {
			t.Errorf("MP produced invalid HTML: %v", err)
		}
		if !nodesEqual(gotBMDOM, gotMPJDOM) {
			t.Errorf("DOMs differ")
		}
	})
}

var parsingContextBody = func() *html.Node {
	n, _ := html.Parse(strings.NewReader(`<html><head></head><body></body></html>`))
	return n.FirstChild.LastChild
}()

func parseRoundTrip(in string) string {
	children, err := html.ParseFragment(strings.NewReader(in), parsingContextBody)
	if err != nil {
		return in
	}
	var firstChild, lastChild *html.Node
	if len(children) > 0 {
		firstChild = children[0]
		lastChild = children[len(children)-1]
	}
	root := &html.Node{
		FirstChild: firstChild,
		LastChild:  lastChild,
	}
	for i, n := range children {
		n.Parent = root
		if i < len(children)-1 {
			n.NextSibling = children[i+1]
			children[i+1].PrevSibling = n
		}
	}

	var buf strings.Builder
	for desc := range root.ChildNodes() {
		if err := html.Render(&buf, desc); err != nil {
			panic(err)
		}
	}
	return buf.String()
}

func nodesEqual(n1, n2 *html.Node) bool {
	if n1 == nil && n2 == nil {
		return true
	}
	if n1 == nil || n2 == nil {
		return false
	}
	if n1.Type != n2.Type || n1.Data != n2.Data || !attributesEqual(n1.Attr, n2.Attr) {
		return false
	}
	curr1, curr2 := n1.FirstChild, n2.FirstChild
	for curr1 != nil || curr2 != nil {
		if !nodesEqual(curr1, curr2) {
			return false
		}
		curr1 = curr1.NextSibling
		curr2 = curr2.NextSibling
	}
	return true
}

func attributesEqual(attrs1, attrs2 []html.Attribute) bool {
	if len(attrs1) != len(attrs2) {
		return false
	}
	attrMap := make(map[string]string, len(attrs1))
	for _, a := range attrs1 {
		attrMap[a.Namespace+":"+a.Key] = a.Val
	}
	for _, a := range attrs2 {
		val, ok := attrMap[a.Namespace+":"+a.Key]
		if !ok || val != a.Val {
			return false
		}
	}
	return true
}
