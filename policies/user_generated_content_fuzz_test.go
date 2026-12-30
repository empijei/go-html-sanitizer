package policies_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
)

var payloads = []string{
	`<a onblur="alert(secret)" href="http://www.google.com">Google</a>`,
	`<noscript><p title="</noscript><img src='http://evil.com/tracking.gif'>">text</p></noscript>`,
	`<noscript><p title="</noscript><img src='data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+'>">text</p></noscript>`,
	`<img src='data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+'>`,
	`"><script>alert(document.cookie)</script>`,
	`<script>alert(document.cookie)</script>`,
}

var ugc = policies.UserGeneratedContent().MustBuild()

func sanit(t *testing.T, in string) string {
	t.Helper()
	var sb strings.Builder
	var sanitErr error
	err := ugc.SanitizeInspect(&sb, strings.NewReader(in), &sanitize.Inspector{
		OnError: func(msg string, err error) {
			sanitErr = fmt.Errorf("%s: %w", msg, err)
		},
	})
	if err != nil {
		t.Errorf("Unexpected copy error: %v", sanitErr)
	}
	if sanitErr != nil {
		t.Errorf("Unexpected sanitization error: %v", sanitErr)
	}
	return sb.String()
}

func FuzzSanitizeIsStable(f *testing.F) {
	f.Skip()
	for _, p := range payloads {
		f.Add(p)
	}
	f.Fuzz(sanitizeIsStable)
}

func TestRegressionSanitizeIsStable(t *testing.T) {
	t.Parallel()
	t.Run("duplicate href", func(t *testing.T) {
		sanitizeIsStable(t, "<A href=0\v href>")
	})
	t.Run("bad url 1 ", func(t *testing.T) {
		sanitizeIsStable(t, "<A href=\"\t00\">")
	})
}

func sanitizeIsStable(t *testing.T, data string) {
	firstPass := sanit(t, data)
	secondPass := sanit(t, firstPass)
	if firstPass != secondPass && parseRoundTrip(firstPass) != parseRoundTrip(secondPass) {
		t.Errorf("\nInput:\n%q\n\nFirstPass:\n%q\n\nSecondPass:%q\n\n", data, firstPass, secondPass)
	}
	sanitized := secondPass
	t.Logf("Input: %q", data)
	t.Logf("Sanitized: %q", secondPass)
	n, err := html.Parse(strings.NewReader(sanitized))
	if err != nil {
		t.Errorf("Failed to parse sanitized input %q with error %v", sanitized, err)
	}
	if checkForScriptTags(n) {
		t.Errorf("Sanitized input %q contains script tags", sanitized)
	}
	if checkForEventHandlers(n) {
		t.Errorf("Sanitized input %q contains event handlers", sanitized)
	}
}

func checkForScriptTags(n *html.Node) bool {
	if n.Type == html.ElementNode && n.Data == "script" {
		return true
	}

	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if checkForScriptTags(c) {
			return true
		}
	}
	return false
}

func checkForEventHandlers(n *html.Node) bool {
	if n.Type == html.ElementNode {
		for _, attr := range n.Attr {
			if strings.HasPrefix(strings.ToLower(attr.Key), "on") {
				return true
			}
		}
	}

	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if checkForEventHandlers(c) {
			return true
		}
	}
	return false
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
