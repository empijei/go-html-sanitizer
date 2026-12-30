package sanitize_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"github.com/empijei/tst"
)

func TestSanitizeInspect_DebugTrace(t *testing.T) {
	tst.Go(t)

	t.Run("reports node, attr, modifier, URI, and Must decisions with reasons", func(t *testing.T) {
		p := mustBuild(t, policies.UserGeneratedContent())
		in := `<!--c--><script>x()</script><svg><rect/></svg><custom>text</custom>` +
			`<a href="http://insecure.example" onclick="x()">bad</a>` +
			`<a id="hero" href="https://example.com" href="dup" rel="opener">ok</a>`

		var out bytes.Buffer
		var tr sanitize.Trace
		tst.No(p.SanitizeInspect(&out, strings.NewReader(in), tr.Inspector()), t)
		tst.Is(0, len(tr.Errors), t)
		tst.Is(`textbad<a id="user-content-hero" href="https://example.com" rel="nofollow noreferrer ugc" target="_blank">ok</a>`, out.String(), t)

		log := tr.String()
		// Non-element comment, Remove list, disallowed tag.
		tst.Be(strings.Contains(log, "dropped comment: non-element node removed"), t)
		tst.Be(strings.Contains(log, "removed <script>: tag in Remove list"), t)
		tst.Be(strings.Contains(log, "removed <svg>: tag in Remove list"), t)
		tst.Be(strings.Contains(log, "unwrapped <custom>: tag not in Allow"), t)
		// Detailed URI rejection reason from policies.URIs (ExplainingURIs).
		tst.Be(strings.Contains(log, `dropped <a href="http://insecure.example">: rejected by URIs policy (scheme "http" is not allowed)`), t)
		// Disallowed attribute & Must failure on first <a>.
		tst.Be(strings.Contains(log, `dropped <a onclick="x()">: attribute not allowed`), t)
		tst.Be(strings.Contains(log, `unwrapped <a href>: missing required Must attribute (missing: href)`), t)
		// Duplicate attribute, modifier diffs (ID prefix, rel rewrite, target added), and kept tag.
		tst.Be(strings.Contains(log, `dropped <a href="dup">: duplicate attribute`), t)
		tst.Be(strings.Contains(log, `modified <a id="user-content-hero">: modified by attribute modifier (changed from "hero")`), t)
		tst.Be(strings.Contains(log, `modified <a target="_blank">: modified by attribute modifier (added by modifier)`), t)
		tst.Be(strings.Contains(log, `kept <a>: tag allowed`), t)
	})

	t.Run("reports foreign namespace dropped when not in Remove list", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"p": sanitize.NoAttributes},
		})
		var out bytes.Buffer
		var tr sanitize.Trace
		tst.No(p.SanitizeInspect(&out, strings.NewReader(`<p>ok</p><svg><rect/></svg><math><mi>x</mi></math>`), tr.Inspector()), t)
		tst.Is(`<p>ok</p>`, out.String(), t)
		log := tr.String()
		tst.Be(strings.Contains(log, "removed <svg>: foreign namespace dropped (namespace=svg)"), t)
		tst.Be(strings.Contains(log, "removed <math>: foreign namespace dropped (namespace=math)"), t)
	})

	t.Run("reports default nil URIs policy hint", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": {"href": sanitize.AnyValue}},
		})
		var out bytes.Buffer
		var tr sanitize.Trace
		tst.No(p.SanitizeInspect(&out, strings.NewReader(`<a href="https://example.com">x</a>`), tr.Inspector()), t)
		tst.Is(`<a>x</a>`, out.String(), t)
		tst.Be(strings.Contains(tr.String(), "blocked by default nil URIs policy"), t)
	})

	t.Run("reports style kept, unsafe, filter-rejected, and malformed events", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"span": sanitize.NoAttributes},
			Style: func(_ sanitize.TagName, tok sanitize.StyleToken) bool {
				return tok.Property == "color" && tok.Expression == "red"
			},
		})
		var out bytes.Buffer
		var tr sanitize.Trace
		in := `<span style="color: red; background: url(https://evil.example); font-size: 12px; @import 'x';">ok</span>`
		tst.No(p.SanitizeInspect(&out, strings.NewReader(in), tr.Inspector()), t)
		tst.Is(`<span style="color: red">ok</span>`, out.String(), t)

		log := tr.String()
		tst.Be(strings.Contains(log, `kept style color="red" on <span>: style declaration allowed`), t)
		tst.Be(strings.Contains(log, `dropped style background="url(https://evil.example)" on <span>: unsafe CSS construct blocked (disallowed CSS construct url()`), t)
		tst.Be(strings.Contains(log, `dropped style font-size="12px" on <span>: rejected by Style filter`), t)
		tst.Be(strings.Contains(log, `malformed CSS declaration (@-rule not allowed in style attribute)`), t)
	})

	t.Run("reports stripped literal-child elements and unwrapped plaintext", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"iframe":    {"src": sanitize.AnyValue},
				"plaintext": sanitize.NoAttributes,
			},
			URIs: policies.NewURIs(),
		})
		var out bytes.Buffer
		var tr sanitize.Trace
		tst.No(p.SanitizeInspect(&out, strings.NewReader(`<iframe src="https://example.com">fallback</iframe><plaintext>hi`), tr.Inspector()), t)
		log := tr.String()
		tst.Be(strings.Contains(log, "stripped-children <iframe>: literal-child element children stripped"), t)
		tst.Be(strings.Contains(log, "unwrapped <plaintext>: plaintext tag never emitted"), t)
	})

	t.Run("LogInspector writes lines to io.Writer and handles nil writer", func(t *testing.T) {
		p := mustBuild(t, policies.Base())
		var out, logBuf bytes.Buffer
		tst.No(p.SanitizeInspect(&out, strings.NewReader(`<script>x</script>`), sanitize.LogInspector(&logBuf)), t)
		tst.Be(strings.Contains(logBuf.String(), "removed <script>: tag in Remove list"), t)
		// Nil writer must not panic.
		tst.No(p.SanitizeInspect(&out, strings.NewReader(`<script>x</script>`), sanitize.LogInspector(nil)), t)
	})
}
