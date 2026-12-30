package sanitize_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"github.com/empijei/tst"
	"golang.org/x/net/html"
)

func TestSanitizeInspect_DebugTrace(t *testing.T) {
	t.Parallel()

	t.Run("reports node, attr, modifier, URI, and Must decisions with reasons", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do(policies.UserGeneratedContent().Build())
		in := `<!--c--><script>x()</script><svg><rect/></svg><custom>text</custom>` +
			`<a href="http://insecure.example" onclick="x()">bad</a>` +
			`<a id="hero" href="https://example.com" href="dup" rel="opener">ok</a>`

		var out bytes.Buffer
		var tr sanitize.Trace
		a.No(p.SanitizeInspect(&out, strings.NewReader(in), tr.Inspector()))
		a.Is(0, len(tr.Errors))
		a.Is(`textbad<a href="https://example.com" id="user-content-hero" rel="nofollow noreferrer ugc" target="_blank">ok</a>`, out.String())

		log := tr.String()
		// Non-element comment, Remove list, disallowed tag.
		a.Be(strings.Contains(log, "dropped comment: non-element node removed"))
		a.Be(strings.Contains(log, "removed <script>: tag in Remove list"))
		a.Be(strings.Contains(log, "removed <svg>: tag in Remove list"))
		a.Be(strings.Contains(log, "unwrapped <custom>: tag not in Allow"))
		// Detailed URI rejection reason from policies.URIs (ExplainingURIs).
		a.Be(strings.Contains(log, `dropped <a href="http://insecure.example">: rejected by URIs policy (scheme "http" is not allowed)`))
		// Disallowed attribute & Must failure on first <a>.
		a.Be(strings.Contains(log, `dropped <a onclick="x()">: attribute not allowed`))
		a.Be(strings.Contains(log, `unwrapped <a href>: missing required Must attribute (missing: href)`))
		// Modifier diffs (ID prefix, rel rewrite, target added), and kept tag.
		a.Be(strings.Contains(log, `modified <a id="user-content-hero">: modified by attribute modifier (changed from "hero")`))
		a.Be(strings.Contains(log, `modified <a target="_blank">: modified by attribute modifier (added by modifier)`))
		a.Be(strings.Contains(log, `kept <a>: tag allowed`))
	})

	t.Run("reports duplicate attribute introduced by modifier", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": {"title": sanitize.AnyValue}},
			ModifyAttributes: sanitize.Modifier{
				"a": {func(_ string, attrs *[]html.Attribute) {
					*attrs = append(*attrs, html.Attribute{Key: "title", Val: "dup"})
				}},
			},
		}).Build())
		var out bytes.Buffer
		var tr sanitize.Trace
		a.No(p.SanitizeInspect(&out, strings.NewReader(`<a title="first">ok</a>`), tr.Inspector()))
		a.Is(`<a title="first">ok</a>`, out.String())
		a.Be(strings.Contains(tr.String(), `dropped <a title="dup">: duplicate attribute`))
	})

	t.Run("reports foreign namespace dropped when not in Remove list", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"p": sanitize.NoAttributes},
		}).Build())
		var out bytes.Buffer
		var tr sanitize.Trace
		a.No(p.SanitizeInspect(&out, strings.NewReader(`<p>ok</p><svg><rect/></svg><math><mi>x</mi></math>`), tr.Inspector()))
		a.Is(`<p>ok</p>`, out.String())
		log := tr.String()
		a.Be(strings.Contains(log, "removed <svg>: foreign namespace dropped (namespace=svg)"))
		a.Be(strings.Contains(log, "removed <math>: foreign namespace dropped (namespace=math)"))
	})

	t.Run("reports default nil URIs policy hint", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": {"href": sanitize.AnyValue}},
		}).Build())
		var out bytes.Buffer
		var tr sanitize.Trace
		a.No(p.SanitizeInspect(&out, strings.NewReader(`<a href="https://example.com">x</a>`), tr.Inspector()))
		a.Is(`<a>x</a>`, out.String())
		a.Be(strings.Contains(tr.String(), "blocked by default nil URIs policy"))
	})

	t.Run("reports style kept, unsafe, filter-rejected, and malformed events", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"span": sanitize.NoAttributes},
			Style: func(_ sanitize.TagName, tok sanitize.StyleToken) bool {
				return tok.Property == "color" && tok.Expression == "red"
			},
		}).Build())
		var out bytes.Buffer
		var tr sanitize.Trace
		in := `<span style="color: red; background: url(https://evil.example); font-size: 12px; @import 'x';">ok</span>`
		a.No(p.SanitizeInspect(&out, strings.NewReader(in), tr.Inspector()))
		a.Is(`<span style="color: red">ok</span>`, out.String())

		log := tr.String()
		a.Be(strings.Contains(log, `kept style color="red" on <span>: style declaration allowed`))
		a.Be(strings.Contains(log, `dropped style background="url(https://evil.example)" on <span>: unsafe CSS construct blocked (disallowed CSS construct url()`))
		a.Be(strings.Contains(log, `dropped style font-size="12px" on <span>: rejected by Style filter`))
		a.Be(strings.Contains(log, `malformed CSS declaration (@-rule not allowed in style attribute)`))
	})

	t.Run("reports stripped literal-child elements and unwrapped plaintext", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"iframe":    {"src": sanitize.AnyValue},
				"plaintext": sanitize.NoAttributes,
			},
			URIs: policies.NewURIs(),
		}).Build())
		var out bytes.Buffer
		var tr sanitize.Trace
		a.No(p.SanitizeInspect(&out, strings.NewReader(`<iframe src="https://example.com">fallback</iframe><plaintext>hi`), tr.Inspector()))
		log := tr.String()
		a.Be(strings.Contains(log, "stripped-children <iframe>: literal-child element children stripped"))
		a.Be(strings.Contains(log, "unwrapped <plaintext>: plaintext tag never emitted"))
	})

	t.Run("LogInspector writes lines to io.Writer and handles nil writer", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do(policies.Base().Build())
		var out, logBuf bytes.Buffer
		a.No(p.SanitizeInspect(&out, strings.NewReader(`<script>x</script>`), sanitize.LogInspector(&logBuf)))
		a.Be(strings.Contains(logBuf.String(), "removed <script>: tag in Remove list"))
		// Nil writer must not panic.
		a.No(p.SanitizeInspect(&out, strings.NewReader(`<script>x</script>`), sanitize.LogInspector(nil)))
	})
}
