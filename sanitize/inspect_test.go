package sanitize_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/internal/testutil"
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
)

func TestSanitizeInspect_DebugTrace(t *testing.T) {
	t.Parallel()

	t.Run("reports node, attr, modifier, URI, and Must decisions with reasons", func(t *testing.T) {
		p := policies.UserGeneratedContent().MustBuild()
		in := `<!--c--><script>x()</script><svg><rect/></svg><custom>text</custom>` +
			`<a href="http://insecure.example" onclick="x()">bad</a>` +
			`<a id="hero" href="https://example.com" href="dup" rel="opener">ok</a>`

		var out bytes.Buffer
		var tr sanitize.Trace
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader(in), tr.Inspector()))
		testutil.Equal(t, 0, len(tr.Errors))
		testutil.Equal(t, `textbad<a href="https://example.com" id="user-content-hero" rel="nofollow noreferrer ugc" target="_blank">ok</a>`, out.String())

		log := tr.String()
		// Non-element comment, Remove list, disallowed tag.
		testutil.True(t, strings.Contains(log, "dropped comment: non-element node removed"))
		testutil.True(t, strings.Contains(log, "removed <script>: tag in Remove list"))
		testutil.True(t, strings.Contains(log, "removed <svg>: tag in Remove list"))
		testutil.True(t, strings.Contains(log, "unwrapped <custom>: tag not in Allow"))
		// Detailed URI rejection reason from policies.URIs (ExplainingURIs).
		testutil.True(t, strings.Contains(log, `dropped <a href="http://insecure.example">: rejected by URIs policy (scheme "http" is not allowed)`))
		// Disallowed attribute & Must failure on first <a>.
		testutil.True(t, strings.Contains(log, `dropped <a onclick="x()">: attribute not allowed`))
		testutil.True(t, strings.Contains(log, `unwrapped <a href>: missing required Must attribute (missing: href)`))
		// Modifier diffs (ID prefix, rel rewrite, target added), and kept tag.
		testutil.True(t, strings.Contains(log, `modified <a id="user-content-hero">: modified by attribute modifier (changed from "hero")`))
		testutil.True(t, strings.Contains(log, `modified <a target="_blank">: modified by attribute modifier (added by modifier)`))
		testutil.True(t, strings.Contains(log, `kept <a>: tag allowed`))
	})

	t.Run("reports duplicate attribute introduced by modifier", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": {"title": sanitize.AnyValue}},
			ModifyAttributes: sanitize.Modifier{
				"a": {func(_ string, attrs *[]html.Attribute) {
					*attrs = append(*attrs, html.Attribute{Key: "title", Val: "dup"})
				}},
			},
		}).MustBuild()
		var out bytes.Buffer
		var tr sanitize.Trace
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader(`<a title="first">ok</a>`), tr.Inspector()))
		testutil.Equal(t, `<a title="first">ok</a>`, out.String())
		testutil.True(t, strings.Contains(tr.String(), `dropped <a title="dup">: duplicate attribute`))
	})

	t.Run("reports foreign namespace dropped when not in Remove list", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"p": sanitize.NoAttributes},
		}).MustBuild()
		var out bytes.Buffer
		var tr sanitize.Trace
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader(`<p>ok</p><svg><rect/></svg><math><mi>x</mi></math>`), tr.Inspector()))
		testutil.Equal(t, `<p>ok</p>`, out.String())
		log := tr.String()
		testutil.True(t, strings.Contains(log, "removed <svg>: foreign namespace dropped (namespace=svg)"))
		testutil.True(t, strings.Contains(log, "removed <math>: foreign namespace dropped (namespace=math)"))
	})

	t.Run("reports default nil URIs policy hint", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": {"href": sanitize.AnyValue}},
		}).MustBuild()
		var out bytes.Buffer
		var tr sanitize.Trace
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader(`<a href="https://example.com">x</a>`), tr.Inspector()))
		testutil.Equal(t, `<a>x</a>`, out.String())
		testutil.True(t, strings.Contains(tr.String(), "blocked by default nil URIs policy"))
	})

	t.Run("reports style kept, unsafe, filter-rejected, and malformed events", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"span": sanitize.NoAttributes},
			Style: func(_ sanitize.TagName, tok sanitize.StyleToken) bool {
				return tok.Property == "color" && tok.Expression == "red"
			},
		}).MustBuild()
		var out bytes.Buffer
		var tr sanitize.Trace
		in := `<span style="color: red; background: url(https://evil.example); font-size: 12px; @import 'x';">ok</span>`
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader(in), tr.Inspector()))
		testutil.Equal(t, `<span style="color: red">ok</span>`, out.String())

		log := tr.String()
		testutil.True(t, strings.Contains(log, `kept style color="red" on <span>: style declaration allowed`))
		testutil.True(t, strings.Contains(log, `dropped style background="url(https://evil.example)" on <span>: unsafe CSS construct blocked (disallowed CSS construct url()`))
		testutil.True(t, strings.Contains(log, `dropped style font-size="12px" on <span>: rejected by Style filter`))
		testutil.True(t, strings.Contains(log, `malformed CSS declaration (@-rule not allowed in style attribute)`))
	})

	t.Run("reports stripped literal-child elements and unwrapped plaintext", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"iframe":    {"src": sanitize.AnyValue},
				"plaintext": sanitize.NoAttributes,
			},
			URIs: policies.NewURIs(),
		}).MustBuild()
		var out bytes.Buffer
		var tr sanitize.Trace
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader(`<iframe src="https://example.com">fallback</iframe><plaintext>hi`), tr.Inspector()))
		log := tr.String()
		testutil.True(t, strings.Contains(log, "stripped-children <iframe>: literal-child element children stripped"))
		testutil.True(t, strings.Contains(log, "unwrapped <plaintext>: plaintext tag never emitted"))
	})

	t.Run("LogInspector writes lines to io.Writer and handles nil writer", func(t *testing.T) {
		p := policies.Base().MustBuild()
		var out, logBuf bytes.Buffer
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader(`<script>x</script>`), sanitize.LogInspector(&logBuf)))
		testutil.True(t, strings.Contains(logBuf.String(), "removed <script>: tag in Remove list"))
		// Nil writer must not panic.
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader(`<script>x</script>`), sanitize.LogInspector(nil)))
	})

	t.Run("SanitizeStringInspect and SanitizeBytesInspect report events and nil policy", func(t *testing.T) {
		p := policies.Base().MustBuild()
		var tr sanitize.Trace
		gotStr := p.SanitizeStringInspect(`<script>x()</script>hi`, tr.Inspector())
		testutil.Equal(t, "hi", gotStr)
		testutil.True(t, strings.Contains(tr.String(), "removed <script>: tag in Remove list"))

		var trBytes sanitize.Trace
		gotBytes := p.SanitizeBytesInspect([]byte(`<script>x()</script>ok`), trBytes.Inspector())
		testutil.Equal(t, "ok", string(gotBytes))
		testutil.True(t, strings.Contains(trBytes.String(), "removed <script>: tag in Remove list"))

		var nilP *sanitize.Policy
		var trNilStr sanitize.Trace
		testutil.Equal(t, "", nilP.SanitizeStringInspect("<b>x</b>", trNilStr.Inspector()))
		testutil.Equal(t, 1, len(trNilStr.Errors))

		var trNilBytes sanitize.Trace
		testutil.True(t, nilP.SanitizeBytesInspect([]byte("<b>x</b>"), trNilBytes.Inspector()) == nil)
		testutil.Equal(t, 1, len(trNilBytes.Errors))

		// Empty inputs return empty/nil without errors.
		var trEmpty sanitize.Trace
		testutil.Equal(t, "", p.SanitizeStringInspect("", trEmpty.Inspector()))
		testutil.True(t, p.SanitizeBytesInspect(nil, trEmpty.Inspector()) == nil)
		testutil.Equal(t, 0, len(trEmpty.Errors))
	})
}
