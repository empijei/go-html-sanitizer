package fuzzers

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

type mxssWrapper struct {
	name   string
	prefix string
	suffix string
}

// mxssWrappers place arbitrary fuzz payloads inside HTML5 parser-state-shifting
// constructs known to trigger mutation XSS across browsers and sanitizers.
var mxssWrappers = []mxssWrapper{
	{name: "raw", prefix: "", suffix: ""},
	{name: "svg", prefix: "<svg>", suffix: "</svg>"},
	{name: "svg-style", prefix: "<svg><style>", suffix: "</style></svg>"},
	{name: "svg-desc", prefix: "<svg><desc>", suffix: "</desc></svg>"},
	{name: "svg-title", prefix: "<svg><title>", suffix: "</title></svg>"},
	{name: "svg-foreignObject", prefix: "<svg><foreignObject>", suffix: "</foreignObject></svg>"},
	{name: "math-mtext", prefix: "<math><mtext>", suffix: "</mtext></math>"},
	{name: "math-table-mglyph-style", prefix: "<math><mtext><table><mglyph><style>", suffix: "</style></mglyph></table></mtext></math>"},
	{name: "form-math-mglyph", prefix: "<form><math><mtext></form><form><mglyph><style></math>", suffix: "</style></form>"},
	{name: "noscript", prefix: "<noscript>", suffix: "</noscript>"},
	{name: "noscript-p-title", prefix: `<noscript><p title="</noscript>`, suffix: `">text</p></noscript>`},
	{name: "table-foster", prefix: "<table>", suffix: "</table>"},
	{name: "table-style", prefix: "<table><style>", suffix: "</style></table>"},
	{name: "select-template", prefix: "<select><template>", suffix: "</template></select>"},
	{name: "template", prefix: "<template>", suffix: "</template>"},
	{name: "xmp", prefix: "<xmp>", suffix: "</xmp>"},
	{name: "textarea", prefix: "<textarea>", suffix: "</textarea>"},
	{name: "title", prefix: "<title>", suffix: "</title>"},
	{name: "noembed", prefix: "<noembed>", suffix: "</noembed>"},
	{name: "noframes", prefix: "<noframes>", suffix: "</noframes>"},
	{name: "iframe-srcdoc", prefix: `<iframe srcdoc="`, suffix: `"></iframe>`},
	{name: "comment", prefix: "<!--", suffix: "-->"},
	{name: "cdata-svg", prefix: "<svg><![CDATA[", suffix: "]]></svg>"},
	{name: "div-breakout", prefix: "</div>", suffix: "<div>"},
}

var hostContainers = []string{
	"div",
	"p",
	"span",
	"td",
	"section",
	"article",
	"template",
	"noscript",
}

// FuzzContextAndMXSS targets mutation XSS (mXSS), HTML5 parser-state confusion,
// scripting-on vs scripting-off differentials, multi-generation innerHTML
// round-trips, and host-container breakout across diverse embedding elements.
func FuzzContextAndMXSS(f *testing.F) {
	mxssPayloads := []string{
		`<img src=x onerror=alert(1)>`,
		`<script>alert(1)</script>`,
		`</style><img src=x onerror=alert(1)>`,
		`<!--</style><img title="--&gt;&lt;img src=1 onerror=alert(1)&gt;">`,
		`</noscript><img src=x onerror=alert(1)>`,
		`</svg><script>alert(1)</script>`,
		`</math><img src=x onerror=alert(1)>`,
		`<a title="</style><img src='#' onerror='alert(1)'>">x</a>`,
		`</div><script>alert(1)</script>`,
		`</td></tr></tbody></table><script>alert(1)</script>`,
		`]]><script>alert(1)</script>`,
		`--!><script>alert(1)</script>`,
		`<svg/onload=alert(1)>`,
		`<math><mtext><option><FAKE><option></option><mglyph><svg><mtext><style><a title="</style><img src=x onerror=alert(1)>">`,
	}
	for i, w := range mxssWrappers {
		p := mxssPayloads[i%len(mxssPayloads)]
		f.Add(uint8(i), uint8(i%len(hostContainers)), p)
		_ = w
	}

	opts := oracleOptions{
		allowRelative: true,
	}

	f.Fuzz(func(t *testing.T, wrapIdx uint8, hostIdx uint8, payload string) {
		w := mxssWrappers[int(wrapIdx)%len(mxssWrappers)]
		host := hostContainers[int(hostIdx)%len(hostContainers)]

		in := w.prefix + payload + w.suffix
		out := sanitizeChecked(t, ugcPolicy, in)

		// Full multi-layer security check (scripting=true/false, tokenizer, gen2).
		verifySanitized(t, ugcBuilder, in, out, opts)

		// Host container embedding & breakout check.
		verifyHostContainerIsolation(t, ugcBuilder, in, out, host, opts)

		// 3-generation innerHTML round-trip check (parse -> render -> parse -> render -> parse)
		// alternating scripting modes to catch delayed mXSS mutations.
		spec := compilePolicySpec(ugcBuilder)
		cur := out
		for gen := 1; gen <= 3; gen++ {
			scripting := gen%2 == 1
			nodes, err := html.ParseFragmentWithOptions(
				strings.NewReader(cur),
				bodyContextNode,
				html.ParseOptionEnableScripting(scripting),
			)
			if err != nil {
				t.Fatalf("mxss gen %d parse error (wrapper=%s): %v", gen, w.name, err)
			}
			label := fmt.Sprintf("mxss(%s,gen=%d,scripting=%v)", w.name, gen, scripting)
			for _, n := range nodes {
				verifySubtree(t, spec, label, in, cur, n, opts)
			}
			cur = renderNodes(t, nodes)
			verifyTokens(t, spec, in, cur, opts)
		}
	})
}
