package sanitize

import (
	"strings"
	"testing"

	"github.com/empijei/tst"
	"golang.org/x/net/html"
)

func FuzzRemoveNode(f *testing.F) {
	doc := `<div id="a">
	<div id="b"></div>
	<div id="c"></div>
	<div id="DELETE">
		<div id="e"></div>
		<div id="f"></div>
	</div>
</div>`
	f.Add(doc, byte(8))
	f.Fuzz(func(t *testing.T, in string, pos byte) {
		parsed, err := parseInBody(strings.NewReader(in))
		if err != nil {
			return
		}
		t.Logf("\npos: %v\ninput: %q\nrender:\n%v\n", pos%3, in, render(parsed.fakeRoot))

		var a *tst.Assertions
		for desc := range parsed.fakeRoot.Descendants() {
			if pos%3 == 0 && desc.Type == html.ElementNode {
				if a == nil {
					a = tst.Sync(t)
				}
				a.No(removeNode(desc))
			}
			pos--
		}
	})
}
