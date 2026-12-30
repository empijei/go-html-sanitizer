// Package uriattrs defines the canonical table of HTML attributes that carry
// URIs or URI lists and classifies how they should be validated.
package uriattrs

// Kind classifies how a URI-bearing attribute value should be validated.
type Kind uint8

const (
	// External marks navigational or reference URI attributes (e.g. a.href).
	External Kind = iota
	// Resource marks non-image resource URI attributes (e.g. audio.src).
	Resource
	// ImageResource marks image resource URI attributes (e.g. img.src).
	ImageResource
	// ResourceSet marks srcset/imagesrcset candidate list attributes.
	ResourceSet
	// Fragment marks same-document #fragment references (e.g. img.usemap).
	Fragment
	// Blocked marks attributes that are always blocked (e.g. iframe.srcdoc).
	Blocked
)

// Target identifies a single tag/attribute pair governed by the URI table.
type Target struct {
	Tag  string
	Attr string
	Kind Kind
}

var table = map[string]map[string]Kind{
	"a":           {"href": External, "ping": External, "attributionsrc": External},
	"applet":      {"code": Resource, "codebase": Resource, "archive": Resource},
	"area":        {"href": External, "ping": External, "attributionsrc": External},
	"audio":       {"src": Resource},
	"base":        {"href": External},
	"bgsound":     {"src": Resource},
	"blockquote":  {"cite": External},
	"body":        {"background": ImageResource},
	"button":      {"formaction": External},
	"del":         {"cite": External},
	"embed":       {"src": Resource, "code": Resource, "pluginspage": External, "pluginurl": External},
	"fencedframe": {"src": External},
	"form":        {"action": External},
	"frame":       {"src": External, "longdesc": External},
	"head":        {"profile": External},
	"html":        {"manifest": Resource},
	"iframe":      {"src": External, "longdesc": External, "srcdoc": Blocked},
	"img":         {"src": ImageResource, "srcset": ResourceSet, "longdesc": External, "usemap": Fragment, "dynsrc": Blocked, "lowsrc": Blocked, "attributionsrc": External},
	"input":       {"src": ImageResource, "formaction": External, "usemap": Fragment},
	"ins":         {"cite": External},
	"isindex":     {"action": External, "formaction": External},
	"link":        {"href": External, "imagesrcset": ResourceSet},
	"meta":        {"content": Blocked},
	"model":       {"src": Resource},
	"object":      {"data": Resource, "codebase": Resource, "archive": Resource, "classid": Resource, "usemap": Fragment},
	"param":       {"value": Blocked},
	"portal":      {"src": External},
	"q":           {"cite": External},
	"script":      {"src": Resource, "attributionsrc": External},
	"source":      {"src": ImageResource, "srcset": ResourceSet},
	"table":       {"background": ImageResource},
	"tbody":       {"background": ImageResource},
	"td":          {"background": ImageResource},
	"tfoot":       {"background": ImageResource},
	"th":          {"background": ImageResource},
	"thead":       {"background": ImageResource},
	"tr":          {"background": ImageResource},
	"track":       {"src": Resource},
	"video":       {"src": Resource, "poster": ImageResource},
}

func isURIAttributeName(attr string) bool {
	switch attr {
	case "href", "src", "srcset", "cite", "action", "formaction", "poster",
		"data", "background", "ping", "attributionsrc", "usemap", "longdesc", "imagesrcset",
		"srcdoc", "content", "value", "code", "codebase", "archive", "classid",
		"manifest", "profile", "dynsrc", "lowsrc", "pluginspage", "pluginurl",
		"xlink:href", "xml:base":
		return true
	}
	return false
}

// Lookup reports whether (tag, attr) is a URI-bearing attribute and returns
// its classification. Both tag and attr must be lowercase.
func Lookup(tag, attr string) (Kind, bool) {
	if !isURIAttributeName(attr) {
		return 0, false
	}
	if attr == "xml:base" {
		return Blocked, true
	}
	if attr == "xlink:href" {
		return External, true
	}
	k, ok := table[tag][attr]
	return k, ok
}

// AllTargets returns a fresh slice containing every tag/attribute pair in table.
func AllTargets() []Target {
	var out []Target
	for tag, attrs := range table {
		for attr, kind := range attrs {
			out = append(out, Target{Tag: tag, Attr: attr, Kind: kind})
		}
	}
	return out
}
