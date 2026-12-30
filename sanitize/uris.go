package sanitize

var uris = map[TagName]map[AttributeName]struct{}{
	"a":          {"href": struct{}{}, "ping": struct{}{}},
	"applet":     {"code": struct{}{}, "codebase": struct{}{}, "archive": struct{}{}},
	"area":       {"href": struct{}{}, "ping": struct{}{}},
	"audio":      {"src": struct{}{}},
	"base":       {"href": struct{}{}},
	"bgsound":    {"src": struct{}{}},
	"blockquote": {"cite": struct{}{}},
	"body":       {"background": struct{}{}},
	"button":     {"formaction": struct{}{}},
	"del":        {"cite": struct{}{}},
	"embed":      {"src": struct{}{}, "code": struct{}{}, "pluginspage": struct{}{}, "pluginurl": struct{}{}},
	"form":       {"action": struct{}{}},
	"frame":      {"src": struct{}{}, "longdesc": struct{}{}},
	"head":       {"profile": struct{}{}},
	"html":       {"manifest": struct{}{}},
	"iframe":     {"src": struct{}{}, "longdesc": struct{}{}, "srcdoc": struct{}{}},
	"img":        {"src": struct{}{}, "srcset": struct{}{}, "longdesc": struct{}{}, "usemap": struct{}{}, "dynsrc": struct{}{}, "lowsrc": struct{}{}},
	"input":      {"src": struct{}{}, "formaction": struct{}{}, "usemap": struct{}{}},
	"ins":        {"cite": struct{}{}},
	"isindex":    {"action": struct{}{}, "formaction": struct{}{}},
	"link":       {"href": struct{}{}, "imagesrcset": struct{}{}},
	"meta":       {"content": struct{}{}},
	"object":     {"data": struct{}{}, "codebase": struct{}{}, "archive": struct{}{}, "classid": struct{}{}, "usemap": struct{}{}},
	"param":      {"value": struct{}{}},
	"portal":     {"src": struct{}{}},
	"q":          {"cite": struct{}{}},
	"script":     {"src": struct{}{}},
	"source":     {"src": struct{}{}, "srcset": struct{}{}},
	"table":      {"background": struct{}{}},
	"tbody":      {"background": struct{}{}},
	"td":         {"background": struct{}{}},
	"tfoot":      {"background": struct{}{}},
	"th":         {"background": struct{}{}},
	"thead":      {"background": struct{}{}},
	"tr":         {"background": struct{}{}},
	"track":      {"src": struct{}{}},
	"video":      {"src": struct{}{}, "poster": struct{}{}},
}

type simpleURI struct{}

func block(string) bool { return false }

func (simpleURI) Validator(tag TagName, attr AttributeName) (validator AttributeFilter, applies bool) {
	if attr == "xlink:href" || attr == "xml:base" {
		return block, true
	}
	_, ok := uris[tag][attr]
	if ok {
		return block, true
	}
	return nil, false
}

var defaultURIPolicy = simpleURI{}
