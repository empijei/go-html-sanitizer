package sanitize

var uris = map[TagName]map[AttributeName]struct{}{
	"a":           {"href": struct{}{}, "ping": struct{}{}, "attributionsrc": struct{}{}},
	"applet":      {"code": struct{}{}, "codebase": struct{}{}, "archive": struct{}{}},
	"area":        {"href": struct{}{}, "ping": struct{}{}, "attributionsrc": struct{}{}},
	"audio":       {"src": struct{}{}},
	"base":        {"href": struct{}{}},
	"bgsound":     {"src": struct{}{}},
	"blockquote":  {"cite": struct{}{}},
	"body":        {"background": struct{}{}},
	"button":      {"formaction": struct{}{}},
	"del":         {"cite": struct{}{}},
	"embed":       {"src": struct{}{}, "code": struct{}{}, "pluginspage": struct{}{}, "pluginurl": struct{}{}},
	"fencedframe": {"src": struct{}{}},
	"form":        {"action": struct{}{}},
	"frame":       {"src": struct{}{}, "longdesc": struct{}{}},
	"head":        {"profile": struct{}{}},
	"html":        {"manifest": struct{}{}},
	"iframe":      {"src": struct{}{}, "longdesc": struct{}{}, "srcdoc": struct{}{}},
	"img":         {"src": struct{}{}, "srcset": struct{}{}, "longdesc": struct{}{}, "usemap": struct{}{}, "dynsrc": struct{}{}, "lowsrc": struct{}{}, "attributionsrc": struct{}{}},
	"input":       {"src": struct{}{}, "formaction": struct{}{}, "usemap": struct{}{}},
	"ins":         {"cite": struct{}{}},
	"isindex":     {"action": struct{}{}, "formaction": struct{}{}},
	"link":        {"href": struct{}{}, "imagesrcset": struct{}{}},
	"meta":        {"content": struct{}{}},
	"model":       {"src": struct{}{}},
	"object":      {"data": struct{}{}, "codebase": struct{}{}, "archive": struct{}{}, "classid": struct{}{}, "usemap": struct{}{}},
	"param":       {"value": struct{}{}},
	"portal":      {"src": struct{}{}},
	"q":           {"cite": struct{}{}},
	"script":      {"src": struct{}{}, "attributionsrc": struct{}{}},
	"source":      {"src": struct{}{}, "srcset": struct{}{}},
	"table":       {"background": struct{}{}},
	"tbody":       {"background": struct{}{}},
	"td":          {"background": struct{}{}},
	"tfoot":       {"background": struct{}{}},
	"th":          {"background": struct{}{}},
	"thead":       {"background": struct{}{}},
	"tr":          {"background": struct{}{}},
	"track":       {"src": struct{}{}},
	"video":       {"src": struct{}{}, "poster": struct{}{}},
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

func (simpleURI) ValidateURI(tag TagName, attr AttributeName, _ string) (applies bool, ok bool) {
	if !isURIAttributeName(attr) {
		return false, true
	}
	if attr == "xlink:href" || attr == "xml:base" {
		return true, false
	}
	_, found := uris[tag][attr]
	if found {
		return true, false
	}
	return false, true
}

func isURIAttributeName(attr AttributeName) bool {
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

var defaultURIPolicy = simpleURI{}
