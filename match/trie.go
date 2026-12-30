package match

import "unicode/utf8"

func asciiToLower(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

type trie struct {
	children map[rune]*trie
	final    bool
	toLower  bool
}

func (t *trie) insert(w string) {
	if len(w) == 0 {
		t.final = true
		return
	}
	r, size := utf8.DecodeRuneInString(w)
	if t.children == nil {
		t.children = map[rune]*trie{}
	}
	if t.toLower {
		r = asciiToLower(r)
	}
	child := t.children[r]
	if child == nil {
		child = &trie{toLower: t.toLower}
	}
	t.children[r] = child
	child.insert(w[size:])
}

func (t *trie) match(s string, start int) (advance int, ok bool) {
	if start >= len(s) {
		return start, t.final
	}
	size, r := peek(s[start:])
	if t.toLower {
		r = asciiToLower(r)
	}
	child := t.children[r]
	if child == nil {
		return start, t.final
	}
	return child.match(s, start+size)
}
