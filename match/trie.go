package match

import "unicode/utf8"

func asciiToLower(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

type trieEdge struct {
	r     rune
	child *trie
}

const maxSliceTrieEdges = 8

type trie struct {
	edges    []trieEdge
	children map[rune]*trie
	final    bool
	toLower  bool
}

func (t *trie) findChild(r rune) *trie {
	if t.children != nil {
		return t.children[r]
	}
	for i := range t.edges {
		if t.edges[i].r == r {
			return t.edges[i].child
		}
	}
	return nil
}

func (t *trie) setChild(r rune, child *trie) {
	if t.children != nil {
		t.children[r] = child
		return
	}
	for i := range t.edges {
		if t.edges[i].r == r {
			t.edges[i].child = child
			return
		}
	}
	if len(t.edges) < maxSliceTrieEdges {
		t.edges = append(t.edges, trieEdge{r: r, child: child})
		return
	}
	t.children = make(map[rune]*trie, len(t.edges)+1)
	for _, e := range t.edges {
		t.children[e.r] = e.child
	}
	t.edges = nil
	t.children[r] = child
}

func (t *trie) insert(w string) {
	cur := t
	for len(w) > 0 {
		r, size := utf8.DecodeRuneInString(w)
		if cur.toLower {
			r = asciiToLower(r)
		}
		child := cur.findChild(r)
		if child == nil {
			child = &trie{toLower: cur.toLower}
			cur.setChild(r, child)
		}
		cur = child
		w = w[size:]
	}
	cur.final = true
}

func (t *trie) match(s string, start int) (advance int, ok bool) {
	cur := t
	lastFinal := -1
	if cur.final {
		lastFinal = start
	}
	for start < len(s) {
		var r rune
		var size int
		if b := s[start]; b < utf8.RuneSelf {
			r = rune(b)
			size = 1
		} else {
			size, r = peek(s[start:])
		}
		if cur.toLower {
			r = asciiToLower(r)
		}
		child := cur.findChild(r)
		if child == nil {
			break
		}
		cur = child
		start += size
		if cur.final {
			lastFinal = start
		}
	}
	if lastFinal >= 0 {
		return lastFinal, true
	}
	return start, false
}
