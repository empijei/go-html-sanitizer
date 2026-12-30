package match

import "unicode/utf8"

// ASCIISet is a set of ASCII characters.
//
// [ASCIISet.Step] and [ASCIISet.StepBetween] match only ASCII bytes (< 128).
// Mutating methods ([ASCIISet.Insert], [ASCIISet.Union], [ASCIISet.Negate])
// modify the receiver in place and return it for chaining.
type ASCIISet [256]bool

// ASCIISetLetters is the set of ASCII letters.
func ASCIISetLetters() *ASCIISet {
	ret := *asciiLetters
	return &ret
}

var asciiLetters = func() *ASCIISet {
	var ret ASCIISet
	for b := 'a'; b <= 'z'; b++ {
		ret[b] = true
	}
	for b := 'A'; b <= 'Z'; b++ {
		ret[b] = true
	}
	return &ret
}()

// ASCIISetNumbers is the set of ASCII Numbers.
func ASCIISetNumbers() *ASCIISet {
	ret := *asciiNumbers
	return &ret
}

var asciiNumbers = func() *ASCIISet {
	var ret ASCIISet
	for b := '0'; b <= '9'; b++ {
		ret[b] = true
	}
	return &ret
}()

// ASCIISetLettersAndNumbers is the set of ASCII letters and numbers.
func ASCIISetLettersAndNumbers() *ASCIISet {
	ret := *asciiLettersAndNumbers
	return &ret
}

var asciiLettersAndNumbers = func() *ASCIISet {
	l := ASCIISetLetters()
	l.Union(ASCIISetNumbers())
	return l
}()

// ASCIISetWhiteSpace is the set of ASCII whitespace characters.
func ASCIISetWhiteSpace() *ASCIISet {
	return &ASCIISet{
		' ':  true,
		'\t': true,
		'\n': true,
		'\r': true,
		'\f': true,
		'\v': true,
	}
}

// ASCIISetFrom returns the set of the given chars.
func ASCIISetFrom(chars ...byte) *ASCIISet {
	var ret ASCIISet
	ret.Insert(chars...)
	return &ret
}

// Insert inserts the given values into the set in place and returns a.
func (a *ASCIISet) Insert(chars ...byte) *ASCIISet {
	for _, char := range chars {
		a[char] = true
	}
	return a
}

// Has returns whether b is in the set.
func (a *ASCIISet) Has(b byte) bool { return (*a)[b] }

// Union inserts all values from other into the set in place and returns a.
func (a *ASCIISet) Union(other *ASCIISet) *ASCIISet {
	for char, has := range other {
		(*a)[char] = (*a)[char] || has
	}
	return a
}

// Negate inverts membership in the set in place and returns a.
func (a *ASCIISet) Negate() *ASCIISet {
	for char, has := range *a {
		(*a)[char] = !has
	}
	return a
}

// Step returns a [Step] that matches one or more ASCII bytes (< 128) in the set.
func (a *ASCIISet) Step() Step {
	return func(s string) (rem string, ok bool) {
		i := 0
		for i < len(s) && s[i] < utf8.RuneSelf && a[s[i]] {
			i++
		}
		return s[i:], i > 0
	}
}

// StepBetween returns a [Step] that matches between from and to ASCII bytes
// (< 128) in the set (both endpoints included).
func (a *ASCIISet) StepBetween(from, to int) Step {
	if from < 0 || to < from {
		return func(s string) (string, bool) {
			return s, false
		}
	}
	return func(s string) (rem string, ok bool) {
		limit := min(len(s), to)
		i := 0
		for i < limit && s[i] < utf8.RuneSelf && a[s[i]] {
			i++
		}
		return s[i:], i >= from
	}
}
