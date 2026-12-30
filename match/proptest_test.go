package match

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func asciiLowerString(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func refWordsMatch(words []string, input string, toLower bool) (rem string, ok bool) {
	cmp := input
	if toLower {
		cmp = asciiLowerString(input)
	}
	best := -1
	for _, w := range words {
		mw := w
		if toLower {
			mw = asciiLowerString(w)
		}
		if strings.HasPrefix(cmp, mw) && len(mw) > best {
			best = len(mw)
		}
	}
	if best >= 0 {
		return input[best:], true
	}
	return input, false
}

func TestProp_TrieWordsCutoffDifferential(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(0x74726965, 0x01020304))

	// Alphabet crosses maxSliceTrieEdges=8 (12 distinct ASCII runes + multi-byte UTF-8).
	runes := []rune{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'A', 'B', 'é', '中'}

	for trial := range 300 {
		nWords := rng.IntN(17) // 0..16, crossing 7, 8, 9
		words := make([]string, nWords)
		for i := range nWords {
			if i == 0 && trial%10 == 0 {
				words[i] = "" // empty word edge case
				continue
			}
			// Occasionally create overlapping prefixes.
			if i > 0 && rng.IntN(3) == 0 && len(words[i-1]) > 0 {
				words[i] = words[i-1] + string(runes[rng.IntN(len(runes))])
				continue
			}
			wLen := 1 + rng.IntN(4)
			var sb strings.Builder
			for range wLen {
				sb.WriteRune(runes[rng.IntN(len(runes))])
			}
			words[i] = sb.String()
		}

		// Ensure exact cutoff trials at 7, 8, 9 distinct first runes.
		switch trial {
		case 1:
			words = []string{"a", "b", "c", "d", "e", "f", "g"}
		case 2:
			words = []string{"a", "b", "c", "d", "e", "f", "g", "h"}
		case 3:
			words = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
		}

		for _, toLower := range []bool{false, true} {
			var step Step
			if toLower {
				step = WordsToLower(words...)
			} else {
				step = Words(words...)
			}
			for q := range 40 {
				var query string
				if q < len(words) {
					query = words[q] + "z"
					if toLower {
						query = strings.ToUpper(words[q]) + "z"
					}
				} else {
					qLen := rng.IntN(6)
					var sb strings.Builder
					for range qLen {
						sb.WriteRune(runes[rng.IntN(len(runes))])
					}
					query = sb.String()
				}
				gotRem, gotOK := step(query)
				wantRem, wantOK := refWordsMatch(words, query, toLower)
				if gotOK != wantOK || (gotOK && gotRem != wantRem) {
					t.Fatalf("trial=%d toLower=%v words=%q query=%q: got=(%q,%v) want=(%q,%v)",
						trial, toLower, words, query, gotRem, gotOK, wantRem, wantOK)
				}
			}
		}
	}
}
