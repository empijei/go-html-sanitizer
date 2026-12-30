package match_test

import (
	"fmt"

	"github.com/empijei/go-html-sanitizer/match"
)

func ExampleCombine() {
	pxSize := match.Combine(
		match.NonNegativeIntBetween(8, 72),
		match.Exact("px"),
	).Matcher()

	fmt.Println(pxSize("16px"))
	fmt.Println(pxSize("200px"))
	fmt.Println(pxSize("16em"))
	// Output:
	// true
	// false
	// false
}

func ExampleWordsToLower() {
	color := match.WordsToLower("red", "green", "blue").Matcher()

	fmt.Println(color("Blue"))
	fmt.Println(color("yellow"))
	// Output:
	// true
	// false
}
