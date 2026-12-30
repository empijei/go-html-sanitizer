// Package fuzzers provides advanced security fuzz targets for go-html-sanitizer.
//
// The fuzzers in this package verify that the sanitizer never permits unwanted
// tags, script execution vectors, event handlers, foreign-namespace escapes,
// dangerous URI schemes, CSS injection, container breakouts, or mutation XSS
// (mXSS) across multiple HTML5 parser modes and round-trips.
//
// Run the seed corpus as standard tests:
//
//	go test -v ./internal/fuzzers
//
// Run an individual fuzzer:
//
//	go test -fuzz=FuzzUGCNoXSS -fuzztime=30s ./internal/fuzzers
//	go test -fuzz=FuzzStrictNoMarkup -fuzztime=30s ./internal/fuzzers
//	go test -fuzz=FuzzGrammarGuidedHTML -fuzztime=30s ./internal/fuzzers
//	go test -fuzz=FuzzContextAndMXSS -fuzztime=30s ./internal/fuzzers
//	go test -fuzz=FuzzDynamicPolicyAllowlist -fuzztime=30s ./internal/fuzzers
//	go test -fuzz=FuzzURIAndSrcsetSmuggling -fuzztime=30s ./internal/fuzzers
//	go test -fuzz=FuzzStyleAttributeSanitization -fuzztime=30s ./internal/fuzzers
package fuzzers
