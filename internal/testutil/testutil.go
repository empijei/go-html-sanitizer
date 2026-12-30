// Package testutil provides minimal stdlib-based test assertion helpers so
// the root module requires no third-party testing dependencies.
package testutil

import (
	"reflect"
	"testing"
)

// Equal fails the test if want and got are not deeply equal.
func Equal[T any](t testing.TB, want, got T) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		t.Errorf("mismatch:\nwant: %#v\ngot:  %#v", want, got)
	}
}

// True fails the test if cond is false.
func True(t testing.TB, cond bool) {
	t.Helper()
	if !cond {
		t.Error("expected condition to be true")
	}
}

// NoError fatally fails the test if err is non-nil.
func NoError(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
