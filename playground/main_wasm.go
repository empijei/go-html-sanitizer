//go:build js && wasm

// Package main implements the WebAssembly entrypoint for the static playground.
package main

import (
	"encoding/json"
	"syscall/js"
)

type wasmError struct {
	Error string
}

func marshalError(msg string) string {
	b, _ := json.Marshal(wasmError{Error: msg})
	return string(b)
}

func main() {
	eng, err := newEngine()
	if err != nil {
		panic(err)
	}

	sanitizeFn := js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 1 || args[0].Type() != js.TypeString {
			return marshalError("expected a single string argument")
		}
		input := args[0].String()
		if len(input) > maxInputBytes {
			return marshalError("input exceeds 1 MiB limit")
		}
		resp := eng.sanitize(input, false)
		raw, err := json.Marshal(resp)
		if err != nil {
			return marshalError(err.Error())
		}
		return string(raw)
	})
	defer sanitizeFn.Release()

	js.Global().Set("sanitizeHTML", sanitizeFn)
	if cb := js.Global().Get("onWasmReady"); cb.Type() == js.TypeFunction {
		cb.Invoke()
	}

	select {}
}
