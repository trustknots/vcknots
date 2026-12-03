package errconfig_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

func TestIsNilPort(t *testing.T) {
	for name, port := range map[string]any{
		"untyped": nil, "pointer": (*int)(nil), "map": map[string]int(nil),
		"slice": []int(nil), "func": (func())(nil), "chan": chan int(nil),
	} {
		t.Run("nil "+name, func(t *testing.T) {
			if !errconfig.IsNilPort(port) {
				t.Fatalf("%T nil value accepted", port)
			}
		})
	}
	for name, port := range map[string]any{
		"pointer": new(int), "map": map[string]int{}, "slice": []int{},
		"func": func() {}, "chan": make(chan int), "struct": struct{}{},
		"zero": 0, "false": false, "empty string": "",
	} {
		t.Run("present "+name, func(t *testing.T) {
			if errconfig.IsNilPort(port) {
				t.Fatalf("%T present value refused", port)
			}
		})
	}
}
