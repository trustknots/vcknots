package testkit

import "testing"

// RequireType returns value as T or fails the current test.
func RequireType[T any](t testing.TB, value any) T {
	t.Helper()
	typed, ok := value.(T)
	if !ok {
		t.Fatalf("fixture type %T; want %T", value, typed)
	}
	return typed
}
