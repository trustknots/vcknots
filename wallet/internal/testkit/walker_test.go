package testkit_test

import (
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/testkit"
)

func TestWalkerReachesContainers(t *testing.T) {
	type value struct {
		Flag    bool
		Count   int
		Bytes   []byte
		Ratio   float64
		Names   [1]string
		Nested  map[string]any
		Pointer *string
		Hidden  struct{ private []byte }
	}
	var got value
	testkit.SetMissing(t, reflect.ValueOf(&got).Elem())
	text := "v"
	want := value{Flag: true, Count: 1, Bytes: []byte{1}, Ratio: 1, Names: [1]string{"v"}, Nested: map[string]any{"v": "v"}, Pointer: &text}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("populated = %+v, want %+v", got, want)
	}
	got.Nested["nested"] = []any{map[string]any{"bytes": []byte{7}, "nil": nil}}
	got.Hidden.private = []byte{9}
	testkit.SetChanged(t, reflect.ValueOf(&got).Elem())
	changedText := "v!"
	want = value{Count: 2, Bytes: []byte{2}, Ratio: 2, Names: [1]string{"v!"}, Nested: map[string]any{
		"v": "v!", "nested": []any{map[string]any{"bytes": []byte{8}, "nil": nil}},
	}, Pointer: &changedText}
	want.Hidden.private = []byte{9}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changed = %+v, want %+v", got, want)
	}
}

func TestSetMissingPreservesFixture(t *testing.T) {
	got := map[string]any{"text": "fixture", "bytes": []byte{7}, "nil": nil}
	testkit.SetMissing(t, reflect.ValueOf(&got).Elem())
	want := map[string]any{"text": "fixture", "bytes": []byte{7}, "nil": "v"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("populated = %+v, want %+v", got, want)
	}
}
