package formatwire

import (
	"encoding/json/jsontext"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
)

func TestNamedScalarNull(t *testing.T) {
	type count uint16
	type flag bool
	type ratio float64
	for _, value := range []any{count(1), flag(true), ratio(0.5), credential.ID("id")} {
		t.Run(reflect.TypeOf(value).String(), func(t *testing.T) {
			got := reflect.New(reflect.TypeOf(value))
			data, err := Marshal(value, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := Unmarshal(data, got.Interface(), nil); err != nil || got.Elem().Interface() != value {
				t.Fatalf("scalar round trip = %v, %v; want %v", got.Elem().Interface(), err, value)
			}
			if err := Unmarshal([]byte("null"), got.Interface(), nil); err == nil || got.Elem().Interface() != value {
				t.Errorf("null = %v, %v; want refusal without changing %v", got.Elem().Interface(), err, value)
			}
		})
	}
}

func TestTimeNull(t *testing.T) {
	for _, initial := range []time.Time{{}, time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)} {
		got := initial
		if err := Unmarshal([]byte("null"), &got, nil); err != nil || !got.IsZero() {
			t.Errorf("null into %v = %v, %v; want zero time", initial, got, err)
		}
	}
	var got time.Time
	if err := Unmarshal([]byte(`"2026-11-08T12:00:00Z"`), &got, nil); err != nil || !got.Equal(time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("timestamp = %v, %v", got, err)
	}
}

func TestNullCompatibility(t *testing.T) {
	meaning := credential.MeaningValid
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	for _, row := range []struct {
		value any
		want  any
	}{
		{&meaning, (*credential.Meaning)(nil)},
		{&now, (*time.Time)(nil)},
		{[]string{"item"}, []string(nil)},
		{map[string]string{"key": "value"}, map[string]string(nil)},
		{credential.ClaimPath{"name", 1}, credential.ClaimPath(nil)},
		{jsontext.Value(`{"key":1}`), jsontext.Value("null")},
		{"text", ""},
		{1, 0},
		{true, false},
	} {
		t.Run(reflect.TypeOf(row.value).String(), func(t *testing.T) {
			got := reflect.New(reflect.TypeOf(row.value))
			got.Elem().Set(reflect.ValueOf(row.value))
			if err := Unmarshal([]byte("null"), got.Interface(), nil); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Elem().Interface(), row.want) {
				t.Errorf("null = %#v; want %#v", got.Elem().Interface(), row.want)
			}
		})
	}
}
