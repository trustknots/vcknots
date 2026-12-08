package testkit

import (
	"reflect"
	"testing"
)

// SetMissing sets zero exported scalars and nil containers, preserving existing fixture values.
// Sizes select nil (-1), empty (0) or one entry (1) at successive collection depths; the default is one.
func SetMissing(t *testing.T, v reflect.Value, ns ...int) {
	t.Helper()
	if !v.CanSet() {
		return
	}
	n, inner := 1, ns
	if len(ns) > 0 {
		n, inner = ns[0], ns[1:]
	}
	switch v.Kind() {
	case reflect.Bool:
		if v.IsZero() {
			v.SetBool(true)
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if v.IsZero() {
			v.SetInt(1)
		}
	case reflect.String:
		if v.IsZero() {
			v.SetString("v")
		}
	case reflect.Struct:
		for i := range v.NumField() {
			SetMissing(t, v.Field(i), ns...)
		}
	case reflect.Array:
		for i := range v.Len() {
			SetMissing(t, v.Index(i), ns...)
		}
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		SetMissing(t, v.Elem(), ns...)
	case reflect.Slice:
		if v.IsNil() && n >= 0 {
			v.Set(reflect.MakeSlice(v.Type(), n, n))
		}
		for i := range v.Len() {
			SetMissing(t, v.Index(i), inner...)
		}
	case reflect.Map:
		if v.IsNil() && n >= 0 {
			v.Set(reflect.MakeMap(v.Type()))
			if n > 0 {
				k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
				SetMissing(t, k, inner...)
				SetMissing(t, e, inner...)
				v.SetMapIndex(k, e)
			}
		}
		for _, k := range v.MapKeys() {
			e := reflect.New(v.Type().Elem()).Elem()
			e.Set(v.MapIndex(k))
			SetMissing(t, e, inner...)
			v.SetMapIndex(k, e)
		}
	case reflect.Interface:
		if v.IsNil() {
			v.Set(reflect.ValueOf("v"))
		} else {
			e := reflect.New(v.Elem().Type()).Elem()
			e.Set(v.Elem())
			SetMissing(t, e, ns...)
			v.Set(e)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		if v.IsZero() {
			v.SetUint(1)
		}
	case reflect.Float32, reflect.Float64:
		if v.IsZero() {
			v.SetFloat(1)
		}
	default:
		t.Fatalf("SetMissing cannot fill a %s", v.Type())
	}
}

// SetChanged sets every reachable exported scalar to a different value through slices, maps and pointers.
func SetChanged(t *testing.T, v reflect.Value) {
	t.Helper()
	if !v.CanSet() {
		return
	}
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.String:
		v.SetString(v.String() + "!")
	case reflect.Struct:
		for i := range v.NumField() {
			SetChanged(t, v.Field(i))
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			SetChanged(t, v.Index(i))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			e := reflect.New(v.Type().Elem()).Elem()
			e.Set(v.MapIndex(k))
			SetChanged(t, e)
			v.SetMapIndex(k, e)
		}
	case reflect.Pointer:
		if !v.IsNil() {
			SetChanged(t, v.Elem())
		}
	case reflect.Interface:
		if !v.IsNil() {
			e := reflect.New(v.Elem().Type()).Elem()
			e.Set(v.Elem())
			SetChanged(t, e)
			v.Set(e)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(v.Uint() + 1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(v.Float() + 1)
	default:
		t.Fatalf("SetChanged cannot change a %s", v.Type())
	}
}
