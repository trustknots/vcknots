package errconfig

import "reflect"

// IsNilPort reports whether port is nil, including a typed nil inside an interface.
func IsNilPort(port any) bool {
	if port == nil {
		return true
	}
	switch value := reflect.ValueOf(port); value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}
