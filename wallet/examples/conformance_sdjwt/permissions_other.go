//go:build !linux

package main

func privatePath(string, bool) error {
	return configError("private storage requires Linux ownership and mode checks")
}
