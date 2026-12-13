//go:build linux

package main

import (
	"fmt"
	"os"
	"syscall"
)

func privatePath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if directory {
		mode = 0o700
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || info.Mode().Perm() != mode || info.IsDir() != directory || info.Mode()&(os.ModeSymlink|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !directory && (!info.Mode().IsRegular() || stat.Nlink != 1) {
		return fmt.Errorf("private path %q must be owner-only, owned by current user, and the expected type", path)
	}
	return nil
}
