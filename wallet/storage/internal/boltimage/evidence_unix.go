//go:build !windows && !wasip1

package boltimage

import (
	"errors"
	"os"
	"syscall"
)

func CreateEvidenceDirectory(path string) error { return os.Mkdir(path, 0o700) }
func CreateEvidenceFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

func ValidateEvidencePath(_ string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 {
		return os.ErrPermission
	}
	return nil
}

func ValidateEvidenceFile(file *os.File, info os.FileInfo) error {
	return ValidateEvidencePath(file.Name(), info)
}

func SyncMaintenanceDirectory(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}
