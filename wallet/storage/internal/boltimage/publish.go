//go:build !wasip1

package boltimage

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/storage"

	"go.etcd.io/bbolt"
)

func ValidatePaths(source, target string) error {
	if source == "" || target == "" {
		return errconfig.ErrConfig
	}
	if err := ValidatePath(source, false); err != nil {
		return err
	}
	if err := ValidatePath(target, true); err != nil {
		return err
	}

	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return fmt.Errorf("%w: conversion target already exists", errconfig.ErrConfig)
	}
	return nil
}

// ValidatePath refuses symlinks in every original path component, before lexical cleaning.
func ValidatePath(path string, missing bool) error {
	if path == "" {
		return errconfig.ErrConfig
	}

	// Check components before cleaning: a symlink followed by .. must still be refused.
	absolute := path
	if !filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		absolute = cwd + string(os.PathSeparator) + path
	}
	volume := filepath.VolumeName(absolute)
	components := strings.FieldsFunc(strings.TrimPrefix(absolute, volume), func(r rune) bool { return r < 256 && os.IsPathSeparator(uint8(r)) })
	prefix := volume + string(os.PathSeparator)
	for n, component := range components {
		prefix += component
		info, err := os.Lstat(prefix)
		if err != nil && !(n == len(components)-1 && missing && errors.Is(err, os.ErrNotExist)) {
			return err
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: conversion path is a symlink", errconfig.ErrConfig)
		}
		prefix += string(os.PathSeparator)
	}
	return nil
}

// ErrPublicationUnknown means the target link exists but durability or pathname custody was not confirmed.
var ErrPublicationUnknown = errors.New("publication_unknown")

// Stage pins the target directory and an exclusive private staging file until publication.
type Stage struct {
	DB             *bbolt.DB
	root           *os.Root
	parent         string
	parentIdentity os.FileInfo
	stage, target  string
	identity       os.FileInfo
	sealed         bool
	syncDirectory  func(string) error
}

func NewStage(source, target string) (result *Stage, resultErr error) {
	if err := ValidatePaths(source, target); err != nil {
		return nil, err
	}
	parent := filepath.Dir(target)
	info, err := os.Stat(parent)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	s := &Stage{root: root, parent: parent, parentIdentity: info, target: filepath.Base(target), syncDirectory: SyncMaintenanceDirectory}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, s.Close())
		}
	}()
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	staged := ".wallet-convert-" + hex.EncodeToString(random[:])
	file, err := CreateEvidenceFile(filepath.Join(parent, staged))
	if err != nil {
		return nil, err
	}
	s.stage = staged
	s.identity, err = file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if err := s.validate(); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	transferred := false
	s.DB, err = bbolt.Open(filepath.Join(parent, s.stage), 0o600, &bbolt.Options{NoFreelistSync: true, Timeout: time.Second, OpenFile: func(string, int, os.FileMode) (*os.File, error) {
		if transferred {
			return nil, storage.ErrConflict
		}
		transferred = true
		return file, nil
	}})
	if err != nil {
		if !transferred {
			err = errors.Join(err, file.Close())
		}
		return nil, err
	}
	return s, nil
}

func (s *Stage) validate() error {
	if err := ValidatePaths(s.parent, filepath.Join(s.parent, s.target)); err != nil {
		return err
	}
	if err := SamePath(s.parent, s.parentIdentity); err != nil {
		return err
	}
	actual, err := s.root.Stat(".")
	if err != nil || !os.SameFile(actual, s.parentIdentity) {
		return conflict(err)
	}
	actual, err = s.root.Lstat(s.stage)
	if err != nil || !os.SameFile(actual, s.identity) {
		return conflict(err)
	}
	return ValidateEvidencePath(filepath.Join(s.parent, s.stage), actual)
}

// Seal closes, reopens and validates the actual staged image before any link is visible.
func (s *Stage) Seal(validate func(*bbolt.Tx) error) error {
	if s.DB == nil || s.sealed {
		return errconfig.ErrConfig
	}
	err := s.DB.Sync()
	err = errors.Join(err, s.DB.Close())
	s.DB = nil
	if err != nil {
		return err
	}
	if err := s.validate(); err != nil {
		return err
	}
	file, err := s.root.Open(s.stage)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil || !os.SameFile(info, s.identity) {
		return errors.Join(storage.ErrConflict, err, file.Close())
	}
	if err := ValidateEvidenceFile(file, info); err != nil {
		return errors.Join(err, file.Close())
	}
	transferred := false
	db, err := bbolt.Open(filepath.Join(s.parent, s.stage), 0o600, &bbolt.Options{ReadOnly: true, Timeout: time.Second, OpenFile: func(string, int, os.FileMode) (*os.File, error) {
		if transferred {
			return nil, storage.ErrConflict
		}
		transferred = true
		return file, nil
	}})
	if err != nil {
		if !transferred {
			err = errors.Join(err, file.Close())
		}
		return err
	}
	if err := db.View(validate); err != nil {
		return errors.Join(err, db.Close())
	}
	// Keep the reopened read lock and descriptor pinned through publication.
	s.DB = db
	s.sealed = true
	return s.validate()
}

func (s *Stage) Publish(validateSource func() error) error {
	if !s.sealed {
		return errconfig.ErrConfig
	}
	if err := s.validate(); err != nil {
		return err
	}
	if err := s.syncDirectory(s.parent); err != nil {
		return err
	}
	if err := validateSource(); err != nil {
		return err
	}
	if err := s.validate(); err != nil {
		return err
	}
	if err := s.root.Link(s.stage, s.target); err != nil {
		return err
	}
	// After Link no failure proves target absence; never delete or automatically retry it.
	actual, err := s.root.Lstat(s.target)
	if err != nil || !os.SameFile(actual, s.identity) {
		return errors.Join(ErrPublicationUnknown, storage.ErrConflict, err)
	}
	if err := s.syncDirectory(s.parent); err != nil {
		return errors.Join(ErrPublicationUnknown, err)
	}
	if err := SamePath(s.parent, s.parentIdentity); err != nil {
		return errors.Join(ErrPublicationUnknown, err)
	}
	if err := validateSource(); err != nil {
		return errors.Join(ErrPublicationUnknown, err)
	}
	return nil
}

func (s *Stage) Close() error {
	var err error
	if s.DB != nil {
		err = s.DB.Close()
		s.DB = nil
	}
	if s.root != nil {
		if s.stage != "" {
			removeErr := s.root.Remove(s.stage)
			if !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
		err = errors.Join(err, s.root.Close())
		s.root = nil
	}
	return err
}
