//go:build !wasip1

package boltimage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"

	"go.etcd.io/bbolt"
)

func stageFixture(t *testing.T) (*Stage, string, string) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "source.db")
	target := filepath.Join(dir, "target.db")
	if err := os.WriteFile(source, []byte("protected synthetic source"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewStage(source, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	err = s.DB.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucket([]byte("facts"))
		if err != nil {
			return err
		}
		return b.Put([]byte("history"), []byte("all original versions"))
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, source, target
}

func seal(t *testing.T, s *Stage) {
	t.Helper()
	if err := s.Seal(func(tx *bbolt.Tx) error {
		if !bytes.Equal(tx.Bucket([]byte("facts")).Get([]byte("history")), []byte("all original versions")) {
			return errors.New("history loss")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestStageFailureBoundaries(t *testing.T) {
	for _, fault := range []string{"validation", "pre-sync", "link", "source-check", "post-sync", "success"} {
		t.Run(fault, func(t *testing.T) {
			s, source, target := stageFixture(t)
			before, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			injected := errors.New("injected boundary failure")
			if fault == "validation" {
				if err := s.Seal(func(*bbolt.Tx) error { return injected }); !errors.Is(err, injected) {
					t.Fatal(err)
				}
				if err := s.Publish(func() error { return nil }); !errors.Is(err, wallet.ErrConfig) {
					t.Fatal("unvalidated stage published", err)
				}
			} else {
				seal(t, s)
				calls := 0
				s.syncDirectory = func(string) error {
					calls++
					if fault == "link" && calls == 1 {
						return os.WriteFile(target, []byte("existing"), 0o600)
					}
					if fault == "pre-sync" && calls == 1 || fault == "post-sync" && calls == 2 {
						return injected
					}
					return nil
				}

				err = s.Publish(func() error {
					if fault == "source-check" {
						return injected
					}
					return nil
				})
				switch fault {
				case "success":
					if err != nil {
						t.Fatal(err)
					}
				case "post-sync":
					if !errors.Is(err, ErrPublicationUnknown) {
						t.Fatal("false target absence on post-link failure", err)
					}
				default:
					if err == nil {
						t.Fatal("failure boundary bypassed")
					}
				}
			}
			after, err := os.ReadFile(source)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("source changed", err)
			}
			data, err := os.ReadFile(target)
			switch fault {
			case "success", "post-sync":
				if err != nil || len(data) == 0 {
					t.Fatal("published target deleted", err)
				}
			case "link":
				if err != nil || string(data) != "existing" {
					t.Fatal("existing target overwritten")
				}
			default:
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("prepublication failure published target", err)
				}
			}
		})
	}
}

func TestStagePinsDirectoryAndFile(t *testing.T) {
	for _, fault := range []string{"parent", "stage"} {
		t.Run(fault, func(t *testing.T) {
			s, _, target := stageFixture(t)
			seal(t, s)
			if fault == "parent" {
				parent := filepath.Dir(target)
				moved := parent + ".retained"
				if err := os.Rename(parent, moved); err != nil {
					t.Skipf("filesystem cannot rename open directory: %v", err)
				}
				t.Cleanup(func() {
					if err := os.Rename(moved, parent); err != nil {
						t.Error(err)
					}
				})
				if err := os.Mkdir(parent, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Remove(parent); err != nil {
						t.Error(err)
					}
				})
			} else {
				path := filepath.Join(s.parent, s.stage)
				if err := os.Rename(path, path+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("substituted stage"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Publish(func() error { return nil }); err == nil {
				t.Fatal("replacement published")
			}
			if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("replacement made target", err)
			}
		})
	}
}

func TestPathsRefusesSymlinkBeforeParentTraversal(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	source := filepath.Join(dir, "source.db")
	if err := os.WriteFile(source, []byte("retained"), 0o600); err != nil {
		t.Fatal(err)
	}
	// filepath.Join would erase the traversal before the contract sees it.
	target := alias + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "target.db"
	if err := ValidatePaths(source, target); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("ancestor symlink hidden by cleaning", err)
	}
}

func TestStageRevalidatesSourceAtPublication(t *testing.T) {
	for _, when := range []int{1, 2} {
		t.Run(fmt.Sprintf("sync-%d", when), func(t *testing.T) {
			s, source, target := stageFixture(t)
			seal(t, s)
			identity, err := os.Stat(source)
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			s.syncDirectory = func(string) error {
				calls++
				if calls == when {
					if err := os.Rename(source, source+".retained"); err != nil {
						return err
					}
					return os.WriteFile(source, []byte("replacement"), 0o600)
				}
				return nil
			}
			err = s.Publish(func() error { return SamePath(source, identity) })
			if when == 1 {
				if !errors.Is(err, wallet.ErrConflict) || errors.Is(err, ErrPublicationUnknown) {
					t.Fatal("pre-link swap classification", err)
				}
				if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("source swapped during pre-sync published")
				}
			} else {
				if !errors.Is(err, ErrPublicationUnknown) {
					t.Fatal("post-link swap falsely reported absent", err)
				}
				if _, err := os.Lstat(target); err != nil {
					t.Fatal("possibly published target removed", err)
				}
			}
			retained, err := os.ReadFile(source + ".retained")
			if err != nil || !bytes.Equal(retained, before) {
				t.Fatal("retained original lost", err)
			}
		})
	}
}

func TestHistoricalStateRejectsEmptyCurrentImage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "current.db")
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := db.Update(func(tx *bbolt.Tx) error {
		for _, name := range SchemaBuckets("6") {
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		return PutVersionMetadata(tx, "6")
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.View(func(tx *bbolt.Tx) error {
		if _, err := Diagnose(tx); err != nil {
			return err
		}
		if _, err := HistoricalState(tx); !errors.Is(err, credential.ErrSchema) {
			t.Fatal("schema6 admitted as empty historical schema5", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
