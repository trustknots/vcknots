//go:build !wasip1

package maintenance

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

func TestMaintenanceWriterProcess(t *testing.T) {
	path := os.Getenv("WALLET_FIXTURE_WRITER_PATH")
	if path == "" {
		return
	}
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stdout.WriteString("ready\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceWriterExclusion(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	id := repository.ID(a.Raw)
	damageCopy(t, path, id, boltimage.PayloadABucket, nil)
	report := inspected(t, path)
	command := exec.Command(os.Args[0], "-test.run=^TestMaintenanceWriterProcess$")
	command.Env = append(os.Environ(), "WALLET_FIXTURE_WRITER_PATH="+path)
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Logf("owned fixture writer pid=%d path=%s", command.Process.Pid, path)
	defer func() {
		if err := errors.Join(stdin.Close(), command.Wait()); err != nil {
			t.Error(err)
		}
	}()
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatal(line, err)
	}
	before := fileBytes(t, path)
	if got, err := Inspect(path, filepath.Join(t.TempDir(), "locked-incident")); !errors.Is(err, wallet.ErrUnavailable) || got.Manifest != "" || len(got.Repairable) != 0 {
		t.Fatal(got, err)
	}
	if err := Verify(path); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := Repair(path, report.Manifest, string(id)); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal(err)
	}
	assertFileBytes(t, path, before)
}

func TestMaintenanceSharedReaders(t *testing.T) {
	path, _, _, _ := maintenanceFixture(t)
	reader, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}()
	before := fileBytes(t, path)
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
	report, err := Inspect(path, filepath.Join(t.TempDir(), "readers"))
	if err != nil || report.Manifest == "" || len(report.Problems) != 0 {
		t.Fatal(report, err)
	}
	assertFileBytes(t, path, before)
}

func TestMaintenanceEvidencePermissions(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	damageCopy(t, path, repository.ID(a.Raw), boltimage.PayloadABucket, nil)
	report := inspected(t, path)
	dir := filepath.Dir(report.Manifest)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := boltimage.ValidateEvidencePath(dir, info); err != nil {
		t.Fatal("private directory", err)
	}
	for _, name := range []string{"manifest.json", "original.db"} {
		file, info, err := boltimage.ExistingFile(filepath.Join(dir, name), false)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(boltimage.ValidateEvidenceFile(file, info), file.Close()); err != nil {
			t.Fatal(name, err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatal(name, info.Mode())
		}
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatal(info.Mode())
	}
}

func TestMaintenanceWindowsGrowthGuard(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows mmap/ACL/sync runner required")
	}
	path, a, _, _ := maintenanceFixture(t)
	id := repository.ID(a.Raw)
	damageCopy(t, path, id, boltimage.PayloadABucket, nil)
	report := inspected(t, path)
	raw := fileBytes(t, path)
	// Make the physical length incompatible with bbolt's next mmap size without truncating live pages.
	if err := os.Truncate(path, int64(len(raw)+1)); err != nil {
		t.Fatal(err)
	}
	before := fileBytes(t, path)
	if _, err := Repair(path, report.Manifest, string(id)); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal("growth was not refused before hashing", err)
	}
	assertFileBytes(t, path, before)
}

func TestMaintenanceSameDescriptorIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies pathname replacement with this open handle; native path semantics need separate runner")
	}
	path, _, _, _ := maintenanceFixture(t)
	file, info, err := boltimage.ExistingFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	original := fileBytes(t, path)
	renamed := path + ".retained"
	if err := os.Rename(path, renamed); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := boltimage.SamePath(path, info); !errors.Is(err, wallet.ErrConflict) {
		t.Fatal("replacement accepted", err)
	}
	hash, _, err := boltimage.HashFile(file)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := boltimage.ExistingFile(renamed, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := other.Close(); err != nil {
			t.Error(err)
		}
	}()
	expected, _, err := boltimage.HashFile(other)
	if err != nil || hash != expected {
		t.Fatal(hash, expected, err)
	}
}

func TestMaintenanceInvalidIDBeforeFileAccess(t *testing.T) {
	for _, id := range []string{"", "=", "short", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"} {
		if _, err := Repair(filepath.Join(t.TempDir(), "absent"), "absent", id); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, credential.ErrSchema) {
			t.Fatal(id, err)
		}
	}
}

func TestMaintenanceRepairZeroDoesNotInitialize(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	id := repository.ID(a.Raw)
	damageCopy(t, path, id, boltimage.PayloadABucket, nil)
	report := inspected(t, path)
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := Repair(path, report.Manifest, string(id)); !errors.Is(err, credential.ErrSchema) {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatal("repair initialized zero-length source", info, err)
	}
}

func TestMaintenanceRepairProtectsIncidentImage(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	id := repository.ID(a.Raw)
	damageCopy(t, path, id, boltimage.PayloadABucket, nil)
	report := inspected(t, path)
	image := filepath.Join(filepath.Dir(report.Manifest), "original.db")
	before := fileBytes(t, image)
	for _, target := range []string{image, filepath.Join(t.TempDir(), "image-alias.db")} {
		if target != image {
			if err := os.Link(image, target); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Repair(target, report.Manifest, string(id)); !errors.Is(err, wallet.ErrConfig) {
			t.Fatal("repair accepted protected incident as target", err)
		}
		assertFileBytes(t, image, before)
	}
}

func TestMaintenanceTrustedParentAliases(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	alias := filepath.Join(root, "alias")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, alias); err != nil {
		t.Skip("directory symlink unavailable", err)
	}
	physical := filepath.Join(real, "store.db")
	_, a, _, _ := maintenanceFixtureAt(t, physical)
	path := filepath.Join(alias, "store.db")
	id := repository.ID(a.Raw)
	damageCopy(t, path, id, boltimage.PayloadABucket, nil)
	before := fileBytes(t, physical)
	report, err := Inspect(path, filepath.Join(alias, "incident"))
	if !errors.Is(err, credential.ErrSchema) || report.Manifest == "" || len(report.Repairable) != 1 {
		t.Fatal("trusted parent alias refused", report, err)
	}
	assertFileBytes(t, physical, before)
	if !bytes.Equal(fileBytes(t, filepath.Join(filepath.Dir(report.Manifest), "original.db")), before) {
		t.Fatal("aliased capture differs")
	}
	if _, err := Repair(path, report.Manifest, string(id)); err != nil {
		t.Fatal("aliased repair", err)
	}
	repaired := fileBytes(t, physical)
	if err := Verify(path); err != nil {
		t.Fatal("aliased verification", err)
	}
	assertFileBytes(t, physical, repaired)
	leaf := filepath.Join(alias, "store-link.db")
	if err := os.Symlink(physical, leaf); err != nil {
		t.Fatal(err)
	}
	if err := Verify(leaf); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("leaf symlink was followed", err)
	}
	if _, err := Inspect(leaf, filepath.Join(alias, "leaf-incident")); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal(err)
	}
	if _, err := Repair(leaf, report.Manifest, string(id)); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal(err)
	}
	evidenceLink := filepath.Join(alias, "incident-link")
	if err := os.Symlink(filepath.Join(real, "incident"), evidenceLink); err != nil {
		t.Fatal(err)
	}
	if _, err := boltimage.MaintenancePath(evidenceLink+string(os.PathSeparator), false); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("trailing separator bypassed leaf symlink guard", err)
	}
	if _, err := Inspect(path, evidenceLink); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("fresh evidence leaf symlink accepted", err)
	}
	if _, err := Repair(path, filepath.Join(evidenceLink, "manifest.json"), string(id)); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("protected evidence leaf symlink accepted", err)
	}
	assertFileBytes(t, physical, repaired)
}

func TestMaintenanceAncestorReplacementRefused(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	for _, path := range []string{first, second} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	physical, _, _, _ := maintenanceFixtureAt(t, filepath.Join(first, "store.db"))
	before := fileBytes(t, physical)
	if err := os.WriteFile(filepath.Join(second, "store.db"), before, 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(first, alias); err != nil {
		t.Skip("directory symlink unavailable", err)
	}
	path := filepath.Join(alias, "store.db")
	report, err := Inspect(path, filepath.Join(alias, "incident"))
	if err != nil {
		t.Fatal(err)
	}
	incident, err := boltimage.LoadIncident(report.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := incident.Close(); err != nil {
			t.Error(err)
		}
	}()
	file, identity, err := boltimage.ExistingFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := os.Rename(alias, alias+".Original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(second, alias); err != nil {
		t.Fatal(err)
	}
	if err := boltimage.SamePath(path, identity); !errors.Is(err, wallet.ErrConflict) {
		t.Fatal("original pathname replacement missed", err)
	}
	if err := incident.ValidatePaths(); !errors.Is(err, wallet.ErrConflict) {
		t.Fatal("incident parent alias replacement missed", err)
	}
	info, err := file.Stat()
	if err != nil || !os.SameFile(info, identity) {
		t.Fatal("descriptor identity changed", info, err)
	}
	assertFileBytes(t, physical, before)
	assertFileBytes(t, filepath.Join(second, "store.db"), before)
}

func TestMaintenanceIncidentLeavesRefuseSymlinks(t *testing.T) {
	for _, leaf := range []string{"manifest.json", "original.db"} {
		t.Run(leaf, func(t *testing.T) {
			path, a, _, _ := maintenanceFixture(t)
			id := repository.ID(a.Raw)
			damageCopy(t, path, id, boltimage.PayloadABucket, nil)
			report := inspected(t, path)
			target := filepath.Join(filepath.Dir(report.Manifest), leaf)
			raw := fileBytes(t, target)
			before := fileBytes(t, path)
			retained := target + ".retained"
			if err := os.Rename(target, retained); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(retained, target); err != nil {
				t.Skip("file symlink unavailable", err)
			}
			if _, err := Repair(path, report.Manifest, string(id)); !errors.Is(err, wallet.ErrConfig) {
				t.Fatal("incident leaf symlink followed", err)
			}
			assertFileBytes(t, path, before)
			assertFileBytes(t, retained, raw)
		})
	}
}
