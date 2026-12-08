//go:build !wasip1

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/bolt/maintenance"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
	"github.com/trustknots/vcknots/wallet/storage/recovery"

	"go.etcd.io/bbolt"
)

func recoveryBinary(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "recover")
	cmd := exec.Command("go", "build", "-o", path, ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build recovery command: %v: %s", err, out)
	}
	return path
}

func TestSupervisedRejectsFailure(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The test binary exits in init before its flag parser sees the child argument.
	for _, mode := range []string{"crash", "malformed", "unknown-member", "null", "duplicate", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("RECOVERY_CHILD_FIXTURE", mode)
			deadline := 3 * time.Second
			if mode == "timeout" {
				deadline = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), deadline)
			defer cancel()
			var output bytes.Buffer
			err := supervise(ctx, executable, request{Operation: "write"}, &output)
			if err == nil {
				t.Fatal("failed/invalid child accepted")
			}
			if mode != "crash" && mode != "timeout" && !strings.Contains(err.Error(), "invalid") && !strings.Contains(err.Error(), "incomplete") {
				t.Fatal("protocol case failed before validation", err)
			}
			if output.Len() != 0 {
				t.Fatal("unvalidated output exposed")
			}
		})
	}
}

type failingReportWriter struct {
	cause error
}

func (w failingReportWriter) Write(p []byte) (int, error) { return len(p) / 2, w.cause }

func TestSupervisedReportDeliveryFailure(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("synthetic output failure")
	for _, outcome := range []string{"published", "publication_unknown", "absent"} {
		for _, short := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/short=%t", outcome, short), func(t *testing.T) {
				t.Setenv("RECOVERY_CHILD_FIXTURE", outcome)
				writerCause := cause
				if short {
					writerCause = nil
				}
				err := supervise(t.Context(), executable, request{Operation: "write"}, failingReportWriter{cause: writerCause})
				expected := cause
				if short {
					expected = io.ErrShortWrite
				}
				if !errors.Is(err, expected) {
					t.Fatalf("lost output cause: %v", err)
				}
				if outcome == "absent" {
					if strings.Contains(err.Error(), "publication=") {
						t.Fatal("prepublication failure classified as published", err)
					}
				} else if !strings.Contains(err.Error(), "publication="+outcome) || !strings.Contains(err.Error(), "retain original and inspect target before retry") {
					t.Fatal("lost publication outcome or reconciliation guidance", err)
				}
			})
		}
	}
}

func init() {
	if os.Getenv("RECOVERY_CHILD_FIXTURE") == "" {
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "_recovery-child" {
		mode := os.Getenv("RECOVERY_CHILD_FIXTURE")
		switch mode {
		case "published", "publication_unknown", "absent":
			report := recovery.Report{Complete: true, Rows: []recovery.Row{}, Buckets: []recovery.Bucket{}, SourceReceipts: []recovery.Receipt{}, TargetBuckets: []recovery.Bucket{}, AllowedChanges: []string{}, Publication: mode}
			code := ""
			if mode == "publication_unknown" {
				code = mode
			}
			if mode == "absent" {
				code = "non_convertible"
			}
			encoded, err := json.Marshal(response{Report: report, Error: code})
			if err != nil {
				os.Exit(3)
			}
			fmt.Print(string(encoded))
		case "crash":
			os.Exit(2)
		case "malformed":
			fmt.Print(`{"report":{},"error":""}`)
		case "unknown-member":
			fmt.Print(`{"report":{},"error":"","raw":"should-never-print"}`)
		case "null":
			fmt.Print(`{"report":null,"error":""}`)
		case "duplicate":
			fmt.Print(`{"report":{},"error":"","error":""}`)
		case "timeout":
			time.Sleep(time.Minute)
		}
		os.Exit(0)
	}
}

func TestActualRecoveryCommand(t *testing.T) {
	executable := recoveryBinary(t)
	source := filepath.Join(t.TempDir(), "source.db")
	seed := sha256.Sum256([]byte("synthetic CLI issuer"))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: ed25519.NewKeyFromSeed(seed[:])}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "issuer"))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign([]byte(`{"vc":{"issuer":"https://issuer.example","type":["VerifiableCredential"],"credentialSubject":{"name":"synthetic"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	record := recordcodec.Record2{Schema: 2, Raw: []byte(compact), Format: "jwt_vc_json", Dataset: "dataset", Version: 7, AddedVersion: 3, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"}, RawDigest: string(repository.ID([]byte(compact)))}}
	stored, err := recordcodec.EncodeLegacyRecord(repository.ID(record.Raw), record)
	if err != nil {
		t.Fatal(err)
	}
	db, err := bbolt.Open(source, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, name := range []string{"metadata", "records", "grants", "grant_keys", "issuance_ends", "payload_a", "payload_b", "repair_receipts"} {
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		if err := tx.Bucket([]byte("metadata")).SetSequence(10); err != nil {
			return err
		}
		if err := tx.Bucket([]byte("records")).Put([]byte(repository.ID(record.Raw)), stored.Envelope); err != nil {
			return err
		}
		for _, name := range []string{"payload_a", "payload_b"} {
			if err := tx.Bucket([]byte(name)).Put([]byte(stored.Digest), stored.Payload); err != nil {
				return err
			}
		}
		meta := tx.Bucket([]byte("metadata"))
		if err := meta.Put([]byte("schema"), []byte("5")); err != nil {
			return err
		}
		return meta.Put([]byte("namespace"), []byte(strings.Repeat("a", 32)))
	})
	if err = errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	inspection, err := maintenance.Inspect(source, filepath.Join(t.TempDir(), "incident"))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "inspect", "-manifest", inspection.Manifest)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatal(string(out), err)
	}
	var result response
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatal(err)
	}
	if !result.Report.Complete || result.Report.Total != 1 || result.Error != "" {
		t.Fatal(string(out))
	}
	target := filepath.Join(t.TempDir(), "target.db")
	command = exec.Command(executable, "write", "-manifest", inspection.Manifest, "-target", target, "-expected-source-sha256", result.Report.ImageSHA256)
	out, err = command.CombinedOutput()
	if err != nil {
		t.Fatal(string(out), err)
	}
	if err := maintenance.Verify(target); err != nil {
		t.Fatal(err)
	}
	reopened, err := bolt.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reopened.Get(t.Context(), repository.ID(record.Raw))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Raw, record.Raw) || got.Version != 7 || got.AddedVersion != 3 {
		t.Fatal("CLI lost historical row")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	// Corrupt structure stays in the supervised child, never the command parent.
	damaged := filepath.Join(t.TempDir(), "damaged")
	if err := os.Mkdir(damaged, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 8192)
	if err := os.WriteFile(filepath.Join(damaged, "original.db"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"manifest_version": 1, "schema": "5", "namespace": strings.Repeat("b", 32), "image_sha256": fmt.Sprintf("%x", sha256.Sum256(raw)), "image_bytes": len(raw)}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(damaged, "manifest.json")
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	command = exec.CommandContext(ctx, executable, "inspect", "-manifest", path)
	out, err = command.CombinedOutput()
	if err == nil || bytes.Contains(out, raw[:32]) {
		t.Fatal("damaged image admitted or raw leaked", err)
	}
}
