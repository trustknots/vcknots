//go:build !wasip1

package recovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/bolt/maintenance"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"github.com/btcsuite/btcd/address/v2/base58"
	jose "github.com/go-jose/go-jose/v4"
	"go.etcd.io/bbolt"
)

var (
	historyTime = time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	useTime     = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
)

type noMetadata struct{ calls atomic.Int64 }

func (n *noMetadata) Fetch(context.Context, string) ([]byte, error) {
	n.calls.Add(1)
	return nil, errors.New("unexpected metadata call")
}

type sourceFixture struct {
	options        Options
	source         string
	records        []recordcodec.Record2
	formats        map[string]wallet.Format
	store          *soft.Store
	holder         key.Ref
	holders        map[string]key.Ref
	keyDID, jwkDID string
	metadata       *noMetadata
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func encoded(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	must(t, err)
	return raw
}

func jwt(t *testing.T, payload map[string]any, typ string) []byte {
	t.Helper()
	seed := sha256.Sum256([]byte("recovery synthetic issuer fixture"))
	private := ed25519.NewKeyFromSeed(seed[:])
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "synthetic-issuer"))
	must(t, err)
	signed, err := signer.Sign(encoded(t, payload))
	must(t, err)
	compact, err := signed.CompactSerialize()
	must(t, err)
	return []byte(compact)
}

func jwtRow(t *testing.T, subject, name string) []byte {
	t.Helper()
	s := map[string]any{"name": name}
	if subject != "" {
		s["id"] = subject
	}
	return jwt(t, map[string]any{"iss": "https://issuer.example", "vc": map[string]any{"type": []string{"VerifiableCredential", "ExampleCredential"}, "issuer": "https://issuer.example", "credentialSubject": s}}, "JWT")
}

func oldRow(t *testing.T, format wallet.Format, raw []byte, bound string, index int) recordcodec.Record2 {
	t.Helper()
	parsed, err := format.Parse(t.Context(), raw)
	must(t, err)
	issuerSeed := sha256.Sum256([]byte("recovery synthetic issuer fixture"))
	publicJSON, err := (jose.JSONWebKey{Key: ed25519.NewKeyFromSeed(issuerSeed[:]).Public()}).MarshalJSON()
	must(t, err)
	issuer, err := key.ParsePublicKey(publicJSON)
	must(t, err)
	thumbprint, err := issuer.Thumbprint()
	must(t, err)
	return recordcodec.Record2{
		Schema: 2, Version: uint64(100 + index), AddedVersion: uint64(20 + index), Raw: raw, Format: format.ID(), Dataset: credential.DatasetID(fmt.Sprintf("dataset-%d", index)), BoundKey: bound,
		Verification: credential.Verification{
			RawDigest: parsed.Digest(), Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"}, KeyResolution: credential.KeyResolutionJWTVCIssuer, Algorithm: "EdDSA", At: historyTime,
			Root: "historical-root", KeyThumbprint: thumbprint, Authorities: map[string][]string{"historical": {"issuer-authority"}}, Meta: map[string][][]string{"historical": {{"retained"}}}, Display: []credential.Display{{Name: "Verification title", Locale: "en"}}, ClaimDisplay: []credential.ClaimDisplay{{Path: credential.ClaimPath{"name"}, Label: "Verified name", Locale: "en"}},
		},
		Issuance: credential.IssuanceSnapshot{CredentialIssuer: "https://issuer.example", ConfigurationID: "synthetic", Display: []credential.Display{{Name: "Historical title"}}, ClaimDisplay: []credential.ClaimDisplay{{Path: credential.ClaimPath{"name"}, Label: "Issued name", Locale: "en"}}}, LastPresented: historyTime.Add(time.Hour), PolicyDigest: strings.Repeat("a", 64),
	}
}

func newFixture(t *testing.T) sourceFixture {
	t.Helper()
	f := sourceFixture{store: &soft.Store{}, metadata: &noMetadata{}, formats: map[string]wallet.Format{}}
	importHolder := func(label string) key.Ref {
		seed := sha256.Sum256([]byte("recovery synthetic holder fixture " + label))
		private, err := (jose.JSONWebKey{Key: ed25519.NewKeyFromSeed(seed[:])}).MarshalJSON()
		must(t, err)
		ref, err := f.store.Import(private)
		must(t, err)
		return ref
	}
	f.holder = importHolder("did-key")
	jwkHolder, didJWKHolder := importHolder("jwk"), importHolder("did-jwk")
	f.holders = map[string]key.Ref{f.holder.ID: f.holder, jwkHolder.ID: jwkHolder, didJWKHolder.ID: didJWKHolder}
	public, err := f.holder.Public.CryptoKey()
	must(t, err)
	f.keyDID = "did:key:z" + base58.Encode(append([]byte{0xed, 0x01}, public.(ed25519.PublicKey)...)) //nolint:errcheck // The fixture imports an Ed25519 holder key.
	f.jwkDID = "did:jwk:" + base64.RawURLEncoding.EncodeToString(didJWKHolder.Public.JWK())
	sd, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: f.metadata})
	must(t, err)
	f.formats[sd.ID()] = sd
	f.formats["jwt_vc_json"] = jwtvc.Format{}
	plain := map[string]any{"vct": "https://type.example/id", "iss": "https://issuer.example", "name": "unbound"}
	f.records = append(f.records, oldRow(t, sd, append(jwt(t, plain, "dc+sd-jwt"), '~'), "", 0))
	plain["name"] = "jwk"
	plain["cnf"] = map[string]any{"jwk": json.RawMessage(jwkHolder.Public.JWK())}
	f.records = append(f.records, oldRow(t, sd, append(jwt(t, plain, "dc+sd-jwt"), '~'), jwkHolder.ID, 1))
	f.records = append(f.records, oldRow(t, jwtvc.Format{}, jwtRow(t, f.keyDID, "key"), f.holder.ID, 2))
	f.records = append(f.records, oldRow(t, jwtvc.Format{}, jwtRow(t, f.jwkDID+"#0", "jwk-did"), didJWKHolder.ID, 3))
	expired := map[string]any{"vct": "https://type.example/id", "iss": "https://issuer.example", "exp": historyTime.Unix(), "name": "expired"}
	f.records = append(f.records, oldRow(t, sd, append(jwt(t, expired, "dc+sd-jwt"), '~'), "", 4))
	revoked := map[string]any{"vct": "https://type.example/id", "iss": "https://issuer.example", "name": "revoked", "status": map[string]any{"status_list": map[string]any{"idx": 1, "uri": "https://status.example/list"}}}
	r := oldRow(t, sd, append(jwt(t, revoked, "dc+sd-jwt"), '~'), "", 5)
	parsed, err := sd.Parse(t.Context(), r.Raw)
	must(t, err)
	r.Status = []credential.StatusCheck{{Reference: parsed.StatusReferences[0], Meaning: credential.MeaningRevoked, Value: 1, Final: true, CheckedAt: historyTime, ValidUntil: historyTime.Add(24 * time.Hour)}}
	f.records = append(f.records, r)
	f.source = filepath.Join(t.TempDir(), "source.db")
	f.archive(t)
	return f
}

func (f *sourceFixture) archive(t *testing.T) {
	t.Helper()
	writeSource(t, f.source, f.records)
	if err := maintenance.Verify(f.source); err != nil {
		t.Fatalf("fixture source invalid: %v", errors.Unwrap(err))
	}
	// Retain a real historical repair receipt produced by the existing maintenance owner.
	db, err := bbolt.Open(f.source, 0o600, nil)
	must(t, err)
	id := repository.ID(f.records[0].Raw)
	must(t, db.Update(func(tx *bbolt.Tx) error {
		envelope, err := recordcodec.DecodeLegacyEnvelope(id, tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)))
		if err != nil {
			return err
		}
		return tx.Bucket([]byte(boltimage.PayloadBBucket)).Put([]byte(envelope.PayloadSHA256), []byte("damaged replica"))
	}))
	must(t, db.Close())
	damaged, err := maintenance.Inspect(f.source, filepath.Join(t.TempDir(), "repair-incident"))
	if err == nil || len(damaged.Repairable) != 1 {
		t.Fatal("fixture repair damage missing", err)
	}
	_, err = maintenance.Repair(f.source, damaged.Manifest, string(id))
	must(t, err)
	inspection, err := maintenance.Inspect(f.source, filepath.Join(t.TempDir(), "incident"))
	must(t, err)
	f.options = Options{Manifest: inspection.Manifest}
	for _, format := range f.formats {
		f.options.Formats = append(f.options.Formats, format)
	}
}

func writeSource(t *testing.T, path string, records []recordcodec.Record2) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{NoFreelistSync: true})
	must(t, err)
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, name := range boltimage.SchemaBuckets("5") {
			b, err := tx.CreateBucket([]byte(name))
			if err != nil {
				return err
			}
			if err := b.SetSequence(uint64(len(name) + 17)); err != nil {
				return err
			}
		}
		if err := tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(900); err != nil {
			return err
		}
		if err := boltimage.PutVersionMetadata(tx, "5"); err != nil {
			return err
		}
		datasets := []credential.DatasetID{}
		for _, r := range records {
			id := repository.ID(r.Raw)
			encoded, err := recordcodec.EncodeLegacyRecord(id, r)
			if err != nil {
				return err
			}
			if err := tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), encoded.Envelope); err != nil {
				return err
			}
			for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
				if err := tx.Bucket([]byte(name)).Put([]byte(encoded.Digest), encoded.Payload); err != nil {
					return err
				}
			}
			datasets = append(datasets, r.Dataset)
		}
		for _, grant := range []wallet.Grant{{ID: "shared", KeyID: "held-grant-key", Datasets: datasets, Value: []byte{0, 255, 0, 42}, Version: 700}, {ID: "retired", Version: 800}} {
			if err := tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte(grant.ID), encoded(t, grant)); err != nil {
				return err
			}
		}
		if err := tx.Bucket([]byte(boltimage.GrantKeysBucket)).Put([]byte("retired-grant-key"), []byte{1}); err != nil {
			return err
		}
		end := wallet.IssuanceEnd{ID: "failed", Mode: issuance.EndModeFail, State: issuance.StateFailed, Dataset: "retired-dataset", Failure: issuance.EndFailureObservedFailure, HolderKeys: []string{"lost-historical-handle"}, GrantKeys: []string{"retired-grant-key"}}
		raw, err := repository.MarshalEnd(end)
		if err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.EndsBucket)).Put([]byte(end.ID), raw); err != nil {
			return err
		}
		return nil
	})
	must(t, errors.Join(err, db.Close()))
}

func image(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	must(t, err)
	return raw
}

func absent(t *testing.T, path string) {
	t.Helper()
	_, err := os.Lstat(path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target published on refusal: %v", err)
	}
}

func TestCompleteRecovery(t *testing.T) {
	f := newFixture(t)
	original := image(t, f.source)
	protected := image(t, filepath.Join(filepath.Dir(f.options.Manifest), "original.db"))
	before, err := Inspect(t.Context(), f.options)
	must(t, err)
	if !before.Complete || before.Total != 6 || before.Convertible != 6 || before.Blocked != 0 || len(before.Buckets) != 8 {
		t.Fatal("incomplete accounting", before)
	}
	if len(before.SourceReceipts) != 1 {
		t.Fatal("historical receipt omitted", before.SourceReceipts)
	}
	var receipt maintenance.RepairReceipt
	must(t, json.Unmarshal(before.SourceReceipts[0].Bytes, &receipt))
	if receipt.Namespace != before.Namespace || receipt.Codec != "record-payload-json-1" || before.SourceReceipts[0].Key != receipt.Incident+":"+string(receipt.ID) {
		t.Fatal("receipt metadata/bytes lost")
	}
	db, err := bbolt.Open(filepath.Join(filepath.Dir(f.options.Manifest), "original.db"), 0o600, &bbolt.Options{ReadOnly: true})
	must(t, err)
	must(t, db.View(func(tx *bbolt.Tx) error {
		if !bytes.Equal(tx.Bucket([]byte(boltimage.ReceiptsBucket)).Get([]byte(before.SourceReceipts[0].Key)), before.SourceReceipts[0].Bytes) {
			return errors.New("receipt bytes differ")
		}
		return nil
	}))
	must(t, db.Close())
	repeat, err := Inspect(t.Context(), f.options)
	must(t, err)
	if !reflect.DeepEqual(before, repeat) {
		t.Fatal("unstable repeated report")
	}
	target := filepath.Join(t.TempDir(), "new.db")
	report, err := Write(t.Context(), f.options, WriteOptions{target, before.ImageSHA256})
	must(t, err)
	if report.Publication != "published" || report.TargetNamespace == report.Namespace || report.ReceiptDisposition != "retained_in_protected_original; target_receipts_empty_not_activated" {
		t.Fatal("publication/namespace/receipt facts", report)
	}
	repo, err := bolt.Open(target)
	must(t, err)
	rows, err := repo.List(t.Context())
	must(t, err)
	if len(rows) != len(f.records) {
		t.Fatal("row loss")
	}
	for _, old := range f.records {
		stored, err := repo.Get(t.Context(), repository.ID(old.Raw))
		must(t, err)
		// Compare every historical field independently of the conversion helper.
		want := recordcodec.Record2{Schema: 2, Version: stored.Version, AddedVersion: stored.AddedVersion, Raw: stored.Raw, Format: stored.Format, Verification: stored.Verification, Status: stored.StatusChecks, Dataset: stored.Dataset, BoundKey: stored.BoundKey, Issuance: stored.Issuance, LastPresented: stored.LastPresentationPreparedAt, PolicyDigest: stored.PolicyDigest}
		if !reflect.DeepEqual(old, want) {
			t.Fatalf("historical fact lost for %s", repository.ID(old.Raw))
		}
		adapter := f.formats[old.Format]
		parsed, err := adapter.Parse(t.Context(), stored.Raw)
		must(t, err)
		restored, err := credential.Restore(stored, parsed)
		must(t, err)
		usable := restored.CheckUsable(useTime, credential.Policy{})
		if parsed.Validity.NotAfter.Equal(historyTime) {
			if !errors.Is(usable, credential.ErrExpired) {
				t.Fatal("expiry was refreshed")
			}
			continue
		}
		if len(stored.StatusChecks) > 0 {
			if !errors.Is(usable, credential.ErrRevoked) {
				t.Fatal("revocation was refreshed")
			}
			continue
		}
		must(t, usable)
		in := presentation.TokenInput{Now: useTime, Raw: stored.Raw, Audience: "https://verifier.example", Nonce: "synthetic-nonce", Algorithms: []string{"EdDSA"}}
		var sign format.HolderSigner
		if old.BoundKey != "" {
			holder := f.holders[old.BoundKey]
			in.Holder = &holder
			sign = holder.Signer(f.store)
		}
		if parsed.KeyBinding != nil && parsed.KeyBinding.Method == credential.KeyBindingMethodDID {
			if stored.HolderPublic == nil {
				t.Fatal("historical public missing")
			}
			methods, err := (didresolve.Resolver{Methods: []string{"key", "jwk"}}).Resolve(t.Context(), parsed.KeyBinding.ID, didresolve.RelationshipAuthentication)
			must(t, err)
			in.HolderMethod = methods[0].ID
			expected, err := f.holders[old.BoundKey].Public.Thumbprint()
			must(t, err)
			actual, err := stored.HolderPublic.Thumbprint()
			must(t, err)
			if actual != expected {
				t.Fatal("wrong historical identity")
			}
		} else if stored.HolderPublic != nil {
			t.Fatal("non-DID public must be null")
		}
		_, err = adapter.CreatePresentation(t.Context(), in, sign)
		must(t, err)
	}
	must(t, repo.Close())
	must(t, maintenance.Verify(target))
	for _, sourceBucket := range before.Buckets {
		index := slices.IndexFunc(report.TargetBuckets, func(b Bucket) bool { return b.Name == sourceBucket.Name })
		if index < 0 {
			t.Fatal("bucket omitted")
		}
		got := report.TargetBuckets[index]
		if sourceBucket.Name == boltimage.ReceiptsBucket {
			if got.Count != 0 || got.Sequence != 0 {
				t.Fatal("old receipts activated")
			}
			continue
		}
		if got.Sequence != sourceBucket.Sequence {
			t.Fatal("sequence loss", got, sourceBucket)
		}
		switch sourceBucket.Name {
		case boltimage.GrantsBucket, boltimage.GrantKeysBucket, boltimage.EndsBucket:
			if got.Count != sourceBucket.Count || got.SHA256 != sourceBucket.SHA256 {
				t.Fatal("opaque history loss", got, sourceBucket)
			}
		}
	}
	if !bytes.Equal(original, image(t, f.source)) || !bytes.Equal(protected, image(t, filepath.Join(filepath.Dir(f.options.Manifest), "original.db"))) {
		t.Fatal("source changed")
	}
	if f.metadata.calls.Load() != 0 {
		t.Fatal("recovery called metadata")
	}
	_, err = Write(t.Context(), f.options, WriteOptions{target, before.ImageSHA256})
	if err == nil {
		t.Fatal("repeat write overwrote target")
	}
}

type httpTrap struct{ calls atomic.Int64 }

func (h *httpTrap) RoundTrip(*http.Request) (*http.Response, error) {
	h.calls.Add(1)
	return nil, errors.New("HTTP forbidden")
}

func TestBlockedRowsFullyAccounted(t *testing.T) {
	trap := &httpTrap{}
	saved := http.DefaultTransport
	http.DefaultTransport = trap
	defer func() { http.DefaultTransport = saved }()
	for _, position := range []string{"first", "last"} {
		t.Run(position, func(t *testing.T) {
			f := newFixture(t)
			ids := []string{}
			for _, r := range f.records {
				ids = append(ids, string(repository.ID(r.Raw)))
			}
			slices.Sort(ids)
			var mutable recordcodec.Record2
			for n := 0; n < 10000; n++ {
				candidate := oldRow(t, jwtvc.Format{}, jwtRow(t, "did:web:holder.example", fmt.Sprintf("mutable-%d", n)), "gone-key", 20)
				id := string(repository.ID(candidate.Raw))
				if position == "first" && id < ids[0] || position == "last" && id > ids[len(ids)-1] {
					mutable = candidate
					break
				}
			}
			if mutable.Raw == nil {
				t.Fatal("could not place boundary fixture")
			}
			f.records = append(f.records, mutable)
			f.source = filepath.Join(t.TempDir(), "source.db")
			f.archive(t)
			report, err := Inspect(t.Context(), f.options)
			if !errors.Is(err, ErrNonConvertible) || !report.Complete || report.Total != 7 || len(report.Rows) != 7 || report.Convertible != 6 || report.Blocked != 1 {
				t.Fatal("blocked truncated healthy scan", report, err)
			}
			index := 0
			if position == "last" {
				index = len(report.Rows) - 1
			}
			if report.Rows[index].ID != repository.ID(mutable.Raw) || report.Rows[index].Reason != "historical_holder_identity_missing" {
				t.Fatal("wrong position/reason", report.Rows)
			}
			target := filepath.Join(t.TempDir(), "target.db")
			written, err := Write(t.Context(), f.options, WriteOptions{target, report.ImageSHA256})
			if !errors.Is(err, ErrNonConvertible) || !reflect.DeepEqual(report, written) {
				t.Fatal("write trusted stale report", written, err)
			}
			absent(t, target)
		})
	}
	if trap.calls.Load() != 0 {
		t.Fatal("recovery invoked current DID/HTTP")
	}
}

// parseOverride is a trusted existing Parser; only its Parse result changes.
type parseOverride struct {
	Parser
	parse func(context.Context, []byte) (credential.ParsedCredential, error)
}

func (f parseOverride) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	return f.parse(ctx, raw)
}

func TestClassificationReasons(t *testing.T) {
	f := newFixture(t)
	for _, test := range []struct {
		name, reason string
		change       func(*recordcodec.Record2, *Parser)
	}{
		{"unknown", "unknown_format", func(r *recordcodec.Record2, format *Parser) { *format = nil }},
		{"bound-unbound", "raw_binding_mismatch", func(r *recordcodec.Record2, _ *Parser) { r.BoundKey = "unexpected" }},
		{"unbound-bound", "raw_binding_mismatch", func(r *recordcodec.Record2, format *Parser) {
			*r = f.records[2]
			r.BoundKey = ""
			*format = jwtvc.Format{}
		}},
		{"unsupported-key", "unsupported_immutable_identity", func(r *recordcodec.Record2, format *Parser) {
			*r = oldRow(t, jwtvc.Format{}, jwtRow(t, "did:key:z"+base58.Encode([]byte{0, 1}), "unsupported"), "bound", 11)
			*format = jwtvc.Format{}
		}},
		{"invalid-jwk", "invalid_jwk_binding", func(r *recordcodec.Record2, format *Parser) {
			*r = f.records[1]
			base := f.formats[r.Format]
			*format = parseOverride{Parser: base, parse: func(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
				p, err := base.Parse(ctx, raw)
				p.KeyBinding.Public = key.PublicKey{}
				return p, err
			}}
		}},
		{"status-contradiction", "raw_record_mismatch", func(r *recordcodec.Record2, _ *Parser) {
			r.Status = []credential.StatusCheck{{Meaning: credential.MeaningRevoked, Reference: credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example/absent", Index: 0}}}
		}},
		{"invalid-key", "invalid_immutable_identity", func(r *recordcodec.Record2, format *Parser) {
			*r = oldRow(t, jwtvc.Format{}, jwtRow(t, "did:key:invalid", "invalid"), "bound", 11)
			*format = jwtvc.Format{}
		}},
		{"wrong-fragment", "invalid_immutable_identity", func(r *recordcodec.Record2, format *Parser) {
			*r = oldRow(t, jwtvc.Format{}, jwtRow(t, f.jwkDID+"#wrong", "fragment"), "bound", 11)
			*format = jwtvc.Format{}
		}},
		{"raw", "raw_binding_mismatch", func(r *recordcodec.Record2, format *Parser) {
			base := *format
			*format = parseOverride{Parser: base, parse: func(ctx context.Context, _ []byte) (credential.ParsedCredential, error) {
				return base.Parse(ctx, f.records[1].Raw)
			}}
		}},
		{"digest", "raw_binding_mismatch", func(r *recordcodec.Record2, _ *Parser) { r.Verification.RawDigest = "other" }},
		{"parse", "raw_parse_invalid", func(_ *recordcodec.Record2, format *Parser) {
			*format = parseOverride{Parser: *format, parse: func(context.Context, []byte) (credential.ParsedCredential, error) {
				return credential.ParsedCredential{}, errors.New("raw secret must not escape")
			}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := f.records[0]
			var format Parser = f.formats[r.Format]
			test.change(&r, &format)
			_, _, reason := classify(t.Context(), r, format)
			if reason != test.reason {
				t.Fatalf("reason=%s want %s", reason, test.reason)
			}
		})
	}
	jwkRecord := f.records[1]
	jwkBase := f.formats[jwkRecord.Format]
	hinted := parseOverride{Parser: jwkBase, parse: func(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
		p, err := jwkBase.Parse(ctx, raw)
		p.KeyBinding.ID = "ignored-jwk-hint"
		return p, err
	}}
	recovered, classification, reason := classify(t.Context(), jwkRecord, hinted)
	if reason != "" || classification != "jwk_bound" || recovered.HolderPublic != nil {
		t.Fatal("JWK hint changed the historical binding", reason)
	}
	// A parser-supplied public key cannot redefine the DID's authenticated identity.
	r := f.records[2]
	base := f.formats[r.Format]
	wrong, err := f.store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	must(t, err)
	spoof := parseOverride{Parser: base, parse: func(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
		p, err := base.Parse(ctx, raw)
		p.KeyBinding.Public = wrong[0].Public
		return p, err
	}}
	record, _, reason := classify(t.Context(), r, spoof)
	if reason != "" {
		t.Fatal(reason)
	}
	actual, err := record.HolderPublic.Thumbprint()
	must(t, err)
	expected, err := f.holder.Public.Thumbprint()
	must(t, err)
	if actual != expected {
		t.Fatal("Parser.Public became historical authority")
	}
	_, reason = uniqueIdentity([]didresolve.VerificationMethod{{Public: f.holder.Public}, {Public: wrong[0].Public}})
	if reason != "ambiguous_immutable_identity" {
		t.Fatal("ambiguous identity selected")
	}
	public, reason := uniqueIdentity([]didresolve.VerificationMethod{{Public: f.holder.Public}, {Public: f.holder.Public}})
	if public == nil || reason != "" {
		t.Fatal("duplicate same identity refused")
	}
}

func TestRecoveryPathAndIntegrityRefusals(t *testing.T) {
	for _, fault := range []string{"wrong-sha", "existing", "source-alias", "manifest-symlink", "ancestor-symlink", "original-swap", "manifest-change", "payload-a", "payload-b", "unsupported-legacy"} {
		t.Run(fault, func(t *testing.T) {
			f := newFixture(t)
			report, err := Inspect(t.Context(), f.options)
			must(t, err)
			target := filepath.Join(t.TempDir(), "target.db")
			expected := report.ImageSHA256
			original := filepath.Join(filepath.Dir(f.options.Manifest), "original.db")
			switch fault {
			case "wrong-sha":
				expected = strings.Repeat("0", 64)
			case "existing":
				must(t, os.WriteFile(target, []byte("existing"), 0o600))
			case "source-alias":
				must(t, os.Link(original, target))
			case "manifest-symlink":
				alias := filepath.Join(t.TempDir(), "manifest.json")
				must(t, os.Symlink(f.options.Manifest, alias))
				f.options.Manifest = alias
			case "ancestor-symlink":
				alias := filepath.Join(t.TempDir(), "alias")
				must(t, os.Symlink(filepath.Dir(f.options.Manifest), alias))
				f.options.Manifest = filepath.Join(alias, "manifest.json")
			case "original-swap":
				must(t, os.Rename(original, original+".retained"))
				must(t, os.WriteFile(original, []byte("swapped"), 0o600))
			case "manifest-change":
				must(t, os.WriteFile(f.options.Manifest, []byte(`{"bad":true}`), 0o600))
			case "payload-a", "payload-b", "unsupported-legacy":
				// Rebind manifest integrity after damage: hashes are integrity, not admission authority.
				db, err := bbolt.Open(original, 0o600, nil)
				must(t, err)
				must(t, db.Update(func(tx *bbolt.Tx) error {
					if fault == "unsupported-legacy" {
						names := []string{}
						if err := tx.ForEach(func(name []byte, _ *bbolt.Bucket) error { names = append(names, string(name)); return nil }); err != nil {
							return err
						}
						for _, name := range names {
							if err := tx.DeleteBucket([]byte(name)); err != nil {
								return err
							}
						}
						bucket, err := tx.CreateBucket([]byte("CredentialStorage"))
						if err != nil {
							return err
						}
						return bucket.Put([]byte("legacy-id"), []byte(`{"Id":"legacy-id","ReceivedAt":"2020-01-01T00:00:00Z","Raw":"synthetic","MimeType":"application/vc"}`))
					}
					name := boltimage.PayloadABucket
					if fault == "payload-b" {
						name = boltimage.PayloadBBucket
					}
					b := tx.Bucket([]byte(name))
					k, _ := b.Cursor().First()
					return b.Put(k, []byte("corrupt"))
				}))
				must(t, db.Close())
				var manifest map[string]any
				must(t, json.Unmarshal(image(t, f.options.Manifest), &manifest))
				raw := image(t, original)
				expected = fmt.Sprintf("%x", sha256.Sum256(raw))
				manifest["image_sha256"] = expected
				manifest["image_bytes"] = len(raw)
				must(t, os.WriteFile(f.options.Manifest, encoded(t, manifest), 0o600))
			}
			oldTarget, err := os.ReadFile(target)
			if !errors.Is(err, os.ErrNotExist) {
				must(t, err)
			}
			result, err := Write(t.Context(), f.options, WriteOptions{target, expected})
			if err == nil {
				t.Fatal("unsafe write succeeded")
			}
			if oldTarget != nil {
				if !bytes.Equal(oldTarget, image(t, target)) {
					t.Fatal("existing target replaced")
				}
			} else {
				absent(t, target)
			}
			if fault == "payload-a" || fault == "payload-b" || fault == "unsupported-legacy" {
				if !errors.Is(err, ErrSourceInvalid) || result.Complete || result.Convertible != 0 {
					t.Fatal("damaged/unread rows counted convertible", result, err)
				}
				if fault == "unsupported-legacy" && result.Reason != "unsupported_legacy_credential_storage" {
					t.Fatal("legacy format conflated")
				}
			}
		})
	}
}

func TestSourceSwapDuringClassification(t *testing.T) {
	f := newFixture(t)
	before, err := Inspect(t.Context(), f.options)
	must(t, err)
	original := filepath.Join(filepath.Dir(f.options.Manifest), "original.db")
	swapped := false
	for n, format := range f.options.Formats {
		base := format
		f.options.Formats[n] = parseOverride{Parser: base, parse: func(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
			parsed, err := base.Parse(ctx, raw)
			if !swapped {
				swapped = true
				must(t, os.Rename(original, original+".retained"))
				must(t, os.WriteFile(original, []byte("replacement"), 0o600))
			}
			return parsed, err
		}}
	}
	target := filepath.Join(t.TempDir(), "target.db")
	_, err = Write(t.Context(), f.options, WriteOptions{target, before.ImageSHA256})
	if !errors.Is(err, wallet.ErrConflict) {
		t.Fatal("source swap not refused", err)
	}
	absent(t, target)
}

func TestUnknownFormatCompleteReport(t *testing.T) {
	f := newFixture(t)
	f.records[0].Format = "future-format"
	f.source = filepath.Join(t.TempDir(), "unknown.db")
	f.archive(t)
	report, err := Inspect(t.Context(), f.options)
	if !errors.Is(err, ErrNonConvertible) || !report.Complete || report.Convertible != 5 || report.Total != 6 || report.Blocked != 1 {
		t.Fatal("unknown format lost later rows", report, err)
	}
	id := repository.ID(f.records[0].Raw)
	n := slices.IndexFunc(report.Rows, func(row Row) bool { return row.ID == id })
	if n < 0 || report.Rows[n].Reason != "unknown_format" {
		t.Fatal("unknown conflated with corruption")
	}
	target := filepath.Join(t.TempDir(), "target.db")
	_, err = Write(t.Context(), f.options, WriteOptions{target, report.ImageSHA256})
	if !errors.Is(err, ErrNonConvertible) {
		t.Fatal(err)
	}
	absent(t, target)
}

func TestJWKHistoryDoesNotRequireCurrentDIDKeyAlgorithms(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	publicJSON, err := (jose.JSONWebKey{Key: &private.PublicKey}).MarshalJSON()
	must(t, err)
	format, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: &noMetadata{}})
	must(t, err)
	raw := append(jwt(t, map[string]any{"vct": "https://type.example/id", "iss": "https://issuer.example", "cnf": map[string]any{"jwk": json.RawMessage(publicJSON)}}, "dc+sd-jwt"), '~')
	old := oldRow(t, format, raw, "historical-rsa-handle", 0)
	recovered, classification, reason := classify(t.Context(), old, format)
	if reason != "" || classification != "jwk_bound" || recovered.HolderPublic != nil {
		t.Fatal("valid embedded JWK was subjected to DID HolderPublic policy", reason)
	}
	_, err = recordcodec.EncodeRecord(repository.ID(raw), recovered)
	must(t, err)
	did := "did:jwk:" + base64.RawURLEncoding.EncodeToString(publicJSON)
	immutable := oldRow(t, jwtvc.Format{}, jwtRow(t, did, "rsa-did"), "other-handle", 1)
	_, _, reason = classify(t.Context(), immutable, jwtvc.Format{})
	if reason != "unsupported_immutable_identity" {
		t.Fatal("unsupported immutable key reason", reason)
	}
}
