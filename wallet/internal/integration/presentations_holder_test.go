package integration_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
)

func TestHolderCandidateIdentity(t *testing.T) {
	for _, mode := range []string{"missing", "short", "long", "empty", "other DID", "duplicate different key", "explicit mismatch"} {
		t.Run(mode, func(t *testing.T) {
			options, _, issuer := testOptions(t)
			refs, err := options.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
			if err != nil {
				t.Fatal(err)
			}
			base := "did:jwk:" + base64.RawURLEncoding.EncodeToString(refs[0].Public.JWK())
			subject := base
			if mode == "explicit mismatch" {
				subject += "#0"
			}
			resolver := &issuerResolver{key: credential.IssuerKey{KeyResolution: credential.KeyResolutionDID}, resolve: func(request credential.ResolveRequest) (credential.IssuerKey, error) {
				if request.Subject != credential.KeySubjectHolder || request.Locator.ProofPurpose != "authentication" {
					t.Fatal("wrong holder relationship", request)
				}
				resolved := credential.IssuerKey{KeyResolution: credential.KeyResolutionDID, Issuer: credential.IssuerID{Kind: credential.IssuerKindDID, Value: base}, Candidates: []key.PublicKey{refs[0].Public}, CandidateIDs: []string{base + "#0"}}
				switch mode {
				case "missing":
					resolved.CandidateIDs = nil
				case "short":
					resolved.Candidates = append(resolved.Candidates, refs[1].Public)
				case "long":
					resolved.CandidateIDs = append(resolved.CandidateIDs, base+"#1")
				case "empty":
					resolved.CandidateIDs[0] = ""
				case "other DID":
					resolved.CandidateIDs[0] = "did:web:other.example#0"
				case "duplicate different key":
					resolved.Candidates = append(resolved.Candidates, refs[1].Public)
					resolved.CandidateIDs = append(resolved.CandidateIDs, base+"#0")
				case "explicit mismatch":
					resolved.CandidateIDs[0] = base + "#1"
				}
				return resolved, nil
			}}
			format, err := ldpvc.New(ldpvc.Options{Now: func() time.Time { return fixture.Now }})
			if err != nil {
				t.Fatal(err)
			}
			options.Formats, options.IssuerKeys = []wallet.Format{format}, []wallet.PublicKeyResolver{issuer, resolver}
			options.CredentialPolicy.Formats = []string{format.ID()}
			options.CredentialPolicy.SigningAlgorithms = []string{dataintegrity.CryptosuiteEdDSARDFC2022}
			options.CredentialPolicy.DIDMethods = []string{"jwk"}
			w, err := wallet.New(options)
			if err != nil {
				t.Fatal(err)
			}
			if events, err := w.Credentials().Import(context.Background(), holderCredential(t, subject), format.ID(), refs[0]); !errors.Is(err, credential.ErrKeyBinding) || events.ID != "" {
				t.Fatal("invalid holder candidate identities admitted", events, err)
			}
			records, err := options.Repository.List(t.Context())
			if err != nil || len(records) != 0 {
				t.Fatal("rejected holder was stored", records, err)
			}
		})
	}
}
