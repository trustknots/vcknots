//go:build !wasip1

// Command legacy_reimport migrates a stopped Wallet's original bbolt store.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	serverexample "github.com/trustknots/vcknots/wallet/examples/common"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/status/bitstring"
	"github.com/trustknots/vcknots/wallet/status/tokenlist"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/legacy"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"
	"github.com/trustknots/vcknots/wallet/trust/resolve/x509"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

func main() {
	source := flag.String("source", "", "protected original CredentialStorage bbolt database")
	target := flag.String("target", "", "new bbolt database path, which must not exist")
	issuerRoots := flag.String("issuer-roots", "", "PEM trust anchors for X.509 credential and status proofs")
	holderKeys := flag.String("holder-keys", "", "optional private JSON map from old credential IDs to private JWK file paths")
	flag.Parse()
	if *source == "" || *target == "" || *issuerRoots == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if err := migrate(ctx, *source, *target, *issuerRoots, *holderKeys); err != nil {
		log.Fatal(err)
	}
}

func migrate(ctx context.Context, source, target, issuerRoots, holderKeys string) (err error) {
	keys := &soft.Store{}
	var refs map[string]key.Ref
	if holderKeys != "" {
		refs, err = loadHolderKeys(holderKeys, keys)
		if err != nil {
			return err
		}
	}
	options, err := migrationOptions(issuerRoots, keys)
	if err != nil {
		return err
	}
	if _, err := os.Stat(source); err != nil {
		return fmt.Errorf("stat original credential store: %w", err)
	}
	file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create migration target: %w", err)
	}
	if err := file.Close(); err != nil {
		return err
	}
	repo, err := bolt.Open(target)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := repo.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	options.Repository = repo
	w, err := wallet.New(options)
	if err != nil {
		return err
	}
	report := json.NewEncoder(os.Stdout)
	rejected := 0
	err = legacy.Reimport(ctx, source, w.Credentials(), func(_ context.Context, oldID string) ([]key.Ref, error) {
		if ref, ok := refs[oldID]; ok {
			return []key.Ref{ref}, nil
		}
		return nil, nil
	}, func(result legacy.Result) error {
		row := map[string]any{"old_id": result.OldID, "received_at": result.ReceivedAt}
		if result.Err == nil {
			row["new_id"] = result.NewID
		} else {
			rejected++
			row["error"] = result.Err.Error()
		}
		return report.Encode(row)
	})
	if err != nil {
		return err
	}
	if rejected > 0 {
		return fmt.Errorf("%d credential rows refused; see the migration report", rejected)
	}
	return nil
}

func loadHolderKeys(path string, keys *soft.Store) (map[string]key.Ref, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var files map[string]string
	if err := json.Unmarshal(raw, &files); err != nil {
		return nil, fmt.Errorf("parse holder-key map: %w", err)
	}
	refs := make(map[string]key.Ref, len(files))
	for oldID, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		ref, err := keys.Import(raw)
		if err != nil {
			return nil, fmt.Errorf("load holder key for old ID %q: %w", oldID, err)
		}
		refs[oldID] = ref
	}
	return refs, nil
}

func migrationOptions(issuerRoots string, keys key.Store) (wallet.Options, error) {
	certs, err := serverexample.LoadCertificates(issuerRoots)
	if err != nil {
		return wallet.Options{}, err
	}
	ca := make([]credential.RootOfTrust, 0, len(certs))
	for _, cert := range certs {
		ca = append(ca, credential.RootOfTrust{Certificate: cert.Raw})
	}
	roots, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{
		credential.TrustPurposeIssuerKeys: ca, credential.TrustPurposeStatusLists: ca,
	})
	if err != nil {
		return wallet.Options{}, err
	}
	issuer, err := x509.New(x509.Options{Roots: roots})
	if err != nil {
		return wallet.Options{}, err
	}
	holder, err := did.New(did.Options{Methods: []string{"key", "jwk"}})
	if err != nil {
		return wallet.Options{}, err
	}
	client := haip.NewHTTPClient()
	metadata, err := sdjwtvc.NewHTTPTypeMetadata(client)
	if err != nil {
		return wallet.Options{}, err
	}
	sd, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: metadata})
	if err != nil {
		return wallet.Options{}, err
	}
	token, err := tokenlist.New(tokenlist.Options{Client: client})
	if err != nil {
		return wallet.Options{}, err
	}
	bsl, err := bitstring.New(bitstring.Options{Client: client})
	if err != nil {
		return wallet.Options{}, err
	}
	return wallet.Options{
		Keys: keys, Formats: []wallet.Format{jwtvc.Format{}, sd},
		IssuerKeys: []wallet.PublicKeyResolver{issuer, holder},
		Status:     []wallet.StatusResolver{token, bsl},
		CredentialPolicy: credential.Policy{
			Formats: []string{"jwt_vc_json", "dc+sd-jwt"}, DIDMethods: []string{"key", "jwk"},
			SigningAlgorithms: []string{string(key.AlgorithmES256), string(key.AlgorithmEdDSA)},
			Issuers:           []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}},
			Status:            credential.StatusRule{RefuseUnchecked: true},
		},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
	}, nil
}
