package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509sandns"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
	"go.etcd.io/bbolt"
)

type runtimeConfig struct {
	Profile       string
	Directory     string
	TLSRoots      string
	IssuerRoots   string
	VerifierRoots string
}

type exampleWallet struct {
	wallet     *wallet.Wallet
	issuer     *oid4vci.Client
	verifier   *oid4vp.Client
	keys       *diskKeys
	repository *bolt.Repository
	logger     *slog.Logger
	http       *http.Client
}

func newRuntime(c runtimeConfig, logger *slog.Logger) (*exampleWallet, error) {
	if c.Profile != "haip" && c.Profile != "standard" {
		return nil, configError("OID4VC_PROFILE must be haip or standard")
	}
	if err := privateDirectory(c.Directory); err != nil {
		return nil, err
	}
	client, err := httpClient(c.TLSRoots)
	if err != nil {
		return nil, err
	}
	rootsByPurpose := map[credential.TrustPurpose][]credential.RootOfTrust{}
	for _, item := range []struct {
		path     string
		purposes []credential.TrustPurpose
	}{
		{c.IssuerRoots, []credential.TrustPurpose{credential.TrustPurposeIssuerKeys, credential.TrustPurposeStatusLists}},
		{c.VerifierRoots, []credential.TrustPurpose{credential.TrustPurposeVerifiers}},
	} {
		certs, err := certificates(item.path)
		if err != nil {
			return nil, err
		}
		for _, purpose := range item.purposes {
			for _, cert := range certs {
				rootsByPurpose[purpose] = append(rootsByPurpose[purpose], credential.RootOfTrust{Certificate: cert.Raw})
			}
		}
	}
	roots, err := static.New(rootsByPurpose)
	if err != nil {
		return nil, err
	}
	keys, err := openKeys(filepath.Join(c.Directory, "keys.db"))
	if err != nil {
		return nil, err
	}
	repoPath := filepath.Join(c.Directory, "credentials.db")
	failKeys := func(err error) (*exampleWallet, error) { return nil, errors.Join(err, keys.Close()) }
	if err := privatePath(repoPath, false); err != nil && !os.IsNotExist(err) {
		return failKeys(err)
	}
	repo, err := bolt.Open(repoPath)
	if err != nil {
		return failKeys(err)
	}
	fail := func(err error) (*exampleWallet, error) { return nil, errors.Join(err, repo.Close(), keys.Close()) }
	wo, vci, vp, err := haip.Preset(haip.Config{Repository: repo, Keys: keys, Roots: roots, HTTPClient: client, Logger: logger})
	if err != nil {
		return fail(err)
	}
	auth, err := clientAuthentication(keys)
	if err != nil {
		return fail(err)
	}
	vci.ClientID, vci.PrivateKeyJWT = auth.ClientID, auth.PrivateKeyJWT
	dpop, err := flagValue("OID4VCI_DPOP", c.Profile == "haip")
	if err != nil {
		return fail(err)
	}
	if c.Profile == "haip" && !dpop {
		return fail(configError("HAIP requires DPoP; use standard for sender_constrain=none"))
	}
	vci.DPoP = oid4vci.DPoPPolicyRequired
	if !dpop {
		vci.DPoP = oid4vci.DPoPPolicyDisabled
	}
	if c.Profile == "standard" {
		vci.RequireClientAuthentication = auth.RequireClientAuthentication
		vci.RequirePAR, vci.RequireScopeAuthorization, vci.RequireAuthorizationResponseIssuer = false, false, false
		wo.PresentationPolicy.Prefixes = append(wo.PresentationPolicy.Prefixes, presentation.PrefixX509SANDNS)
		dns, err := x509sandns.New(x509sandns.Options{Roots: roots})
		if err != nil {
			return fail(err)
		}
		vp.Authenticators = append(vp.Authenticators, dns)
		vp.ResponseModes = []string{"direct_post", "direct_post.jwt"}
	}
	w, err := wallet.New(wo)
	if err != nil {
		return fail(err)
	}
	issuer, err := oid4vci.New(w, client, vci)
	if err != nil {
		return fail(err)
	}
	verifier, err := oid4vp.New(w, client, vp)
	if err != nil {
		return fail(err)
	}
	return &exampleWallet{wallet: w, issuer: issuer, verifier: verifier, keys: keys, repository: repo, logger: logger, http: client}, nil
}

func (r *exampleWallet) Close() error {
	r.http.CloseIdleConnections()
	return errors.Join(r.repository.Close(), r.keys.Close())
}

func (r *exampleWallet) receive(ctx context.Context, uri, txCode string) error {
	flow, err := r.issuer.ReceiveOffer(ctx, uri)
	if err != nil {
		return err
	}
	offer := flow.Offer()
	if offer.Grant != "urn:ietf:params:oauth:grant-type:pre-authorized_code" {
		return configError("this CLI supports only the pre-authorized issuer_initiated grant")
	}
	if offer.TxCode != nil && txCode == "" {
		if match := regexp.MustCompile(`<([^<>]+)>`).FindStringSubmatch(offer.TxCode.Description); len(match) == 2 {
			txCode = strings.TrimSpace(match[1])
		}
	}
	if err := flow.RequestToken(ctx, txCode); err != nil {
		return err
	}
	if err := flow.RequestCredentials(ctx); err != nil {
		return err
	}
	// A deferred response requires a resumable CLI, which this example does not supply.
	if !flow.NextAttemptAt().IsZero() {
		return configError("deferred issuance is not supported by this CLI")
	}
	r.logger.Info("Credential received and verified")
	return nil
}

func (r *exampleWallet) importFile(ctx context.Context, path, holderFile string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	raw, err = storedCredential(raw)
	if err != nil {
		return err
	}
	var holders []key.Ref
	var previousKey []byte
	if holderFile != "" {
		if err := privateFile(holderFile); err != nil {
			return err
		}
		private, err := os.ReadFile(holderFile)
		if err != nil {
			return err
		}
		entries, err := parsePrivateKeys(private)
		if err != nil {
			return err
		}
		if len(entries) != 1 {
			return configError("holder JWK file must contain exactly one key")
		}
		probe, err := (&soft.Store{}).Import(entries[0])
		if err != nil {
			return err
		}
		if err := r.keys.db.View(func(tx *bbolt.Tx) error {
			previousKey = bytes.Clone(tx.Bucket([]byte("keys")).Get([]byte(probe.ID)))
			return nil
		}); err != nil {
			return err
		}
		ref, err := r.keys.importKey(entries[0])
		if err != nil {
			return err
		}
		holders = append(holders, ref)
	}
	event, err := r.wallet.Credentials().Import(ctx, raw, "dc+sd-jwt", holders...)
	if err != nil {
		// A definite refusal admitted nothing; an uncertain storage failure must retain its signing key.
		if len(holders) != 0 && errors.Is(err, credential.ErrRefused) {
			rollback := r.keys.db.Update(func(tx *bbolt.Tx) error {
				bucket, id := tx.Bucket([]byte("keys")), []byte(holders[0].ID)
				if previousKey == nil {
					return bucket.Delete(id)
				}
				return bucket.Put(id, previousKey)
			})
			return errors.Join(err, rollback)
		}
		return err
	}
	r.logger.Info("Credential imported and verified", "id", event.ID)
	return nil
}

// A historical KB-JWT is presentation evidence, never admission evidence for its credential.
func storedCredential(raw []byte) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	end := bytes.LastIndexByte(raw, '~')
	if end <= 0 {
		return nil, configError("SD-JWT requires an issuer JWT and ~ separator")
	}
	if end == len(raw)-1 {
		return raw, nil
	}
	parts := strings.Split(string(raw[end+1:]), ".")
	if len(parts) != 3 {
		return nil, configError("invalid historical KB-JWT")
	}
	decoded := make([][]byte, 3)
	for i, part := range parts {
		var err error
		decoded[i], err = base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || len(decoded[i]) == 0 {
			return nil, configError("invalid historical KB-JWT segment")
		}
	}
	var header struct {
		Type string `json:"typ"`
	}
	if err := json.Unmarshal(decoded[0], &header); err != nil || header.Type != "kb+jwt" {
		return nil, configError("invalid historical KB-JWT type")
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(decoded[1], &payload); err != nil || payload == nil {
		return nil, configError("invalid historical KB-JWT payload")
	}
	return raw[:end+1], nil
}

func run(ctx context.Context, args []string, logger *slog.Logger) (err error) {
	if len(args) < 1 || len(args) > 2 {
		return configError("usage: go run . <offer-uri|openid4vp-uri|credential-file> [tx_code]")
	}
	profile := os.Getenv("OID4VC_PROFILE")
	if profile == "" {
		profile = "haip"
	}
	directory := os.Getenv("OID4VC_STORE")
	if directory == "" {
		directory = ".wallet"
	}
	r, err := newRuntime(runtimeConfig{Profile: profile, Directory: directory, TLSRoots: os.Getenv("OID4VC_TLS_ROOTS"), IssuerRoots: os.Getenv("OID4VC_ISSUER_ROOTS"), VerifierRoots: os.Getenv("OID4VC_VERIFIER_ROOTS")}, logger)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	switch {
	case strings.HasPrefix(args[0], "openid-credential-offer:") || strings.HasPrefix(args[0], "haip-vci:"):
		tx := os.Getenv("OID4VCI_TX_CODE")
		if len(args) == 2 {
			tx = args[1]
		}
		return r.receive(ctx, args[0], tx)
	case strings.HasPrefix(args[0], "openid4vp:") || strings.HasPrefix(args[0], "haip-vp:"):
		if len(args) != 1 {
			return configError("presentation accepts one request URI")
		}
		return r.presentAndReport(ctx, args[0])
	default:
		if len(args) != 1 {
			return configError("import accepts one arbitrary credential file")
		}
		return r.importFile(ctx, args[0], os.Getenv("OID4VC_HOLDER_PRIVATE_JWK"))
	}
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(context.Background(), os.Args[1:], logger); err != nil {
		logger.Error("Example failed", "error", "failed")
		os.Exit(1)
	}
}
