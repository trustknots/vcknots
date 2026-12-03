package main

// Run against an actual HTTPS endpoint for the sample server; see ../README.md.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

	serverexample "github.com/trustknots/vcknots/wallet/examples/common"
)

const credentialOfferURIPrefix = "openid-credential-offer://?credential_offer="

type runOptions struct {
	OID4VPURI          string
	CredentialOfferURI string
	TxCode             string
}

func parseRunOptions(args []string) (runOptions, error) {
	var opts runOptions
	fs := flag.NewFlagSet("server_integration_sdjwt", flag.ContinueOnError)
	fs.StringVar(&opts.CredentialOfferURI, "credential-offer-uri", "", "openid-credential-offer URI to use instead of fetching one from the local server")
	fs.StringVar(&opts.TxCode, "tx-code", "", "tx_code to send to the token endpoint")
	fs.StringVar(&opts.TxCode, "tx_code", "", "tx_code to send to the token endpoint")

	if err := fs.Parse(args); err != nil {
		return opts, err
	}

	positionals := fs.Args()
	if len(positionals) > 1 {
		return opts, fmt.Errorf("expected at most one OID4VP URI, got %d", len(positionals))
	}
	if len(positionals) == 1 {
		opts.OID4VPURI = positionals[0]
	}
	if err := opts.validate(); err != nil {
		return opts, err
	}

	return opts, nil
}

func (o runOptions) validate() error {
	if o.OID4VPURI != "" && o.CredentialOfferURI != "" {
		return fmt.Errorf("--credential-offer-uri cannot be used with positional OID4VP URI")
	}
	if o.CredentialOfferURI != "" && !strings.HasPrefix(o.CredentialOfferURI, credentialOfferURIPrefix) {
		return fmt.Errorf("--credential-offer-uri must start with %q", credentialOfferURIPrefix)
	}
	if o.OID4VPURI != "" && !strings.HasPrefix(o.OID4VPURI, "openid4vp:") {
		return fmt.Errorf("OID4VP URI must use the openid4vp: scheme")
	}
	return nil
}

func run(ctx context.Context, opts runOptions, logger *slog.Logger) error {
	certPath := os.Getenv("VCKNOTS_CERT_PATH")
	if opts.OID4VPURI != "" && certPath == "" {
		return fmt.Errorf("VCKNOTS_CERT_PATH must name an independently trusted verifier PEM bundle in positional URI mode")
	}
	serverURL := serverexample.ServerURLFromEnv()
	runtime, err := serverexample.NewRuntime(serverexample.RuntimeOptions{ServerURL: serverURL, VerifierCertPath: certPath, TLSCAPath: os.Getenv("VCKNOTS_TLS_CA_PATH")}, logger)
	if err != nil {
		return err
	}
	invocation := opts.OID4VPURI
	if invocation != "" {
		raw, err := os.ReadFile("example_sd_jwt.txt")
		if err != nil {
			return err
		}
		stored, err := storedSampleCredential(raw)
		if err != nil {
			return err
		}
		if _, err := runtime.Wallet.Credentials().Import(ctx, stored, "dc+sd-jwt", runtime.SampleHolder); err != nil {
			return err
		}
	} else {
		offer := opts.CredentialOfferURI
		if offer == "" {
			offer, err = serverexample.FetchCredentialOffer(ctx, runtime.HTTP, serverURL, "UniversityDegreeCredentialSdJwt")
			if err != nil {
				return err
			}
		}
		flow, err := runtime.Issuer.ReceiveOffer(ctx, offer)
		if err != nil {
			return err
		}
		if err := flow.RequestToken(ctx, opts.TxCode); err != nil {
			return err
		}
		if err := flow.RequestCredentials(ctx); err != nil {
			return err
		}
		credentials, err := runtime.Wallet.Credentials().List(ctx)
		if err != nil {
			return err
		}
		if len(credentials) != 1 {
			return fmt.Errorf("expected one received credential, got %d", len(credentials))
		}
		saved := credentials[0]
		logger.Info("Credential received", "id", saved.ID(), "issuer", saved.Verification().Issuer)
		invocation, err = serverexample.FetchPresentationRequest(ctx, runtime.HTTP, serverURL, "/callback", map[string]any{
			"credentials": []map[string]any{{
				"id": "credential-request", "format": "dc+sd-jwt", "meta": map[string]any{"vct_values": saved.Meta()["vct_values"][0]},
				"require_cryptographic_holder_binding": false, "claims": []map[string]any{{"path": []string{"given_name"}}},
			}},
		})
		if err != nil {
			return err
		}
	}
	delivery, err := serverexample.Present(ctx, runtime.Verifier, invocation, logger)
	if err != nil {
		return err
	}
	logger.Info("Credential presented successfully", "redirect_uri", delivery.RedirectURI)
	return nil
}

// The committed file includes an old presentation's KB-JWT; a new request needs its own proof.
func storedSampleCredential(raw []byte) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	end := bytes.LastIndexByte(raw, '~')
	if end <= 0 {
		return nil, fmt.Errorf("sample SD-JWT must contain an issuer JWT and ~ separator")
	}
	if end == len(raw)-1 {
		return raw, nil
	}
	parts := strings.Split(string(raw[end+1:]), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("sample SD-JWT has an invalid trailing KB-JWT")
	}
	decoded := make([][]byte, 3)
	for i, part := range parts {
		var err error
		decoded[i], err = base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || len(decoded[i]) == 0 {
			return nil, fmt.Errorf("sample SD-JWT has an invalid trailing KB-JWT segment")
		}
	}
	var header struct {
		Type string `json:"typ"`
	}
	if err := json.Unmarshal(decoded[0], &header); err != nil || header.Type != "kb+jwt" {
		return nil, fmt.Errorf("sample SD-JWT has an invalid trailing KB-JWT header")
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(decoded[1], &payload); err != nil || payload == nil {
		return nil, fmt.Errorf("sample SD-JWT trailing KB-JWT payload must be an object")
	}
	return raw[:end+1], nil
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	opts, err := parseRunOptions(os.Args[1:])
	if err != nil {
		logger.Error("Invalid arguments", "error", "failed")
		os.Exit(2)
	}
	if err := run(context.Background(), opts, logger); err != nil {
		logger.Error("Integration failed", "error", "failed")
		os.Exit(1)
	}
}
