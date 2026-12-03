package main

// Run against an actual HTTPS endpoint for the sample server; see ../README.md.

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

	serverexample "github.com/trustknots/vcknots/wallet/examples/common"
)

const credentialOfferURIPrefix = "openid-credential-offer://?credential_offer="

type runOptions struct {
	CredentialOfferURI string
	TxCode             string
}

func parseRunOptions(args []string) (runOptions, error) {
	var opts runOptions
	fs := flag.NewFlagSet("server_integration_jwtvc", flag.ContinueOnError)
	fs.StringVar(&opts.CredentialOfferURI, "credential-offer-uri", "", "openid-credential-offer URI to use instead of fetching one from the local server")
	fs.StringVar(&opts.TxCode, "tx-code", "", "tx_code to send to the token endpoint")
	fs.StringVar(&opts.TxCode, "tx_code", "", "tx_code to send to the token endpoint")

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if rest := fs.Args(); len(rest) > 0 {
		return opts, fmt.Errorf("unexpected positional arguments: %s", strings.Join(rest, ", "))
	}
	if err := opts.validate(); err != nil {
		return opts, err
	}

	return opts, nil
}

func (o runOptions) validate() error {
	if o.CredentialOfferURI != "" && !strings.HasPrefix(o.CredentialOfferURI, credentialOfferURIPrefix) {
		return fmt.Errorf("--credential-offer-uri must start with %q", credentialOfferURIPrefix)
	}
	return nil
}

func run(ctx context.Context, opts runOptions, logger *slog.Logger) error {
	serverURL := serverexample.ServerURLFromEnv()
	runtime, err := serverexample.NewRuntime(serverexample.RuntimeOptions{ServerURL: serverURL, VerifierCertPath: os.Getenv("VCKNOTS_CERT_PATH"), TLSCAPath: os.Getenv("VCKNOTS_TLS_CA_PATH")}, logger)
	if err != nil {
		return err
	}
	offer := opts.CredentialOfferURI
	if offer == "" {
		offer, err = serverexample.FetchCredentialOffer(ctx, runtime.HTTP, serverURL, "UniversityDegreeCredential")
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
	invocation, err := serverexample.FetchPresentationRequest(ctx, runtime.HTTP, serverURL, "/callback", map[string]any{
		"credentials": []map[string]any{{"id": "credential-request", "format": "jwt_vc_json", "meta": saved.Meta()}},
	})
	if err != nil {
		return err
	}
	delivery, err := serverexample.Present(ctx, runtime.Verifier, invocation, logger)
	if err != nil {
		return err
	}
	logger.Info("Credential presented successfully", "redirect_uri", delivery.RedirectURI)
	return nil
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
