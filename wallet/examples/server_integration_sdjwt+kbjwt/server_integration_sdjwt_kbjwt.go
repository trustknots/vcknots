package main

// Run against an actual HTTPS endpoint for the sample server; see ../README.md.

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	serverexample "github.com/trustknots/vcknots/wallet/examples/common"
)

func run(ctx context.Context, logger *slog.Logger) error {
	serverURL := serverexample.ServerURLFromEnv()
	runtime, err := serverexample.NewRuntime(serverexample.RuntimeOptions{ServerURL: serverURL, VerifierCertPath: os.Getenv("VCKNOTS_CERT_PATH"), TLSCAPath: os.Getenv("VCKNOTS_TLS_CA_PATH")}, logger)
	if err != nil {
		return err
	}
	offer, err := serverexample.FetchCredentialOffer(ctx, runtime.HTTP, serverURL, "UniversityDegreeCredentialSdJwt")
	if err != nil {
		return err
	}
	flow, err := runtime.Issuer.ReceiveOffer(ctx, offer)
	if err != nil {
		return err
	}
	if err := flow.RequestToken(ctx, ""); err != nil {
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
	invocation, err := serverexample.FetchPresentationRequest(ctx, runtime.HTTP, serverURL, "/callback-kbjwt", map[string]any{
		"credentials": []map[string]any{{
			"id": "credential-request", "format": "dc+sd-jwt", "meta": map[string]any{"vct_values": saved.Meta()["vct_values"][0]},
			"require_cryptographic_holder_binding": true, "claims": []map[string]any{{"path": []string{"given_name"}}},
		}},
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
	if err := run(context.Background(), logger); err != nil {
		logger.Error("Integration failed", "error", "failed")
		os.Exit(1)
	}
}
