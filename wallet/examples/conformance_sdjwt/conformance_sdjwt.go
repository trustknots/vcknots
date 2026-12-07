package main

// OID4VCI / OID4VP Final 1.0 Conformance Test (SD-JWT VC)
//
// The first argument selects the flow:
//
//	openid-credential-offer://  -> OID4VCI, receive a credential and store it
//	openid4vp://                -> OID4VP, present a stored credential
//	anything else               -> a file holding an SD-JWT VC, loaded into the store
//
// The OID4VP flow logs the vct and the claim names of every stored credential before it
// presents one; that is where the dcql_query of the test plan has to get its values from.
//
// OID4VCI setup (commands run from this directory, wallet/examples/conformance_sdjwt):
//  1. Open https://www.certification.openid.net/ and create a test plan:
//     - Test plan: "OpenID for Verifiable Credential Issuance 1.0 Final/HAIP: Test a Wallet"
//     - Credential Format: sd_jwt_vc
//     - Authorization Code Flow Variant: issuer_initiated
//     - Credential Offer Variant: by_value or by_reference
//     - Client Authentication Type: private_key_jwt
//     - Sender Constrain: none or dpop
//
//     none is not selectable here; mtls and client_attestation are unimplemented.
//
//  2. Match the wallet to the variants picked above. The suite rejects the token
//     request before issuing anything when the two disagree, so nothing here is
//     configured implicitly; with no environment set no test plan accepts it.
//
//     client_auth_type=private_key_jwt:
//
//     export OID4VCI_CLIENT_CONFIG=./conformance-clients.json
//     export OID4VCI_CLIENT_ID=<client_id registered with the test plan>
//     export OID4VCI_CLIENT_PRIVATE_JWK=./conformance-client-private.jwks.json
//
//     OID4VCI_CLIENT_CONFIG points at a client registration in the format
//     wallet/clientconfig reads; ../config/wallet-clients.json shows the shape.
//     Register the public half of the signing key (that file's jwks member) with
//     the test plan as the client's JWKS, otherwise the suite cannot verify the
//     client_assertion signature. The private key stays in a separate file, which
//     must be mode 0600 unless OID4VCI_ALLOW_INSECURE_KEY_PERMS=1 is set.
//
//     Reusing ../config/wallet-clients.json needs one more variable, because it
//     pins client_assertion_audience at the local sample authorization server:
//
//     export OID4VCI_CLIENT_ASSERTION_AUDIENCE=
//
//     The empty value clears that override so the aud claim follows the issuer
//     the suite advertises, which is what it checks the assertion against.
//
//     Authorization servers that advertise none (not the conformance suite):
//
//     export OID4VCI_CLIENT_ID=<client_id the authorization server knows>
//
//     For a server advertising none but omitting
//     pre-authorized_grant_anonymous_access_supported, which 12.3 defaults false.
//
//     sender_constrain=dpop:
//
//     export OID4VCI_DPOP=1
//
//  3. Run each test module; copy the openid-credential-offer:// URI shown by the suite.
//  4. Execute: go run conformance_sdjwt.go "<openid-credential-offer-uri>" [tx_code]
//
// OID4VP setup (commands run from the wallet module root, the directory holding go.mod):
//  1. Create the test plan as described in examples/README.md, section "OpenID4VP
//     Conformance Test".
//  2. Right before running, import the credential to present:
//     go run ./examples/conformance_sdjwt ./examples/server_integration_sdjwt/example_sd_jwt.txt
//  3. Run each test module; copy the openid4vp:// URI shown by the suite.
//  4. Execute: go run ./examples/conformance_sdjwt "<openid4vp-uri>"

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/clientconfig"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/credstore"
	"github.com/trustknots/vcknots/wallet/examples/common"
	"github.com/trustknots/vcknots/wallet/receiver"
	receiverTypes "github.com/trustknots/vcknots/wallet/receiver/types"
	"github.com/trustknots/vcknots/wallet/serializer/plugins/sdjwtvc"
)

const preAuthorizedGrantType = "urn:ietf:params:oauth:grant-type:pre-authorized_code"

// Environment variables that match the wallet to the test plan variants.
//
// The conformance suite fixes client_auth_type and sender_constrain per test
// plan and advertises them in the authorization server metadata. Configuring
// the wallet differently is not a soft mismatch: the token endpoint rejects the
// request with invalid_client before any credential is issued.
// Named because the log hints below quote them back; the single-use ones are
// spelled out at their one call site.
const (
	envClientConfig = "OID4VCI_CLIENT_CONFIG"
	envClientID     = "OID4VCI_CLIENT_ID"
	envDPoP         = "OID4VCI_DPOP"
)

const (
	credentialOfferRequestTimeout  = 10 * time.Second
	maxCredentialOfferResponseSize = 1 << 20
)

var txCodeInDescriptionPattern = regexp.MustCompile(`<([^<>]+)>`)

var credentialOfferHTTPClient = &http.Client{
	Timeout: credentialOfferRequestTimeout,
	CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("credential_offer_uri redirect must use HTTPS")
		}
		return nil
	},
}

func fetchCredentialOffer(credentialOfferURI string) (string, error) {
	parsedURI, err := url.Parse(credentialOfferURI)
	if err != nil {
		return "", fmt.Errorf("invalid credential_offer_uri: %w", err)
	}
	if !strings.EqualFold(parsedURI.Scheme, "https") {
		return "", fmt.Errorf("credential_offer_uri must use HTTPS")
	}

	resp, err := credentialOfferHTTPClient.Get(parsedURI.String())
	if err != nil {
		return "", fmt.Errorf("failed to fetch credential_offer_uri: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCredentialOfferResponseSize+1))
	if err != nil {
		return "", fmt.Errorf("failed to read credential_offer_uri response: %w", err)
	}
	if int64(len(body)) > maxCredentialOfferResponseSize {
		return "", fmt.Errorf("credential_offer_uri response exceeds %d bytes", maxCredentialOfferResponseSize)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("credential_offer_uri request failed: status=%d", resp.StatusCode)
	}
	if strings.TrimSpace(string(body)) == "" {
		return "", fmt.Errorf("credential_offer_uri response body is empty")
	}

	return string(body), nil
}

// parseCredentialOffer resolves an openid-credential-offer:// URI into a wallet.CredentialOffer.
// It supports both by_value (credential_offer param) and by_reference (credential_offer_uri param).
func parseCredentialOffer(offerURI string, logger *slog.Logger) *wallet.CredentialOffer {
	parsed, err := url.Parse(offerURI)
	if err != nil {
		logger.Error("Failed to parse offer URI", "error", err)
		panic(err)
	}

	var offerJSON string
	if v := parsed.Query().Get("credential_offer"); v != "" {
		// by_value: JSON is embedded directly in the URL parameter
		offerJSON = v
	} else if uri := parsed.Query().Get("credential_offer_uri"); uri != "" {
		offerJSON, err = fetchCredentialOffer(uri)
		if err != nil {
			logger.Error("Failed to fetch credential_offer_uri", "error", err)
			panic(err)
		}
	} else {
		panic(fmt.Errorf("neither credential_offer nor credential_offer_uri found in URI"))
	}

	logger.Info("Credential offer received")

	var offerData struct {
		CredentialIssuer           string                                  `json:"credential_issuer"`
		CredentialConfigurationIDs []string                                `json:"credential_configuration_ids"`
		Grants                     map[string]*wallet.CredentialOfferGrant `json:"grants"`
	}
	if err := json.Unmarshal([]byte(offerJSON), &offerData); err != nil {
		logger.Error("Failed to parse credential offer JSON", "error", err)
		panic(err)
	}

	issuerURL, err := url.Parse(offerData.CredentialIssuer)
	if err != nil {
		logger.Error("Failed to parse credential_issuer URL", "error", err)
		panic(err)
	}

	logger.Info("Parsed credential offer",
		"issuer", offerData.CredentialIssuer,
		"configuration_ids", offerData.CredentialConfigurationIDs,
	)

	return &wallet.CredentialOffer{
		CredentialIssuer:           issuerURL,
		CredentialConfigurationIDs: offerData.CredentialConfigurationIDs,
		Grants:                     offerData.Grants,
	}
}

// envFlag reports whether an environment variable asks for a feature to be on.
// An unset value is off, and an unparseable one is reported rather than
// silently ignored: a typo here changes which variant is exercised, and the
// resulting conformance failure looks like a wallet defect.
func envFlag(logger *slog.Logger, name string) bool {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return false
	}

	value, err := strconv.ParseBool(raw)
	if err != nil {
		logger.Warn("Ignoring unparseable boolean environment variable",
			"name", name, "value", raw, "expected", "1, 0, true or false")
		return false
	}
	return value
}

// buildWalletConfig assembles the wallet configuration from the environment, so
// that one binary covers every client_auth_type and sender_constrain
// combination the test plan offers.
func buildWalletConfig(logger *slog.Logger) (wallet.Config, error) {
	config := wallet.Config{}

	if path := strings.TrimSpace(os.Getenv(envClientConfig)); path != "" {
		opts := []clientconfig.Option{}
		if clientID := strings.TrimSpace(os.Getenv(envClientID)); clientID != "" {
			opts = append(opts, clientconfig.WithClientID(clientID))
		}
		if keyPath := strings.TrimSpace(os.Getenv("OID4VCI_CLIENT_PRIVATE_JWK")); keyPath != "" {
			opts = append(opts, clientconfig.WithPrivateJWKFile(keyPath))
		}
		// A client_assertion_audience in the file wins over the authorization
		// server metadata issuer, which is right for a fixed deployment and
		// wrong for the conformance suite: every test instance gets its own
		// issuer URL. Setting this variable to the empty string clears the
		// override and restores the issuer-derived default.
		if audience, isSet := os.LookupEnv("OID4VCI_CLIENT_ASSERTION_AUDIENCE"); isSet {
			opts = append(opts, clientconfig.WithAssertionAudience(strings.TrimSpace(audience)))
		}
		if envFlag(logger, "OID4VCI_ALLOW_INSECURE_KEY_PERMS") {
			opts = append(opts, clientconfig.AllowInsecureFilePermissions())
		}

		clientAuth, err := clientconfig.Load(path, opts...)
		if err != nil {
			return wallet.Config{}, fmt.Errorf("failed to load client configuration %q: %w", path, err)
		}

		config.ClientAuth = clientAuth
		logger.Info("Client authentication configured",
			"method", clientAuth.Method,
			"client_id", clientAuth.ClientID,
			"signing_alg", clientAuth.SigningAlg,
		)
	} else if clientID := strings.TrimSpace(os.Getenv(envClientID)); clientID != "" {
		// Accepting none is not accepting an unnamed request; only
		// pre-authorized_grant_anonymous_access_supported permits that (12.3).
		config.ClientAuth = wallet.ClientAuthConfig{
			Method:   receiverTypes.None,
			ClientID: clientID,
		}
		logger.Info("Client authentication configured",
			"method", receiverTypes.None,
			"client_id", clientID,
			"hint", "the token request will carry client_id without a client_assertion")
	} else {
		logger.Info("No client authentication configured",
			"hint", envClientConfig+" selects a client registration for client_auth_type=private_key_jwt, "+
				"which every conformance test plan for this module requires; "+
				envClientID+" alone names the wallet against an authorization server that "+
				"advertises none in token_endpoint_auth_methods_supported")
	}

	if envFlag(logger, envDPoP) {
		// Key is left unset so that NewWalletWithConfig generates one. The same
		// key is then reused for every request, which is what binds the access
		// token to the wallet through its jkt thumbprint.
		config.DPoP = wallet.DPoPConfig{Enabled: true}
		logger.Info("DPoP enabled for sender_constrain=dpop")
	} else {
		logger.Info("DPoP disabled; running the sender_constrain=none variant",
			"hint", envDPoP+"=1 enables it")
	}

	return config, nil
}

func validatePreAuthorizedFlow(offer *wallet.CredentialOffer) error {
	if offer == nil {
		return fmt.Errorf("credential offer is required")
	}

	grant, ok := offer.Grants[preAuthorizedGrantType]
	if !ok || grant == nil || grant.PreAuthorizedCode == "" {
		return fmt.Errorf("this sample only supports issuer_initiated pre-authorized flow (%s); configure the test plan to avoid client_attestation and provide a valid credential offer", preAuthorizedGrantType)
	}

	return nil
}

func resolveTxCode(offer *wallet.CredentialOffer, explicitTxCode string, logger *slog.Logger) (string, error) {
	if offer == nil {
		return "", fmt.Errorf("credential offer is required")
	}

	grant := offer.Grants[preAuthorizedGrantType]
	if grant == nil || grant.TxCode == nil {
		return "", nil
	}

	txCode := strings.TrimSpace(explicitTxCode)
	if txCode != "" {
		return txCode, nil
	}

	if grant.TxCode.Description != "" {
		if m := txCodeInDescriptionPattern.FindStringSubmatch(grant.TxCode.Description); len(m) == 2 {
			derived := strings.TrimSpace(m[1])
			if derived != "" {
				logger.Info("Using tx_code extracted from credential offer description")
				return derived, nil
			}
		}
	}

	return "", fmt.Errorf("tx_code is required by credential offer; pass it as 2nd arg or OID4VCI_TX_CODE")
}

// importCredential loads an SD-JWT VC from a file, because the OID4VP test plan issues no
// credentials and the flow needs something to present without running OID4VCI first. The
// credential's cnf MUST hold the public key of common.NewMockKeyEntry(), otherwise the Key
// Binding JWT will not verify at the Verifier.
func importCredential(path string, logger *slog.Logger) {
	raw, err := os.ReadFile(path)
	if err != nil {
		logger.Error("Failed to read the credential file; pass an SD-JWT VC file path, or a URI starting with openid-credential-offer:// or openid4vp://",
			"path", path, "error", err)
		os.Exit(1)
	}

	credStore, err := credstore.NewCredStoreDispatcher(credstore.WithDefaultConfig())
	if err != nil {
		logger.Error("Failed to open the credential store", "error", err)
		os.Exit(1)
	}

	// Presentation answers with the most recently received credential, so a fresh timestamp
	// makes the imported one win over anything already stored.
	entry := credstore.CredentialEntry{
		Id:         filepath.Base(path),
		ReceivedAt: time.Now(),
		Raw:        []byte(strings.TrimSpace(string(raw))),
		MimeType:   string(credential.SDJwtVC),
	}
	if err := credStore.SaveCredentialEntry(entry, credstore.SupportedCredStoreTypes(0)); err != nil {
		logger.Error("Failed to store the credential", "error", err)
		os.Exit(1)
	}

	logger.Info("=== Credential Imported ===", "id", entry.Id, "bytes", len(entry.Raw))
	logger.Info("Run this command again with the openid4vp:// URI to present it")
}

// presentStoredCredential answers the conformance suite, which acts as the Verifier.
func presentStoredCredential(oid4vpURI string, logger *slog.Logger) {
	presenterDispatcher, err := common.NewConformancePresentationDispatcher()
	if err != nil {
		logger.Error("Failed to configure presenter", "error", err)
		os.Exit(1)
	}

	// Every other field is filled with its default implementation, so the credential store
	// is the same one importCredential and the OID4VCI flow write to.
	w, err := wallet.NewWalletWithConfig(wallet.Config{Presenter: presenterDispatcher})
	if err != nil {
		logger.Error("Failed to initialize wallet", "error", err)
		os.Exit(1)
	}

	entries, stored, err := w.GetCredentialEntries(wallet.GetCredentialEntriesRequest{})
	if err != nil {
		logger.Error("Failed to read the credential store", "error", err)
		os.Exit(1)
	}
	// stored counts what the store holds; entries drops what could not be decoded, and only
	// those can be presented.
	if len(entries) == 0 {
		logger.Error("No usable credential in the store; import one first: go run ./examples/conformance_sdjwt <path-to-sd-jwt-file>",
			"stored_entries", stored)
		os.Exit(1)
	}
	logger.Info("Wallet initialized", "stored_credentials", len(entries))

	for _, entry := range entries {
		vct := ""
		var disclosures []string
		if entry.Credential != nil {
			if entry.Credential.Claims != nil {
				if v, ok := (*entry.Credential.Claims)["vct"].(string); ok {
					vct = v
				}
			}
			if entry.Credential.SDJwt != nil {
				for _, disclosure := range entry.Credential.SDJwt.Disclosures {
					if disclosure.Name != "" {
						disclosures = append(disclosures, disclosure.Name)
					}
				}
			}
		}
		logger.Info("Stored credential",
			"id", entry.Entry.Id,
			"received_at", entry.Entry.ReceivedAt,
			"vct", vct,
			"disclosures", disclosures,
		)
	}

	// The Verifier's DCQL claims decide what is disclosed (OID4VP 1.0 Section 6.4.1), so no
	// SelectedClaims are set here.
	redirectURI, err := w.PresentCredential(oid4vpURI, common.NewMockKeyEntry(), &sdjwtvc.SdJwtVcPresentationOptions{
		RequireKeyBinding: true,
	})
	if err != nil {
		logger.Error("Failed to present credential", "error", err)
		os.Exit(1)
	}

	logger.Info("=== Credential Presented ===")
	if redirectURI != "" {
		logger.Info("Verifier requested redirect", "redirect_uri", redirectURI)
		// OID4VP 1.0 Section 8.2: the Wallet MUST redirect the user agent to this URI. The
		// Verifier may carry a value in the fragment that only a browser sees, so fetching
		// it over HTTP from here would not do.
		if err := openInBrowser(redirectURI); err != nil {
			logger.Warn("Did not open the redirect_uri in a browser", "error", err)
		}
	}
}

// openInBrowser hands an https URI to the desktop's default browser. The URI comes from
// the Verifier, so other schemes are refused rather than passed to the OS, which would
// open files or launch other applications for them.
func openInBrowser(uri string) error {
	u, err := url.Parse(uri)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return fmt.Errorf("refusing to open a non-https redirect_uri (scheme %q)", u.Scheme)
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", uri)
	case "linux":
		cmd = exec.Command("xdg-open", uri)
	case "windows":
		// Not "cmd /c start": cmd.exe would run whatever follows an & in the URI as another
		// command, and the URI is the Verifier's.
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", uri)
	default:
		return fmt.Errorf("opening a browser is not supported on %s", runtime.GOOS)
	}
	// Start, not Run: xdg-open may stay attached to a browser it had to launch.
	return cmd.Start()
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if len(os.Args) < 2 {
		logger.Error("Usage: conformance_sdjwt <openid-credential-offer-uri|openid4vp-uri|sd-jwt-vc-file> [tx_code]")
		os.Exit(1)
	}

	if strings.HasPrefix(os.Args[1], "openid4vp://") {
		presentStoredCredential(os.Args[1], logger)
		return
	}

	if !strings.HasPrefix(os.Args[1], "openid-credential-offer://") {
		importCredential(os.Args[1], logger)
		return
	}

	explicitTxCode := strings.TrimSpace(os.Getenv("OID4VCI_TX_CODE"))
	if len(os.Args) >= 3 {
		explicitTxCode = strings.TrimSpace(os.Args[2])
	}

	walletConfig, err := buildWalletConfig(logger)
	if err != nil {
		logger.Error("Failed to configure wallet", "error", err)
		os.Exit(1)
	}

	// wallet.NewWalletWithConfig fills every nil dispatcher with its default
	// implementation, so only the client authentication and DPoP settings that
	// have to track the test plan variants are supplied here.
	w, err := wallet.NewWalletWithConfig(walletConfig)
	if err != nil {
		logger.Error("Failed to initialize wallet", "error", err)
		os.Exit(1)
	}

	logger.Info("Wallet initialized")

	mockKey := common.NewMockKeyEntry()
	offer := parseCredentialOffer(os.Args[1], logger)
	if err := validatePreAuthorizedFlow(offer); err != nil {
		logger.Error("Invalid test plan / offer for this sample", "error", err)
		logger.Error("Set Authorization Code Flow Variant to issuer_initiated and disable client_attestation-based client authentication")
		os.Exit(1)
	}
	txCode, err := resolveTxCode(offer, explicitTxCode, logger)
	if err != nil {
		logger.Error("Missing tx_code", "error", err)
		os.Exit(1)
	}

	savedCredential, err := w.ReceiveCredential(wallet.ReceiveCredentialRequest{
		CredentialOffer: offer,
		Type:            receiver.Oid4vci,
		Key:             mockKey,
		RequestedFormat: credential.SDJwtVC,
		TxCode:          txCode,
	})
	if err != nil {
		logger.Error("Failed to receive credential", "error", err)
		os.Exit(1)
	}

	logger.Info("=== Credential Received ===")
	logger.Info("Entry ID", "id", savedCredential.Entry.Id)
	logger.Info("MimeType", "mime_type", savedCredential.Entry.MimeType)
	logger.Info("Received At", "received_at", savedCredential.Entry.ReceivedAt)
	logger.Info("Credential payload stored")
}
