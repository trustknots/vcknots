package serverexample

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509hash"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509sandns"
	"github.com/trustknots/vcknots/wallet/status/bitstring"
	"github.com/trustknots/vcknots/wallet/status/tokenlist"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
	issuerdid "github.com/trustknots/vcknots/wallet/trust/resolve/did"
	"github.com/trustknots/vcknots/wallet/trust/resolve/jwtvcissuer"
	issuerx509 "github.com/trustknots/vcknots/wallet/trust/resolve/x509"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

const (
	// DefaultRootsPath is the public test-only CA that issues testdata/pki/localhost.pem, resolved from an example module directory.
	DefaultRootsPath            = "../serverexample/testdata/pki/root_ca.pem"
	DefaultClientConfigPath     = "../config/wallet-clients.json"
	DefaultClientPrivateJWKPath = "../config/client-private.sample.jwks.json"
	DefaultClientID             = "test-client-id"
)

type Runtime struct {
	Wallet       *wallet.Wallet
	Issuer       *oid4vci.Client
	Verifier     *oid4vp.Client
	HTTP         *http.Client
	SampleHolder key.Ref
}

type RuntimeOptions struct {
	ServerURL        string
	VerifierCertPath string
	TLSCAPath        string
}

func ServerURLFromEnv() string {
	if raw := strings.TrimSpace(os.Getenv("VCKNOTS_SERVER_URL")); raw != "" {
		return strings.TrimRight(raw, "/")
	}
	return "https://localhost:8443"
}

func LoadCertificates(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read certificate bundle %q: %w", wallet.ErrConfig, path, err)
	}
	var certs []*x509.Certificate
	for len(bytes.TrimSpace(raw)) != 0 {
		raw = bytes.TrimSpace(raw)
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, fmt.Errorf("%w: certificate bundle %q contains non-certificate data", wallet.ErrConfig, path)
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, fmt.Errorf("%w: malformed certificate PEM in %q", wallet.ErrConfig, path)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: certificate in %q: %w", wallet.ErrConfig, path, err)
		}
		certs = append(certs, cert)
		raw = rest
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: empty certificate bundle %q", wallet.ErrConfig, path)
	}
	return certs, nil
}

// NewHTTPClient uses system TLS roots and adds the PEM certificates at caPath
// when set. It returns redirect responses directly. Signed verifier trust is
// configured separately by NewRuntime.
func NewHTTPClient(caPath string) (*http.Client, error) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("%w: default HTTP transport must be an *http.Transport", wallet.ErrConfig)
	}
	transport := defaultTransport.Clone()
	if caPath != "" {
		certs, err := LoadCertificates(caPath)
		if err != nil {
			return nil, err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load transport roots: %w", err)
		}
		for _, cert := range certs {
			roots.AddCert(cert)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// NewRuntime builds the sample wallet against the configured HTTPS endpoint.
// It loads the bundled issuer trust and client registration from paths
// relative to the example working directory.
func NewRuntime(o RuntimeOptions, logger *slog.Logger) (*Runtime, error) {
	server, err := url.Parse(o.ServerURL)
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil || server.RawQuery != "" || server.Fragment != "" {
		return nil, fmt.Errorf("%w: VCKNOTS_SERVER_URL must name the server's actual HTTPS endpoint", wallet.ErrConfig)
	}
	if o.VerifierCertPath == "" {
		o.VerifierCertPath = DefaultRootsPath
	}
	verifierCerts, err := LoadCertificates(o.VerifierCertPath)
	if err != nil {
		return nil, err
	}
	issuerCerts, err := LoadCertificates(DefaultRootsPath)
	if err != nil {
		return nil, err
	}
	rootsByPurpose := map[trust.Purpose][]trust.Root{}
	for _, cert := range verifierCerts {
		rootsByPurpose[trust.PurposeVerifiers] = append(rootsByPurpose[trust.PurposeVerifiers], trust.Root{Certificate: cert.Raw})
	}
	// The committed sample credential uses this independent issuer certificate, not the incoming request's x5c.
	for _, purpose := range []trust.Purpose{trust.PurposeIssuerKeys, trust.PurposeStatusLists} {
		for _, cert := range issuerCerts {
			rootsByPurpose[purpose] = append(rootsByPurpose[purpose], trust.Root{Certificate: cert.Raw})
		}
	}
	roots, err := static.New(rootsByPurpose)
	if err != nil {
		return nil, err
	}
	client, err := NewHTTPClient(o.TLSCAPath)
	if err != nil {
		return nil, err
	}
	keys := &soft.Store{}
	clientOptions, err := LoadClientAuth(keys, o.ServerURL)
	if err != nil {
		return nil, err
	}
	metadata, err := sdjwtvc.NewHTTPTypeMetadata(client)
	if err != nil {
		return nil, err
	}
	sdFormat, err := sdjwtvc.NewFormat(metadata, sdjwtvc.WithLogger(logger))
	if err != nil {
		return nil, err
	}
	issuer, err := jwtvcissuer.New(jwtvcissuer.Options{Client: client})
	if err != nil {
		return nil, err
	}
	certificates, err := issuerx509.New(issuerx509.Options{Roots: roots})
	if err != nil {
		return nil, err
	}
	holder, err := issuerdid.New(issuerdid.Options{Methods: []string{"jwk", "key"}})
	if err != nil {
		return nil, err
	}
	tokenStatus, err := tokenlist.New(tokenlist.Options{Client: client})
	if err != nil {
		return nil, err
	}
	bitStatus, err := bitstring.New(bitstring.Options{Client: client})
	if err != nil {
		return nil, err
	}
	w, err := wallet.New(wallet.Options{
		Repository: mem.New(), Keys: keys, Formats: []wallet.Format{jwtvc.Format{}, sdFormat},
		KeyResolvers: []trust.KeyResolver{issuer, certificates, holder},
		Status:       []wallet.StatusResolver{tokenStatus, bitStatus}, Logger: logger,
		CredentialPolicy: credential.Policy{
			Formats: []string{"jwt_vc_json", "dc+sd-jwt"}, SigningAlgorithms: []string{"ES256"}, DIDMethods: []string{"key", "jwk"},
			Issuers: []credential.IssuerRule{
				{CredentialIssuer: o.ServerURL, KeyResolution: credential.KeyResolutionJWTVCIssuer, Binding: credential.BindingMapping, Mapped: []string{o.ServerURL}},
				{KeyResolution: credential.KeyResolutionX5C, Binding: credential.BindingNone},
			},
		},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash, presentation.PrefixX509SANDNS}},
	})
	if err != nil {
		return nil, err
	}
	clientOptions.HTTPClient = client
	vci, err := oid4vci.New(w, clientOptions)
	if err != nil {
		return nil, err
	}
	dns, err := x509sandns.New(x509sandns.Options{Roots: roots})
	if err != nil {
		return nil, err
	}
	hash, err := x509hash.New(x509hash.Options{Roots: roots})
	if err != nil {
		return nil, err
	}
	vp, err := oid4vp.New(w, oid4vp.Options{HTTPClient: client, Authenticators: []oid4vp.VerifierAuthenticator{dns, hash}, SigningAlgorithms: []string{"ES256"}})
	if err != nil {
		return nil, err
	}
	return &Runtime{Wallet: w, Issuer: vci, Verifier: vp, HTTP: client, SampleHolder: clientOptions.PrivateKeyJWT.Key}, nil
}

func FetchCredentialOffer(ctx context.Context, client *http.Client, serverURL, configuration string) (string, error) {
	req, err := http.NewRequest(http.MethodPost, serverURL+"/configurations/"+url.PathEscape(configuration)+"/offer", nil)
	if err != nil {
		return "", err
	}
	return fetchText(ctx, client, req)
}

// FetchPresentationRequest asks the sample server for a signed request URI
// invocation for query. The wallet checks the request when Present receives it.
func FetchPresentationRequest(ctx context.Context, client *http.Client, serverURL, callback string, query map[string]any) (string, error) {
	raw, err := json.Marshal(map[string]any{
		"query": map[string]any{"dcql_query": query}, "state": rand.Text(), "base_url": serverURL,
		"is_request_uri": true, "response_uri": serverURL + callback, "client_id": "x509_san_dns:localhost",
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, serverURL+"/request-object", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	return fetchText(ctx, client, req)
}

func fetchText(ctx context.Context, client *http.Client, req *http.Request) (string, error) {
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close() //nolint:errcheck // Response body cleanup is best effort after the read or status check.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if err != nil {
		return "", err
	}
	if len(raw) > 64<<10 {
		return "", fmt.Errorf("server response exceeds 64 KiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, raw)
	}
	return strings.TrimSpace(string(raw)), nil
}

// Present runs the sample wallet flow, selecting the first available options
// and credentials on behalf of the user.
func Present(ctx context.Context, client *oid4vp.Client, invocation string, logger *slog.Logger) (oid4vp.Delivery, error) {
	exchange, err := client.ReceiveRequest(ctx, invocation)
	if err != nil {
		if exchange != nil {
			return decline(ctx, exchange, err)
		}
		return oid4vp.Delivery{}, err
	}
	session, err := exchange.Session()
	if err != nil {
		return oid4vp.Delivery{}, err
	}
	matches, request := session.Matches(), session.Request()
	wanted := map[string]bool{}
	var choices []int
	for i, set := range matches.Sets {
		if len(set.Options) == 0 {
			if request.Query.CredentialSets[i].Required {
				return decline(ctx, exchange, presentation.ErrUnsatisfied)
			}
			choices = append(choices, -1)
			continue
		}
		choice := set.Options[0]
		choices = append(choices, choice)
		for _, id := range request.Query.CredentialSets[i].Options[choice] {
			wanted[id] = true
		}
	}
	var selections []presentation.Selection
	for _, query := range matches.Queries {
		if len(matches.Sets) > 0 && !wanted[query.QueryID] {
			continue
		}
		if len(query.Answers) == 0 {
			return decline(ctx, exchange, fmt.Errorf("%w: no credential for %q", presentation.ErrUnsatisfied, query.QueryID))
		}
		answer := query.Answers[0]
		selections = append(selections, presentation.Selection{QueryID: query.QueryID, CredentialID: answer.CredentialID, Disclose: answer.Disclose})
	}
	for i, data := range request.TransactionData {
		selected := slices.IndexFunc(selections, func(s presentation.Selection) bool { return slices.Contains(data.CredentialIDs, s.QueryID) })
		if selected < 0 {
			return decline(ctx, exchange, presentation.ErrUnsatisfied)
		}
		selections[selected].TransactionData = append(selections[selected].TransactionData, i)
	}
	if err := session.Select(selections, choices); err != nil {
		return decline(ctx, exchange, err)
	}
	view, err := session.View()
	if err != nil {
		return oid4vp.Delivery{}, err
	}
	logger.Info("Approving example presentation", "verifier", view.Verifier.Identity(), "claims", view.Items, "transaction_data", view.TransactionData)
	if err := session.Approve(view.Version); err != nil {
		return oid4vp.Delivery{}, err
	}
	return exchange.Send(ctx)
}

func decline(ctx context.Context, exchange *oid4vp.Exchange, cause error) (oid4vp.Delivery, error) {
	session, err := exchange.Session()
	if err != nil {
		return oid4vp.Delivery{}, errors.Join(cause, err)
	}
	if _, err := session.Decline(0); err != nil {
		return oid4vp.Delivery{}, errors.Join(cause, err)
	}
	delivery, err := exchange.Send(ctx)
	return delivery, errors.Join(cause, err)
}
