package main

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
)

func configError(message string) error { return fmt.Errorf("%w: %s", wallet.ErrConfig, message) }

func flagValue(name string, fallback bool) (bool, error) {
	raw, set := os.LookupEnv(name)
	if !set {
		return fallback, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%w: %s must be a boolean", wallet.ErrConfig, name)
	}
	return value, nil
}

func certificates(path string) ([]*x509.Certificate, error) {
	if path == "" {
		return nil, configError("independent PEM trust bundle is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for len(bytes.TrimSpace(raw)) != 0 {
		raw = bytes.TrimSpace(raw)
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, configError("trust bundle contains non-certificate data")
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, configError("invalid PEM trust bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs, raw = append(certs, cert), rest
	}
	if len(certs) == 0 {
		return nil, configError("empty trust bundle")
	}
	return certs, nil
}

func httpClient(path string) (*http.Client, error) {
	certs, err := certificates(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	client := haip.NewHTTPClient()
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12} //nolint:errcheck // haip.NewHTTPClient constructs an *http.Transport.
	return client, nil
}

type registration struct {
	ClientID  string `json:"client_id"`
	Method    string `json:"token_endpoint_auth_method"`
	Algorithm string `json:"token_endpoint_auth_signing_alg,omitempty"`
	Audience  string `json:"client_assertion_audience,omitempty"`
	JWKS      *struct {
		Keys []jsontext.Value `json:"keys"`
	} `json:"jwks,omitempty"`
	JWKSURI string `json:"jwks_uri,omitempty"`
}

func clientAuthentication(keys *diskKeys) (oid4vci.Options, error) {
	o := oid4vci.Options{Keys: keys, ClientID: os.Getenv("OID4VCI_CLIENT_ID")}
	if insecure, err := flagValue("OID4VCI_ALLOW_INSECURE_KEY_PERMS", false); err != nil {
		return o, err
	} else if insecure {
		return o, configError("insecure private-key permissions are unsupported")
	}
	signing := os.Getenv("OID4VCI_CLIENT_PRIVATE_JWK") != "" || os.Getenv("OID4VCI_AUTHORIZATION_SERVER") != "" || os.Getenv("OID4VCI_CLIENT_ASSERTION_AUDIENCE") != ""
	path := os.Getenv("OID4VCI_CLIENT_CONFIG")
	if path == "" {
		if signing {
			return o, configError("private authentication settings require OID4VCI_CLIENT_CONFIG")
		}
		return o, nil
	}
	r, err := selectRegistration(path, o.ClientID)
	if err != nil {
		return o, err
	}
	o.ClientID = r.ClientID
	if r.Method == "none" {
		if signing || r.Audience != "" || r.Algorithm != "" {
			return o, configError("none authentication cannot use signing settings")
		}
		return o, nil
	}
	if r.Method != "private_key_jwt" {
		return o, configError("only private_key_jwt and none client authentication are supported")
	}
	audience := r.Audience
	if override, set := os.LookupEnv("OID4VCI_CLIENT_ASSERTION_AUDIENCE"); set {
		audience = override
	}
	as := os.Getenv("OID4VCI_AUTHORIZATION_SERVER")
	if audience == "" || as == "" {
		return o, configError("private_key_jwt requires explicit OID4VCI_AUTHORIZATION_SERVER and nonempty audience; discovery fallback is refused")
	}
	private, kid, err := registeredPrivateKey(r)
	if err != nil {
		return o, err
	}
	ref, err := keys.importKey(private)
	if err != nil {
		return o, err
	}
	o.PrivateKeyJWT = &oid4vci.PrivateKeyJWTConfig{AuthorizationServer: as, Audience: audience, KeyID: kid, Key: ref}
	o.RequireClientAuthentication = true
	return o, nil
}

func selectRegistration(path, clientID string) (registration, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return registration{}, err
	}
	var document struct {
		Clients []registration `json:"clients"`
		Client  []registration `json:"client"`
	}
	if err := json.Unmarshal(raw, &document, json.RejectUnknownMembers(true)); err != nil {
		return registration{}, err
	}
	entries := append(document.Clients, document.Client...)
	var selected *registration
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.ClientID == "" || seen[entry.ClientID] {
			return registration{}, configError("empty or duplicate client_id")
		}
		seen[entry.ClientID] = true
		if clientID == entry.ClientID || clientID == "" && len(entries) == 1 {
			selected = &entry
		}
	}
	if selected == nil {
		return registration{}, configError("select one registered client with OID4VCI_CLIENT_ID")
	}
	if selected.JWKSURI != "" {
		return registration{}, configError("remote signing registration jwks_uri is unsupported; supply independent public jwks")
	}
	if selected.JWKS != nil {
		for _, raw := range selected.JWKS.Keys {
			var public jose.JSONWebKey
			if err := public.UnmarshalJSON(raw); err != nil || !public.IsPublic() || !public.Valid() {
				return registration{}, configError("registration jwks must contain valid public keys only")
			}
		}
	}
	return *selected, nil
}

// registeredPrivateKey returns the one private JWK matching a registered kid, public key and algorithm.
func registeredPrivateKey(r registration) ([]byte, string, error) {
	if r.JWKS == nil || len(r.JWKS.Keys) == 0 {
		return nil, "", configError("registered public jwks is required")
	}
	path := os.Getenv("OID4VCI_CLIENT_PRIVATE_JWK")
	if err := privateFile(path); err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	privateKeys, err := parsePrivateKeys(raw)
	if err != nil {
		return nil, "", err
	}
	var chosen, registeredRaw []byte
	var kid string
	for _, privateRaw := range privateKeys {
		publicRaw, err := matchRegistered(privateRaw, r)
		if err != nil {
			return nil, "", err
		}
		if publicRaw == nil {
			continue
		}
		if chosen != nil {
			return nil, "", configError("ambiguous registered signing key")
		}
		var public jose.JSONWebKey
		if err := public.UnmarshalJSON(publicRaw); err != nil {
			return nil, "", err
		}
		chosen, registeredRaw, kid = privateRaw, publicRaw, public.KeyID
	}
	if chosen == nil {
		return nil, "", configError("no private key matches registered kid")
	}
	if err := permitsOperation(chosen, "sign"); err != nil {
		return nil, "", err
	}
	if err := permitsOperation(registeredRaw, "verify"); err != nil {
		return nil, "", err
	}
	probe, err := (&soft.Store{}).Import(chosen)
	if err != nil {
		return nil, "", err
	}
	if string(probe.Algorithm) != r.Algorithm {
		return nil, "", configError("registered signing algorithm differs from key")
	}
	return chosen, kid, nil
}

// matchRegistered returns the registered public JWK sharing privateRaw's kid, or nil when none does.
func matchRegistered(privateRaw []byte, r registration) ([]byte, error) {
	var private jose.JSONWebKey
	if err := private.UnmarshalJSON(privateRaw); err != nil {
		return nil, fmt.Errorf("%w: invalid private JWK: %w", wallet.ErrConfig, err)
	}
	var match []byte
	for _, publicRaw := range r.JWKS.Keys {
		var public jose.JSONWebKey
		if err := public.UnmarshalJSON(publicRaw); err != nil {
			return nil, err
		}
		if private.KeyID == "" || private.KeyID != public.KeyID {
			continue
		}
		if match != nil {
			return nil, configError("ambiguous registered signing key")
		}
		if public.Algorithm != "" && public.Algorithm != r.Algorithm || private.Algorithm != "" && private.Algorithm != r.Algorithm || public.Use != "" && public.Use != "sig" || private.Use != "" && private.Use != "sig" {
			return nil, configError("registered signing algorithm or use mismatch")
		}
		thumb, err := public.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, err
		}
		privatePublic := private.Public()
		actual, err := privatePublic.Thumbprint(crypto.SHA256)
		if err != nil || !bytes.Equal(thumb, actual) {
			return nil, configError("private key differs from registered public key")
		}
		match = publicRaw
	}
	return match, nil
}

// permitsOperation refuses a JWK whose key_ops excludes operation before the key is stored.
func permitsOperation(raw []byte, operation string) error {
	var fields struct {
		Operations []string `json:"key_ops"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if fields.Operations != nil && !slices.Contains(fields.Operations, operation) {
		return configError("JWK key_ops forbids signing or verification")
	}
	return nil
}

func privateFile(path string) error {
	if path == "" {
		return configError("private JWK path is required")
	}
	if runtime.GOOS != "linux" {
		return configError("private JWK permission checks require Linux")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return err
	}
	if resolved != absolute {
		return configError("private JWK path must not traverse symlinks")
	}
	if err := privatePath(filepath.Dir(absolute), true); err != nil {
		return err
	}
	return privatePath(absolute, false)
}

func parsePrivateKeys(raw []byte) ([][]byte, error) {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, configError("private JWK must be an object")
	}
	if _, ok := fields["keys"]; !ok {
		return [][]byte{raw}, nil
	}
	var set struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	result := make([][]byte, len(set.Keys))
	for i, raw := range set.Keys {
		result[i] = raw
	}
	return result, nil
}
