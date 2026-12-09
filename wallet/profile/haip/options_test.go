package haip_test

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

func TestHAIPOptions(t *testing.T) {
	w, vci, vp, err := haip.Preset(haip.Config{Repository: mem.New(), Keys: &soft.Store{}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w.CredentialPolicy.Formats, []string{"dc+sd-jwt"}) || len(w.Formats) != 1 || w.Formats[0].ID() != "dc+sd-jwt" {
		t.Fatalf("HAIP formats: %+v", w.CredentialPolicy.Formats)
	}
	if !reflect.DeepEqual(w.CredentialPolicy.Issuers, []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C, Binding: credential.BindingNone}}) {
		t.Fatalf("HAIP issuer rules: %+v", w.CredentialPolicy.Issuers)
	}
	if !reflect.DeepEqual(w.PresentationPolicy.Prefixes, []presentation.Prefix{presentation.PrefixX509Hash}) || !w.PresentationPolicy.AllowUnsignedDCAPI || !w.PresentationPolicy.AlwaysKeyBinding {
		t.Fatalf("HAIP verifier policy: %+v", w.PresentationPolicy)
	}
	if w.CredentialPolicy.RequireKeyBinding || w.CredentialPolicy.Status.RefuseUnchecked || len(w.Status) != 1 || w.Status[0].Mechanism() != credential.StatusMechanismTokenStatusList {
		t.Fatalf("HAIP credential policy: %+v", w.CredentialPolicy)
	}
	if vci.DPoP != oid4vci.DPoPPolicyRequired || !vci.RequirePAR || !vci.RequireClientAuthentication || !vci.RequireAuthorizationResponseIssuer || !vci.RequireScopeAuthorization || vci.AllowHTTP || vp.AllowHTTP {
		t.Fatalf("HAIP protocol defaults: vci=%+v vp=%+v", vci, vp)
	}
	if !vp.AcceptAnyDCAPISignature || !reflect.DeepEqual(vp.ResponseModes, []string{"direct_post.jwt", "dc_api.jwt"}) || len(vp.Authenticators) != 1 || vp.Authenticators[0].Prefix() != presentation.PrefixX509Hash {
		t.Fatalf("HAIP presentation options: %+v", vp)
	}
	if _, err := wallet.New(w); err != nil {
		t.Fatal(err)
	}
	w.CredentialPolicy.Issuers[0].Binding = credential.BindingMapping
	w.PresentationPolicy.Prefixes[0] = presentation.PrefixOrigin
	wp, _, _, err := haip.Preset(haip.Config{Repository: mem.New(), Keys: &soft.Store{}})
	if err != nil || wp.CredentialPolicy.Issuers[0].Binding != credential.BindingNone || wp.PresentationPolicy.Prefixes[0] != presentation.PrefixX509Hash {
		t.Fatalf("Options shared mutable defaults: %+v, %v", wp, err)
	}
}

func TestHAIPHTTPClientSelection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client *http.Client
	}{
		{name: "default"},
		{name: "injected", client: &http.Client{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			walletOptions, issuance, presentation, err := haip.Preset(haip.Config{
				Repository: mem.New(), Keys: &soft.Store{}, HTTPClient: tc.client,
			})
			if err != nil {
				t.Fatal(err)
			}
			client := issuance.HTTPClient
			if client == nil || presentation.HTTPClient != client || tc.client != nil && tc.client != client {
				t.Fatal("protocols did not share the configured HTTP client")
			}
			if tc.client == nil && (client.Timeout <= 0 || client.CheckRedirect == nil ||
				!errors.Is(client.CheckRedirect(&http.Request{Method: http.MethodGet}, nil), http.ErrUseLastResponse)) {
				t.Fatal("the default client must have a timeout and refuse redirects")
			}
			t.Cleanup(client.CloseIdleConnections)
			w, err := wallet.New(walletOptions)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := oid4vci.New(w, issuance); err != nil {
				t.Fatal(err)
			}
			if _, err := oid4vp.New(w, presentation); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRepositoryRequired(t *testing.T) {
	for _, repository := range []wallet.Repository{nil, (*mem.Repository)(nil)} {
		_, _, _, err := haip.Preset(haip.Config{Repository: repository, Keys: &soft.Store{}})
		if !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("missing repository: %v", err)
		}
	}
}

func TestKeysRequired(t *testing.T) {
	for _, keys := range []key.AllocatingStore{nil, (*soft.Store)(nil)} {
		_, _, _, err := haip.Preset(haip.Config{Repository: mem.New(), Keys: keys})
		if !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("missing keys: %v", err)
		}
	}
}

func TestClientKeysRouting(t *testing.T) {
	walletKeys, hostKeys := &soft.Store{}, &signingOnly{keys: &soft.Store{}}
	w, vci, _, err := haip.Preset(haip.Config{Repository: mem.New(), Keys: walletKeys, ClientKeys: hostKeys})
	if err != nil {
		t.Fatal(err)
	}
	if w.Keys != walletKeys || vci.Keys != hostKeys {
		t.Fatalf("Wallet keys %T and client keys %T", w.Keys, vci.Keys)
	}
	w, vci, _, err = haip.Preset(haip.Config{Repository: mem.New(), Keys: walletKeys, ClientID: "registered"})
	if err != nil {
		t.Fatal(err)
	}
	if w.Keys != walletKeys || vci.Keys != walletKeys {
		t.Fatal("absent client keys must share the Wallet store")
	}
	registered, err := walletKeys.Generate(t.Context(), key.Spec{Algorithm: "ES256", Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	vci.PrivateKeyJWT = &oid4vci.PrivateKeyJWTConfig{AuthorizationServer: "https://as.example", Key: registered[0], KeyID: "registered-key", Audience: "https://as.example"}
	instance, err := wallet.New(w)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oid4vci.New(instance, vci); err != nil {
		t.Fatalf("private_key_jwt on the shared store: %v", err)
	}
}

type issuerKeysNamed struct {
	trust.KeyResolver
	mechanism credential.KeyResolution
}

func (r issuerKeysNamed) KeyResolution() credential.KeyResolution { return r.mechanism }

func TestUnusableHostPorts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		set       func(*haip.Config)
		forwarded bool
	}{
		{"roots", func(c *haip.Config) { c.Roots = (*static.RootsOfTrust)(nil) }, false},
		{"metadata", func(c *haip.Config) { c.TypeMetadata = (*offlineTypeMetadata)(nil) }, false},
		{"wallet attester", func(c *haip.Config) { c.WalletAttester = walletAttestFunc(nil) }, true},
		{"key attester", func(c *haip.Config) { c.KeyAttester = keyAttestFunc(nil) }, true},
		{"client keys", func(c *haip.Config) { c.ClientKeys = (*signingOnly)(nil) }, false},
		{"typed nil issuer resolver", func(c *haip.Config) { c.KeyResolvers = []trust.KeyResolver{(*hostIssuerKeys)(nil)} }, false},
		{"nil issuer resolver", func(c *haip.Config) { c.KeyResolvers = []trust.KeyResolver{nil} }, false},
		{"unnamed host issuer resolver", func(c *haip.Config) { c.KeyResolvers = []trust.KeyResolver{issuerKeysNamed{mechanism: "host:"}} }, false},
		{"domain issuer resolver", func(c *haip.Config) {
			c.KeyResolvers = []trust.KeyResolver{issuerKeysNamed{mechanism: credential.KeyResolutionX5C}}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := haip.Config{Repository: mem.New(), Keys: &soft.Store{}}
			tc.set(&c)
			w, vci, _, err := haip.Preset(c)
			if tc.forwarded {
				if err != nil {
					t.Fatalf("forwarded attester rejected by profile: %v", err)
				}
				instance, newErr := wallet.New(w)
				if newErr != nil {
					t.Fatal(newErr)
				}
				_, err = oid4vci.New(instance, vci)
			}
			if !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("unusable %s: %v", tc.name, err)
			}
		})
	}
}

func ExampleOptions() {
	client := haip.NewHTTPClient()
	defer client.CloseIdleConnections()
	options, issuance, presentation, err := haip.Preset(haip.Config{Repository: mem.New(), Keys: &soft.Store{}, HTTPClient: client})
	if err != nil {
		panic(err)
	}
	w, err := wallet.New(options)
	if err != nil {
		panic(err)
	}
	vci, err := oid4vci.New(w, issuance)
	if err != nil {
		panic(err)
	}
	vp, err := oid4vp.New(w, presentation)
	if err != nil {
		panic(err)
	}
	fmt.Println(vci != nil, vp != nil)
	// Output: true true
}
