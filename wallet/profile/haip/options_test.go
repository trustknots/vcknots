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
	if !reflect.DeepEqual(vp.ResponseModes, []string{"direct_post.jwt", "dc_api.jwt"}) || len(vp.Authenticators) != 1 || vp.Authenticators[0].Prefix() != presentation.PrefixX509Hash {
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

func TestRepositoryRequired(t *testing.T) {
	for _, repository := range []wallet.Repository{nil, (*mem.Repository)(nil)} {
		_, _, _, err := haip.Preset(haip.Config{Repository: repository, Keys: &soft.Store{}})
		if !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("missing repository: %v", err)
		}
	}
}

func TestKeysRequired(t *testing.T) {
	for _, keys := range []key.Store{nil, (*soft.Store)(nil)} {
		_, _, _, err := haip.Preset(haip.Config{Repository: mem.New(), Keys: keys})
		if !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("missing keys: %v", err)
		}
	}
}

func TestTypedNilHostPorts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		set       func(*haip.Config)
		forwarded bool
	}{
		{"roots", func(c *haip.Config) { c.Roots = (*static.RootsOfTrust)(nil) }, false},
		{"metadata", func(c *haip.Config) { c.TypeMetadata = (*offlineTypeMetadata)(nil) }, false},
		{"wallet attester", func(c *haip.Config) { c.WalletAttester = walletAttestFunc(nil) }, true},
		{"key attester", func(c *haip.Config) { c.KeyAttester = keyAttestFunc(nil) }, true},
		{"issuer resolver", func(c *haip.Config) { c.IssuerKeys = []wallet.PublicKeyResolver{(*hostIssuerKeys)(nil)} }, false},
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
				_, err = oid4vci.New(instance, &http.Client{}, vci)
			}
			if !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("typed nil %s: %v", tc.name, err)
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
	vci, err := oid4vci.New(w, client, issuance)
	if err != nil {
		panic(err)
	}
	vp, err := oid4vp.New(w, client, presentation)
	if err != nil {
		panic(err)
	}
	fmt.Println(vci != nil, vp != nil)
	// Output: true true
}
