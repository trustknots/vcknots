package integration_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/testkit"

	"github.com/btcsuite/btcd/address/v2/base58"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"
	"github.com/trustknots/vcknots/wallet/trust/resolve/jwtvcissuer"
)

func TestDIDHolderBinding(t *testing.T) {
	for _, boundary := range []string{"Import", "Receive", "Issuances"} {
		for _, row := range []struct {
			name, method string
			wantErr      error
		}{
			{"jwk match", "jwk", nil},
			{"key match", "key", nil},
			{"held key absent", "jwk", credential.ErrRefused},
			{"format public key spoof", "jwk", credential.ErrRefused},
			{"resolution failure", "web", wallet.ErrUnavailable},
			{"no resolver", "jwk", wallet.ErrConfig},
			{"authentication only", "web", nil},
			{"assertion only", "web", wallet.ErrUnavailable},
		} {
			t.Run(boundary+"/"+row.name, func(t *testing.T) {
				o, _, issuer := testOptions(t)
				refs, err := o.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
				if err != nil {
					t.Fatal(err)
				}
				jwk := refs[0].Public.JWK()
				holder := "did:jwk:" + base64.RawURLEncoding.EncodeToString(jwk)
				if row.method == "key" {
					public, err := refs[0].Public.CryptoKey()
					if err != nil {
						t.Fatal(err)
					}
					holder = "did:key:z" + base58.Encode(append([]byte{0xed, 0x01}, testkit.RequireType[ed25519.PublicKey](t, public)...))
				}
				client := &http.Client{}
				if row.method == "web" {
					holder = "did:web:holder.example.com"
					server, serverClient := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if row.name == "resolution failure" {
							w.WriteHeader(http.StatusServiceUnavailable)
							return
						}
						authentication, assertion := `[]`, `["#held"]`
						if row.name == "authentication only" {
							authentication, assertion = `["#other","#held"]`, `["#other"]`
						}
						other := refs[1].Public.JWK()
						if _, err := fmt.Fprintf(w, `{"id":%q,"verificationMethod":[{"id":"#other","type":"JsonWebKey","controller":%q,"publicKeyJwk":%s},{"id":"#held","type":"JsonWebKey","controller":%q,"publicKeyJwk":%s}],"authentication":%s,"assertionMethod":%s}`, holder, holder, other, holder, jwk, authentication, assertion); err != nil {
							t.Error(err)
						}
					}))
					client = serverClient
					transport := testkit.RequireType[*http.Transport](t, client.Transport).Clone()
					transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
					}
					client.Transport = transport
				}
				client.Timeout = time.Second
				resolver, err := did.New(did.Options{Methods: []string{"jwk", "key", "web"}, Client: client})
				if err != nil {
					t.Fatal(err)
				}
				format, err := ldpvc.New(ldpvc.Options{Now: func() time.Time { return fixture.Now }})
				if err != nil {
					t.Fatal(err)
				}
				o.Formats, o.IssuerKeys = []wallet.Format{format}, []wallet.PublicKeyResolver{issuer, resolver}
				o.CredentialPolicy.Formats = []string{format.ID()}
				o.CredentialPolicy.SigningAlgorithms = []string{dataintegrity.CryptosuiteEdDSARDFC2022}
				o.CredentialPolicy.DIDMethods = []string{"jwk", "key", "web"}
				if row.name == "no resolver" {
					o.IssuerKeys = o.IssuerKeys[:1]
					o.CredentialPolicy.DIDMethods = nil
				}
				held := refs[:1]
				if row.name == "held key absent" || row.name == "format public key spoof" {
					held = refs[1:]
					held[0].ID = holder
				}
				if row.name == "format public key spoof" {
					o.Formats = []wallet.Format{holderFormat{Format: format, public: held[0].Public}}
				}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				raw := holderCredential(t, holder)
				var events []credential.StorageEvent
				if boundary == "Import" {
					event, e := w.Credentials().Import(t.Context(), raw, format.ID(), held...)
					events, err = []credential.StorageEvent{event}, e
				} else if boundary == "Receive" {
					event, e := w.Credentials().Receive(t.Context(), raw, format.ID(), credential.Expectation{Dataset: "holder", BoundKeys: held})
					events, err = []credential.StorageEvent{event}, e
				} else {
					is, e := w.Issuances().Begin("https://issuer.example", nil)
					if e != nil {
						t.Fatal(e)
					}
					if e = is.BindKeys(held); e != nil {
						t.Fatal(e)
					}
					result, receiveErr := w.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{Format: format.ID(), Credentials: [][]byte{raw}})
					events, err = result.Events, receiveErr
				}
				records, listErr := o.Repository.List(t.Context())
				if listErr != nil {
					t.Fatal(listErr)
				}
				if row.wantErr != nil {
					if !errors.Is(err, row.wantErr) || len(records) != 0 {
						t.Fatalf("error=%v stored=%d, want %v and no records", err, len(records), row.wantErr)
					}
					if row.name == "resolution failure" && !errors.Is(err, didresolve.ErrFetch) {
						t.Fatalf("resolution cause: %v", err)
					}
					if row.name == "held key absent" && !errors.Is(err, credential.ErrKeyBinding) {
						t.Fatalf("binding cause: %v", err)
					}
					return
				}
				if err != nil || len(records) != 1 || len(events) != 1 {
					t.Fatalf("events=%v stored=%d error=%v", events, len(records), err)
				}
				stored, err := w.Credentials().Get(t.Context(), events[0].ID)
				if err != nil || stored.Record().BoundKey != refs[0].ID {
					t.Fatalf("stored holder=%q error=%v", stored.Record().BoundKey, err)
				}
			})
		}
	}
}

func holderCredential(t *testing.T, holder string) []byte {
	t.Helper()
	doc, err := json.Marshal(map[string]any{
		"@context": []string{"https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/data-integrity/v2"},
		"type":     []string{"VerifiableCredential"}, "issuer": "https://issuer.example",
		"credentialSubject": map[string]any{"id": holder, "name": "Ada"},
	})
	if err != nil {
		t.Fatal(err)
	}
	private := testkit.RequireType[ed25519.PrivateKey](t, fixture.Key(t, jose.EdDSA))
	raw, err := dataintegrity.SignEdDSARDFC2022(doc, dataintegrity.ProofOptions{VerificationMethod: "https://issuer.example/key", ProofPurpose: dataintegrity.ProofPurposeAssertionMethod, Created: fixture.Now.Add(-time.Minute)}, dataintegrity.Contexts(), func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil })
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestHAIPDIDHolderBinding(t *testing.T) {
	o, _, _, err := haip.Preset(haip.Config{Repository: mem.New(), Keys: &soft.Store{}})
	if err != nil {
		t.Fatal(err)
	}
	refs, err := o.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	jwk := refs[0].Public.JWK()
	format, err := ldpvc.New(ldpvc.Options{Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	_, _, issuer := testOptions(t)
	o.Formats, o.CredentialPolicy.Formats = []wallet.Format{format}, []string{format.ID()}
	o.IssuerKeys[0] = issuer
	o.CredentialPolicy.SigningAlgorithms = []string{dataintegrity.CryptosuiteEdDSARDFC2022}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	raw := holderCredential(t, "did:jwk:"+base64.RawURLEncoding.EncodeToString(jwk))
	if _, err := w.Credentials().Import(t.Context(), raw, format.ID(), refs...); err != nil {
		t.Fatal(err)
	}
}

type holderFormat struct {
	wallet.Format
	public key.PublicKey
}

func (f holderFormat) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	parsed, err := f.Format.Parse(ctx, raw)
	if err != nil {
		return credential.ParsedCredential{}, err
	}
	parsed.KeyBinding.Public = f.public
	return parsed, nil
}

func TestJWTVCSubjectAdmission(t *testing.T) {
	for _, mode := range []string{"same", "subject only", "sub only", "conflict", "absent", "non DID", "multiple", "disallowed", "wrong authentication key", "assertion only", "bad issuer signature", "unbound absent", "unbound non DID", "unbound multiple", "DID without expected key Receive", "DID without expected key Import"} {
		t.Run(mode, func(t *testing.T) {
			store := &soft.Store{}
			refs, err := store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding})
			if err != nil {
				t.Fatal(err)
			}
			holder := "did:jwk:" + base64.RawURLEncoding.EncodeToString(refs[0].Public.JWK()) + "#0"
			issuerPrivate := testkit.RequireType[ed25519.PrivateKey](t, fixture.Key(t, jose.EdDSA))
			issuerPublic, err := (jose.JSONWebKey{Key: issuerPrivate.Public(), KeyID: "issuer"}).MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			server, httpClient := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var document any
				if r.URL.Path == "/.well-known/did.json" {
					public := refs[0].Public
					if mode == "wrong authentication key" {
						public = refs[1].Public
					}
					authentication := []string{"#held"}
					if mode == "assertion only" {
						authentication = nil
					}
					document = map[string]any{"id": "did:web:example.com", "verificationMethod": []any{map[string]any{"id": "#held", "type": "JsonWebKey", "controller": "did:web:example.com", "publicKeyJwk": json.RawMessage(public.JWK())}}, "authentication": authentication, "assertionMethod": []string{"#held"}}
				} else if r.URL.Path == "/.well-known/jwt-vc-issuer" {
					document = map[string]any{"issuer": "https://" + r.Host, "jwks": map[string]any{"keys": []any{json.RawMessage(issuerPublic)}}}
				} else {
					w.WriteHeader(404)
					return
				}
				if err := json.NewEncoder(w).Encode(document); err != nil {
					t.Error(err)
				}
			}))
			transport := testkit.RequireType[*http.Transport](t, httpClient.Transport).Clone()
			transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			httpClient.Transport = transport
			httpClient.Timeout = time.Second
			if mode == "wrong authentication key" || mode == "assertion only" {
				holder = "did:web:example.com#held"
			}
			subject := any(map[string]any{"id": holder, "name": "Alice"})
			payload := map[string]any{"sub": holder}
			switch mode {
			case "subject only":
				delete(payload, "sub")
			case "sub only":
				subject = map[string]any{"name": "Alice"}
			case "conflict":
				payload["sub"] = "did:key:zother"
			case "absent", "unbound absent":
				subject = map[string]any{"name": "Alice"}
				delete(payload, "sub")
			case "non DID", "unbound non DID":
				subject = map[string]any{"id": "https://example.test/alice"}
				payload["sub"] = "https://example.test/alice"
			case "multiple", "unbound multiple":
				subject = []any{map[string]any{"id": holder}, map[string]any{"name": "Bob"}}
				delete(payload, "sub")
			}
			payload["vc"] = map[string]any{"type": []string{"VerifiableCredential"}, "issuer": server.URL, "credentialSubject": subject}
			body, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			signingKey := issuerPrivate
			if mode == "bad issuer signature" {
				_, signingKey, err = ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
			}
			compact, err := jws.Sign(jose.EdDSA, map[string]any{"kid": "issuer"}, body, func(message []byte) ([]byte, error) { return ed25519.Sign(signingKey, message), nil })
			if err != nil {
				t.Fatal(err)
			}
			issuerResolver, err := jwtvcissuer.New(jwtvcissuer.Options{Client: httpClient})
			if err != nil {
				t.Fatal(err)
			}
			holderResolver, err := did.New(did.Options{Methods: []string{"jwk", "web"}, Client: httpClient})
			if err != nil {
				t.Fatal(err)
			}
			repository := mem.New()
			policy := credential.Policy{Formats: []string{"jwt_vc_json"}, SigningAlgorithms: []string{"EdDSA"}, DIDMethods: []string{"jwk", "web"}, RequireKeyBinding: true, Issuers: []credential.IssuerRule{{CredentialIssuer: server.URL, KeyResolution: credential.KeyResolutionJWTVCIssuer, Binding: credential.BindingMapping, Mapped: []string{server.URL}}}}
			if mode == "disallowed" {
				policy.DIDMethods = []string{"web"}
			}
			expectation := credential.Expectation{Dataset: "subject", BoundKeys: refs[:1], Issuance: credential.IssuanceSnapshot{CredentialIssuer: server.URL}}
			unbound := mode == "unbound absent" || mode == "unbound non DID" || mode == "unbound multiple"
			if unbound || mode == "DID without expected key Receive" || mode == "DID without expected key Import" {
				policy.RequireKeyBinding = false
				expectation.BoundKeys = nil
			}
			if mode == "DID without expected key Import" {
				policy.Issuers = append(policy.Issuers, credential.IssuerRule{KeyResolution: credential.KeyResolutionJWTVCIssuer})
			}
			w, err := wallet.New(wallet.Options{Repository: repository, Keys: store, Formats: []wallet.Format{jwtvc.Format{}}, IssuerKeys: []wallet.PublicKeyResolver{issuerResolver, holderResolver}, CredentialPolicy: policy, PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}, Now: time.Now})
			if err != nil {
				t.Fatal(err)
			}
			var event credential.StorageEvent
			if mode == "DID without expected key Import" {
				event, err = w.Credentials().Import(t.Context(), []byte(compact), "jwt_vc_json")
			} else {
				event, err = w.Credentials().Receive(t.Context(), []byte(compact), "jwt_vc_json", expectation)
			}
			records, listErr := repository.List(t.Context())
			if listErr != nil {
				t.Fatal(listErr)
			}
			positive := mode == "same" || mode == "subject only" || mode == "sub only" || unbound
			if !positive {
				want := credential.ErrKeyBinding
				switch mode {
				case "conflict":
					want = credential.ErrMalformed
				case "disallowed":
					want = credential.ErrDIDMethod
				case "assertion only":
					want = wallet.ErrUnavailable
				case "bad issuer signature":
					want = jws.ErrSignature
				}
				if !errors.Is(err, want) || len(records) != 0 {
					t.Fatalf("mode=%s error=%v stored=%d", mode, err, len(records))
				}
				if mode == "DID without expected key Receive" || mode == "DID without expected key Import" {
					t.Logf("%s: RequireKeyBinding=false expected_keys=0 stored=0 error=%v", mode, err)
				}
				return
			}
			if err != nil || len(records) != 1 {
				t.Fatalf("error=%v stored=%d", err, len(records))
			}
			stored, err := w.Credentials().Get(t.Context(), event.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := refs[0].ID
			if unbound {
				want = ""
			}
			if stored.BoundKey() != want {
				t.Fatalf("holder=%q want %q", stored.BoundKey(), want)
			}
		})
	}
}
