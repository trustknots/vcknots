// Package didpresentation tests persisted DID holder binding through Wallet presentation.
package didpresentation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2/base58"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	cryptofixture "github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/trust"
)

// Adapters supplies concrete formats, signing and DID resolution from the caller.
type Adapters struct {
	JWTVC, LDPVC wallet.Format
	Keys         func() key.AllocatingStore
	DID          func(string, *http.Client) (trust.KeyResolver, error)
}

// Test exercises admission, persistence and reconstructed
// presentation. The open and Keys callbacks must supply a fresh repository
// and key store for each subtest.
func Test(t *testing.T, open func(*testing.T) wallet.Repository, adapters Adapters) {
	for _, formatID := range []string{"jwt_vc_json", "ldp_vc"} {
		for _, method := range []string{"jwk", "key", "web"} {
			modes := []string{"unchanged", "handle substitution", "missing key"}
			if method == "web" {
				modes = append(modes, "rename", "explicit unchanged", "explicit rename", "rotation", "rotation and handle substitution", "relationship removed", "same key multiple methods", "fetch unavailable", "resolver fetch", "resolver config", "resolver cancel", "resolver deadline", "resolver unknown", "resolver refused", "resolver mixed")
			}
			for _, mode := range modes {
				t.Run(formatID+"/"+method+"/"+mode, func(t *testing.T) {
					repo := open(t)
					keys := &presentationKeys{AllocatingStore: adapters.Keys()}
					refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
					if err != nil {
						t.Fatal(err)
					}
					held := refs[0]
					var holderMembers map[string]any
					if err := json.Unmarshal(held.Public.JWK(), &holderMembers); err != nil {
						t.Fatal(err)
					}
					holderMembers["history"] = map[string]any{"integer": json.Number("9007199254740993"), "decimal": json.Number("1.234567890123456789"), "label": "<>&日本\u2028", "nested": []any{json.Number("1e+99"), true}}
					canonicalPublic, err := json.Marshal(holderMembers)
					if err != nil {
						t.Fatal(err)
					}
					noncompact, err := json.MarshalIndent(holderMembers, "", "  ")
					if err != nil {
						t.Fatal(err)
					}
					held.Public, err = key.ParsePublicKey(noncompact)
					if err != nil {
						t.Fatal(err)
					}
					public, err := held.Public.CryptoKey()
					if err != nil {
						t.Fatal(err)
					}
					holder := "did:jwk:" + base64.RawURLEncoding.EncodeToString(held.Public.JWK())
					if method == "key" {
						holder = "did:key:z" + base58.Encode(append([]byte{0xed, 0x01}, public.(ed25519.PublicKey)...)) //nolint:errcheck // The holder fixture was generated as an Ed25519 key.
					}
					var client *http.Client
					current, methodID, authenticated, multiple := held.Public, "held", true, false
					unavailable := false
					if method == "web" {
						holder = "did:web:holder.example.com"
						server, c := cryptofixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							if unavailable {
								w.WriteHeader(http.StatusServiceUnavailable)
								return
							}
							methods := []any{map[string]any{"id": "#" + methodID, "controller": holder, "type": "JsonWebKey", "publicKeyJwk": json.RawMessage(current.JWK())}}
							authentication := []string{}
							if authenticated {
								authentication = append(authentication, "#"+methodID)
							}
							if multiple {
								methods = append(methods, map[string]any{"id": "#aaa", "controller": holder, "type": "JsonWebKey", "publicKeyJwk": json.RawMessage(current.JWK())})
								authentication = append(authentication, "#aaa")
							}
							if err := json.NewEncoder(w).Encode(map[string]any{"id": holder, "verificationMethod": methods, "authentication": authentication, "assertionMethod": []string{"#" + methodID}}); err != nil {
								t.Error(err)
							}
						}))
						client = c
						transport := client.Transport.(*http.Transport).Clone() //nolint:errcheck // The TLS fixture supplies an *http.Transport.
						transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
							return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
						}
						client.Transport = transport
						client.Timeout = time.Second
					}
					subject := holder
					if strings.HasPrefix(mode, "explicit") {
						subject += "#held"
					}
					resolver, err := adapters.DID(method, client)
					if err != nil {
						t.Fatal(err)
					}
					issuerPrivate := cryptofixture.Key(t, jose.EdDSA).(ed25519.PrivateKey) //nolint:errcheck // The EdDSA fixture supplies an Ed25519 private key.
					issuerBytes, err := (jose.JSONWebKey{Key: issuerPrivate.Public()}).MarshalJSON()
					if err != nil {
						t.Fatal(err)
					}
					issuerPublic, err := key.ParsePublicKey(issuerBytes)
					if err != nil {
						t.Fatal(err)
					}
					issuer := presentationIssuer{public: issuerPublic}
					controlledResolver := &presentationResolver{KeyResolver: resolver}
					resolver = controlledResolver
					format := adapters.JWTVC
					algorithm := "EdDSA"
					if formatID == "ldp_vc" {
						format = adapters.LDPVC
						algorithm = dataintegrity.CryptosuiteEdDSARDFC2022
					}
					document := map[string]any{"@context": []string{"https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/data-integrity/v2"}, "type": []string{"VerifiableCredential"}, "issuer": "https://issuer.example", "credentialSubject": map[string]any{"id": subject, "name": "Ada"}}
					var raw []byte
					if formatID == "ldp_vc" {
						body, e := json.Marshal(document)
						if e != nil {
							t.Fatal(e)
						}
						raw, err = dataintegrity.SignEdDSARDFC2022(body, dataintegrity.ProofOptions{VerificationMethod: "https://issuer.example/key", ProofPurpose: dataintegrity.ProofPurposeAssertionMethod, Created: cryptofixture.Now.Add(-time.Minute)}, dataintegrity.Contexts(), func(message []byte) ([]byte, error) { return ed25519.Sign(issuerPrivate, message), nil })
					} else {
						body, e := json.Marshal(map[string]any{"iss": "https://issuer.example", "sub": subject, "vc": document})
						if e != nil {
							t.Fatal(e)
						}
						token, e := jws.Sign(jose.EdDSA, map[string]any{"kid": "https://issuer.example/key"}, body, func(message []byte) ([]byte, error) { return ed25519.Sign(issuerPrivate, message), nil })
						raw, err = []byte(token), e
					}
					if err != nil {
						t.Fatal(err)
					}
					now := cryptofixture.Now
					options := wallet.Options{Repository: repo, Keys: keys, Formats: []wallet.Format{format}, KeyResolvers: []trust.KeyResolver{issuer, resolver}, CredentialPolicy: credential.Policy{Formats: []string{formatID}, SigningAlgorithms: []string{algorithm}, DIDMethods: []string{"key", "jwk", "web"}, RequireKeyBinding: true, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}}, PresentationPolicy: presentation.Policy{AllowUnsignedDCAPI: true, Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}, Now: func() time.Time { return now }}
					w, err := wallet.New(options)
					if err != nil {
						t.Fatal(err)
					}
					events, err := w.Credentials().Import(t.Context(), raw, formatID, held)
					if err != nil || events.ID == "" {
						t.Fatal("real admission failed", events, err)
					}
					before, err := repo.Get(t.Context(), events.ID)
					if err != nil {
						t.Fatal(err)
					}
					if before.HolderPublic == nil || !bytes.Equal(before.HolderPublic.JWK(), canonicalPublic) {
						t.Fatal("persisted admission identity lost")
					}
					for _, mutate := range []func(*credential.Record){
						func(r *credential.Record) { r.HolderPublic = nil },
						func(r *credential.Record) { r.HolderPublic = &refs[1].Public },
						func(r *credential.Record) {
							var members map[string]json.RawMessage
							if e := json.Unmarshal(held.Public.JWK(), &members); e != nil {
								t.Fatal(e)
							}
							members["kid"] = json.RawMessage(`"changed-metadata"`)
							encoded, e := json.Marshal(members)
							if e != nil {
								t.Fatal(e)
							}
							changed, e := key.ParsePublicKey(encoded)
							if e != nil {
								t.Fatal(e)
							}
							r.HolderPublic = &changed
						},
					} {
						attempt := before
						mutate(&attempt)
						if _, err := repo.Put(t.Context(), attempt, before.Version); err == nil {
							t.Fatal("mutable Put accepted historical identity replacement")
						}
					}
					styled := before
					styled.HolderPublic = &held.Public
					if _, err := repo.Put(t.Context(), styled, before.Version); err != nil {
						t.Fatal("equivalent holder JSON refused", err)
					}
					before, err = repo.Get(t.Context(), events.ID)
					if err != nil || before.HolderPublic == nil || !bytes.Equal(before.HolderPublic.JWK(), canonicalPublic) {
						t.Fatal("normalized Put changed history", err)
					}
					// A new wallet must rely on saved identity, with no parser Public or admission Ref in memory.
					w, err = wallet.New(options)
					if err != nil {
						t.Fatal(err)
					}
					switch mode {
					case "handle substitution":
						keys.replacement = refs[1].ID
					case "missing key":
						if err := keys.Delete(t.Context(), held.ID); err != nil {
							t.Fatal(err)
						}
					case "rename", "explicit rename":
						methodID = "renamed"
					case "rotation":
						current = refs[1].Public
					case "rotation and handle substitution":
						current, keys.replacement = refs[1].Public, refs[1].ID
					case "relationship removed":
						authenticated = false
					case "fetch unavailable":
						unavailable = true
					case "same key multiple methods":
						multiple = true
					}
					resolverCause := errors.New("custom resolver failure")
					switch mode {
					case "resolver fetch":
						controlledResolver.failure = fmt.Errorf("%w: %w", wallet.ErrUnavailable, resolverCause)
					case "resolver config":
						controlledResolver.failure = fmt.Errorf("%w: %w", wallet.ErrConfig, resolverCause)
					case "resolver cancel":
						controlledResolver.failure = errors.Join(credential.ErrRefused, context.Canceled)
					case "resolver deadline":
						controlledResolver.failure = context.DeadlineExceeded
					case "resolver unknown":
						controlledResolver.failure = resolverCause
					case "resolver refused":
						controlledResolver.failure = fmt.Errorf("%w: %w", credential.ErrRefused, resolverCause)
					case "resolver mixed":
						controlledResolver.failure = errors.Join(wallet.ErrUnavailable, credential.ErrRefused, resolverCause)
					}
					request := presentation.Request{Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce", Query: presentation.Query{Credentials: []presentation.CredentialQuery{{ID: "credential", Format: formatID, RequireKeyBinding: true}}}}
					session, err := w.Presentations().BeginSession(t.Context(), request)
					if err != nil {
						t.Fatal(err)
					}
					if err := session.Select([]presentation.Selection{{QueryID: "credential", CredentialID: events.ID}}, nil); err != nil {
						t.Fatal(err)
					}
					if err := session.Approve(session.Snapshot().Version); err != nil {
						t.Fatal(err)
					}
					now = now.Add(time.Second)
					out, err := w.Presentations().CreateTokens(t.Context(), session)
					refusal := mode == "fetch unavailable" || strings.HasPrefix(mode, "resolver ") || mode == "handle substitution" || mode == "missing key" || mode == "explicit rename" || mode == "rotation" || mode == "rotation and handle substitution" || mode == "relationship removed"
					after, getErr := repo.Get(t.Context(), events.ID)
					if getErr != nil {
						t.Fatal(getErr)
					}
					if !bytes.Equal(after.Raw, before.Raw) || after.HolderPublic == nil || !bytes.Equal(after.HolderPublic.JWK(), before.HolderPublic.JWK()) {
						t.Fatal("presentation rewrote persisted credential or holder")
					}
					if refusal {
						if err == nil || len(out) != 0 || !after.LastPresentationPreparedAt.IsZero() || after.Version != before.Version {
							t.Fatalf("refusal leaked output/update: output=%d last=%v version=%d err=%v", len(out), after.LastPresentationPreparedAt, after.Version, err)
						}
						if mode == "explicit rename" || mode == "relationship removed" || mode == "rotation" || mode == "rotation and handle substitution" || mode == "resolver refused" {
							if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrKeyBinding) || errors.Is(err, wallet.ErrUnavailable) {
								t.Fatal("definitive holder classification", err)
							}
						}
						if mode == "fetch unavailable" && (!errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, credential.ErrRefused) || errors.Is(err, credential.ErrKeyBinding)) {
							t.Fatal("native fetch classification", err)
						}
						if strings.HasPrefix(mode, "resolver ") {
							if !errors.Is(err, controlledResolver.failure) {
								t.Fatal("resolver cause lost", err)
							}
							if mode == "resolver config" {
								if errors.Is(err, wallet.ErrUnavailable) {
									t.Fatal("config became unavailable", err)
								}
							} else if mode != "resolver refused" {
								if !errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, credential.ErrKeyBinding) {
									t.Fatal("availability classification", err)
								}
							}
							if (mode == "resolver fetch" || mode == "resolver unknown" || mode == "resolver deadline") && errors.Is(err, credential.ErrRefused) {
								t.Fatal("availability became refusal", err)
							}
						}
						if mode == "missing key" && !errors.Is(err, key.ErrInvalidated) {
							t.Fatal("missing-key cause lost", err)
						}
						if mode == "handle substitution" && keys.signs != 1 {
							t.Fatal("expected exactly one actual signature", keys.signs)
						}
						if mode != "handle substitution" && mode != "missing key" && keys.signs != 0 {
							t.Fatal("refusal signed before holder authentication", keys.signs)
						}
						return
					}
					if err != nil || len(out) != 1 || !out[0].KeyBound || !after.LastPresentationPreparedAt.Equal(now) || keys.signs != 1 {
						t.Fatalf("real presentation failed: output=%d signs=%d err=%v", len(out), keys.signs, err)
					}
					selected := ""
					if method == "web" {
						selected = holder + "#" + methodID
						if multiple {
							selected = holder + "#aaa"
						}
					} else {
						resolved, e := resolver.Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: now}, Subject: credential.KeySubjectHolder, Locator: credential.KeyLocator{KeyID: subject, ProofPurpose: "authentication"}})
						if e != nil {
							t.Fatal(e)
						}
						selected = resolved.CandidateIDs[0]
					}
					if formatID == "jwt_vc_json" {
						var compact string
						if err := json.Unmarshal(out[0].Token, &compact); err != nil {
							t.Fatal(err)
						}
						signed, err := jws.Parse(compact, []jose.SignatureAlgorithm{jose.EdDSA})
						if err != nil {
							t.Fatal(err)
						}
						if signed.Header.KeyID != selected {
							t.Fatal("wrong holder verification method", signed.Header.KeyID, selected)
						}
						if _, err := signed.Verify(public); err != nil {
							t.Fatal("public JWT verification failed", err)
						}
					} else if err := dataintegrity.VerifyEdDSARDFC2022(out[0].Token, dataintegrity.Contexts(), []ed25519.PublicKey{public.(ed25519.PublicKey)}, dataintegrity.VerifyOptions{VerificationMethod: selected, ProofPurpose: dataintegrity.ProofPurposeAuthentication, Challenge: request.Nonce, Domain: "origin:https://verifier.example", Now: now}); err != nil { //nolint:errcheck // The DI fixture uses an Ed25519 holder key.
						t.Fatal("public DI verification failed", err)
					}
				})
			}
		}
	}
}

type presentationIssuer struct{ public key.PublicKey }

func (presentationIssuer) KeyResolution() credential.KeyResolution {
	return credential.KeyResolutionX5C
}

func (r presentationIssuer) Resolve(context.Context, credential.ResolveRequest) (credential.ResolvedKeys, error) {
	return credential.ResolvedKeys{KeyResolution: credential.KeyResolutionX5C, Identity: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"}, Candidates: []key.PublicKey{r.public}}, nil
}

type presentationKeys struct {
	key.AllocatingStore
	replacement string
	signs       int
}

func (s *presentationKeys) Sign(ctx context.Context, id string, algorithm key.Algorithm, message []byte) ([]byte, error) {
	s.signs++
	if s.replacement != "" {
		id = s.replacement
	}
	return s.AllocatingStore.Sign(ctx, id, algorithm, message)
}

type presentationResolver struct {
	trust.KeyResolver
	failure error
}

func (r *presentationResolver) Resolve(ctx context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	if r.failure != nil {
		return credential.ResolvedKeys{}, r.failure
	}
	return r.KeyResolver.Resolve(ctx, request)
}
