package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	json "encoding/json/v2"
	"fmt"
	"log"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
)

const (
	issuer      = "https://issuer.example"
	issuerKeyID = issuer + "#employee-key"
)

type directoryResolver struct{ public key.PublicKey }

var _ trust.KeyResolver = directoryResolver{}

func (directoryResolver) KeyResolution() credential.KeyResolution { return "host:employee-directory" }

func (r directoryResolver) Resolve(_ context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	if request.Subject != credential.KeySubjectCredentialIssuer || request.Locator.KeyID != issuerKeyID || request.ClaimedIssuer != issuer {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: employee directory has no matching issuer key", credential.ErrRefused)
	}
	return credential.ResolvedKeys{
		KeyResolution: r.KeyResolution(), Identity: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: issuer},
		Candidates: []key.PublicKey{r.public}, Root: "employee-directory",
	}, nil
}

func newWallet(repository wallet.Repository, resolver trust.KeyResolver) (*wallet.Wallet, error) {
	format := jwtvc.Format{}
	return wallet.New(wallet.Options{
		Repository: repository, Formats: []wallet.Format{format}, KeyResolvers: []trust.KeyResolver{resolver},
		CredentialPolicy: credential.Policy{
			Formats: []string{format.ID()}, SigningAlgorithms: []string{string(key.AlgorithmEdDSA)},
			Issuers: []credential.IssuerRule{{KeyResolution: resolver.KeyResolution(), Binding: credential.BindingNone}},
		},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
	})
}

type credentialIdentity struct{ Issuer, KeyID string }

func signedCredential(private ed25519.PrivateKey, identity credentialIdentity) ([]byte, error) {
	payload, err := json.Marshal(map[string]any{"vc": map[string]any{
		"@context": []string{"https://www.w3.org/ns/credentials/v2"},
		"type":     []string{"VerifiableCredential", "EmployeeCredential"}, "issuer": identity.Issuer,
		"credentialSubject": map[string]any{"name": "Alice"},
	}})
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", identity.KeyID))
	if err != nil {
		return nil, err
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return nil, err
	}
	compact, err := signed.CompactSerialize()
	return []byte(compact), err
}

func printCredentials() error {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	jwk, err := (jose.JSONWebKey{Key: public}).MarshalJSON()
	if err != nil {
		return err
	}
	candidate, err := key.ParsePublicKey(jwk)
	if err != nil {
		return err
	}
	repository := mem.New()
	w, err := newWallet(repository, directoryResolver{public: candidate})
	if err != nil {
		return err
	}
	raw, err := signedCredential(private, credentialIdentity{Issuer: issuer, KeyID: issuerKeyID})
	if err != nil {
		return err
	}
	event, err := w.Credentials().Import(context.Background(), raw, (jwtvc.Format{}).ID())
	if err != nil {
		return err
	}
	credentials, err := w.Credentials().List(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("Imported %s through host:employee-directory; listed %d credential(s)\n", event.ID, len(credentials))
	return nil
}

func main() {
	if err := printCredentials(); err != nil {
		log.Fatal(err)
	}
}
