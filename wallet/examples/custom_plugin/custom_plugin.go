// This Ed25519 JSON format is for demonstration only.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"log"
	"slices"

	"github.com/trustknots/vcknots/wallet/format"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
)

type envelope struct {
	Payload   jsontext.Value `json:"payload"`
	Signature []byte         `json:"signature,omitempty"`
}

type employee struct {
	Issuer string `json:"issuer"`
	KeyID  string `json:"kid"`
	Name   string `json:"name"`
}

type customFormat struct{}

var _ wallet.Format = customFormat{}

func (customFormat) ID() string { return "example_employee" }

func (f customFormat) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	parsed, _, err := f.parse(raw)
	return parsed, err
}

func (f customFormat) parse(raw []byte) (credential.ParsedCredential, envelope, error) {
	var signed envelope
	if err := json.Unmarshal(raw, &signed, json.RejectUnknownMembers(true)); err != nil {
		return credential.ParsedCredential{}, envelope{}, fmt.Errorf("%w: %w: envelope: %w", credential.ErrRefused, credential.ErrMalformed, err)
	}
	var claims employee
	if err := json.Unmarshal(signed.Payload, &claims, json.RejectUnknownMembers(true)); err != nil {
		return credential.ParsedCredential{}, envelope{}, fmt.Errorf("%w: %w: employee: %w", credential.ErrRefused, credential.ErrMalformed, err)
	}
	if claims.Issuer == "" || claims.KeyID == "" || claims.Name == "" || len(signed.Signature) != ed25519.SignatureSize {
		return credential.ParsedCredential{}, envelope{}, fmt.Errorf("%w: %w: issuer, kid, name and Ed25519 signature required", credential.ErrRefused, credential.ErrMalformed)
	}
	parsed, err := credential.NewParsedCredential(raw, credential.ParsedCredential{
		Format: f.ID(), ClaimedIssuer: claims.Issuer,
		Types: []string{"EmployeeCredential"}, Meta: map[string][][]string{"type_values": {{"EmployeeCredential"}}},
		Claims: credential.Claims{"name": claims.Name}, KeyLocators: []credential.KeyLocator{{KeyID: claims.KeyID}},
	})
	return parsed, signed, err
}

func (f customFormat) VerifyProof(_ context.Context, raw []byte, keys []credential.ResolvedKeys, at credential.VerificationTime) (credential.ProofVerification, error) {
	parsed, signed, err := f.parse(raw)
	if err != nil {
		return credential.ProofVerification{}, err
	}
	if len(keys) != 1 {
		return credential.ProofVerification{}, fmt.Errorf("%w: one resolved locator required", credential.ErrRefused)
	}
	for n, candidate := range keys[0].Candidates {
		public, err := candidate.CryptoKey()
		if err != nil {
			return credential.ProofVerification{}, fmt.Errorf("%w: issuer key: %w", credential.ErrRefused, err)
		}
		if public, ok := public.(ed25519.PublicKey); ok && ed25519.Verify(public, signed.Payload, signed.Signature) {
			return credential.ProofVerification{
				Candidates: []int{n}, Algorithm: string(key.AlgorithmEdDSA), RawDigest: parsed.Digest(), At: at.Now,
			}, nil
		}
	}
	return credential.ProofVerification{}, fmt.Errorf("%w: no candidate verifies the employee signature", credential.ErrRefused)
}

type presentationPayload struct {
	Credential []byte         `json:"credential"`
	Audience   string         `json:"audience"`
	Nonce      string         `json:"nonce"`
	Holder     *key.PublicKey `json:"holder,omitempty"`
}

func (f customFormat) CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	if _, err := f.Parse(ctx, in.Raw); err != nil {
		return presentation.Presentation{}, err
	}
	if in.Audience == "" || in.Nonce == "" || len(in.TransactionData) != 0 {
		return presentation.Presentation{}, fmt.Errorf("%w: audience and nonce required; transaction data unsupported", credential.ErrRefused)
	}
	payload := presentationPayload{Credential: in.Raw, Audience: in.Audience, Nonce: in.Nonce}
	if in.Holder != nil {
		if sign == nil {
			return presentation.Presentation{}, fmt.Errorf("%w: holder requires a signer", wallet.ErrConfig)
		}
		if in.Holder.Algorithm != key.AlgorithmEdDSA || len(in.Algorithms) > 0 && !slices.Contains(in.Algorithms, string(key.AlgorithmEdDSA)) {
			return presentation.Presentation{}, fmt.Errorf("%w: %w: holder requires EdDSA", credential.ErrRefused, credential.ErrAlgorithm)
		}
		payload.Holder = &in.Holder.Public
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("encode presentation: %w", err)
	}
	signed := envelope{Payload: encoded}
	if in.Holder != nil {
		signed.Signature, err = sign(ctx, encoded)
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("sign presentation: %w", err)
		}
		if err := in.Holder.VerifySignature(encoded, signed.Signature); err != nil {
			return presentation.Presentation{}, fmt.Errorf("%w: holder proof: %w", presentation.ErrRefused, err)
		}
	}
	token, err := json.Marshal(signed)
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("encode presentation envelope: %w", err)
	}
	return presentation.Presentation{Token: token, Disclosed: []credential.ClaimPath{{"name"}}, KeyBound: in.Holder != nil}, nil
}

func signedCredential(private ed25519.PrivateKey) ([]byte, error) {
	payload, err := json.Marshal(employee{Issuer: "https://issuer.example", KeyID: "employee-key", Name: "Alice"})
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{Payload: payload, Signature: ed25519.Sign(private, payload)})
}

func publicKey(public ed25519.PublicKey) (key.PublicKey, error) {
	return key.ParsePublicKey([]byte(fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, base64.RawURLEncoding.EncodeToString(public))))
}

type employeeResolver struct{ public key.PublicKey }

func (employeeResolver) KeyResolution() credential.KeyResolution { return "host:employee" }

func (r employeeResolver) Resolve(_ context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	if request.Subject != credential.KeySubjectCredentialIssuer || request.Locator.KeyID != "employee-key" || request.ClaimedIssuer != "https://issuer.example" {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: unknown employee issuer key", credential.ErrRefused)
	}
	return credential.ResolvedKeys{
		KeyResolution: r.KeyResolution(), Identity: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"},
		Candidates: []key.PublicKey{r.public}, Root: "employee-directory",
	}, nil
}

func newWallet(public key.PublicKey) (*wallet.Wallet, error) {
	format := customFormat{}
	resolver := employeeResolver{public: public}
	return wallet.New(wallet.Options{
		Repository: mem.New(), Formats: []wallet.Format{format}, KeyResolvers: []trust.KeyResolver{resolver},
		CredentialPolicy: credential.Policy{
			Formats: []string{format.ID()}, SigningAlgorithms: []string{string(key.AlgorithmEdDSA)},
			Issuers: []credential.IssuerRule{{KeyResolution: resolver.KeyResolution(), Binding: credential.BindingNone}},
		},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
	})
}

func printCredential() error {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	raw, err := signedCredential(private)
	if err != nil {
		return err
	}
	candidate, err := publicKey(public)
	if err != nil {
		return err
	}
	w, err := newWallet(candidate)
	if err != nil {
		return err
	}
	event, err := w.Credentials().Import(context.Background(), raw, (customFormat{}).ID())
	if err != nil {
		return err
	}
	fmt.Printf("Imported employee credential %s with example_employee and host:employee\n", event.ID)
	return nil
}

func main() {
	if err := printCredential(); err != nil {
		log.Fatal(err)
	}
}
