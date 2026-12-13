package formatwire

import (
	"encoding/json/jsontext"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type ProofVerification struct {
	Candidates   []int                     `json:"candidates"`
	Algorithm    string                    `json:"algorithm"`
	RawDigest    string                    `json:"raw_digest"`
	Meta         map[string][][]string     `json:"meta"`
	Display      []credential.Display      `json:"display"`
	ClaimDisplay []credential.ClaimDisplay `json:"claim_display"`
	At           time.Time                 `json:"at"`
}

type Verification struct {
	KeyResolution credential.KeyResolution  `json:"key_resolution"`
	Issuer        credential.KeyIdentity    `json:"issuer"`
	Root          string                    `json:"root"`
	Algorithm     string                    `json:"algorithm"`
	KeyThumbprint string                    `json:"key_thumbprint"`
	RawDigest     string                    `json:"raw_digest"`
	Authorities   map[string][]string       `json:"authorities"`
	Meta          map[string][][]string     `json:"meta"`
	Display       []credential.Display      `json:"display"`
	ClaimDisplay  []credential.ClaimDisplay `json:"claim_display"`
	At            time.Time                 `json:"at"`
}

type ParsedCredential struct {
	Format           string                       `json:"format"`
	ClaimedIssuer    string                       `json:"claimed_issuer"`
	Types            []string                     `json:"types"`
	Meta             map[string][][]string        `json:"meta"`
	Claims           credential.Claims            `json:"claims"`
	Disclosure       credential.Disclosure        `json:"disclosure"`
	Validity         credential.Validity          `json:"validity"`
	KeyBinding       *credential.KeyBinding       `json:"key_binding"`
	StatusReferences []credential.StatusReference `json:"status"`
	KeyLocators      []credential.KeyLocator      `json:"key_locators"`
}

type Display struct {
	Locale          string `json:"locale"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	LogoURI         string `json:"logo_uri"`
	LogoAltText     string `json:"logo_alt_text"`
	BackgroundColor string `json:"background_color"`
	TextColor       string `json:"text_color"`
}

type ClaimDisplay struct {
	Path        credential.ClaimPath `json:"path"`
	Locale      string               `json:"locale"`
	Label       string               `json:"label"`
	Description string               `json:"description"`
}

type StatusReference struct {
	Mechanism credential.StatusMechanism `json:"mechanism"`
	URI       string                     `json:"uri"`
	Index     int                        `json:"index"`
	Purpose   string                     `json:"purpose"`
	Size      int                        `json:"size"`
	Messages  []credential.StatusMessage `json:"messages"`
}

type StatusMessage struct {
	Value   int    `json:"value"`
	Message string `json:"message"`
}

type IssuerID struct {
	Kind     credential.KeyIdentityKind `json:"kind"`
	Value    string                     `json:"value"`
	DNSNames []string                   `json:"dns_names"`
	URIs     []string                   `json:"uris"`
}

type IssuerKey struct {
	KeyResolution credential.KeyResolution `json:"key_resolution"`
	Identity      credential.KeyIdentity   `json:"issuer"`
	CandidateIDs  []string                 `json:"candidate_ids"`
	Candidates    []key.PublicKey          `json:"candidates"`
	Root          string                   `json:"root"`
	Authorities   map[string][]string      `json:"authorities"`
}

type KeyLocator struct {
	X5C                [][]uint8 `json:"x5c"`
	KeyID              string    `json:"key_id"`
	VerificationMethod string    `json:"verification_method"`
	ProofPurpose       string    `json:"proof_purpose"`
}

type KeyBinding struct {
	Method credential.KeyBindingMethod `json:"method"`
	ID     string                      `json:"id"`
	Public key.PublicKey               `json:"public"`
}

type Disclosure struct {
	Selectable bool                          `json:"selectable"`
	Items      []credential.DisclosableClaim `json:"items"`
	Mandatory  []credential.ClaimPath        `json:"mandatory"`
}

type DisclosableClaim struct {
	Path     credential.ClaimPath   `json:"path"`
	Requires []credential.ClaimPath `json:"requires"`
}

type Validity struct {
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

type Ref struct {
	ID        string        `json:"id"`
	Public    key.PublicKey `json:"public"`
	Algorithm key.Algorithm `json:"algorithm"`
}

type TokenInput struct {
	Now                      time.Time                      `json:"now"`
	Raw                      []uint8                        `json:"raw"`
	Disclose                 []credential.ClaimPath         `json:"disclose"`
	Holder                   *key.Ref                       `json:"holder"`
	HolderMethod             string                         `json:"holder_method"`
	Audience                 string                         `json:"audience"`
	Nonce                    string                         `json:"nonce"`
	SessionTranscript        []byte                         `json:"session_transcript,omitempty"`
	TransactionData          []presentation.TransactionData `json:"transaction_data"`
	TransactionDataAlgorithm string                         `json:"transaction_data_algorithm"`
	Algorithms               []string                       `json:"algorithms"`
}

type Presentation struct {
	QueryID      string                 `json:"query_id"`
	CredentialID credential.ID          `json:"credential_id"`
	Disclosed    []credential.ClaimPath `json:"disclosed"`
	KeyBound     bool                   `json:"key_bound"`
	Token        jsontext.Value         `json:"token"`
}

type TransactionData struct {
	Type           string   `json:"type"`
	CredentialIDs  []string `json:"credential_ids"`
	Encoded        string   `json:"encoded"`
	HashAlgorithms []string `json:"hash_algorithms"`
}

var marshalers = jsonMarshalers(
	marshalAs(func(v credential.ProofVerification) ProofVerification { return ProofVerification(v) }),
	marshalAs(func(v credential.Verification) Verification { return Verification(v) }),
	marshalAs(func(v credential.ParsedCredential) ParsedCredential {
		return ParsedCredential{Format: v.Format, ClaimedIssuer: v.ClaimedIssuer, Types: v.Types, Meta: v.Meta, Claims: v.Claims, Disclosure: v.Disclosure, Validity: v.Validity, KeyBinding: v.KeyBinding, StatusReferences: v.StatusReferences, KeyLocators: v.KeyLocators}
	}),
	marshalAs(func(v credential.Display) Display { return Display(v) }),
	marshalAs(func(v credential.ClaimDisplay) ClaimDisplay { return ClaimDisplay(v) }),
	marshalAs(func(v credential.StatusMessage) StatusMessage { return StatusMessage(v) }),
	marshalAs(func(v credential.StatusReference) StatusReference { return StatusReference(v) }),
	marshalAs(func(v credential.KeyIdentity) IssuerID { return IssuerID(v) }),
	marshalAs(func(v credential.ResolvedKeys) IssuerKey { return IssuerKey(v) }),
	marshalAs(func(v credential.KeyLocator) KeyLocator { return KeyLocator(v) }),
	marshalAs(func(v credential.KeyBinding) KeyBinding { return KeyBinding(v) }),
	marshalAs(func(v credential.Disclosure) Disclosure { return Disclosure(v) }),
	marshalAs(func(v credential.DisclosableClaim) DisclosableClaim { return DisclosableClaim(v) }),
	marshalAs(func(v credential.Validity) Validity { return Validity(v) }),
	marshalAs(func(v key.Ref) Ref { return Ref(v) }),
	marshalAs(func(v presentation.TokenInput) TokenInput { return TokenInput(v) }),
	marshalAs(func(v presentation.Presentation) Presentation { return Presentation(v) }),
	marshalAs(func(v presentation.TransactionData) TransactionData { return TransactionData(v) }),
)

var unmarshalers = jsonUnmarshalers(
	unmarshalAs(func(v ProofVerification) credential.ProofVerification { return credential.ProofVerification(v) }),
	unmarshalAs(func(v Verification) credential.Verification { return credential.Verification(v) }),
	unmarshalAs(func(v ParsedCredential) credential.ParsedCredential {
		return credential.ParsedCredential{Format: v.Format, ClaimedIssuer: v.ClaimedIssuer, Types: v.Types, Meta: v.Meta, Claims: v.Claims, Disclosure: v.Disclosure, Validity: v.Validity, KeyBinding: v.KeyBinding, StatusReferences: v.StatusReferences, KeyLocators: v.KeyLocators}
	}),
	unmarshalAs(func(v Display) credential.Display { return credential.Display(v) }),
	unmarshalAs(func(v ClaimDisplay) credential.ClaimDisplay { return credential.ClaimDisplay(v) }),
	unmarshalAs(func(v StatusMessage) credential.StatusMessage { return credential.StatusMessage(v) }),
	unmarshalAs(func(v StatusReference) credential.StatusReference { return credential.StatusReference(v) }),
	unmarshalAs(func(v IssuerID) credential.KeyIdentity { return credential.KeyIdentity(v) }),
	unmarshalAs(func(v IssuerKey) credential.ResolvedKeys { return credential.ResolvedKeys(v) }),
	unmarshalAs(func(v KeyLocator) credential.KeyLocator { return credential.KeyLocator(v) }),
	unmarshalAs(func(v KeyBinding) credential.KeyBinding { return credential.KeyBinding(v) }),
	unmarshalAs(func(v Disclosure) credential.Disclosure { return credential.Disclosure(v) }),
	unmarshalAs(func(v DisclosableClaim) credential.DisclosableClaim { return credential.DisclosableClaim(v) }),
	unmarshalAs(func(v Validity) credential.Validity { return credential.Validity(v) }),
	unmarshalAs(func(v Ref) key.Ref { return key.Ref(v) }),
	unmarshalAs(func(v TokenInput) presentation.TokenInput { return presentation.TokenInput(v) }),
	unmarshalAs(func(v Presentation) presentation.Presentation { return presentation.Presentation(v) }),
	unmarshalAs(func(v TransactionData) presentation.TransactionData { return presentation.TransactionData(v) }),
)

type VerifyRequest struct {
	Now         time.Time                 `json:"now"`
	ClockSkewNS int64                     `json:"clock_skew_ns"`
	Raw         []byte                    `json:"raw"`
	Keys        []credential.ResolvedKeys `json:"keys"`
}

type FormatInput[T any] struct {
	Format string `json:"format"`
	Value  T      `json:"value"`
}

type SigningInput struct {
	State     jsontext.Value `json:"state"`
	Message   []byte         `json:"message"`
	Algorithm key.Algorithm  `json:"algorithm,omitempty"`
}

type FinishPresentationRequest struct {
	State     jsontext.Value `json:"state"`
	Signature []byte         `json:"signature"`
}
