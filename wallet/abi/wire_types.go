package abi

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/trust"
)

type wireGrant struct {
	ID                  string                 `json:"id"`
	KeyID               string                 `json:"key_id"`
	ClientInstanceKeyID string                 `json:"client_instance_key_id,omitempty"`
	Datasets            []credential.DatasetID `json:"datasets"`
	Value               []byte                 `json:"value"`
	Version             uint64                 `json:"version"`
}
type wireGrantUpdate struct {
	ID             string                 `json:"id"`
	Expect         uint64                 `json:"expect"`
	ExpectDatasets []credential.DatasetID `json:"expect_datasets"`
	Value          []byte                 `json:"value"`
}
type wireRefreshDataset struct {
	ID       credential.DatasetID        `json:"id"`
	Issuance credential.IssuanceSnapshot `json:"issuance"`
}
type wireRefreshGrant struct {
	Grant    wallet.Grant            `json:"grant"`
	Datasets []wallet.RefreshDataset `json:"datasets"`
}
type wireGrantWrite struct {
	ID                  string `json:"id"`
	KeyID               string `json:"key_id"`
	ClientInstanceKeyID string `json:"client_instance_key_id,omitempty"`
	KeyFlow             string `json:"key_flow,omitempty"`
	Expect              uint64 `json:"expect"`
	Value               []byte `json:"value"`
	ReferenceOnly       bool   `json:"reference_only"`
	JoinVersion         uint64 `json:"join_version"`
}
type wireRecord struct {
	Schema                     string                      `json:"schema_version"`
	Version                    uint64                      `json:"version"`
	AddedVersion               uint64                      `json:"added_version"`
	Raw                        []uint8                     `json:"raw"`
	Format                     string                      `json:"format"`
	Verification               credential.Verification     `json:"verification"`
	StatusChecks               []credential.StatusCheck    `json:"status"`
	Dataset                    credential.DatasetID        `json:"dataset"`
	BoundKey                   string                      `json:"bound_key"`
	HolderPublic               *key.PublicKey              `json:"holder_public"`
	Issuance                   credential.IssuanceSnapshot `json:"issuance"`
	LastPresentationPreparedAt time.Time                   `json:"last_presentation_prepared_at"`
	PolicyDigest               string                      `json:"policy_digest"`
}
type (
	wireVerification     = formatwire.Verification
	wireParsedCredential = formatwire.ParsedCredential
	wireDisplay          = formatwire.Display
	wireClaimDisplay     = formatwire.ClaimDisplay
	wireIssuanceSnapshot struct {
		CredentialIssuer string                    `json:"credential_issuer"`
		ConfigurationID  string                    `json:"configuration_id"`
		Display          []credential.Display      `json:"display"`
		ClaimDisplay     []credential.ClaimDisplay `json:"claim_display"`
	}
)

type (
	wireStatusReference = formatwire.StatusReference
	wireStatusCheck     struct {
		Reference    credential.StatusReference `json:"reference"`
		Value        int                        `json:"value"`
		Meaning      credential.Meaning         `json:"meaning"`
		Final        bool                       `json:"final"`
		Message      string                     `json:"message"`
		ValidUntil   time.Time                  `json:"valid_until"`
		RecheckAfter time.Time                  `json:"recheck_after"`
		CheckedAt    time.Time                  `json:"checked_at"`
	}
)

type (
	wireIssuerID         = formatwire.IssuerID
	wireIssuerKey        = formatwire.IssuerKey
	wireKeyLocator       = formatwire.KeyLocator
	wireKeyBinding       = formatwire.KeyBinding
	wireDisclosure       = formatwire.Disclosure
	wireDisclosableClaim = formatwire.DisclosableClaim
	wireValidity         = formatwire.Validity
)

type wireRootOfTrust struct {
	Certificate []uint8                 `json:"certificate"`
	Federation  *trust.FederationAnchor `json:"federation"`
	Attester    *trust.VerifierAttester `json:"attester"`
	Lists       []string                `json:"lists"`
}
type wireVerifierAttester struct {
	Issuer string         `json:"issuer"`
	JWKS   jsontext.Value `json:"jwks"`
}

type wireFederationTrustAnchor struct {
	EntityID string         `json:"entity_id"`
	JWKS     jsontext.Value `json:"jwks"`
}

// Protection is expanded here because JSON inlining bypasses its type marshalers.
type wireSpec struct {
	Algorithm          key.Algorithm `json:"algorithm"`
	Count              int           `json:"count"`
	Storage            []string      `json:"storage"`
	UserAuthentication []string      `json:"user_authentication"`
	Use                key.Use       `json:"use"`
}

type (
	wireRef        = formatwire.Ref
	wireProtection struct {
		Storage            []string `json:"storage"`
		UserAuthentication []string `json:"user_authentication"`
	}
)

type (
	wireTokenInput            = formatwire.TokenInput
	wirePresentation          = formatwire.Presentation
	wireKeyAttestationRequest struct {
		Keys     []key.PublicKey `json:"keys"`
		Nonce    string          `json:"nonce"`
		Audience string          `json:"audience"`
		Required key.Protection  `json:"required"`
	}
)

type opCredential struct {
	ID      credential.ID               `json:"id"`
	Record  credential.Record           `json:"record"`
	Parsed  credential.ParsedCredential `json:"parsed"`
	Display []credential.Display        `json:"display"`
}
type opWirecredentialDeletionEvent struct {
	ID      credential.ID        `json:"id"`
	Dataset credential.DatasetID `json:"dataset"`
}
type opWirecredentialStorageEvent struct {
	ID      credential.ID        `json:"id"`
	Dataset credential.DatasetID `json:"dataset"`
}
type opWirecredentialExpectation struct {
	Issuance  credential.IssuanceSnapshot `json:"issuance"`
	Types     []string                    `json:"types"`
	BoundKeys []key.Ref                   `json:"bound_keys"`
	Dataset   credential.DatasetID        `json:"dataset"`
}
type opWirecredentialStatusChangeEvent struct {
	ID   credential.ID      `json:"id"`
	From credential.Meaning `json:"from"`
	To   credential.Meaning `json:"to"`
}
type opWirewalletRegistryEntry struct {
	ID           credential.DatasetID      `json:"id"`
	Format       string                    `json:"format"`
	Meta         map[string][][]string     `json:"meta"`
	ClaimDisplay []credential.ClaimDisplay `json:"claims"`
	Display      []credential.Display      `json:"display"`
}
type opWirepresentationIdentityClaim struct {
	Attribute string `json:"attribute"`
	Value     string `json:"value"`
	Source    string `json:"source"`
}
type opWirepresentationAuthentication struct {
	Prefix   presentation.Prefix          `json:"prefix"`
	ClientID string                       `json:"client_id"`
	Root     string                       `json:"root"`
	Identity []presentation.IdentityClaim `json:"identity"`
}
type opWirepresentationVerifier struct {
	Authentications []presentation.Authentication `json:"authentications"`
}
type opWirepresentationClaimsQuery struct {
	ID     string               `json:"id"`
	Path   credential.ClaimPath `json:"path"`
	Values []any                `json:"values"`
}
type opWirepresentationTrustedAuthoritiesQuery struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
}
type opWirepresentationCredentialQuery struct {
	ID                 string                                 `json:"id"`
	Format             string                                 `json:"format"`
	Meta               map[string][][]string                  `json:"meta"`
	Claims             []presentation.ClaimsQuery             `json:"claims"`
	ClaimSets          [][]string                             `json:"claim_sets"`
	TrustedAuthorities []presentation.TrustedAuthoritiesQuery `json:"trusted_authorities"`
	RequireKeyBinding  bool                                   `json:"require_key_binding"`
	Multiple           bool                                   `json:"multiple"`
}
type opWirepresentationCredentialSetQuery struct {
	Options  [][]string `json:"options"`
	Required bool       `json:"required"`
}
type opWirepresentationQuery struct {
	AuthorityTypes []string                          `json:"-"`
	Credentials    []presentation.CredentialQuery    `json:"credentials"`
	CredentialSets []presentation.CredentialSetQuery `json:"credential_sets"`
}
type opWirepresentationRequest struct {
	Channel           presentation.Channel           `json:"channel"`
	Verifier          presentation.Verifier          `json:"verifier"`
	Origin            string                         `json:"origin"`
	ProofAudience     string                         `json:"-"`
	Nonce             string                         `json:"nonce"`
	SessionTranscript []byte                         `json:"session_transcript,omitempty"`
	Query             presentation.Query             `json:"query"`
	TransactionData   []presentation.TransactionData `json:"transaction_data"`
	Algorithms        map[string][]string            `json:"algorithms"`
	IssuerAlgorithms  map[string][]string            `json:"issuer_algorithms,omitempty"`
}
type opWirepresentationSelection struct {
	QueryID                  string                 `json:"query_id"`
	CredentialID             credential.ID          `json:"credential_id"`
	Disclose                 []credential.ClaimPath `json:"disclose"`
	Disclosed                []credential.ClaimPath `json:"disclosed"`
	TransactionData          []int                  `json:"transaction_data"`
	TransactionDataAlgorithm string                 `json:"transaction_data_algorithm"`
	KeyBinding               bool                   `json:"key_binding"`
}
type opWirewalletSessionInput struct {
	ID              string                     `json:"id"`
	Selections      []presentation.Selection   `json:"selections"`
	Choices         []int                      `json:"choices"`
	SnapshotVersion uint64                     `json:"snapshot_version"`
	ApprovedVersion uint64                     `json:"approved_version"`
	ConsentDigest   string                     `json:"consent_digest"`
	DeclineReason   presentation.DeclineReason `json:"decline_reason"`
}
type opWireissuanceCompleted struct {
	ID            issuance.ID          `json:"id"`
	Dataset       credential.DatasetID `json:"dataset"`
	CredentialIDs []credential.ID      `json:"credential_ids"`
}
type opWireissuanceFailed struct {
	ID     issuance.ID `json:"id"`
	Reason *Error      `json:"reason"`
	ByUser bool        `json:"by_user"`
}
type opWirewalletBatch struct {
	Format                   string    `json:"format"`
	CredentialIdentifier     string    `json:"credential_identifier"`
	Credentials              [][]uint8 `json:"credentials"`
	Grant                    []uint8   `json:"grant"`
	GrantID                  string    `json:"grant_id"`
	GrantKeyID               string    `json:"grant_key_id"`
	GrantClientInstanceKeyID string    `json:"grant_client_instance_key_id,omitempty"`
	GrantKeyFlow             string    `json:"grant_key_flow,omitempty"`
	GrantJoinVersion         uint64    `json:"grant_join_version"`
	ConfigurationID          string    `json:"configuration_id"`
}
type opWireoid4vciConfigurationView struct {
	ID      string               `json:"id"`
	Format  string               `json:"format"`
	Display []credential.Display `json:"display"`
}
type opWireoid4vciTxCodeView struct {
	InputMode   string `json:"input_mode"`
	Length      int    `json:"length"`
	Description string `json:"description"`
}
type opWireoid4vciOfferView struct {
	CredentialIssuer string                      `json:"credential_issuer"`
	IssuerDisplay    []credential.Display        `json:"issuer_display"`
	Configurations   []oid4vci.ConfigurationView `json:"configurations"`
	Grant            string                      `json:"grant"`
	TxCode           *oid4vci.TxCodeView         `json:"tx_code"`
}
type opWireoid4vpDCAPIResponse struct {
	Protocol string         `json:"protocol"`
	Data     jsontext.Value `json:"data"`
}
type opWireoid4vpDelivery struct {
	RedirectURI string                `json:"redirect_uri"`
	DCAPI       *oid4vp.DCAPIResponse `json:"dcapi"`
}
type opWireoid4vciIssuanceRequest struct {
	CredentialIssuer string   `json:"credential_issuer"`
	ConfigurationIDs []string `json:"configuration_ids"`
}
type opWireoid4vpDCAPIInvocation struct {
	Protocol string         `json:"protocol"`
	Data     jsontext.Value `json:"data"`
	Origin   string         `json:"origin"`
}
type opWirepresentationPresented struct {
	SessionID     string          `json:"session_id"`
	VerifierID    string          `json:"verifier_id"`
	CredentialIDs []credential.ID `json:"credential_ids"`
}
type opWirepresentationDeclined struct {
	SessionID string                     `json:"session_id"`
	Reason    presentation.DeclineReason `json:"reason"`
}
type opWirepresentationAnswer struct {
	CredentialID credential.ID          `json:"credential_id"`
	Disclose     []credential.ClaimPath `json:"disclose"`
}
type opWirepresentationQueryMatch struct {
	QueryID string                `json:"query_id"`
	Answers []presentation.Answer `json:"answers"`
}
type opWirepresentationSetMatch struct {
	Options []int `json:"options"`
}
type opWirepresentationUnsupportedAuthority struct {
	QueryID string `json:"query_id"`
	Type    string `json:"type"`
}
type opWirepresentationMatches struct {
	Queries     []presentation.QueryMatch           `json:"queries"`
	Sets        []presentation.SetMatch             `json:"sets"`
	Unsupported []presentation.UnsupportedAuthority `json:"unsupported"`
}
type opWirepresentationSnapshot struct {
	ConsentDigest string                   `json:"consent_digest"`
	Version       uint64                   `json:"version"`
	Request       presentation.Request     `json:"request"`
	Selections    []presentation.Selection `json:"selections"`
	Choices       []int                    `json:"choices"`
}
type opWirepresentationViewItem struct {
	QueryID      string                    `json:"query_id"`
	CredentialID string                    `json:"credential_id"`
	Display      []credential.Display      `json:"display"`
	Disclosed    []credential.ClaimPath    `json:"disclosed"`
	ClaimDisplay []credential.ClaimDisplay `json:"claim_display"`
}
type opWirepresentationView struct {
	Version         uint64                         `json:"version"`
	Verifier        presentation.Verifier          `json:"verifier"`
	Origin          string                         `json:"origin"`
	Items           []presentation.ViewItem        `json:"items"`
	TransactionData []presentation.TransactionData `json:"transaction_data"`
}

type wireIssuanceEndRequest struct {
	Record             issuance.Record  `json:"record"`
	Mode               issuance.EndMode `json:"mode"`
	HasCause           bool             `json:"has_cause"`
	CandidateGrantKeys []string         `json:"candidate_grant_keys,omitempty"`
	CandidateKeyFlow   string           `json:"candidate_key_flow,omitempty"`
}
type wireIssuanceEnd struct {
	NewDecision   bool                 `json:"new_decision"`
	ID            issuance.ID          `json:"id"`
	Mode          issuance.EndMode     `json:"mode"`
	State         issuance.State       `json:"state"`
	Dataset       credential.DatasetID `json:"dataset"`
	CredentialIDs []credential.ID      `json:"credential_ids"`
	ByUser        bool                 `json:"by_user"`
	Failure       issuance.EndFailure  `json:"failure"`
	HolderKeys    []string             `json:"holder_keys"`
	GrantKeys     []string             `json:"grant_keys"`
}
type wireIssuanceKeyDeletions struct {
	ID         issuance.ID `json:"id"`
	HolderKeys []string    `json:"holder_keys"`
	GrantKeys  []string    `json:"grant_keys"`
}
type wireBatchResult struct {
	Events       []credential.StorageEvent `json:"events"`
	Failed       *issuance.Failed          `json:"failed"`
	GrantVersion uint64                    `json:"grant_version"`
	Terminal     *wallet.IssuanceEnd       `json:"terminal"`
}
type wireKeyAllocation struct {
	ID    key.AllocationID          `json:"id"`
	Owner string                    `json:"owner"`
	Spec  key.Spec                  `json:"spec"`
	State wallet.KeyAllocationState `json:"state"`
	Keys  []string                  `json:"keys"`
}
type keyAllocationResult struct {
	Allocation wallet.KeyAllocation `json:"allocation"`
	Transition bool                 `json:"transition"`
}
type keyAllocationLookup struct {
	Allocation *wallet.KeyAllocation `json:"allocation"`
	OK         bool                  `json:"ok"`
}
type keyAllocationBeginRequest struct {
	ID    key.AllocationID `json:"id"`
	Owner string           `json:"owner"`
	Spec  key.Spec         `json:"spec"`
}
type keyAllocationKeys struct {
	ID   key.AllocationID `json:"id"`
	Keys []string         `json:"keys"`
}
type keyAllocationOwner struct {
	ID    key.AllocationID `json:"id"`
	Owner string           `json:"owner"`
}
type keyAllocationID struct {
	ID key.AllocationID `json:"id"`
}
type allocatedKeyID struct {
	KeyID string `json:"key_id"`
}
type keyReferenceResult struct {
	Referenced bool `json:"referenced"`
}
type keyStoreCapabilities struct {
	KeyStoreVersion string `json:"key_store_version"`
}
type keyAllocationRequest struct {
	ID   key.AllocationID `json:"id"`
	Spec key.Spec         `json:"spec"`
}
type keyRetirement struct {
	ID    key.AllocationID `json:"id"`
	KeyID string           `json:"key_id"`
}
type repositoryCapabilities struct {
	Contract          string `json:"contract"`
	RepositoryVersion string `json:"repository_version"`
}
type issuanceEndResult struct {
	End        wallet.IssuanceEnd `json:"end"`
	Transition bool               `json:"transition"`
}
type issuanceEndLookup struct {
	End *wallet.IssuanceEnd `json:"end"`
	OK  bool                `json:"ok"`
}
type issuanceID struct {
	ID issuance.ID `json:"id"`
}

var marshalers = json.JoinMarshalers(
	json.MarshalToFunc(func(out *jsontext.Encoder, v issuance.Record) error {
		w, err := recordToWire(v)
		if err != nil {
			return err
		}
		return json.MarshalEncode(out, w)
	}),
	marshalAs(func(v time.Duration) int64 { return int64(v) }),
	marshalAs(func(v wallet.BatchResult) wireBatchResult {
		w := wireBatchResult(v)
		w.Events = append([]credential.StorageEvent{}, v.Events...)
		return w
	}),
	marshalAs(func(v wallet.IssuanceKeyDeletions) wireIssuanceKeyDeletions {
		w := wireIssuanceKeyDeletions(v)
		w.HolderKeys = append([]string{}, v.HolderKeys...)
		w.GrantKeys = append([]string{}, v.GrantKeys...)
		return w
	}),
	marshalAs(func(v wallet.IssuanceEnd) wireIssuanceEnd {
		w := wireIssuanceEnd(v)
		w.CredentialIDs = append([]credential.ID{}, v.CredentialIDs...)
		w.HolderKeys = append([]string{}, v.HolderKeys...)
		w.GrantKeys = append([]string{}, v.GrantKeys...)
		return w
	}),
	marshalAs(func(v wallet.IssuanceEndRequest) wireIssuanceEndRequest { return wireIssuanceEndRequest(v) }),
	marshalAs(func(v wallet.KeyAllocation) wireKeyAllocation { return wireKeyAllocation(v) }),
	marshalAs(func(v credential.DeletionEvent) opWirecredentialDeletionEvent {
		return opWirecredentialDeletionEvent(v)
	}), marshalAs(func(v credential.StorageEvent) opWirecredentialStorageEvent { return opWirecredentialStorageEvent(v) }), marshalAs(func(v credential.Expectation) opWirecredentialExpectation { return opWirecredentialExpectation(v) }), marshalAs(func(v credential.StatusChangeEvent) opWirecredentialStatusChangeEvent {
		return opWirecredentialStatusChangeEvent(v)
	}), marshalAs(func(v wallet.RegistryEntry) opWirewalletRegistryEntry { return opWirewalletRegistryEntry(v) }), marshalAs(func(v presentation.IdentityClaim) opWirepresentationIdentityClaim {
		return opWirepresentationIdentityClaim(v)
	}), marshalAs(func(v presentation.Authentication) opWirepresentationAuthentication {
		return opWirepresentationAuthentication(v)
	}), marshalAs(func(v presentation.Verifier) opWirepresentationVerifier { return opWirepresentationVerifier(v) }), marshalAs(func(v presentation.ClaimsQuery) opWirepresentationClaimsQuery {
		return opWirepresentationClaimsQuery(v)
	}), marshalAs(func(v presentation.TrustedAuthoritiesQuery) opWirepresentationTrustedAuthoritiesQuery {
		return opWirepresentationTrustedAuthoritiesQuery(v)
	}), marshalAs(func(v presentation.CredentialQuery) opWirepresentationCredentialQuery {
		return opWirepresentationCredentialQuery(v)
	}), marshalAs(func(v presentation.CredentialSetQuery) opWirepresentationCredentialSetQuery {
		return opWirepresentationCredentialSetQuery(v)
	}), marshalAs(func(v presentation.Query) opWirepresentationQuery { return opWirepresentationQuery(v) }), marshalAs(func(v presentation.Request) opWirepresentationRequest { return opWirepresentationRequest(v) }), marshalAs(func(v presentation.Selection) opWirepresentationSelection { return opWirepresentationSelection(v) }), marshalAs(func(v wallet.SessionInput) opWirewalletSessionInput { return opWirewalletSessionInput(v) }), marshalAs(func(v issuance.Completed) opWireissuanceCompleted { return opWireissuanceCompleted(v) }), marshalAs(func(v issuance.Failed) opWireissuanceFailed {
		return opWireissuanceFailed{ID: v.ID, Reason: NewError(v.Reason), ByUser: v.ByUser}
	}), marshalAs(batchToWire), marshalAs(func(v oid4vci.ConfigurationView) opWireoid4vciConfigurationView {
		return opWireoid4vciConfigurationView(v)
	}), marshalAs(func(v oid4vci.TxCodeView) opWireoid4vciTxCodeView { return opWireoid4vciTxCodeView(v) }), marshalAs(func(v oid4vci.OfferView) opWireoid4vciOfferView { return opWireoid4vciOfferView(v) }), marshalAs(func(v oid4vp.DCAPIResponse) opWireoid4vpDCAPIResponse { return opWireoid4vpDCAPIResponse(v) }), marshalAs(func(v oid4vp.Delivery) opWireoid4vpDelivery { return opWireoid4vpDelivery(v) }), marshalAs(func(v oid4vci.IssuanceRequest) opWireoid4vciIssuanceRequest { return opWireoid4vciIssuanceRequest(v) }), marshalAs(func(v oid4vp.DCAPIInvocation) opWireoid4vpDCAPIInvocation { return opWireoid4vpDCAPIInvocation(v) }), marshalAs(func(v presentation.Presented) opWirepresentationPresented { return opWirepresentationPresented(v) }), marshalAs(func(v presentation.Declined) opWirepresentationDeclined { return opWirepresentationDeclined(v) }), marshalAs(func(v presentation.Answer) opWirepresentationAnswer { return opWirepresentationAnswer(v) }), marshalAs(func(v presentation.QueryMatch) opWirepresentationQueryMatch { return opWirepresentationQueryMatch(v) }), marshalAs(func(v presentation.SetMatch) opWirepresentationSetMatch { return opWirepresentationSetMatch(v) }), marshalAs(func(v presentation.UnsupportedAuthority) opWirepresentationUnsupportedAuthority {
		return opWirepresentationUnsupportedAuthority(v)
	}), marshalAs(func(v presentation.Matches) opWirepresentationMatches { return opWirepresentationMatches(v) }), marshalAs(func(v presentation.Snapshot) opWirepresentationSnapshot { return opWirepresentationSnapshot(v) }), marshalAs(func(v presentation.ViewItem) opWirepresentationViewItem { return opWirepresentationViewItem(v) }), marshalAs(func(v presentation.View) opWirepresentationView { return opWirepresentationView(v) }),

	marshalAs(func(v wallet.Grant) wireGrant { return wireGrant(v) }),
	marshalAs(func(v wallet.GrantUpdate) wireGrantUpdate { return wireGrantUpdate(v) }),
	marshalAs(func(v wallet.RefreshDataset) wireRefreshDataset { return wireRefreshDataset(v) }),
	marshalAs(func(v wallet.RefreshGrant) wireRefreshGrant { return wireRefreshGrant(v) }),
	marshalAs(func(v wallet.GrantWrite) wireGrantWrite { return wireGrantWrite(v) }),
	json.MarshalToFunc(marshalRecord),
	marshalAs(func(v credential.IssuanceSnapshot) wireIssuanceSnapshot { return wireIssuanceSnapshot(v) }),
	marshalAs(func(v credential.StatusCheck) wireStatusCheck { return wireStatusCheck(v) }),

	marshalAs(func(v trust.VerifierAttester) wireVerifierAttester { return wireVerifierAttester(v) }),
	marshalAs(func(v trust.Root) wireRootOfTrust { return wireRootOfTrust(v) }),
	marshalAs(func(v trust.FederationAnchor) wireFederationTrustAnchor {
		return wireFederationTrustAnchor(v)
	}),
	marshalAs(func(v key.Spec) wireSpec {
		return wireSpec{Algorithm: v.Algorithm, Count: v.Count, Storage: v.Storage, UserAuthentication: v.UserAuthentication, Use: v.Use}
	}),
	marshalAs(func(v key.Protection) wireProtection { return wireProtection(v) }),
	marshalAs(func(v oid4vci.KeyAttestationRequest) wireKeyAttestationRequest { return wireKeyAttestationRequest(v) }),
)

// emptyReceipt is the success reply of a Repository or Key Store write that
// returns nothing: exactly an empty object. JSON null or any member is not a
// receipt, so the write's outcome stays unknown. The error names only the
// expected shape and never echoes the host's bytes.
type emptyReceipt struct{}

// UnmarshalJSONFrom accepts only an empty object.
func (*emptyReceipt) UnmarshalJSONFrom(in *jsontext.Decoder) error {
	value, err := in.ReadValue()
	if err != nil {
		return err
	}
	if err := value.Compact(); err != nil {
		return err
	}
	if string(value) != "{}" {
		return fmt.Errorf("%w: success output must be the empty object {}", credential.ErrSchema)
	}
	return nil
}

// requiredIssuanceRecord is the wire-4 issuance record. It has no
// admission: an admitted record does not cross this wire.
type requiredIssuanceRecord struct {
	Refresh              *issuance.RefreshContext `json:",omitempty"`
	Schema               string                   `json:"version"`
	ID                   issuance.ID
	State                issuance.State
	CredentialIssuer     string
	Policy               credential.Policy
	Types                []string
	BoundKeys            []key.Ref
	NotBefore            time.Time
	CredentialIdentifier string
	Issued               []issuance.IssuedCredential
}

func recordToWire(v issuance.Record) (requiredIssuanceRecord, error) {
	if v.Admission != nil {
		return requiredIssuanceRecord{}, fmt.Errorf("%w: an admitted issuance record does not cross wire %s", wallet.ErrConfig, RepositoryWireVersion)
	}
	return requiredIssuanceRecord{
		Refresh: v.Refresh, Schema: v.Schema, ID: v.ID, State: v.State, CredentialIssuer: v.CredentialIssuer, Policy: v.Policy,
		Types: v.Types, BoundKeys: v.BoundKeys, NotBefore: v.NotBefore, CredentialIdentifier: v.CredentialIdentifier, Issued: v.Issued,
	}, nil
}

func recordFromWire(v requiredIssuanceRecord) issuance.Record {
	return issuance.Record{
		Refresh: v.Refresh, Schema: v.Schema, ID: v.ID, State: v.State, CredentialIssuer: v.CredentialIssuer, Policy: v.Policy,
		Types: v.Types, BoundKeys: v.BoundKeys, NotBefore: v.NotBefore, CredentialIdentifier: v.CredentialIdentifier, Issued: v.Issued,
	}
}

type requiredRecordBatch recordBatch

type requiredRepositoryCapabilities repositoryCapabilities

type requiredIssuanceEndResult issuanceEndResult

type requiredIssuanceEndLookup issuanceEndLookup

type requiredIssuanceID issuanceID

var unmarshalers = json.JoinUnmarshalers(
	json.UnmarshalFromFunc(unmarshalIssuanceRecord),
	unmarshalAs(func(v int64) time.Duration { return time.Duration(v) }),
	unmarshalRequired(func(v requiredIssuanceID) issuanceID { return issuanceID(v) }, "id"),
	unmarshalRequired(func(v requiredIssuanceEndLookup) issuanceEndLookup { return issuanceEndLookup(v) }, "end?", "ok"),
	unmarshalRequired(func(v requiredIssuanceEndResult) issuanceEndResult { return issuanceEndResult(v) }, "end", "transition"),
	unmarshalRequired(func(v requiredRepositoryCapabilities) repositoryCapabilities { return repositoryCapabilities(v) }, "contract", "repository_version"),
	unmarshalRequired(func(v requiredRecordBatch) recordBatch { return recordBatch(v) }, "records", "grant", "issuance_id"),
	unmarshalRequired(func(v wireBatchResult) wallet.BatchResult { return wallet.BatchResult(v) }, "events", "failed?", "grant_version", "terminal?"),
	unmarshalRequired(func(v wireIssuanceKeyDeletions) wallet.IssuanceKeyDeletions { return wallet.IssuanceKeyDeletions(v) }, "id", "holder_keys", "grant_keys"),
	unmarshalRequired(func(v wireIssuanceEnd) wallet.IssuanceEnd { return wallet.IssuanceEnd(v) }, "new_decision", "id", "mode", "state", "dataset", "credential_ids", "by_user", "failure", "holder_keys", "grant_keys"),
	unmarshalRequired(func(v wireIssuanceEndRequest) wallet.IssuanceEndRequest { return wallet.IssuanceEndRequest(v) }, "record", "mode", "has_cause"),
	unmarshalAs(func(v opWirecredentialDeletionEvent) credential.DeletionEvent { return credential.DeletionEvent(v) }), unmarshalAs(func(v opWirecredentialStorageEvent) credential.StorageEvent { return credential.StorageEvent(v) }), unmarshalAs(func(v opWirecredentialExpectation) credential.Expectation { return credential.Expectation(v) }), unmarshalAs(func(v opWirecredentialStatusChangeEvent) credential.StatusChangeEvent {
		return credential.StatusChangeEvent(v)
	}), unmarshalAs(func(v opWirewalletRegistryEntry) wallet.RegistryEntry { return wallet.RegistryEntry(v) }), unmarshalAs(func(v opWirepresentationIdentityClaim) presentation.IdentityClaim {
		return presentation.IdentityClaim(v)
	}), unmarshalAs(func(v opWirepresentationAuthentication) presentation.Authentication {
		return presentation.Authentication(v)
	}), unmarshalAs(func(v opWirepresentationVerifier) presentation.Verifier { return presentation.Verifier(v) }), unmarshalAs(func(v opWirepresentationClaimsQuery) presentation.ClaimsQuery { return presentation.ClaimsQuery(v) }), unmarshalAs(func(v opWirepresentationTrustedAuthoritiesQuery) presentation.TrustedAuthoritiesQuery {
		return presentation.TrustedAuthoritiesQuery(v)
	}), unmarshalAs(func(v opWirepresentationCredentialQuery) presentation.CredentialQuery {
		return presentation.CredentialQuery(v)
	}), unmarshalAs(func(v opWirepresentationCredentialSetQuery) presentation.CredentialSetQuery {
		return presentation.CredentialSetQuery(v)
	}), unmarshalAs(func(v opWirepresentationQuery) presentation.Query { return presentation.Query(v) }), unmarshalAs(func(v opWirepresentationRequest) presentation.Request { return presentation.Request(v) }), unmarshalAs(func(v opWirepresentationSelection) presentation.Selection { return presentation.Selection(v) }), unmarshalAs(func(v opWirewalletSessionInput) wallet.SessionInput { return wallet.SessionInput(v) }), unmarshalAs(func(v opWireissuanceCompleted) issuance.Completed { return issuance.Completed(v) }), unmarshalAs(func(v opWireissuanceFailed) issuance.Failed {
		return issuance.Failed{ID: v.ID, Reason: opReason(v.Reason), ByUser: v.ByUser}
	}), unmarshalAs(batchFromWire), unmarshalAs(func(v opWireoid4vciConfigurationView) oid4vci.ConfigurationView { return oid4vci.ConfigurationView(v) }), unmarshalAs(func(v opWireoid4vciTxCodeView) oid4vci.TxCodeView { return oid4vci.TxCodeView(v) }), unmarshalAs(func(v opWireoid4vciOfferView) oid4vci.OfferView { return oid4vci.OfferView(v) }), unmarshalAs(func(v opWireoid4vpDCAPIResponse) oid4vp.DCAPIResponse { return oid4vp.DCAPIResponse(v) }), unmarshalAs(func(v opWireoid4vpDelivery) oid4vp.Delivery { return oid4vp.Delivery(v) }), unmarshalAs(func(v opWireoid4vciIssuanceRequest) oid4vci.IssuanceRequest { return oid4vci.IssuanceRequest(v) }), unmarshalAs(func(v opWireoid4vpDCAPIInvocation) oid4vp.DCAPIInvocation { return oid4vp.DCAPIInvocation(v) }), unmarshalAs(func(v opWirepresentationPresented) presentation.Presented { return presentation.Presented(v) }), unmarshalAs(func(v opWirepresentationDeclined) presentation.Declined { return presentation.Declined(v) }), unmarshalAs(func(v opWirepresentationAnswer) presentation.Answer { return presentation.Answer(v) }), unmarshalAs(func(v opWirepresentationQueryMatch) presentation.QueryMatch { return presentation.QueryMatch(v) }), unmarshalAs(func(v opWirepresentationSetMatch) presentation.SetMatch { return presentation.SetMatch(v) }), unmarshalAs(func(v opWirepresentationUnsupportedAuthority) presentation.UnsupportedAuthority {
		return presentation.UnsupportedAuthority(v)
	}), unmarshalAs(func(v opWirepresentationMatches) presentation.Matches { return presentation.Matches(v) }), unmarshalAs(func(v opWirepresentationSnapshot) presentation.Snapshot { return presentation.Snapshot(v) }), unmarshalAs(func(v opWirepresentationViewItem) presentation.ViewItem { return presentation.ViewItem(v) }), unmarshalAs(func(v opWirepresentationView) presentation.View { return presentation.View(v) }),

	unmarshalAs(func(v wireGrant) wallet.Grant { return wallet.Grant(v) }),
	unmarshalRequired(func(v wireKeyAllocation) wallet.KeyAllocation { return wallet.KeyAllocation(v) }, "id", "owner", "spec", "state", "keys?"),
	unmarshalRequired(func(v wireGrantUpdate) wallet.GrantUpdate { return wallet.GrantUpdate(v) }, "id", "expect", "expect_datasets", "value"),
	unmarshalAs(func(v wireRefreshDataset) wallet.RefreshDataset { return wallet.RefreshDataset(v) }),
	unmarshalAs(func(v wireRefreshGrant) wallet.RefreshGrant { return wallet.RefreshGrant(v) }),
	unmarshalRequired(func(v wireGrantWrite) wallet.GrantWrite { return wallet.GrantWrite(v) }, "id", "key_id", "expect", "value?", "reference_only", "join_version"),
	json.UnmarshalFromFunc(unmarshalRecord),
	unmarshalAs(func(v wireIssuanceSnapshot) credential.IssuanceSnapshot { return credential.IssuanceSnapshot(v) }),
	unmarshalAs(func(v wireStatusCheck) credential.StatusCheck { return credential.StatusCheck(v) }),

	unmarshalAs(func(v wireVerifierAttester) trust.VerifierAttester { return trust.VerifierAttester(v) }),
	unmarshalAs(func(v wireRootOfTrust) trust.Root { return trust.Root(v) }),
	unmarshalAs(func(v wireFederationTrustAnchor) trust.FederationAnchor {
		return trust.FederationAnchor(v)
	}),
	unmarshalAs(func(v wireSpec) key.Spec {
		return key.Spec{Algorithm: v.Algorithm, Count: v.Count, Protection: key.Protection{Storage: v.Storage, UserAuthentication: v.UserAuthentication}, Use: v.Use}
	}),
	unmarshalAs(func(v wireProtection) key.Protection { return key.Protection(v) }),
	unmarshalAs(func(v wireKeyAttestationRequest) oid4vci.KeyAttestationRequest {
		return oid4vci.KeyAttestationRequest(v)
	}),
)

// The ordinary record carries no admission: a batch keeps its legacy shape, and an admitted
// Issuance refuses a batch whose admission did not cross the boundary.
func batchToWire(v wallet.Batch) opWirewalletBatch {
	return opWirewalletBatch{
		Format: v.Format, CredentialIdentifier: v.CredentialIdentifier, Credentials: v.Credentials, Grant: v.Grant, GrantID: v.GrantID,
		GrantKeyID: v.GrantKeyID, GrantClientInstanceKeyID: v.GrantClientInstanceKeyID, GrantKeyFlow: v.GrantKeyFlow,
		GrantJoinVersion: v.GrantJoinVersion, ConfigurationID: v.ConfigurationID,
	}
}

func batchFromWire(v opWirewalletBatch) wallet.Batch {
	return wallet.Batch{
		Format: v.Format, CredentialIdentifier: v.CredentialIdentifier, Credentials: v.Credentials, Grant: v.Grant, GrantID: v.GrantID,
		GrantKeyID: v.GrantKeyID, GrantClientInstanceKeyID: v.GrantClientInstanceKeyID, GrantKeyFlow: v.GrantKeyFlow,
		GrantJoinVersion: v.GrantJoinVersion, ConfigurationID: v.ConfigurationID,
	}
}
