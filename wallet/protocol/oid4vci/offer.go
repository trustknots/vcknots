package oid4vci

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

// ErrMalformed reports protocol input that cannot be used as an OpenID4VCI 1.0 message.
var ErrMalformed = errors.New("oid4vci: malformed protocol input")

const (
	authorizationCode = "authorization_code"
	preAuthorizedCode = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
)

// OfferView supplies the issuer, credential descriptions and chosen grant for consent.
type OfferView struct {
	CredentialIssuer string
	IssuerDisplay    []credential.Display
	Configurations   []ConfigurationView
	Grant            string
	TxCode           *TxCodeView
}

// ConfigurationView describes one offered credential configuration.
type ConfigurationView struct {
	ID      string
	Format  string
	Display []credential.Display
}

// TxCodeView describes the required Transaction Code; Length zero means unspecified.
type TxCodeView struct {
	InputMode   string `json:"input_mode"`
	Length      int    `json:"length"`
	Description string `json:"description"`
}

type offer struct {
	CredentialIssuer string                    `json:"credential_issuer"`
	ConfigurationIDs []string                  `json:"credential_configuration_ids"`
	Grants           map[string]jsontext.Value `json:"grants"`
}

type offerGrant struct {
	IssuerState         string      `json:"issuer_state"`
	AuthorizationServer string      `json:"authorization_server"`
	PreAuthorizedCode   string      `json:"pre-authorized_code"`
	TxCode              *TxCodeView `json:"tx_code"`
}

// ReceiveOffer receives an offer by value or reference, fetching its issuer and Authorization Server metadata.
func (c *Client) ReceiveOffer(ctx context.Context, offerURL string) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	u, err := url.Parse(offerURL)
	if err != nil {
		return nil, fmt.Errorf("%w: offer URL: %w", ErrMalformed, err)
	}
	if u.Scheme == "" || u.Fragment != "" || strings.Contains(offerURL, "#") {
		return nil, fmt.Errorf("%w: offer URL needs a scheme and no fragment", ErrMalformed)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("%w: offer query: %w", ErrMalformed, err)
	}
	value, hasValue := q["credential_offer"]
	reference, hasReference := q["credential_offer_uri"]
	if hasValue == hasReference || hasValue && (len(value) != 1 || value[0] == "") || hasReference && (len(reference) != 1 || reference[0] == "") {
		return nil, fmt.Errorf("%w: exactly one credential_offer or credential_offer_uri is required", ErrMalformed)
	}
	var raw []byte
	if hasValue {
		raw = []byte(value[0])
	} else {
		raw, err = c.fetchJSON(ctx, reference[0])
		if err != nil {
			return nil, err
		}
	}
	var o offer
	if err := unmarshalObject(raw, &o, "credentials"); err != nil {
		return nil, err
	}
	return c.receiveOffer(ctx, o)
}

func (c *Client) receiveOffer(ctx context.Context, o offer) (*Flow, error) {
	if err := c.verifyURL(o.CredentialIssuer, true); err != nil {
		return nil, err
	}
	if len(o.ConfigurationIDs) == 0 {
		return nil, fmt.Errorf("%w: no credential_configuration_ids", ErrMalformed)
	}
	seen := make(map[string]bool, len(o.ConfigurationIDs))
	for _, id := range o.ConfigurationIDs {
		if id == "" || seen[id] {
			return nil, fmt.Errorf("%w: empty or duplicate credential_configuration_id %q", ErrMalformed, id)
		}
		seen[id] = true
	}
	grants := make(map[string]offerGrant)
	for _, kind := range []string{authorizationCode, preAuthorizedCode} {
		if entry, ok := o.Grants[kind]; ok {
			var grant offerGrant
			if err := unmarshalObject(entry, &grant, "user_pin_required"); err != nil {
				return nil, err
			}
			if kind == preAuthorizedCode && grant.PreAuthorizedCode == "" {
				return nil, fmt.Errorf("%w: missing pre-authorized_code", ErrMalformed)
			}
			if grant.TxCode != nil {
				if grant.TxCode.InputMode == "" {
					grant.TxCode.InputMode = "numeric"
				}
				if kind != preAuthorizedCode || !slices.Contains([]string{"numeric", "text"}, grant.TxCode.InputMode) || grant.TxCode.Length < 0 || utf8.RuneCountInString(grant.TxCode.Description) > 300 {
					return nil, fmt.Errorf("%w: invalid tx_code requirements", ErrMalformed)
				}
			}
			grants[kind] = grant
		}
	}
	kind := authorizationCode
	if _, ok := grants[preAuthorizedCode]; ok {
		kind = preAuthorizedCode
	} else if len(o.Grants) != 0 {
		if _, ok := grants[authorizationCode]; !ok {
			return nil, fmt.Errorf("%w: offer has no supported grant", errors.ErrUnsupported)
		}
	}
	m, err := c.fetchIssuerMetadata(ctx, o.CredentialIssuer)
	if err != nil {
		return nil, err
	}
	view := OfferView{CredentialIssuer: o.CredentialIssuer, IssuerDisplay: m.display(), Grant: kind, TxCode: grants[kind].TxCode}
	snapshots := make(map[string]credential.IssuanceSnapshot, len(o.ConfigurationIDs))
	for _, id := range o.ConfigurationIDs {
		config, ok := m.Configurations[id]
		if !ok {
			return nil, fmt.Errorf("%w: unknown credential_configuration_id %q", ErrMalformed, id)
		}
		snapshot := config.snapshot(credential.IssuanceSnapshot{CredentialIssuer: o.CredentialIssuer, ConfigurationID: id})
		snapshots[id] = snapshot
		view.Configurations = append(view.Configurations, ConfigurationView{ID: id, Format: config.Format, Display: snapshot.Display})
	}
	if err := m.validateCapabilities(o.ConfigurationIDs, c.options.KeyAttester != nil); err != nil {
		return nil, err
	}
	as, err := c.fetchAuthorizationMetadata(ctx, m, grants[kind].AuthorizationServer, kind)
	if err != nil {
		return nil, err
	}
	f := &Flow{client: c, registration: c.registration, stage: offered, view: view, grants: grants, metadata: m, authorization: as, snapshots: snapshots}
	if err := f.validateRegistration(); err != nil {
		return nil, err
	}
	return f, nil
}

func (c *Client) verifyURL(raw string, identifier bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: URL: %w", ErrMalformed, err)
	}
	if u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Scheme != "https" && !(c.options.AllowHTTP && u.Scheme == "http") || strings.Contains(raw, "#") || identifier && (u.RawQuery != "" || u.ForceQuery) {
		return fmt.Errorf("%w: invalid endpoint or issuer identifier %q", ErrMalformed, raw)
	}
	return nil
}

func unmarshalObject(raw []byte, target any, draftFields ...string) error {
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return fmt.Errorf("%w: JSON object: %w", ErrMalformed, err)
	}
	if members == nil {
		return fmt.Errorf("%w: expected a JSON object", ErrMalformed)
	}
	for _, name := range draftFields {
		if _, ok := members[name]; ok {
			return fmt.Errorf("%w: draft parameter %q", errors.ErrUnsupported, name)
		}
	}
	// OpenID4VCI §§4.1.1 and 12.2.4 require ignoring unrecognized extension members.
	if err := json.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: JSON message: %w", ErrMalformed, err)
	}
	for name, value := range members {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) && slices.Contains([]string{"grants", "tx_code", "authorization_servers", "batch_credential_issuance", "credential_metadata", "key_attestations_required", "proof_types_supported", "credential_request_encryption", "credential_response_encryption", "dpop_signing_alg_values_supported"}, name) {
			return fmt.Errorf("%w: %s is null", ErrMalformed, name)
		}
	}
	return nil
}

func (m issuerMetadata) validateCapabilities(ids []string, hasAttester bool) error {
	for _, id := range ids {
		if _, _, err := selectKeyProof(m.Configurations[id], key.Algorithms(), hasAttester); errors.Is(err, wallet.ErrConfig) {
			return err
		}
	}

	return m.validateEncryption()
}
