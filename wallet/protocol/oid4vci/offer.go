package oid4vci

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/encryption"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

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
	return c.receiveOfferURL(ctx, offerURL, nil)
}

func (c *Client) receiveOfferURL(ctx context.Context, offerURL string, gate effectGate) (*Flow, error) {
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
		raw, err = c.fetchJSON(ctx, reference[0], gate)
		if err != nil {
			return nil, err
		}
	}
	var o offer
	if err := wire.UnmarshalObject(raw, &o, "credentials"); err != nil {
		return nil, err
	}
	return c.receiveOffer(ctx, o, gate)
}

func (c *Client) receiveOffer(ctx context.Context, o offer, gate effectGate) (*Flow, error) {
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
			if err := wire.UnmarshalObject(entry, &grant, "user_pin_required"); err != nil {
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
	m, err := c.fetchIssuerMetadata(ctx, o.CredentialIssuer, gate)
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
	if err := c.checkOfferFormats(view.Configurations); err != nil {
		return nil, err
	}
	if err := m.validateCapabilities(o.ConfigurationIDs, c.options.KeyAttester != nil); err != nil {
		return nil, err
	}
	as, err := c.fetchAuthorizationMetadata(ctx, m, grants[kind].AuthorizationServer, kind, gate)
	if err != nil {
		return nil, err
	}
	f := &Flow{id: c.options.NewToken(), client: c, registration: c.registration, stage: offered, view: view, grants: grants, metadata: m, authorization: as, snapshots: snapshots}
	if err := f.validateRegistration(); err != nil {
		return nil, err
	}
	return f, nil
}

func (c *Client) checkOfferFormats(configurations []ConfigurationView) error {
	for _, configuration := range configurations {
		if err := c.checkConfigurationFormat(configuration.ID, configuration.Format); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) checkConfigurationFormat(id, format string) error {
	err := c.issuances.CheckCredentialFormatAllowed(format)
	if errors.Is(err, credential.ErrFormat) {
		return fmt.Errorf("%w: credential configuration %q: %w", errors.ErrUnsupported, id, err)
	}
	return err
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

func (m issuerMetadata) validateCapabilities(ids []string, hasAttester bool) error {
	for _, id := range ids {
		config := m.Configurations[id]
		if config.Format == "mso_mdoc" && config.DocType == "" {
			return fmt.Errorf("%w: mdoc configuration %q has no doctype", ErrMalformed, id)
		}
		if _, _, err := selectKeyProof(config, key.Algorithms(), hasAttester); errors.Is(err, wallet.ErrConfig) {
			return err
		}
	}

	return encryption.CheckMetadata(m.RequestEncryption, m.ResponseEncryption)
}
